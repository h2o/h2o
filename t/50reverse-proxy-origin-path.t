use strict;
use warnings;
use Net::EmptyPort qw(check_port);
use Test::More;
use t::Util;

plan skip_all => 'curl not found'
    unless prog_exists('curl');
plan skip_all => 'plackup not found'
    unless prog_exists('plackup');
plan skip_all => 'Starlet not found'
    unless system('perl -MStarlet /dev/null > /dev/null 2>&1') == 0;

my $upstream_port = empty_port();
my $upstream = spawn_server(
    argv     => [ qw(plackup -s Starlet --access-log /dev/null --listen), $upstream_port, ASSETS_DIR . "/upstream.psgi" ],
    is_ready =>  sub {
        check_port($upstream_port);
    },
);

my $server = spawn_h2o(<< "EOT");
hosts:
  default:
    paths:
      /:
        proxy.reverse.url: http://127.0.0.1:$upstream_port/echo-request-uri/
      /sub:
        proxy.reverse.url: http://127.0.0.1:$upstream_port/echo-request-uri/
EOT

run_with_curl($server, sub {
    my ($proto, $port, $curl) = @_;
    my $fetch = sub {
        my $path = shift;
        my $resp = `$curl --silent --path-as-is --write-out '\n%{http_code}' '$proto://127.0.0.1:$port$path'`;
        $resp =~ /\n(\d+)$/s
            or die "unexpected response: $resp";
        +($1, $`);
    };
    for my $t (
        [ "/abc", "/echo-request-uri/abc" ],
        [ "/a/../abc", "/echo-request-uri/a/../abc" ],
        [ "/abc?x=/../..", "/echo-request-uri/abc?x=/../.." ],
        [ "/sub/abc", "/echo-request-uri/abc" ],
        [ "/sub/../sub/abc", "/echo-request-uri/abc" ],
        [ "/a%2Fb/../abc", "/echo-request-uri/a%2Fb/../abc" ],
        [ "/a//b/../abc", "/echo-request-uri/a//b/../abc" ],
    ) {
        my ($path, $expected) = @$t;
        subtest $path => sub {
            my ($status, $body) = $fetch->($path);
            is $status, 200, "status";
            is $body, $expected, "upstream request-uri";
        };
    }
    for my $path (
        "/..", "/../abc", "/a/../../abc", "/%2e%2e/abc", "/.%2e/%2E./abc",
        # climbs up when the origin does not split at `%2F`
        "/a%2fb%2fc/../../../abc", "/a%2fb%2fc/../../abc",
        # climbs up when the origin splits at `%2F`
        "/..%2f..%2fabc",
        # climbs up when the origin merges slashes
        "////../../abc",
    ) {
        subtest $path => sub {
            my ($status, $body) = $fetch->($path);
            is $status, 400, "status";
            unlike $body, qr{^/echo-request-uri}, "not forwarded";
        };
    }
});

subtest "path of origin not ending with slash" => sub {
    my $server = spawn_h2o(<< "EOT");
hosts:
  default:
    paths:
      /:
        proxy.reverse.url: http://127.0.0.1:$upstream_port/echo-request-uri
      /sub:
        proxy.reverse.url: http://127.0.0.1:$upstream_port/echo-request-uri
EOT
    my $fetch = sub {
        my $path = shift;
        my $resp = `curl --silent --path-as-is --write-out '\n%{http_code}' 'http://127.0.0.1:$server->{port}$path'`;
        $resp =~ /\n(\d+)$/s
            or die "unexpected response: $resp";
        +($1, $`);
    };
    for my $t (["/abc", "/echo-request-uri/abc"], ["/sub", "/echo-request-uri"], ["/sub/abc", "/echo-request-uri/abc"]) {
        my ($path, $expected) = @$t;
        subtest $path => sub {
            my ($status, $body) = $fetch->($path);
            is $status, 200, "status";
            is $body, $expected, "upstream request-uri";
        };
    }
    # `/echo-request-uri-x` shares the prefix with the path of the origin, but is not within it; when `/sub` is delimited by `%2F`,
    # the remainder would be concatenated to the last segment of the path of the origin
    for my $path ("/..", "/../echo-request-uri-x", "/sub%2f-x", "/sub%2fa/../abc") {
        subtest $path => sub {
            my ($status, $body) = $fetch->($path);
            is $status, 400, "status";
            unlike $body, qr{^/echo-request-uri}, "not forwarded";
        };
    }
};

subtest "path of origin is /" => sub {
    my $server = spawn_h2o(<< "EOT");
hosts:
  default:
    paths:
      /:
        proxy.reverse.url: http://127.0.0.1:$upstream_port/
EOT
    # nothing to climb above; the path is forwarded as received
    for my $path ("/echo-request-uri/../echo-request-uri/abc", "/echo-request-uri/a%2Fb/../../abc", "/echo-request-uri//abc") {
        my $resp = `curl --silent --path-as-is --write-out '\n%{http_code}' 'http://127.0.0.1:$server->{port}$path'`;
        $resp =~ /\n(\d+)$/s
            or die "unexpected response: $resp";
        is $1, 200, "$path: status";
        is $`, $path, "$path: upstream request-uri";
    }
};

# The request body of a refused request is not read any further. Otherwise, the HTTP/2 stream would continue to occupy the slot
# for streaming requests, blocking the next one sent on the same connection.
subtest "streaming request body" => sub {
    my $output = run_with_h2get_simple($server, <<"EOR");
        [1, 3].each { |stream_id|
            req = { ":method" => "POST", ":authority" => host, ":scheme" => "https", ":path" => "/../abc" }
            h2g.send_headers(req, stream_id, END_HEADERS)
            h2g.send_data(stream_id, 0, "a" * 1000)
        }
        while true
            f = h2g.read(2000)
            break if f == nil
            puts "stream:#{f.stream_id}" if f.type == "HEADERS"
            puts f.to_s
        end
EOR
    for my $stream_id (1, 3) {
        like $output, qr{^stream:$stream_id\n.*?':status' => '400'}ms, "stream $stream_id";
    }
};

done_testing;
