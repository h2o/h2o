use strict;
use warnings;
use File::Temp qw(tempdir);
use Net::EmptyPort qw(check_port);
use Test::More;
use t::Util;
use Time::HiRes qw(sleep);

plan skip_all => 'curl not found'
    unless prog_exists('curl');

plan skip_all => 'mruby support is off'
    unless server_features()->{mruby};

my $tempdir = tempdir(CLEANUP => 1);

my $upstream_port = empty_port();
my $upstream = IO::Socket::INET->new(
    LocalHost => '127.0.0.1',
    LocalPort => $upstream_port,
    Proto => 'tcp',
    Listen => 1,
    Reuse => 1
) or die "cannot create socket: $!";

sub do_upstream {
    my ($sock) = @_;
    my $client = $sock->accept;
    while (my $buf = <$client>) {
        last if $buf eq "\r\n";
    }
    sleep 0.1; # proxy.process-time
    $client->send("HTTP/1.1 200 OK\r\nContent-Length:1\r\nConnection: close\r\n\r\n");
    $client->flush;
    sleep 0.1; # proxy.response-time
    $client->send('x');
    $client->flush;
    close($client);
}

my $log_format = join("\\t", map { "proxy.$_:%{proxy.$_-time}x" } qw(idle connect request process response total));

my $logfile = "$tempdir/access.log";
my $server = spawn_h2o(<< "EOT");
http2-idle-timeout: 10
hosts:
  default:
    paths:
      "/":
        - mruby.handler: |
            proc {|env|
              sleep 0.1 # proxy.idle-time
              [399, {}, []]
            }
        - proxy.reverse.url: http://127.0.0.1:$upstream_port
        - server-timing: ENFORCE
access-log:
  path: $logfile
  format: "$log_format"
EOT

my $num_reqs = 0;
run_with_curl($server, sub {
    my ($proto, $port, $curl) = @_;

    open(CURL, "$curl --silent --dump-header /dev/stdout $proto://127.0.0.1:$port/ |");

    do_upstream($upstream);
    my $resp = join('', <CURL>);

    subtest 'access-log' => sub {
        my $timings = logged_timings($logfile, ++$num_reqs);
        within_eps($timings, 'proxy.idle', 0.1);
        within_eps($timings, 'proxy.connect', 0, 0.01);
        within_eps($timings, 'proxy.request', 0);
        within_eps($timings, 'proxy.process', 0.1);
        within_eps($timings, 'proxy.response', 0.1);
        within_eps($timings, 'proxy.total', 0.2);
    };

    subtest 'server-timing' => sub {
        my $has_trailers = $curl !~ /--http3/;
        if ($has_trailers) {
            like $resp, qr/^trailer: server-timing/mi;
        }
        my $st = server_timing($resp);
        within_eps($st, 'proxy.idle', 100);
        within_eps($st, 'proxy.connect', 0, 10);
        within_eps($st, 'proxy.request', 0);
        within_eps($st, 'proxy.process', 100);
        if ($has_trailers) {
            within_eps($st, 'proxy.response', 100);
            within_eps($st, 'proxy.total', 200);
        }
    };
});

subtest 'h2 and h3 upstreams' => sub {
    my $h2o_upstream = spawn_h2o(<< 'EOT');
# the QUIC connections of the stopped proxies stay open; do not wait for them on shutdown
http3-graceful-shutdown-timeout: 1
hosts:
  default:
    paths:
      "/":
        mruby.handler: |
          class DelayedBody
            def each
              sleep 0.1 # proxy.response-time
              yield "x"
            end
          end
          proc {|env|
            sleep 0.1 # proxy.process-time
            body = env["REQUEST_METHOD"] == "HEAD" ? [] : DelayedBody.new
            [200, {"content-length" => "1", "x-upstream-protocol" => env["SERVER_PROTOCOL"]}, body]
          }
EOT
    for (
        [ 'h2', $h2o_upstream->{tls_port}, 'proxy.http2.ratio', 'HTTP/2' ],
        [ 'h3', $h2o_upstream->{quic_port}, 'proxy.http3.ratio', 'HTTP/3' ],
    ) {
        my ($name, $upstream_port, $ratio, $upstream_protocol) = @$_;
        subtest $name => sub {
            my $proxy_log = "$tempdir/access-$name.log";
            my $num_proxy_reqs = 0;
            my $proxy = spawn_h2o(<< "EOT");
proxy.ssl.verify-peer: OFF
$ratio: 100
hosts:
  default:
    paths:
      "/":
        proxy.reverse.url: https://127.0.0.1:$upstream_port
        server-timing: ENFORCE
access-log:
  path: $proxy_log
  format: "$log_format"
EOT
            subtest 'GET' => sub {
                my $resp = `curl --silent --dump-header /dev/stdout http://127.0.0.1:$proxy->{port}/`;
                like $resp, qr{^x-upstream-protocol: $upstream_protocol\r$}mi;
                my $timings = logged_timings($proxy_log, ++$num_proxy_reqs);
                within_eps($timings, 'proxy.connect', 0, 0.05);
                within_eps($timings, 'proxy.request', 0, 0.01);
                within_eps($timings, 'proxy.process', 0.1);
                within_eps($timings, 'proxy.response', 0.1);
                within_eps($timings, 'proxy.total', 0.2);
                my $st = server_timing($resp);
                within_eps($st, 'proxy.connect', 0, 50);
                within_eps($st, 'proxy.request', 0, 10);
                within_eps($st, 'proxy.process', 100);
                within_eps($st, 'proxy.response', 100);
                within_eps($st, 'proxy.total', 200);
            };
            # the response ends with the HEADERS frame
            subtest 'HEAD' => sub {
                my $resp = `curl --silent --head http://127.0.0.1:$proxy->{port}/`;
                like $resp, qr{^HTTP/1\.1 200 }m;
                my $timings = logged_timings($proxy_log, ++$num_proxy_reqs);
                within_eps($timings, 'proxy.process', 0.1);
                within_eps($timings, 'proxy.response', 0, 0.01);
            };
            # The request body is sent 0.1 seconds after the headers (proxy.request-time). The chunked request ends with an empty
            # chunk, for which the h3 client sends a FIN-only frame.
            for my $post (
                [ 'POST content-length', "content-length: 2\r\n", "x", "x" ],
                [ 'POST chunked', "transfer-encoding: chunked\r\n", "1\r\nx\r\n", "0\r\n\r\n" ],
            ) {
                my ($test_name, $framing, $first, $rest) = @$post;
                subtest $test_name => sub {
                    my $sock = IO::Socket::INET->new(PeerAddr => "127.0.0.1:$proxy->{port}", Proto => 'tcp')
                        or die "failed to connect: $!";
                    $sock->autoflush(1);
                    print $sock "POST / HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n${framing}\r\n$first";
                    sleep 0.1;
                    print $sock $rest;
                    my $resp = join '', <$sock>;
                    like $resp, qr{^HTTP/1\.1 200 }m;
                    my $timings = logged_timings($proxy_log, ++$num_proxy_reqs);
                    within_eps($timings, 'proxy.request', 0.1);
                    within_eps($timings, 'proxy.process', 0.1);
                    within_eps($timings, 'proxy.response', 0.1);
                    within_eps($timings, 'proxy.total', 0.3);
                };
            }
        };
    }
};

# parses line `$num_lines` of the access log, waiting for it (h2o logs after the response is sent)
sub logged_timings {
    my ($fn, $num_lines) = @_;
    my @log;
    for (1..50) {
        open my $fh, "<", $fn
            or die "failed to open $fn: $!";
        @log = map { my $l = $_; chomp $l; $l } <$fh>;
        last if @log >= $num_lines;
        sleep 0.1;
    }
    die "$fn has @{[scalar @log]} lines, expected $num_lines"
        if @log < $num_lines;
    +{ map { split(':', $_, 2) } split("\t", $log[$num_lines - 1]) };
}

sub server_timing {
    my $resp = shift;
    my $st = +{};
    while ($resp =~ /^server-timing: ([^\r\n]+)/mig) {
        $st = +{ %$st, map { split ('; dur=', $_) } split(', ', $1) };
    }
    $st;
}

sub within_eps {
    my ($timings, $name, $expected, $eps) = @_;
    $eps ||= $expected / 5;
    like $timings->{$name}, qr/^-?[0-9]+(?:\.[0-9]+)?$/, "$name is a number";
    cmp_ok $timings->{$name}, '>=', $expected - $eps, ">= $name - eps";
    cmp_ok $timings->{$name}, '<=', $expected + $eps, "<= $name + eps";
}

done_testing();
