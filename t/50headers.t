use strict;
use warnings;
use Test::More;
use t::Util;

plan skip_all => 'curl not found'
    unless prog_exists('curl');

my $server = spawn_h2o(<< "EOT");
hosts:
  default:
    paths:
      /:
        file.dir: @{[ DOC_ROOT ]}
header.add: "strict-transport-security: max-age=31536000; includeSubDomains; preload "
header.unset: last-modified
EOT

my $resp = `curl --silent --dump-header /dev/stderr http://127.0.0.1:$server->{port}/index.txt 2>&1 > /dev/null`;
like $resp, qr{^HTTP/1\.1 200 }s, "200 response";
like $resp, qr{^strict-transport-security: max-age=31536000; includeSubDomains; preload\r$}im, "hsts added";
is +(() = $resp =~ m{^strict-transport-security:}img), 1, "header added only once";
unlike $resp, qr{^last-modified: }, "last-modified unset";

subtest "directives at lower levels do not affect other hosts and paths" => sub {
    my $server = spawn_h2o(<< "EOT");
header.set: "x-global: 1"
hosts:
  host1.example.com:
    paths:
      /:
        file.dir: @{[ DOC_ROOT ]}
  host2.example.com:
    header.set: "x-host: 1"
    paths:
      /a:
        file.dir: @{[ DOC_ROOT ]}
      /b:
        file.dir: @{[ DOC_ROOT ]}
        header.set: "x-path: 1"
      /c:
        file.dir: @{[ DOC_ROOT ]}
EOT
    my $fetch = sub {
        my ($host, $path) = @_;
        my $resp = `curl --silent --dump-header /dev/stderr -H "host: $host" http://127.0.0.1:$server->{port}$path 2>&1 > /dev/null`;
        like $resp, qr{^HTTP/1\.1 200 }s, "$host$path: 200 response";
        join ",", sort map { /^(x-[a-z]+): 1\r$/im ? $1 : () } split /\n/, $resp;
    };
    is $fetch->("host1.example.com", "/index.txt"), "x-global";
    is $fetch->("host2.example.com", "/a/index.txt"), "x-global,x-host";
    is $fetch->("host2.example.com", "/b/index.txt"), "x-global,x-host,x-path";
    is $fetch->("host2.example.com", "/c/index.txt"), "x-global,x-host";
};

done_testing();
