# this test checks the behavior of `file.custom-handler` and `fastcgi.spawn`
use strict;
use warnings;
use Digest::MD5 qw(md5_hex);
use File::Temp qw(tempdir);
use Test::More;
use t::Util;

plan skip_all => 'curl not found'
    unless prog_exists('curl');
eval q{use CGI; 1}
    or plan skip_all => 'CGI.pm not found';

# spawn h2o
my $server = spawn_h2o(<< "EOT");
file.custom-handler:
  extension: .cgi
  fastcgi.spawn: "exec \$H2O_ROOT/share/h2o/fastcgi-cgi"
hosts:
  default:
    paths:
      "/":
        file.dir: @{[ DOC_ROOT ]}
EOT

run_with_curl($server, sub {
    my ($proto, $port, $curl) = @_;
    my $resp = `$curl --silent $proto://127.0.0.1:$port/hello.cgi?name=world`;
    is $resp, "Hello world", "GET";
    $resp = `$curl --silent -F name=world $proto://127.0.0.1:$port/hello.cgi`;
    is $resp, "Hello world", "POST";
    subtest "header-with-underscore" => sub {
        my $fetch = sub {
            my $opts = join " ", map { "-H '$_'" } @_;
            join "", grep { /^HTTP_X_REAL_IP:/ } `$curl --silent $opts $proto://127.0.0.1:$port/printenv.cgi`;
        };
        is $fetch->("x-real-ip: 192.0.2.1", "x-real_ip: 127.0.0.1"), "HTTP_X_REAL_IP:192.0.2.1\n", "hyphen first";
        is $fetch->("x-real_ip: 127.0.0.1", "x-real-ip: 192.0.2.1"), "HTTP_X_REAL_IP:192.0.2.1\n", "underscore first";
        is $fetch->("x-real_ip: 127.0.0.1"), "", "underscore only";
    };
    subtest "headers-with-same-name" => sub {
        my $resp = `$curl --silent -H 'x-foo: a' -H 'x-bar: b' -H 'x-foo: c' $proto://127.0.0.1:$port/printenv.cgi`;
        like $resp, qr{^HTTP_X_FOO:a, c\n}m, "joined";
        like $resp, qr{^HTTP_X_BAR:b\n}m, "other header";
    };
});

done_testing();
