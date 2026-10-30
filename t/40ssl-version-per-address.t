use strict;
use warnings;
use File::Temp qw(tempfile);
use Test::More;
use t::Util;

# The protocol version is determined before SNI is acted upon; hence the `ssl` nodes binding to the same address must not specify
# different versions.

my $port = empty_port();

sub test_conf {
    my ($www_ssl, $alternate_ssl) = @_;
    my ($fh, $fn) = tempfile(UNLINK => 1);
    print $fh <<"EOT";
hosts:
  "www.localhost.examp1e.net:$port":
    listen:
      port: $port
      ssl:
        key-file: examples/h2o/wildcard.key
        certificate-file: examples/h2o/wildcard.crt
        ocsp-update-interval: 0
$www_ssl
    paths:
      "/":
        file.dir: @{[DOC_ROOT]}
  "alternate.localhost.examp1e.net:$port":
    listen:
      port: $port
      ssl:
        key-file: examples/h2o/alternate.key
        certificate-file: examples/h2o/alternate.crt
        ocsp-update-interval: 0
$alternate_ssl
    paths:
      "/":
        file.dir: @{[DOC_ROOT]}
EOT
    close $fh;
    my ($stderr, $stdout) = run_prog("@{[bindir()]}/h2o -t -c $fn");
    $stderr . $stdout;
}

like test_conf("        min-version: TLSv1.2\n        max-version: TLSv1.2", ""), qr/configuration OK/, "omitted in the second";
like test_conf("        min-version: TLSv1.2", "        minimum-version: tlsv1.2"), qr/configuration OK/, "same min-version";
like test_conf("        max-version: TLSv1.2", "        maximum-version: TLSv1.2"), qr/configuration OK/, "same max-version";
like test_conf("", "        min-version: TLSv1.3"), qr/minimum version must be the same as that of the first `ssl` node/,
    "different min-version";
like test_conf("        min-version: TLSv1.2", "        min-version: TLSv1"),
    qr/minimum version must be the same as that of the first `ssl` node/, "different min-version (lower)";
like test_conf("", "        max-version: TLSv1.2"), qr/maximum version must be the same as that of the first `ssl` node/,
    "different max-version";
like test_conf("        max-version: TLSv1.2", "        max-version: TLSv1.3"),
    qr/maximum version must be the same as that of the first `ssl` node/, "different max-version (higher)";

done_testing;
