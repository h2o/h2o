use strict;
use warnings;
use File::Temp qw(tempdir);
use Test::More;
use Time::HiRes qw(sleep);
use t::Util;

# Hosts binding to the same address share an SSL config when the config would be the same, and do not otherwise.

my $tempdir = tempdir(CLEANUP => 1);
my $port = empty_port();

# OCSP fetcher that records each invocation; an SSL config runs one fetcher for each listener, hence the number of invocations tells
# if the config is shared
my $ocsp_cmd = "$tempdir/ocsp-cmd";
my $ocsp_log = "$tempdir/ocsp-log";
open my $fh, ">", $ocsp_cmd
    or die "failed to create $ocsp_cmd:$!";
print $fh "#!/bin/sh\ncat > /dev/null\necho x >> $ocsp_log\nexit 1\n";
close $fh;
chmod 0755, $ocsp_cmd;

sub num_ocsp_fetches {
    my ($www_ssl, $alternate_ssl) = @_;
    unlink $ocsp_log;
    my $server = spawn_h2o_raw(<<"EOT", [ $port ]);
hosts:
  "www.localhost.examp1e.net:$port":
    listen:
      port: $port
      ssl:
        key-file: examples/h2o/wildcard.key
        certificate-file: examples/h2o/wildcard.crt
        ocsp-update-cmd: $ocsp_cmd
$www_ssl
    paths:
      "/":
        file.dir: @{[DOC_ROOT]}
  "alternate.localhost.examp1e.net:$port":
    listen:
      port: $port
      ssl:
        ocsp-update-cmd: $ocsp_cmd
        certificate-file: examples/h2o/wildcard.crt
        key-file: examples/h2o/wildcard.key
$alternate_ssl
    paths:
      "/":
        file.dir: @{[DOC_ROOT]}
EOT
    sleep 1;
    undef $server;
    open my $fh, "<", $ocsp_log
        or return 0;
    my @lines = <$fh>;
    scalar @lines;
}

subtest "sharing" => sub {
    # the keys are listed in different orders
    my $shared = num_ocsp_fetches("", "");
    ok $shared > 0, "fetcher runs";
    is num_ocsp_fetches("        min-version: TLSv1.2", ""), $shared, "per-address attribute omitted in one";
    is num_ocsp_fetches("", "        cipher-suite: ECDHE-RSA-AES256-GCM-SHA384"), $shared * 2, "different attribute";
};

subtest "per-host cc" => sub {
    plan skip_all => "h2o-httpclient not found"
        unless -x bindir() . "/h2o-httpclient";
    my $access_log = "$tempdir/access-log";
    my $server = spawn_h2o_raw(<<"EOT", [ $port ]);
hosts:
  "www.localhost.examp1e.net:$port":
    listen: &www_listen
      port: $port
      ssl:
        key-file: examples/h2o/wildcard.key
        certificate-file: examples/h2o/wildcard.crt
        ocsp-update-interval: 0
    listen:
      <<: *www_listen
      type: quic
      cc: reno
    paths:
      "/":
        file.dir: @{[DOC_ROOT]}
    access-log:
      path: $access_log
      format: "%{ssl.server-name}x %{cc.name}x"
  "alternate.localhost.examp1e.net:$port":
    listen: &alternate_listen
      port: $port
      ssl:
        key-file: examples/h2o/wildcard.key
        certificate-file: examples/h2o/wildcard.crt
        ocsp-update-interval: 0
    listen:
      <<: *alternate_listen
      type: quic
      cc: cubic
    paths:
      "/":
        file.dir: @{[DOC_ROOT]}
    access-log:
      path: $access_log
      format: "%{ssl.server-name}x %{cc.name}x"
EOT
    for my $host (qw(www alternate)) {
        `@{[bindir()]}/h2o-httpclient -3 100 -k https://$host.localhost.examp1e.net:$port/ 2>&1`;
    }
    undef $server;
    open my $fh, "<", $access_log
        or die "failed to open $access_log:$!";
    my %cc = map { split /\s+/, $_ } <$fh>;
    is $cc{"www.localhost.examp1e.net"}, "reno", "www";
    is $cc{"alternate.localhost.examp1e.net"}, "cubic", "alternate";
};

done_testing;
