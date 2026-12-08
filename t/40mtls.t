use strict;
use warnings;
use File::Temp qw(tempdir);
use Test::More;
use Time::HiRes qw(sleep);
use t::Util;

my $tls_port = empty_port();
my $good_client_key_cert = '--key t/assets/test_client.key --cert t/assets/test_client.crt';
my $wrong_client_key_cert = '--key examples/h2o/server.key --cert examples/h2o/server.crt';
my $TLS_RE_OK = qr{hello};

subtest "tls1.2" => sub {
    my $server = spawn_h2o_server("tlsv1.2");
    run_tests('');
    is tls12_session_reused('localhost.examp1e.net', $good_client_key_cert), 0, "session is not resumed";
};

subtest "tls1.3" => sub {
    plan skip_all => 'curl does not support TLS 1.3'
        unless curl_support_tls13();
    my $server = spawn_h2o_server("tlsv1.3");
    run_tests('--tlsv1.3');
};

subtest "tls1.3 with picotls-cli", sub {
    # regiression test case for https://github.com/h2o/h2o/pull/2679
    # use picotls-cli because it calls write(2) for the while request at once,
    # whereas openssl calls write(2) for each TLS record.
    my $server = spawn_h2o_server("tlsv1.3");
    like run_picotls_client({ port => $tls_port, opts => "-k t/assets/test_client.key -C t/assets/test_client.crt" }), $TLS_RE_OK, "correct client cert";
    like(
        run_picotls_client({ port => $tls_port }),
        qr/^ptls_receive:372$/m,
        "no client cert -> certificate_required alert from peer (116+256)",
    );
    like(
        run_picotls_client({ port => $tls_port, opts => "-k examples/h2o/server.key -C examples/h2o/server.crt" }),
        qr/^ptls_receive:304$/m,
        "wrong client cert -> unknown_ca alert from peer (48+256)",
    );
};

subtest "per-host client-ca-file" => sub {
    # The protected host uses a certificate different from that of the public host, therefore the TLS 1.2 handshake switches the
    # SSL_CTX in the SNI callback. Both orders are tested, as the first host provides the SSL_CTX used until SNI is processed.
    for my $protected_first (0, 1) {
        subtest $protected_first ? "protected host first" : "public host first" => sub {
            my $server = spawn_h2o_per_host_mtls($protected_first);
            subtest "tls1.2" => sub {
                run_per_host_tests('--tlsv1.2 --tls-max 1.2');
                # resumption is disabled for the entire listener, as OpenSSL decides whether to resume before SNI is processed
                is tls12_session_reused('alternate.localhost.examp1e.net', $good_client_key_cert), 0,
                    "protected host, session is not resumed";
                is tls12_session_reused('localhost.examp1e.net', ''), 0, "public host, session is not resumed";
            };
            subtest "tls1.3" => sub {
                plan skip_all => 'curl does not support TLS 1.3'
                    unless curl_support_tls13();
                run_per_host_tests('--tlsv1.3');
            };
        };
    }
};

done_testing;

sub run_tests {
    my $opts = shift;
    like run_tls_client("$opts $good_client_key_cert"), $TLS_RE_OK, "correct client cert";
    unlike run_tls_client($opts), $TLS_RE_OK, "no client cert";
    unlike run_tls_client("$opts $wrong_client_key_cert"), $TLS_RE_OK, "wrong client cert";
}

sub run_per_host_tests {
    my $opts = shift;
    my $protected = 'alternate.localhost.examp1e.net';
    like run_tls_client("$opts $good_client_key_cert", $protected), $TLS_RE_OK, "protected host, correct client cert";
    unlike run_tls_client($opts, $protected), $TLS_RE_OK, "protected host, no client cert";
    unlike run_tls_client("$opts $wrong_client_key_cert", $protected), $TLS_RE_OK, "protected host, wrong client cert";
    like run_tls_client($opts), $TLS_RE_OK, "public host, no client cert";
}

sub run_tls_client {
    my ($opts, $hostname) = @_;
    $hostname //= 'localhost.examp1e.net';
    my $resp = `curl $opts --cacert misc/test-ca/root/ca.crt --silent --show-error https://$hostname:$tls_port`;
    return $resp;
}

# returns if the second of the two TLS 1.2 connections resumed the session of the first, or undef if the handshake failed
sub tls12_session_reused {
    my ($hostname, $curl_key_cert) = @_;
    (my $key_cert = $curl_key_cert) =~ s/--(key|cert) /-$1 /g;
    my $sess_file = tempdir(CLEANUP => 1) . "/session";
    my $cmd = "openssl s_client -tls1_2 -connect 127.0.0.1:$tls_port -servername $hostname $key_cert -CAfile misc/test-ca/root/ca.crt";
    `$cmd -sess_out $sess_file < /dev/null 2>&1`;
    # the client does not save the session if the server did not offer resumption
    return 0 unless -e $sess_file;
    my $resp = `$cmd -sess_in $sess_file < /dev/null 2>&1`;
    return $resp =~ /^Reused,/m ? 1 : $resp =~ /^New,/m ? 0 : undef;
}

sub spawn_h2o_server {
    my $tls_max = shift;
    die "invalid arg:$tls_max" unless $tls_max =~ /^tlsv/;
    spawn_h2o_raw(<<"EOT", [ $tls_port ]);
hosts:
  "default":
    paths:
      "/":
        file.dir: @{[DOC_ROOT]}
listen:
  port: $tls_port
  ssl: &ssl
    max-version: $tls_max
    key-file: examples/h2o/server.key
    certificate-file: examples/h2o/server.crt
    client-ca-file: misc/test-ca/intermediate/ca.crt
EOT
}

sub spawn_h2o_per_host_mtls {
    my $protected_first = shift;
    my $public = <<"EOT";
  "localhost.examp1e.net:$tls_port":
    listen:
      port: $tls_port
      ssl:
        key-file: examples/h2o/server.key
        certificate-file: examples/h2o/server.crt
    paths:
      "/":
        file.dir: @{[DOC_ROOT]}
EOT
    my $protected = <<"EOT";
  "alternate.localhost.examp1e.net:$tls_port":
    listen:
      port: $tls_port
      ssl:
        key-file: examples/h2o/alternate.key
        certificate-file: examples/h2o/alternate.crt
        client-ca-file: misc/test-ca/intermediate/ca.crt
    paths:
      "/":
        file.dir: @{[DOC_ROOT]}
EOT
    spawn_h2o_raw("hosts:\n" . ($protected_first ? $protected . $public : $public . $protected), [ $tls_port ]);
}

sub curl_support_tls13 {
    # Unavailability of TLS 1.3 support can be detected only after curl connects to the server. Therefore, we setup a dummy server,
    # run curl, accept a connection, then see what happens
    my $listen = IO::Socket::INET->new(
        LocalAddr => "127.0.0.1:0",
        Proto     => "tcp",
        Listen    => 5,
    ) or die "failed to listen to random port:$!";
    open my $fh, "-|", "curl --tlsv1.3 --silent --show-error https://127.0.0.1:@{[$listen->sockport]}/ 2>&1"
        or die "failed to launch curl:$!";
    $listen->accept;
    sleep 0.5;
    close $listen;
    close $fh;
    $? >> 8 != 4; # exit status 4 indicates missing feature
}
