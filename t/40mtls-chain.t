use strict;
use warnings;
use Test::More;
use Time::HiRes qw(sleep);
use t::Util;

# Tests that the verified certificate chain of the client is exposed to mruby as `env["h2o.get_client_cert_chain"]`. The client
# certificate is signed by the intermediate CA, which is configured as the client CA. Therefore, the verified chain consists of the
# client certificate and the intermediate CA.

plan skip_all => 'mruby support is off'
    unless server_features()->{mruby};

my $client_key_cert = '--key t/assets/test_client.key --cert t/assets/test_client.crt';
my $leaf_sha256 = cert_sha256('t/assets/test_client.crt');
my $anchor_sha256 = cert_sha256('misc/test-ca/intermediate/ca.crt');

for my $tls_max (qw(tlsv1.2 tlsv1.3)) {
    subtest $tls_max => sub {
        plan skip_all => 'curl does not support TLS 1.3'
            if $tls_max eq 'tlsv1.3' && !curl_support_tls13();
        my $mtls_port = empty_port();
        my $tls_port = empty_port();
        my $quic_port = empty_port({ host  => "127.0.0.1", proto => "udp" });
        # QUIC requires TLS 1.3
        my $quic_listen = $tls_max eq 'tlsv1.3' ? << "EOT" : "";
  - <<: *mtls
    port: $quic_port
    type: quic
EOT
        my $server = spawn_h2o_raw(<< "EOT", [ $mtls_port, $tls_port ]);
hosts:
  default:
    paths:
      /:
        mruby.handler: &handler |
          Proc.new do |env|
            chain = env["h2o.get_client_cert_chain"].call
            body = chain.nil? ? "nil" : chain.map {|c| Digest::SHA256.new.update(c).hexdigest }.join(" ")
            [200, {}, [body]]
          end
      /next:
        - mruby.handler: |
            Proc.new do |env|
              H2O.next.call(env)
            end
        - mruby.handler: *handler
listen:
  - &mtls
    port: $mtls_port
    ssl: &mtls_ssl
      max-version: $tls_max
      key-file: examples/h2o/server.key
      certificate-file: examples/h2o/server.crt
      client-ca-file: misc/test-ca/intermediate/ca.crt
$quic_listen  - port: $tls_port
    ssl:
      max-version: $tls_max
      key-file: examples/h2o/server.key
      certificate-file: examples/h2o/server.crt
EOT
        for my $http (['http/1.1', '--http1.1'], ['http/2', '--http2'], ['http/3', '--http3-only']) {
            my ($name, $opt) = @$http;
            subtest $name => sub {
                if ($name eq 'http/3') {
                    plan skip_all => 'HTTP/3 requires TLS 1.3 and curl supporting HTTP/3'
                        unless $tls_max eq 'tlsv1.3' && curl_supports_http3();
                }
                my $port = $name eq 'http/3' ? $quic_port : $mtls_port;
                is fetch("$opt $client_key_cert", $port), "$leaf_sha256 $anchor_sha256", "client authenticated";
                is fetch("$opt $client_key_cert", $port, "/next/"), "nil", "not available to subrequests";
                is fetch($opt, $tls_port), "nil", "no client authentication"
                    unless $name eq 'http/3';
                # TLS 1.2 connections are switched from OpenSSL to picotls after the handshake, when TLS 1.3 is enabled
                is fetch("$opt --tls-max 1.2 $client_key_cert", $port), "$leaf_sha256 $anchor_sha256", "client authenticated using TLS 1.2"
                    if $tls_max eq 'tlsv1.3' && $name ne 'http/3';
            };
        }
    };
}

done_testing;

sub fetch {
    my ($opts, $port, $path) = @_;
    $path //= "/";
    return `curl $opts --cacert misc/test-ca/root/ca.crt --silent --show-error https://localhost.examp1e.net:$port$path`;
}

sub cert_sha256 {
    my $fn = shift;
    my $sha = `openssl x509 -in $fn -outform DER | openssl dgst -sha256 -r`;
    $sha =~ s/\s.*//s;
    return $sha;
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
