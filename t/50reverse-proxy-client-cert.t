use strict;
use warnings;
use File::Temp qw(tempfile);
use MIME::Base64 qw(encode_base64);
use Net::EmptyPort qw(check_port);
use Path::Tiny;
use Test::More;
use t::Util;

# Tests the handling of the Client-Cert and Client-Cert-Chain request header fields (RFC 9440) by the proxy.

plan skip_all => 'curl not found'
    unless prog_exists('curl');
plan skip_all => 'plackup not found'
    unless prog_exists('plackup');
plan skip_all => 'Starlet not found'
    unless system('perl -MStarlet /dev/null > /dev/null 2>&1') == 0;

my $upstream_port = empty_port();
my $guard = spawn_server(
    argv     => [ qw(plackup -s Starlet --keepalive-timeout 100 --access-log /dev/null --listen), "127.0.0.1:$upstream_port", ASSETS_DIR . "/upstream.psgi" ],
    is_ready =>  sub {
        check_port($upstream_port);
    },
);

my $client_key_cert = '--key t/assets/test_client.key --cert t/assets/test_client.crt';
my $leaf = cert_sf_binary('t/assets/test_client.crt');
my $anchor = cert_sf_binary('misc/test-ca/intermediate/ca.crt');
my $spoofed = '--header "Client-Cert: :c3Bvb2ZlZA==:" --header "Client-Cert-Chain: :c3Bvb2ZlZA==:"';

for my $mode (qw(default EMIT EMIT-WITH-CHAIN DROP PRESERVE)) {
    subtest $mode => sub {
        my $mtls_port = empty_port();
        my $tls_port = empty_port();
        my $server = spawn_h2o_raw(<< "EOT", [ $mtls_port, $tls_port ]);
@{[ $mode ne 'default' ? "proxy.client-cert-headers: $mode" : "" ]}
hosts:
  default:
    paths:
      /:
        proxy.reverse.url: http://127.0.0.1:$upstream_port
listen:
  port: $mtls_port
  ssl:
    key-file: examples/h2o/server.key
    certificate-file: examples/h2o/server.crt
    client-ca-file: misc/test-ca/intermediate/ca.crt
listen:
  port: $tls_port
  ssl:
    key-file: examples/h2o/server.key
    certificate-file: examples/h2o/server.crt
EOT
        my $authenticated = fetch_headers("$client_key_cert $spoofed", $mtls_port);
        my $unauthenticated = fetch_headers($spoofed, $tls_port);
        if ($mode eq 'PRESERVE') {
            is $authenticated->{'client-cert'}, ':c3Bvb2ZlZA==:', "client-cert is preserved";
            is $authenticated->{'client-cert-chain'}, ':c3Bvb2ZlZA==:', "client-cert-chain is preserved";
            is $unauthenticated->{'client-cert'}, ':c3Bvb2ZlZA==:', "client-cert is preserved (unauthenticated)";
            return;
        }
        if ($mode eq 'DROP') {
            ok !exists $authenticated->{'client-cert'}, "client-cert is dropped";
        } else {
            is $authenticated->{'client-cert'}, $leaf, "client-cert is set";
        }
        if ($mode eq 'EMIT-WITH-CHAIN') {
            is $authenticated->{'client-cert-chain'}, $anchor, "client-cert-chain is set";
        } else {
            ok !exists $authenticated->{'client-cert-chain'}, "client-cert-chain is dropped";
        }
        ok !exists $unauthenticated->{'client-cert'}, "client-cert is dropped (unauthenticated)";
        ok !exists $unauthenticated->{'client-cert-chain'}, "client-cert-chain is dropped (unauthenticated)";
    };
}

subtest 'path-level' => sub {
    my $port = empty_port();
    my $server = spawn_h2o_raw(<< "EOT", [ $port ]);
proxy.client-cert-headers: DROP
hosts:
  default:
    paths:
      /:
        proxy.reverse.url: http://127.0.0.1:$upstream_port
      /with-chain:
        proxy.client-cert-headers: EMIT-WITH-CHAIN
        proxy.reverse.url: http://127.0.0.1:$upstream_port
listen:
  port: $port
  ssl:
    key-file: examples/h2o/server.key
    certificate-file: examples/h2o/server.crt
    client-ca-file: misc/test-ca/intermediate/ca.crt
EOT
    my $dropped = fetch_headers($client_key_cert, $port);
    ok !exists $dropped->{'client-cert'}, "client-cert is dropped";
    ok !exists $dropped->{'client-cert-chain'}, "client-cert-chain is dropped";
    my $emitted = fetch_headers($client_key_cert, $port, '/with-chain');
    is $emitted->{'client-cert'}, $leaf, "client-cert is set";
    is $emitted->{'client-cert-chain'}, $anchor, "client-cert-chain is set";
};

subtest 'chain with intermediate' => sub {
    # the client sends the intermediate CA certificate along with its own, and the root CA is the trust anchor
    my ($fh, $client_chain_file) = tempfile(UNLINK => 1);
    print $fh map { path($_)->slurp } qw(t/assets/test_client.crt misc/test-ca/intermediate/ca.crt);
    close $fh;
    my $port = empty_port();
    my $server = spawn_h2o_raw(<< "EOT", [ $port ]);
proxy.client-cert-headers: EMIT-WITH-CHAIN
hosts:
  default:
    paths:
      /:
        proxy.reverse.url: http://127.0.0.1:$upstream_port
listen:
  port: $port
  ssl:
    key-file: examples/h2o/server.key
    certificate-file: examples/h2o/server.crt
    client-ca-file: misc/test-ca/root/ca.crt
EOT
    my $headers = fetch_headers("--key t/assets/test_client.key --cert $client_chain_file", $port);
    is $headers->{'client-cert'}, $leaf, "client-cert is set";
    is $headers->{'client-cert-chain'}, join(', ', map { cert_sf_binary($_) } qw(misc/test-ca/intermediate/ca.crt misc/test-ca/root/ca.crt)),
        "client-cert-chain is set";
};

done_testing;

sub fetch_headers {
    my ($opts, $port, $prefix) = @_;
    $prefix //= '';
    my $resp = `curl $opts --cacert misc/test-ca/root/ca.crt --silent --show-error https://localhost.examp1e.net:$port$prefix/echo-headers`;
    return +{ map { split /: /, $_, 2 } split /\n/, $resp };
}

sub cert_sf_binary {
    my $fn = shift;
    my $der = `openssl x509 -in $fn -outform DER`;
    return ':' . encode_base64($der, '') . ':';
}
