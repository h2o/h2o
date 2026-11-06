use strict;
use warnings;
use Net::EmptyPort qw(empty_port wait_port);
use Test::More;
use t::Util;

plan skip_all => "curl not found"
    unless prog_exists("curl");

# A malformed response header section is a stream error (RFC 9113 Section 8.1.1, RFC 9114 Section 4.1.2); the client receives
# 502, and the upstream connection remains usable for other requests.

subtest "http2" => sub {
    plan skip_all => "h2get not found"
        unless h2get_exists();
    # the first stream carries a malformed content-length; if the connection were closed, the next request would be sent as
    # stream 1 of a new connection and receive the malformed response again
    my $h2g = spawn_h2get_backend(<< 'EOC');
    if f.type == 'HEADERS' and (f.flags & END_STREAM) == END_STREAM then
        if f.stream_id == 1 then
            conn.send_headers({":status" => "200", "content-length" => "abc"}, f.stream_id, END_HEADERS)
        else
            conn.send_headers({":status" => "200", "content-length" => "2"}, f.stream_id, END_HEADERS)
        end
        conn.send_data(f.stream_id, END_STREAM, "ok")
    end
EOC
    # upstream connections are pooled per thread; use one thread so that both requests share the upstream connection
    my $server = spawn_h2o(<< "EOT");
num-threads: 1
hosts:
  default:
    paths:
      /:
        proxy.reverse.url: https://127.0.0.1:$h2g->{tls_port}/
        proxy.ssl.verify-peer: OFF
        proxy.http2.ratio: 100
EOT
    wait_port($h2g->{tls_port});
    is `curl --http1.1 -m 5 -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$server->{port}/`, "502", "malformed";
    is `curl --http1.1 -m 5 -s -w '%{http_code}' http://127.0.0.1:$server->{port}/`, "ok200", "next request on the same connection";
    $h2g->{kill}->();
};

subtest "http3" => sub {
    # an invalid character in a header field value is reported by the QPACK decoder as a soft error
    my $upstream_port = empty_port({ host => "127.0.0.1", proto => "udp" });
    my $upstream = spawn_h2o_raw(<< "EOT", [{host => "127.0.0.1", port => $upstream_port, proto => "udp"}]);
listen:
  type: quic
  host: 127.0.0.1
  port: $upstream_port
  ssl:
    key-file: examples/h2o/server.key
    certificate-file: examples/h2o/server.crt
hosts:
  default:
    paths:
      /:
        mruby.handler: |
          proc {|env| env["PATH_INFO"] == "/malformed" ? [200, {"x-foo" => "a\\x01b"}, ["ng"]] : [200, {}, ["ok"]] }
EOT
    my $server = spawn_h2o(<< "EOT");
proxy.ssl.verify-peer: OFF
hosts:
  default:
    paths:
      /:
        proxy.reverse.url: https://127.0.0.1:$upstream_port
        proxy.http3.ratio: 100
EOT
    is `curl --http1.1 -m 5 -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$server->{port}/malformed`, "502", "malformed";
    # unlike HTTP/2, this does not tell whether the same QUIC connection was used
    is `curl --http1.1 -m 5 -s -w '%{http_code}' http://127.0.0.1:$server->{port}/`, "ok200", "next request";
};

done_testing;
