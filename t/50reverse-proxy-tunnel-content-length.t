use strict;
use warnings;
use IO::Select;
use IO::Socket::INET;
use Net::EmptyPort qw(empty_port wait_port);
use Test::More;
use Time::HiRes qw(sleep);
use t::Util;

# A response that establishes a tunnel does not carry content (RFC 9110 Sections 8.6 and 9.3.6). The upstream sends content-length
# in the 2xx response to CONNECT; the content-length is neither used for framing the tunnel nor forwarded to the client.

sub connect_and_echo {
    my ($port, $msg) = @_;
    my $conn = IO::Socket::INET->new(PeerHost => "127.0.0.1", PeerPort => $port, Proto => "tcp")
        or die "failed to connect to 127.0.0.1:$port:$!";
    my $req = "CONNECT example.com:8080 HTTP/1.1\r\nhost: example.com:8080\r\n\r\n";
    $conn->syswrite($req) == length($req) or die "failed to send request:$!";
    my $resp = '';
    while (IO::Select->new($conn)->can_read(2)) {
        my $rret = $conn->sysread($resp, 4096, length $resp);
        last if !$rret;
        last if $resp =~ /\r\n\r\n/s;
    }
    my ($head) = $resp =~ /^(.*?\r\n\r\n)/s;
    return ($head, undef) unless defined $head && $head =~ m{^HTTP/1\.1 200 };
    $conn->syswrite($msg);
    my $echo = substr $resp, length $head;
    while (length $echo < length $msg && IO::Select->new($conn)->can_read(2)) {
        my $rret = $conn->sysread($echo, 4096, length $echo);
        last if !$rret;
    }
    return ($head, $echo);
}

sub spawn_proxy {
    my ($upstream_url, $opts) = @_;
    spawn_h2o(<< "EOT");
hosts:
  default:
    paths:
      /:
        proxy.reverse.url: $upstream_url
        proxy.ssl.verify-peer: OFF
        proxy.tunnel: ON
        $opts
EOT
}

subtest "http1" => sub {
    my $run = sub {
        my $content_length = shift;
        my $upstream_port = empty_port();
        my $upstream = spawn_forked(sub {
            my $listener = IO::Socket::INET->new(LocalAddr => "127.0.0.1:$upstream_port", Listen => 5, ReuseAddr => 1)
                or die "failed to listen:$!";
            while (my $conn = $listener->accept) {
                $conn->sysread(my $req, 4096);
                $conn->syswrite("HTTP/1.1 200 OK\r\ncontent-length: $content_length\r\n\r\n");
                while ($conn->sysread(my $buf, 4096)) {
                    $conn->syswrite($buf) or last;
                }
                close $conn;
            }
        });
        wait_port($upstream_port);
        my $server = spawn_proxy("http://127.0.0.1:$upstream_port/", "");
        connect_and_echo($server->{port}, "hello world\n");
    };
    subtest "valid" => sub {
        my ($head, $echo) = $run->("2");
        like $head, qr{^HTTP/1\.1 200 }, "tunnel is established";
        unlike $head, qr{^content-length:}mi, "content-length is not forwarded";
        is $echo, "hello world\n", "content-length is not applied to the tunnel";
    };
    subtest "malformed" => sub {
        my ($head) = $run->("abc");
        like $head, qr{^HTTP/1\.1 502 }, "malformed content-length is rejected";
    };
};

subtest "http2" => sub {
    plan skip_all => "h2get not found"
        unless h2get_exists();
    # respond to CONNECT with content-length of 2, then echo back the tunneled bytes
    my $h2g = spawn_h2get_backend(<< 'EOC');
    if f.type == 'HEADERS' then
        conn.send_headers({":status" => "200", "content-length" => "2"}, f.stream_id, END_HEADERS)
    end
    if f.type == 'DATA' and f.len > 0 then
        conn.send_data(f.stream_id, 0, f.payload)
        conn.send_window_update(0, f.len)
        conn.send_window_update(f.stream_id, f.len)
    end
EOC
    my $server = spawn_proxy("https://127.0.0.1:$h2g->{tls_port}/", "proxy.http2.ratio: 100");
    wait_port($h2g->{tls_port});
    my ($head, $echo) = connect_and_echo($server->{port}, "hello world\n");
    like $head, qr{^HTTP/1\.1 200 }, "tunnel is established";
    unlike $head, qr{^content-length:}mi, "content-length is not forwarded";
    is $echo, "hello world\n", "content-length is not applied to the tunnel";
    $h2g->{kill}->();
};

done_testing;
