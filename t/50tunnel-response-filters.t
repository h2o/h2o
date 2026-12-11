use strict;
use warnings;
use IO::Select;
use IO::Socket::INET;
use Net::EmptyPort qw(empty_port wait_port);
use Test::More;
use t::Util;

# Response filters are skipped for a response that establishes a tunnel, and only for one: any 2xx to CONNECT (RFC 9110 Section
# 9.3.6), but only 101 to an HTTP/1 Upgrade request, a 200 to which is an ordinary response (RFC 9110 Section 7.8).

my $upstream_port = empty_port();
my $upstream = spawn_forked(sub {
    my $listener = IO::Socket::INET->new(LocalAddr => "127.0.0.1:$upstream_port", Listen => 5, ReuseAddr => 1)
        or die "failed to listen:$!";
    while (my $conn = $listener->accept) {
        $conn->sysread(my $req, 4096);
        $conn->syswrite($req =~ /^CONNECT / ? "HTTP/1.1 201 Created\r\n\r\n"
                                            : "HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: foo\r\n\r\n");
        close $conn;
    }
});
wait_port($upstream_port);

my $server = spawn_h2o(<< "EOT");
hosts:
  default:
    header.add: "x-filtered: 1"
    paths:
      /:
        proxy.reverse.url: http://127.0.0.1:$upstream_port/
        proxy.tunnel: ON
      /file:
        file.file: @{[ DOC_ROOT ]}/index.txt
EOT

sub fetch_head {
    my ($port, $req) = @_;
    my $conn = IO::Socket::INET->new(PeerHost => "127.0.0.1", PeerPort => $port, Proto => "tcp")
        or die "failed to connect to 127.0.0.1:$port:$!";
    $conn->syswrite($req) == length($req) or die "failed to send request:$!";
    my $resp = '';
    while ($resp !~ /\r\n\r\n/s && IO::Select->new($conn)->can_read(2)) {
        last if !$conn->sysread($resp, 4096, length $resp);
    }
    my ($head) = $resp =~ /^(.*?\r\n\r\n)/s;
    return $head;
}

subtest "201 to CONNECT" => sub {
    my $head = fetch_head($server->{port}, "CONNECT example.com:8080 HTTP/1.1\r\nhost: example.com:8080\r\n\r\n");
    like $head, qr{^HTTP/1\.1 201 }, "tunnel is established";
    unlike $head, qr{^x-filtered:}mi, "filters are skipped";
};

subtest "101 to Upgrade" => sub {
    my $head = fetch_head($server->{port}, "GET / HTTP/1.1\r\nhost: example.com\r\nconnection: upgrade\r\nupgrade: foo\r\n\r\n");
    like $head, qr{^HTTP/1\.1 101 }, "tunnel is established";
    unlike $head, qr{^x-filtered:}mi, "filters are skipped";
};

subtest "200 to Upgrade" => sub {
    my $head = fetch_head($server->{port}, "GET /file HTTP/1.1\r\nhost: example.com\r\nconnection: upgrade\r\nupgrade: foo\r\n\r\n");
    like $head, qr{^HTTP/1\.1 200 }, "ordinary response";
    like $head, qr{^x-filtered:}mi, "filters are applied";
};

done_testing;
