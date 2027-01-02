use strict;
use warnings;
use IO::Socket::INET;
use Test::More;
use Time::HiRes qw(sleep);
use t::Util;

plan skip_all => 'curl not found'
    unless prog_exists('curl');

my $upstream_port = empty_port();
my $server = spawn_h2o(<< "EOT");
proxy.zerocopy: ON
hosts:
  default:
    paths:
      "/":
        compress: [gzip]
        proxy.reverse.url: http://127.0.0.1:$upstream_port/
EOT

my $body = "abc" x 42000;
my $listen = IO::Socket::INET->new(
    LocalHost => '127.0.0.1',
    LocalPort => $upstream_port,
    Proto     => 'tcp',
    Listen    => 1,
    Reuse     => 1,
) or die "failed to listen to 127.0.0.1:$upstream_port:$!";
my $upstream = spawn_forked(sub {
    my $sock = $listen->accept;
    my $req = '';
    while ($req !~ /\r\n\r\n/) {
        $sock->sysread($req, 4096, length $req) or last;
    }
    $sock->syswrite("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: " . length($body) . "\r\n\r\n" . $body);
    sleep 1;
    close $sock;
});
close $listen;

my $resp = `curl --silent --compressed http://127.0.0.1:$server->{port}/`;
is length($resp), length($body), 'complete compressed response is proxied with zerocopy';

done_testing;
