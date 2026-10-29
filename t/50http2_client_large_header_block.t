use strict;
use warnings;
use IO::Select;
use IO::Socket::INET;
use Net::EmptyPort qw(empty_port);
use Test::More;
use t::Util;

# The upstream sends a HEADERS frame without END_HEADERS followed by an endless series of CONTINUATION frames. The HTTP/2 client
# is expected to give up with a GOAWAY once the header block exceeds H2O_MAX_REQLEN, rather than buffering indefinitely.

plan skip_all => 'curl not found'
    unless prog_exists('curl');

my $upstream_port = empty_port();
my $listen = IO::Socket::INET->new(
    LocalHost => '127.0.0.1',
    LocalPort => $upstream_port,
    Proto     => 'tcp',
    Listen    => 1,
    ReuseAddr => 1,
) or die "failed to listen to 127.0.0.1:$upstream_port:$!";

my $upstream = spawn_forked(sub {
    $SIG{PIPE} = 'IGNORE';
    my $sock = $listen->accept or die "accept failed:$!";
    my $input = '';
    my $read_frames = sub {
        my $timeout = shift;
        my @frames;
        return () unless IO::Select->new($sock)->can_read($timeout);
        return undef unless sysread($sock, $input, 65536, length $input);
        $input =~ s/^PRI \* HTTP\/2\.0\r\n\r\nSM\r\n\r\n//;
        while (length $input >= 9) {
            my ($len_hi, $len_lo, $type) = unpack "CnC", $input;
            my $len = ($len_hi << 16) | $len_lo;
            last if length $input < 9 + $len;
            push @frames, +{ type => $type, payload => substr $input, 9, $len };
            $input = substr $input, 9 + $len;
        }
        @frames;
    };
    my $frame = sub {
        my ($type, $flags, $stream_id, $payload) = @_;
        pack("CnCCN", length($payload) >> 16, length($payload) & 0xffff, $type, $flags, $stream_id) . $payload;
    };

    # send SETTINGS, wait for the request
    syswrite $sock, $frame->(4, 0, 0, '');
    while (1) {
        my @frames = $read_frames->(10);
        die "connection closed before receiving request" if @frames == 1 && !defined $frames[0];
        last if grep { $_->{type} == 1 } @frames;
    }

    # send HEADERS without END_HEADERS (":status: 200"), followed by CONTINUATION frames until GOAWAY is received; the payload of
    # CONTINUATION frames is never decoded as the header block is never closed
    syswrite $sock, $frame->(1, 0, 1, "\x88");
    my $continuation = $frame->(9, 0, 1, "\0" x 16384);
    my $goaway;
    for (my $sent = 0; $sent < 4 * 1024 * 1024; $sent += 16384) {
        last if !defined syswrite $sock, $continuation;
        last if ($goaway) = grep { defined $_ && $_->{type} == 7 } $read_frames->(0);
    }
    ($goaway) = grep { defined $_ && $_->{type} == 7 } $read_frames->(1)
        unless $goaway;
    my $result = $goaway ? sprintf("GOAWAY(error=%d)", unpack "x4N", $goaway->{payload}) : "no GOAWAY";
    print "$result\n";
});

my $server = spawn_h2o(<< "EOT");
hosts:
  default:
    paths:
      /:
        proxy.reverse.url: http://127.0.0.1:$upstream_port/
        proxy.http2.ratio: 100
        proxy.http2.force-cleartext: ON
EOT

my $resp = `curl --silent --max-time 10 --dump-header /dev/stdout --output /dev/null http://127.0.0.1:$server->{port}/`;
like $resp, qr{^HTTP/[0-9.]+ 502}s, "502 Bad Gateway";

my ($out) = $upstream->{wait}->();
is $out, "GOAWAY(error=11)\n", "GOAWAY with ENHANCE_YOUR_CALM";

done_testing;
