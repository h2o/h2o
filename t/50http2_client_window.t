use strict;
use warnings;
use Test::More;
use t::Util;
use Net::EmptyPort qw(wait_port);
use Time::HiRes qw(sleep);

plan skip_all => "h2get not found"
    unless h2get_exists();

plan skip_all => "curl not found"
    unless prog_exists("curl");

# The HTTP/2 client starts with the default connection-level window (65535) and sends the first WINDOW_UPDATE on stream 0 upon
# receiving DATA, to raise the window to 16777216. The increment tells if the entire DATA frame was counted against the window.
use constant WINDOW_UPDATE_BASE => 16777216 - 65535;

my $report_window_update = << 'EOC';
    if f.type == 'WINDOW_UPDATE' and f.stream_id == 0 then
        puts "connection window update: #{f.increment}"
    end
EOC

my @cases = (
    [ "DATA on a 204 response", 1000, << 'EOC' ],
    if f.type == 'HEADERS' and (f.flags & END_STREAM) == END_STREAM then
        conn.send_headers({":status" => "204"}, f.stream_id, END_HEADERS)
        conn.send_data(f.stream_id, END_STREAM, "a" * 1000)
    end
EOC
    [ "DATA before HEADERS", 1000, << 'EOC' ],
    if f.type == 'HEADERS' and (f.flags & END_STREAM) == END_STREAM then
        conn.send_data(f.stream_id, END_STREAM, "a" * 1000)
    end
EOC
    # pad length (1 byte) + "ab" + 10 bytes of padding
    [ "padded DATA", 13, << 'EOC' ],
    if f.type == 'HEADERS' and (f.flags & END_STREAM) == END_STREAM then
        conn.send_headers({":status" => "200", "content-length" => "2"}, f.stream_id, END_HEADERS)
        conn.send_raw_frame(f.stream_id, 0, PADDED, "\x0a" + "ab" + "\0" * 10)
        conn.send_data(f.stream_id, END_STREAM, "")
    end
EOC
);

for (@cases) {
    my ($name, $frame_bytes, $snippet) = @$_;
    subtest $name => sub {
        my $h2g = spawn_h2get_backend($snippet . $report_window_update);
        my $server = spawn_h2o(<< "EOT");
hosts:
  default:
    paths:
      /:
        proxy.reverse.url: https://127.0.0.1:$h2g->{tls_port}/
        proxy.ssl.verify-peer: OFF
        proxy.http2.ratio: 100
EOT
        wait_port($h2g->{tls_port});
        `curl --http1.1 -m 5 -s -o /dev/null http://127.0.0.1:$server->{port}/ 2>&1`;
        sleep 0.5;
        my ($out) = $h2g->{kill}->();
        my @increments = $out =~ /^connection window update: (\d+)$/mg;
        is $increments[0], WINDOW_UPDATE_BASE + $frame_bytes, "the entire frame is counted against the connection-level window";
    };
}

done_testing();
