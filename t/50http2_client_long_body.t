use strict;
use warnings;
use Test::More;
use t::Util;
use File::Temp qw(tempdir);
use Net::EmptyPort qw(wait_port);

plan skip_all => "h2get not found"
    unless h2get_exists();

plan skip_all => "curl not found"
    unless prog_exists("curl");

# the upstream sends more bytes than specified by content-length
my %cases = (
    "with end-stream" => << 'EOC',
    if f.type == 'HEADERS' and (f.flags & END_STREAM) == END_STREAM then
        conn.send_headers({":status" => "200", "content-length" => "2"}, f.stream_id, END_HEADERS)
        conn.send_data(f.stream_id, END_STREAM, "abcd")
    end
EOC
    "without end-stream" => << 'EOC',
    if f.type == 'HEADERS' and (f.flags & END_STREAM) == END_STREAM then
        conn.send_headers({":status" => "200", "content-length" => "2"}, f.stream_id, END_HEADERS)
        conn.send_data(f.stream_id, 0, "abcd")
    end
EOC
);

my $tempdir = tempdir(CLEANUP => 1);

for my $name (sort keys %cases) {
    subtest $name => sub {
        my $h2g = spawn_h2get_backend($cases{$name});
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
        unlink "$tempdir/body";
        my $resp = `curl --http1.1 -m 5 -sv -o $tempdir/body http://127.0.0.1:$server->{port}/ 2>&1`;
        unlike $resp, qr{Operation timed out}, "no timeout";
        like $resp, qr{^< HTTP/1\.1 200 }m, "200";
        my $body = -e "$tempdir/body" ? do { open my $fh, "<", "$tempdir/body" or die "failed to open $tempdir/body:$!"; local $/; <$fh> } : "";
        is $body, "ab", "bytes up to content-length are forwarded";
        $h2g->{kill}->();
    };
}

done_testing();
