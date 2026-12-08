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

my $tempdir = tempdir(CLEANUP => 1);

sub run_case {
    my ($name, $snippet, $curl_opts, $status, $exit, $body) = @_;
    subtest $name => sub {
        my $h2g = spawn_h2get_backend($snippet);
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
        my $url = "http://127.0.0.1:$server->{port}/";
        # when the response is expected to complete, send the request twice to see if the connection is reused
        my $resp = `curl --http1.1 -m 5 -sv $curl_opts -o $tempdir/body $url @{[$exit == 0 ? $url : ""]} 2>&1`;
        my $actual_exit = $? >> 8;
        unlike $resp, qr{Operation timed out}, "the response is not left incomplete on a persistent connection";
        like $resp, qr{^< HTTP/1\.1 $status }m, "response head is forwarded";
        # the content-length of a HEAD response is forwarded, although the HTTP client checks the body against zero
        like $resp, qr{^< content-length: 5\r?$}mi, "content-length is forwarded"
            if $curl_opts eq "-I";
        # 204 responses cannot carry content-length (RFC 9110 Section 8.6)
        unlike $resp, qr{^< content-length:}mi, "content-length is not forwarded"
            if $status == 204;
        is $actual_exit, $exit, "curl exit code";
        like $resp, qr{Re-?using existing (?:http: )?connection}, "connection is reused"
            if $exit == 0;
        if (defined $body) {
            my $actual_body = -e "$tempdir/body" ? do { open my $fh, "<", "$tempdir/body" or die "failed to open $tempdir/body:$!"; local $/; <$fh> } : "";
            is $actual_body, $body, "bytes received are forwarded";
        }
        $h2g->{kill}->();
    };
}

# the upstream sends a response that ends before the number of bytes specified by content-length is sent; the bytes being received
# are forwarded, then the response is aborted
run_case("end-stream on DATA", << 'EOC', "", 200, 18, "ab");
    if f.type == 'HEADERS' and (f.flags & END_STREAM) == END_STREAM then
        conn.send_headers({":status" => "200", "content-length" => "5"}, f.stream_id, END_HEADERS)
        conn.send_data(f.stream_id, END_STREAM, "ab")
    end
EOC
run_case("end-stream on trailers", << 'EOC', "", 200, 18, "ab");
    if f.type == 'HEADERS' and (f.flags & END_STREAM) == END_STREAM then
        conn.send_headers({":status" => "200", "content-length" => "5"}, f.stream_id, END_HEADERS)
        conn.send_data(f.stream_id, 0, "ab")
        conn.send_headers({"x-trailer" => "1"}, f.stream_id, END_HEADERS | END_STREAM)
    end
EOC
run_case("end-stream on HEADERS", << 'EOC', "", 200, 18, "");
    if f.type == 'HEADERS' and (f.flags & END_STREAM) == END_STREAM then
        conn.send_headers({":status" => "200", "content-length" => "5"}, f.stream_id, END_HEADERS | END_STREAM)
    end
EOC

# responses that do not carry a body end without receiving the number of bytes specified by content-length; as such responses are
# not aborted, the connection is reused for the second request
run_case("HEAD", << 'EOC', "-I", 200, 0, undef); # body is not checked, as curl -I writes the headers to the output
    if f.type == 'HEADERS' and (f.flags & END_STREAM) == END_STREAM then
        conn.send_headers({":status" => "200", "content-length" => "5"}, f.stream_id, END_HEADERS | END_STREAM)
    end
EOC
for my $status (qw(204 304)) {
    run_case($status, << "EOC", "", $status, 0, "");
    if f.type == 'HEADERS' and (f.flags & END_STREAM) == END_STREAM then
        conn.send_headers({":status" => "$status", "content-length" => "5"}, f.stream_id, END_HEADERS | END_STREAM)
    end
EOC
}

done_testing();
