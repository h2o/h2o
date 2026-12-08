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

# The upstream sends 48000 bytes then ends the response before the content-length is reached. As the throttle filter reduces the
# preferred chunk size to 10000 bytes, the proxy has more than one chunk buffered when the error is reported; all of them have to be
# forwarded before the error.
my $h2g = spawn_h2get_backend(<< 'EOC');
    if f.type == 'HEADERS' and (f.flags & END_STREAM) == END_STREAM then
        conn.send_headers({":status" => "200", "content-length" => "100000", "x-traffic" => "100000"}, f.stream_id, END_HEADERS)
        conn.send_data(f.stream_id, 0, "a" * 16000)
        conn.send_data(f.stream_id, 0, "a" * 16000)
        conn.send_data(f.stream_id, END_STREAM, "a" * 16000)
    end
EOC

my $server = spawn_h2o(<< "EOT");
throttle-response: ON
hosts:
  default:
    paths:
      /:
        proxy.reverse.url: https://127.0.0.1:$h2g->{tls_port}/
        proxy.ssl.verify-peer: OFF
        proxy.http2.ratio: 100
EOT
wait_port($h2g->{tls_port});

my $tempdir = tempdir(CLEANUP => 1);

run_with_curl($server, sub {
    my ($proto, $port, $curl_cmd) = @_;
    `$curl_cmd -m 10 -s -o $tempdir/body $proto://127.0.0.1:$port/`;
    isnt $? >> 8, 0, "response is aborted";
    is -s "$tempdir/body", 48000, "all bytes received are forwarded";
});

$h2g->{kill}->();

done_testing();
