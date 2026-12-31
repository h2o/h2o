use strict;
use warnings;
use Test::More;
use t::Util;

plan skip_all => "h2get not found"
    unless h2get_exists();

my $server = spawn_h2o(<< "EOT");
hosts:
  default:
    paths:
      /:
        file.dir: @{[DOC_ROOT]}
EOT

sub send_request_with_scheme {
    my $scheme = shift;
    run_with_h2get_simple($server, <<"EOR");
        req = { ":method" => "GET", ":authority" => authority, ":scheme" => "$scheme", ":path" => "/alice.txt" }
        h2g.send_headers(req, 1, END_HEADERS | END_STREAM)
        h2g.read_loop(1000)
EOR
}

subtest "https is served" => sub {
    my $output = send_request_with_scheme("https");
    like $output, qr{':status' => '200'}, "status";
};

subtest "masque is rejected" => sub {
    my $output = send_request_with_scheme("masque");
    like $output, qr{RST_STREAM frame <[^>]*stream_id=1>\s*error_code => 1\n}s, "RST_STREAM(PROTOCOL_ERROR)";
    unlike $output, qr{':status'}, "no response";
};

done_testing();
