use strict;
use warnings;
use File::Temp qw(tempdir);
use Test::More;
use Time::HiRes qw(sleep);
use t::Util;

my $client_prog = bindir() . "/h2o-httpclient";
plan skip_all => "$client_prog not found"
    unless -e $client_prog;

my $tempdir = tempdir(CLEANUP => 1);
my $tickets_file = "$tempdir/tickets.yaml";

# The keys used for encrypting CIDs are derived from the session ticket secrets, and the newest secret is used. This test replaces
# the secrets while a connection is in use, checking that the connection survives the removal of the secret from which its
# original CIDs had been derived.

my ($old, $new) = (ticket(0xa1, 0), ticket(0xb2, 1));
write_tickets($old);

my $server = spawn_h2o({conf => <<"EOT"});
num-threads: 1
ssl-session-resumption:
  mode: ticket
  ticket-store: file
  ticket-file: $tickets_file
access-log:
  path: $tempdir/access-log
  format: "%{http3.quic-stats}x"
hosts:
  default:
    paths:
      /:
        file.dir: @{[ DOC_ROOT ]}
EOT

# send three requests over one connection, 15 seconds apart; the file is checked every 10 seconds
open my $client, "-|", "exec timeout 90 $client_prog -3 100 -k -t 3 -d 15000 https://127.0.0.1:$server->{quic_port}/ 2>&1"
    or die "failed to spawn $client_prog:$!";
sleep 1;
write_tickets($new, $old); # add a newer secret; the second request is served after it is loaded
sleep 16;
write_tickets($new);       # remove the old one; the third request is served after it is loaded
my $output = do { local $/; <$client> };
close $client;
is $?, 0, "client succeeded"
    or diag $output;

my @log = do {
    open my $fh, "<", "$tempdir/access-log" or die "failed to open access-log:$!";
    <$fh>;
};
is scalar(@log), 3, "all requests served";
like $log[-1], qr/(?:^|,)num-local-cid-rotations=1(?:,|$)/, "CIDs replaced once";

undef $server;

done_testing;

sub ticket {
    my ($name, $not_before) = @_;
    # aes-128-cbc and sha1 use 16 + 64 bytes
    +{name => sprintf("%02x", $name) x 16, key => join("", map { sprintf "%02x", int rand 256 } 1..80), not_before => $not_before};
}

sub write_tickets {
    my @tickets = @_;
    open my $fh, ">", "$tickets_file.tmp" or die "failed to open $tickets_file.tmp:$!";
    for my $t (@tickets) {
        print $fh <<"EOT";
- name: $t->{name}
  cipher: aes-128-cbc
  hash: sha1
  key: $t->{key}
  not_before: $t->{not_before}
  not_after: 18446744073709551615
EOT
    }
    close $fh;
    rename "$tickets_file.tmp", $tickets_file or die "failed to rename $tickets_file.tmp:$!";
}
