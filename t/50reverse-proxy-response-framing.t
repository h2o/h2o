use strict;
use warnings;
use IO::Select;
use IO::Socket::INET;
use Socket qw(MSG_PEEK);
use Test::More;
use t::Util;

my $listener = IO::Socket::INET->new(
    LocalAddr => '127.0.0.1',
    LocalPort => 0,
    Listen => 5,
    ReuseAddr => 1,
) or die "listen failed: $!";
my $upstream_port = $listener->sockport;
my $server = spawn_h2o(<< "EOT");
hosts:
  default:
    paths:
      /proxy:
        proxy.reverse.url: http://127.0.0.1:$upstream_port
      /local:
        file.dir: @{[ DOC_ROOT ]}
EOT

for my $lengths ([0], [5], ['invalid'], [0, 5]) {
    for my $reverse (0, 1) {
        subtest "content-length=@$lengths, reverse=$reverse" => sub {
            my @headers = (map { "Content-Length: $_" } @$lengths);
            push @headers, 'Transfer-Encoding: chunked';
            @headers = reverse @headers if $reverse;
            # content-length that does not parse or that contains contradicting values is rejected even when transfer-encoding
            # is found
            my $expect_error = $lengths->[0] eq 'invalid' || @$lengths > 1;
            check_response(\@headers, "5\r\nhello\r\n0\r\n\r\n", 1, $expect_error);
        };
    }
}

subtest 'chunked only' => sub {
    check_response(['Transfer-Encoding: chunked'], "5\r\nhello\r\n0\r\n\r\n", 1);
};

subtest 'content-length only' => sub {
    check_response(['Content-Length: 5'], 'hello', 0);
};

subtest 'identity only' => sub {
    check_response(['Transfer-Encoding: identity'], 'hello', 1);
};

for my $codings (['chunked', 'chunked'], ['identity', 'chunked'], ['chunked', 'identity']) {
    subtest "repeated transfer-encoding: @$codings" => sub {
        my @headers = map { "Transfer-Encoding: $_" } @$codings;
        check_response(\@headers, "5\r\nhello\r\n0\r\n\r\n", undef, 1);
    };
}

subtest 'repeated transfer-encoding with content-length between' => sub {
    check_response(['Transfer-Encoding: chunked', 'Content-Length: 0', 'Transfer-Encoding: chunked'],
        "5\r\nhello\r\n0\r\n\r\n", undef, 1);
};

subtest 'upstream connection reuse' => sub {
    # control: a chunked response can be followed by the next one
    ok upstream_is_reused('HTTP/1.1', '200 OK', ['Transfer-Encoding: chunked']), 'chunked';
    # RFC 9112 Section 6.3: transfer-encoding and content-length together might indicate smuggling
    ok !upstream_is_reused('HTTP/1.1', '200 OK', ['Transfer-Encoding: chunked', 'Content-Length: 0']), 'chunked and content-length';
    # RFC 9112 Section 6.1: the framing of an HTTP/1.0 message carrying transfer-encoding is faulty
    ok !upstream_is_reused('HTTP/1.0', '200 OK', ['Transfer-Encoding: chunked']), 'chunked over HTTP/1.0';
    # RFC 9110 Section 8.6, RFC 9112 Section 6.1: a 204 response carrying content-length or transfer-encoding might be followed by
    # content
    ok !upstream_is_reused('HTTP/1.1', '204 No Content', ['Content-Length: 5'], 'GET', ''), '204 with content-length';
    ok !upstream_is_reused('HTTP/1.1', '204 No Content', ['Transfer-Encoding: chunked'], 'GET', ''), '204 with chunked';
    # responses that do not carry content: bytes following the head belong to no response
    ok upstream_is_reused('HTTP/1.1', '200 OK', ['Content-Length: 5'], 'HEAD', ''), 'HEAD';
    ok !upstream_is_reused('HTTP/1.1', '200 OK', ['Content-Length: 5'], 'HEAD', 'hello'), 'HEAD followed by bytes';
    ok !upstream_is_reused('HTTP/1.1', '204 No Content', [], 'GET', 'hello'), '204 followed by bytes';
    ok !upstream_is_reused('HTTP/1.1', '304 Not Modified', ['Content-Length: 5'], 'GET', 'hello'), '304 followed by bytes';
};

undef $server;
done_testing;

# Sends two requests through h2o, responding to each with given HTTP version, status, headers (plus "connection: keep-alive") and
# body (a chunked body by default). Returns if the second request was sent over the same upstream connection.
sub upstream_is_reused {
    my ($version, $status, $headers, $method, $body) = @_;
    $method //= 'GET';
    $body //= "5\r\nhello\r\n0\r\n\r\n";
    local $SIG{ALRM} = sub { die "upstream reuse test timed out\n" };
    alarm 10;

    my $upstream;
    my $reused;
    for my $i (1, 2) {
        my $client = IO::Socket::INET->new(PeerAddr => "127.0.0.1:$server->{port}")
            or die "connect failed: $!";
        print $client "$method /proxy HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        if ($i == 2) {
            # wait for the request to arrive either on the existing connection or on a new one
            my $select = IO::Select->new($listener, $upstream);
            while (!defined $reused) {
                for my $fh ($select->can_read) {
                    if ($fh == $listener) {
                        $reused = 0;
                    } else {
                        my $buf = '';
                        $upstream->recv($buf, 1, MSG_PEEK);
                        if (length $buf != 0) {
                            $reused = 1;
                        } else {
                            $select->remove($upstream); # closed by h2o
                        }
                    }
                    last if defined $reused;
                }
            }
        }
        $upstream = $listener->accept or die "accept failed: $!"
            unless $reused;
        while (my $line = <$upstream>) {
            last if $line eq "\r\n";
        }
        print $upstream "$version $status\r\n", (map { "$_\r\n" } @$headers), "Connection: keep-alive\r\n\r\n$body";
        my $response = do { local $/; <$client> };
        like $response, qr{^HTTP/1\.1 $status\r\n.*\r\n\r\n}s, "response $i";
        # 204 responses cannot carry content-length (RFC 9110 Section 8.6)
        unlike $response, qr{^content-length:}mi, "content-length is not forwarded"
            if $status =~ /^204 /;
    }
    close $upstream;

    alarm 0;
    return $reused;
}

sub check_response {
    my ($headers, $body, $expect_chunked, $expect_error) = @_;
    local $SIG{ALRM} = sub { die "response framing test timed out\n" };
    alarm 10;

    my $client = IO::Socket::INET->new(PeerAddr => "127.0.0.1:$server->{port}")
        or die "connect failed: $!";
    print $client "GET /proxy HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /local/index.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    my $upstream = $listener->accept or die "accept failed: $!";
    while (my $line = <$upstream>) {
        last if $line eq "\r\n";
    }
    print $upstream "HTTP/1.1 200 OK\r\n", join("\r\n", @$headers),
        "\r\nConnection: keep-alive\r\n\r\n", $body;
    close $upstream;

    my $response = do { local $/; <$client> };
    close $client;
    my @responses = split /(?=HTTP\/1\.1 )/, $response;
    is scalar @responses, 2, 'downstream connection remains usable';
    my ($response_headers, $response_body) = split /\r\n\r\n/, $responses[0], 2;
    if ($expect_error) {
        like $response_headers, qr{^HTTP/1\.1 502 }, 'upstream response rejected';
        alarm 0;
        return;
    }
    like $response_headers, qr{^HTTP/1\.1 200 OK\r$}m, 'upstream response accepted';
    like $response_headers, qr{^connection: keep-alive\r$}mi, 'downstream keep-alive';
    if ($expect_chunked) {
        unlike $response_headers, qr{^content-length:}mi, 'content-length is removed';
        like $response_headers, qr{^transfer-encoding: chunked\r?$}mi, 'downstream uses chunked framing';
    } else {
        like $response_headers, qr{^content-length: 5\r?$}mi, 'content-length is preserved';
    }
    if ($response_headers =~ /^transfer-encoding: chunked\r?$/mi) {
        $response_body = decode_chunked($response_body);
    }
    is $response_body, 'hello', 'body is decoded correctly';
    like $responses[1] // '', qr{^HTTP/1\.1 200 OK\r\n.*\r\n\r\nhello\n$}s, 'second response is intact';

    alarm 0;
}

sub decode_chunked {
    my $input = shift;
    my $body = '';
    while ($input =~ s/^([0-9a-f]+)\r\n//i) {
        my $length = hex $1;
        return undef if length($input) < $length + 2;
        $body .= substr($input, 0, $length, '');
        return undef unless substr($input, 0, 2, '') eq "\r\n";
        return length($input) == 0 ? $body : undef if $length == 0;
    }
    return undef;
}
