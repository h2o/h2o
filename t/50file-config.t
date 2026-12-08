use strict;
use warnings;
use File::Temp qw(tempdir);
use Test::More;
use t::Util;

plan skip_all => 'curl not found'
    unless prog_exists('curl');

subtest 'root-redirect' => sub {
    my $server = spawn_h2o(<< "EOT");
hosts:
  default:
    paths:
      /abc:
        file.dir: @{[ DOC_ROOT ]}
EOT

    run_with_curl($server, sub {
        my ($proto, $port, $curl) = @_;
        my ($stderr, $stdout) = run_prog("$curl --silent --show-error --max-redirs 0 --dump-header /dev/stderr $proto://127.0.0.1:$port/abc");
        like $stderr, qr{^HTTP/[^ ]+ 301\s}s, "is 301";
        like $stderr, qr{^location: ?/abc/\r$}im, "location header";
    });
};

subtest 'etag' => sub {
    my $fetch = sub {
        my $extra_conf = shift;
        my $server = spawn_h2o(<< "EOT");
hosts:
  default:
    paths:
      /:
        file.dir: examples/doc_root
$extra_conf
EOT
        return `curl --silent --dump-header /dev/stderr http://127.0.0.1:$server->{port}/ 2>&1 > /dev/null`;
    };

    my $etag_re = qr/^etag: /im;
    my $resp = $fetch->('');
    like $resp, $etag_re, "default is on";
    $resp = $fetch->('file.etag: off');
    unlike $resp, $etag_re, "off";
    $resp = $fetch->('file.etag: on');
    like $resp, $etag_re, "on";
};

subtest 'send-compressed' => sub {
    my $doit = sub {
        my ($send_compressed, $curl_opts, $paths, $expected_length) = @_;
        my $server = spawn_h2o(<< "EOT");
hosts:
  default:
    paths:
      /:
        file.dir: t/assets/doc_root
@{[ $send_compressed ? "file.send-compressed: $send_compressed" : "" ]}
EOT
        my $fetch = sub {
            my $path = shift;
            subtest "send-compressed:@{[ $send_compressed || q(default) ]}, $curl_opts, $path" => sub {
                my $resp = `curl --silent --dump-header /dev/stderr $curl_opts http://127.0.0.1:$server->{port}$path 2>&1 > /dev/null`;
                if ($send_compressed ne 'gunzip') {
                    like $resp, qr/^content-length:\s*$expected_length\r$/im, "length is as expected";
                }
                if ($send_compressed eq 'ON' || $send_compressed eq 'gunzip') {
                    like $resp, qr/^vary:\s*accept-encoding\r$/im, "has vary set";
                } else {
                    unlike $resp, qr/^vary:\s*accept-encoding\r$/im, "not has vary set";
                }
            };
        };
        $fetch->($_) for @$paths;
    };

    my $index_orig_len = (stat 't/assets/doc_root/index.txt')[7];
    my $index_gz_len = (stat 't/assets/doc_root/index.txt.gz')[7];
    my $index_br_len = (stat 't/assets/doc_root/index.txt.br')[7];
    my $index_zstd_len = (stat 't/assets/doc_root/index.txt.zst')[7];
    my $alice2_orig_len = `gzip -cd < t/assets/doc_root/alice2.txt.gz | wc -c`;
    my $alice2_gz_len = (stat 't/assets/doc_root/alice2.txt.gz')[7];

    $doit->("", "", ['/index.txt', '/'], $index_orig_len);
    $doit->("", q{--header "Accept-Encoding: gzip"}, ['/index.txt', '/'], $index_orig_len);
    $doit->("OFF", q{--header "Accept-Encoding: gzip"}, ['/index.txt', '/'], $index_orig_len);
    $doit->("OFF", q{--header "Accept-Encoding: br, gzip"}, ['/index.txt', '/'], $index_orig_len);

    $doit->("ON", "", ['/index.txt', '/'], $index_orig_len);
    $doit->("ON", q{--header "Accept-Encoding: gzip"}, ['/index.txt', '/'], $index_gz_len);
    $doit->("ON", q{--header "Accept-Encoding: gzip, deflate"}, ['/index.txt', '/'], $index_gz_len);
    $doit->("ON", q{--header "Accept-Encoding: deflate, gzip"}, ['/index.txt', '/'], $index_gz_len);
    $doit->("ON", q{--header "Accept-Encoding: deflate"}, ['/index.txt', '/'], $index_orig_len);
    $doit->("ON", q{--header "Accept-Encoding: br, gzip"}, ['/index.txt', '/'], $index_br_len);
    $doit->("ON", q{--header "Accept-Encoding: gzip, br"}, ['/index.txt', '/'], $index_br_len);
    $doit->("ON", q{--header "Accept-Encoding: br"}, ['/index.txt', '/'], $index_br_len);
    $doit->("ON", q{--header "Accept-Encoding: zstd"}, ['/index.txt', '/'], $index_zstd_len);
    $doit->("ON", q{--header "Accept-Encoding: br, zstd"}, ['/index.txt', '/'], $index_br_len);
    $doit->("ON", q{--header "Accept-Encoding: gzip, zstd"}, ['/index.txt', '/'], $index_zstd_len);
    $doit->("ON", q{--header "Accept-Encoding: gzip, br, zstd"}, ['/index.txt', '/'], $index_br_len);

    $doit->("gunzip", "", ['/alice2.txt'], $alice2_orig_len);
    $doit->("gunzip", q{--header "Accept-Encoding: gzip"}, ['/alice2.txt'], $alice2_gz_len);
};

subtest 'gunzip-corrupt' => sub {
    my $docroot = tempdir(CLEANUP => 1);
    {
        open my $fh, '>', "$docroot/corrupt.txt.gz"
            or die "failed to create file:$!";
        # gzip header followed by bytes that are not valid deflate data
        print $fh "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" . ("\xff" x 8);
        close $fh;
        open $fh, '>', "$docroot/ok.txt"
            or die "failed to create file:$!";
        print $fh "ok\n";
        close $fh;
    }
    my $server = spawn_h2o(<< "EOT");
hosts:
  default:
    paths:
      /:
        file.dir: $docroot
        file.send-compressed: gunzip
EOT
    my $resp = `curl --silent --max-time 10 http://127.0.0.1:$server->{port}/corrupt.txt`;
    is $resp, "", "nothing is decoded from the corrupt file";
    $resp = `curl --silent --max-time 10 http://127.0.0.1:$server->{port}/ok.txt`;
    is $resp, "ok\n", "server is still running";
};

subtest 'dir-listing' => sub {
    my $server = spawn_h2o(<< 'EOT');
hosts:
  default:
    paths:
      /off:
        file.dir: examples/doc_root
        file.dirlisting: off
      /on:
        file.dir: examples/doc_root
        file.dirlisting: on
      /io-uring-on:
        file.dir: examples/doc_root
        file.dirlisting: off
        file.io_uring: on
      /io-uring-off:
        file.dir: examples/doc_root
        file.dirlisting: on
        file.io_uring: off
    file.index: []
EOT

    my $fetch = sub {
        my $path = shift;
        run_prog("curl --silent --dump-header /dev/stderr http://127.0.0.1:$server->{port}$path");
    };

    my ($headers, $content) = $fetch->("/on/");
    like $headers, qr{^HTTP/1\.[0-9]+ 200 }s, "ON returns 200";
    unlike $content, qr{examples}, "result should not include internal info";
    ($headers, $content) = $fetch->("/off/");
    like $headers, qr{^HTTP/1\.[0-9]+ 403 }s, "OFF returns 403";
    ($headers, $content) = $fetch->("/io-uring-on/");
    like $headers, qr{^HTTP/1\.[0-9]+ 403 }s, "file.io_uring: ON does not turn on dirlisting";
    ($headers, $content) = $fetch->("/io-uring-off/");
    like $headers, qr{^HTTP/1\.[0-9]+ 200 }s, "file.io_uring: OFF does not turn off dirlisting";
};

done_testing();
