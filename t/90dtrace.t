use strict;
use warnings;
use Digest::MD5 qw(md5_hex);
use File::Temp qw(tempdir);
use POSIX ":sys_wait_h";
use Test::More;
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC);
use t::Util;

check_dtrace_availability();

plan skip_all => 'curl not found'
    unless prog_exists('curl');

my $tempdir = tempdir(CLEANUP => 1);

my $server = spawn_h2o({
    opts => [qw(--mode=worker)],
    user => "nobody",
    conf => << 'EOT',
hosts:
  default:
    paths:
      /:
        file.dir: t/assets/doc_root
EOT
});

# On Linux, read the growing trace file directly so startup reads cannot block.
my $trace_fh;
if ($^O eq 'linux') {
    open $trace_fh, '+>', "$tempdir/trace.out"
        or die "failed to create trace file: $!";
}

# spawn bpftrace
my $tracer_pid = fork;
die "fork(2) failed:$!"
    unless defined $tracer_pid;
if ($tracer_pid == 0) {
    # child process, spawn bpftrace
    close STDOUT;
    open STDOUT, ">", "$tempdir/trace.out"
        or die "failed to create temporary file:$tempdir/trace.out:$!";
    if ($^O eq 'linux') {
        close $trace_fh;
        exec qw(bpftrace -v -B none -p), $server->{pid}, "-e", <<'EOT';
/* bpftrace runs BEGIN before attaching probes. It prints interval events only
 * once it starts polling, after all probes are attached. */
interval:ms:100 /!@ready/ {
    @ready = 1;
    printf("h2o trace ready\n");
}
END { clear(@ready); }

/* arg2: unsigned int
 * Workarond for an issue that bpftrace always grabs 64-bit integer from memory regardless of
 * the datatype declared in h2o-probes.d. Ignore the upper bits by masking. */
usdt::h2o:receive_request {printf("*** %llu:%llu version %d.%d ***\n", arg0, arg1, (arg2 & 0xffffffff) / 256, (arg2 & 0xffffffff) % 256)}
usdt::h2o:receive_request_header {printf("%s: %s\n", str(arg2, arg3), str(arg4, arg5))}
usdt::h2o:send_response {printf("%llu:%llu status:%u\n", arg0, arg1, arg2)}
usdt::h2o:send_response_header {printf("%s: %s\n", str(arg2, arg3), str(arg4, arg5))}
/* arg1: uint8_t
 * Same workaround for bpftrace */
usdt::h2o:h2_unknown_frame_type {printf("Unknown HTTP/2 frame type: %d\n", (arg1 & 0xff))
}
EOT
        die "failed to spawn bpftrace:$!";
    } else {
        exec(
            qw(unbuffer dtrace -p), $server->{pid}, "-n", <<'EOT',
:h2o::receive_request {
    printf("\nXXXX*** %u:%u version %d.%d ***\n", arg0, arg1, arg2 / 256, arg2 % 256);
}
EOT
            "-n", <<'EOT',
:h2o::receive_request_header {
    name = (char *)copyin(arg2, arg3);
    name[arg3] = '\0';
    value = (char *)copyin(arg4, arg5);
    value[arg5] = '\0';
    printf("\nXXXX%s: %s\n", stringof(name), stringof(value));
}
EOT
            "-n", <<'EOT',
:h2o::send_response {
    printf("\nXXXX%u:%u status:%u\n", arg0, arg1, arg2);
}
EOT
            "-n", <<'EOT',
:h2o::send_response_header {
    name = (char *)copyin(arg2, arg3);
    name[arg3] = '\0';
    value = (char *)copyin(arg4, arg5);
    value[arg5] = '\0';
    printf("\nXXXX%s: %s\n", stringof(name), stringof(value));
}
EOT
            "-n", <<'EOT'
:h2o::h2_unknown_frame_type {
    printf("\nXXXXUnknown HTTP/2 frame type: %d\n", arg1);
}
EOT
        );
        die "failed to spawn dtrace:$!";
    }
}

# Wait for bpftrace to attach before sending the first request.
my $read_trace;
if ($^O eq 'linux') {
    $read_trace = sub {
        my $len = sysread $trace_fh, my $bytes, 1048576;
        die "failed to read trace file: $!\n" unless defined $len;
        if (!$len && waitpid($tracer_pid, WNOHANG) == $tracer_pid) {
            die "bpftrace exited (wait status $?)\n";
        }
        return $bytes;
    };

    my $deadline = clock_gettime(CLOCK_MONOTONIC) + 30;
    my $startup = '';
    while (1) {
        $startup .= $read_trace->();
        last if $startup =~ /^h2o trace ready\n/m;
        if (clock_gettime(CLOCK_MONOTONIC) >= $deadline) {
            kill 'KILL', $tracer_pid;
            waitpid($tracer_pid, 0);
            diag $startup if length $startup;
            die "timed out waiting for bpftrace to attach probes\n";
        }
        Time::HiRes::sleep(0.1);
    }
} else {
    $read_trace = get_tracer($tracer_pid, "$tempdir/trace.out");
    sleep 1;
}

run_with_curl($server, sub {
    my ($proto, $port, $cmd, $http_ver) = @_;
    my $expected_req_index = $http_ver == 0x300 ? 0 : 1; # in case of H1 req_index starts from 1; with H2/H3 it's the stream ID
    my $get_trace = sub {
        # access
        my ($headers, $body) = run_prog("$cmd --silent --dump-header silent --dump-header /dev/stderr $proto://127.0.0.1:$port/");
        is $body, "hello\n";
        like $headers, qr{^HTTP/[0-9\.]+ 200 }s;
        # read the trace
        my $trace;
        do {
            sleep 1;
        } while (($trace = $read_trace->()) eq '');
        $trace;
    };
    # Warm up so that constant elements of HPACK static table gets paged in.  Bpftrace can only log information that is available in
    # the main memory; see https://lists.linuxfoundation.org/pipermail/iovisor-dev/2017-September/001035.html
    $get_trace->() if $^O eq 'linux' && $http_ver == 0x200;
    # get trace
    my $trace = $get_trace->();
    my ($ver_major, $ver_minor) = (int($http_ver / 256), $http_ver % 256);
    like $trace, qr{^\*{3} \d+:$expected_req_index version $ver_major\.$ver_minor \*{3}$}m;
    like $trace, qr{^:method: GET$}m;
    like $trace, qr{^:scheme: $proto$}m;
    like $trace, qr{^:authority: 127\.0\.0\.1:$port$}m;
    like $trace, qr{^:path: /$}m;
    like $trace, qr{^\d+:$expected_req_index status:200}m;
    like $trace, qr{content-length: 6}m;
    like $trace, qr{content-type: text/plain}m;
    like $trace, qr{accept-ranges: bytes}m;
});

subtest "http/2 unknown frames" => sub {
    my ($output, $stderr) = run_with_h2get($server, <<"EOR");
    begin
        h2g = H2.new
        host = "https://#{ARGV[0]}"
        h2g.connect(host)
        h2g.send_prefix()
        h2g.send_settings([[2,0]])
        # Complete SETTINGS-ACK exchange
        settings_exch = 0
        while settings_exch < 2 do
            f = h2g.read(-1)
            puts f.to_s()
            if f.type == "SETTINGS" and (f.flags & 1 == 1) then
                settings_exch += 1
                next
            elsif f.type == "SETTINGS" then
                h2g.send_settings_ack()
                settings_exch += 1
                next
            end
        end
        # Send frames with unknown types (101, 103, 105)
        h2g.send_raw_frame(1, 101)
        h2g.send_raw_frame(3, 103)
        h2g.send_raw_frame(5, 105)
        f = h2g.read(500) # Wait for a while to allow above frames to sent out before closing the connection
        h2g.close()
        h2g.destroy()
    rescue Exception => e
        h2g.close()
        puts e.message
        puts e.backtrace.inspect
    end
EOR

    my $trace;
    do {
        sleep 1;
    } while (($trace = $read_trace->()) eq '');

    like $trace, qr{Unknown HTTP/2 frame type: 101}s;
    like $trace, qr{Unknown HTTP/2 frame type: 103}s;
    like $trace, qr{Unknown HTTP/2 frame type: 105}s;
};

# wait until the server and the tracer exits
undef $server;
while (waitpid($tracer_pid, 0) != $tracer_pid) {}


done_testing();
