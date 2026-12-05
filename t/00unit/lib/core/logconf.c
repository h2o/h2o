/*
 * Copyright (c) 2026 Fastly, Frederik Deweerdt
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to
 * deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 */
#include <string.h>
#include "../../test.h"

static void test_duration(void)
{
    static const struct {
        struct timeval from, until;
        const char *expected;
    } tests[] = {
        {{100, 0}, {100, 0}, "0"},
        {{100, 0}, {100, 1500}, "0.001500"},
        {{100, 0}, {101, 500000}, "1.500000"},
        {{100, 1500}, {100, 0}, "-0.001500"},
        {{101, 0}, {100, 0}, "-1"},
        {{101, 500000}, {100, 0}, "-1.500000"},
        /* `h2o_timeval_subtract` truncates seconds to 32 bits; this is the most negative value it returns */
        {{1, 999999}, {(time_t)1 + 0x80000000, 0}, "-2147483648.999999"},
    };
    char errbuf[256];
    h2o_logconf_t *logconf = h2o_logconf_compile("%{proxy.process-time}x", H2O_LOGCONF_ESCAPE_APACHE, errbuf);
    ok(logconf != NULL);

    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        h2o_req_t req;
        h2o_init_request(&req, NULL, NULL);
        req.proxy_stats.timestamps.request_end_at = tests[i].from;
        req.proxy_stats.timestamps.response_start_at = tests[i].until;
        char buf[256];
        size_t len = sizeof(buf);
        char *line = h2o_log_request(logconf, &req, &len, buf);
        /* each log line ends with a newline */
        ok(len != 0 && line[len - 1] == '\n');
        note("expected %s, got %.*s", tests[i].expected, (int)len - 1, line);
        ok(h2o_memis(line, len - 1, tests[i].expected, strlen(tests[i].expected)));
        if (line != buf)
            free(line);
        h2o_mem_clear_pool(&req.pool);
    }

    h2o_logconf_dispose(logconf);
}

void test_lib__core__logconf_c(void)
{
    subtest("duration", test_duration);
}
