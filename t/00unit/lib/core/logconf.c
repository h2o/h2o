/*
 * Copyright (c) 2026 Vidya m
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
#include "../../test.h"
#include "../../../../lib/core/logconf.c"

static void test_escape_env_var(void)
{
    /* an environment variable can carry arbitrary octets; `x-fallthru-set-*` lets a handler store request-derived values */
    static const char unsafe_value[] = "a\"b\\c\nd";
    h2o_iovec_t env[2] = {h2o_iovec_init(H2O_STRLIT("esc")), h2o_iovec_init(unsafe_value, sizeof(unsafe_value) - 1)};
    h2o_req_t req = {NULL};
    char errbuf[256], buf[256];

    req.env = (h2o_iovec_vector_t){env, 2, 2};

    struct {
        int escape;
        const char *expected;
    } tests[] = {{H2O_LOGCONF_ESCAPE_APACHE, "a\\x22b\\c\\x0ad\n"}, {H2O_LOGCONF_ESCAPE_JSON, "a\\\"b\\\\c\\u000ad\n"}};

    for (size_t i = 0; i < PTLS_ELEMENTSOF(tests); ++i) {
        h2o_logconf_t *logconf = h2o_logconf_compile("%{esc}e", tests[i].escape, errbuf);
        ok(logconf != NULL);
        if (logconf == NULL)
            continue;
        size_t len = sizeof(buf);
        char *line = h2o_log_request(logconf, &req, &len, buf);
        ok(h2o_memis(line, len, tests[i].expected, strlen(tests[i].expected)));
        if (line != buf)
            free(line);
        h2o_logconf_dispose(logconf);
    }
}

void test_lib__core__logconf_c(void)
{
    subtest("escape-env-var", test_escape_env_var);
}
