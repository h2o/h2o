/*
 * Copyright (c) 2014 DeNA Co., Ltd.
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
#include <stdarg.h>
#include "../../test.h"
#include "../../../../lib/http2/hpack.c"

static void test_request(h2o_iovec_t first_req, h2o_iovec_t second_req, h2o_iovec_t third_req)
{
    h2o_hpack_header_table_t header_table;
    h2o_req_t req;
    h2o_iovec_t in;
    int r, pseudo_headers_map;
    h2o_iovec_t expect;
    size_t content_length;
    const char *err_desc = NULL;

    memset(&header_table, 0, sizeof(header_table));
    header_table.hpack_capacity = 4096;

    memset(&req, 0, sizeof(req));
    h2o_mem_init_pool(&req.pool);
    in = first_req;
    r = h2o_hpack_parse_request(&req.pool, h2o_hpack_decode_header, &header_table, &req.input.method, &req.input.scheme,
                                &req.input.authority, &req.input.path, &req.upgrade, &req.headers, &pseudo_headers_map,
                                &content_length, &expect, NULL, (const uint8_t *)in.base, in.len, &err_desc);
    ok(r == 0);
    ok(req.input.authority.len == 15);
    ok(memcmp(req.input.authority.base, H2O_STRLIT("www.example.com")) == 0);
    ok(req.input.method.len == 3);
    ok(memcmp(req.input.method.base, H2O_STRLIT("GET")) == 0);
    ok(req.input.path.len == 1);
    ok(memcmp(req.input.path.base, H2O_STRLIT("/")) == 0);
    ok(req.input.scheme == &H2O_URL_SCHEME_HTTP);
    ok(req.headers.size == 0);

    h2o_mem_clear_pool(&req.pool);

    memset(&req, 0, sizeof(req));
    h2o_mem_init_pool(&req.pool);
    in = second_req;
    r = h2o_hpack_parse_request(&req.pool, h2o_hpack_decode_header, &header_table, &req.input.method, &req.input.scheme,
                                &req.input.authority, &req.input.path, &req.upgrade, &req.headers, &pseudo_headers_map,
                                &content_length, &expect, NULL, (const uint8_t *)in.base, in.len, &err_desc);
    ok(r == 0);
    ok(req.input.authority.len == 15);
    ok(memcmp(req.input.authority.base, H2O_STRLIT("www.example.com")) == 0);
    ok(req.input.method.len == 3);
    ok(memcmp(req.input.method.base, H2O_STRLIT("GET")) == 0);
    ok(req.input.path.len == 1);
    ok(memcmp(req.input.path.base, H2O_STRLIT("/")) == 0);
    ok(req.input.scheme == &H2O_URL_SCHEME_HTTP);
    ok(req.headers.size == 1);
    ok(h2o_memis(req.headers.entries[0].name->base, req.headers.entries[0].name->len, H2O_STRLIT("cache-control")));
    ok(h2o_lcstris(req.headers.entries[0].value.base, req.headers.entries[0].value.len, H2O_STRLIT("no-cache")));

    h2o_mem_clear_pool(&req.pool);

    memset(&req, 0, sizeof(req));
    h2o_mem_init_pool(&req.pool);
    in = third_req;
    r = h2o_hpack_parse_request(&req.pool, h2o_hpack_decode_header, &header_table, &req.input.method, &req.input.scheme,
                                &req.input.authority, &req.input.path, &req.upgrade, &req.headers, &pseudo_headers_map,
                                &content_length, &expect, NULL, (const uint8_t *)in.base, in.len, &err_desc);
    ok(r == 0);
    ok(req.input.authority.len == 15);
    ok(memcmp(req.input.authority.base, H2O_STRLIT("www.example.com")) == 0);
    ok(req.input.method.len == 3);
    ok(memcmp(req.input.method.base, H2O_STRLIT("GET")) == 0);
    ok(req.input.path.len == 11);
    ok(memcmp(req.input.path.base, H2O_STRLIT("/index.html")) == 0);
    ok(req.input.scheme == &H2O_URL_SCHEME_HTTPS);
    ok(req.headers.size == 1);
    ok(h2o_memis(req.headers.entries[0].name->base, req.headers.entries[0].name->len, H2O_STRLIT("custom-key")));
    ok(h2o_lcstris(req.headers.entries[0].value.base, req.headers.entries[0].value.len, H2O_STRLIT("custom-value")));

    h2o_hpack_dispose_header_table(&header_table);
    h2o_mem_clear_pool(&req.pool);
}

static void check_flatten(h2o_hpack_header_table_t *header_table, h2o_res_t *res, const char *expected, size_t expected_len)
{
    h2o_buffer_t *buf;
    h2o_http2_frame_t frame;
    const char *err_desc;

    h2o_buffer_init(&buf, &h2o_socket_buffer_prototype);
    h2o_hpack_flatten_response(&buf, header_table, H2O_HTTP2_SETTINGS_DEFAULT.header_table_size, 1,
                               H2O_HTTP2_SETTINGS_DEFAULT.max_frame_size, res->status, res->headers.entries, res->headers.size,
                               NULL, SIZE_MAX, 0);

    ok(h2o_http2_decode_frame(&frame, (uint8_t *)buf->bytes, buf->size, H2O_HTTP2_SETTINGS_DEFAULT.max_frame_size, &err_desc) > 0);
    ok(h2o_memis(frame.payload, frame.length, expected, expected_len));

    h2o_buffer_dispose(&buf);
}

static void test_hpack(void)
{
    h2o_mem_pool_t pool;
    const char *err_desc;

    h2o_mem_init_pool(&pool);

    note("decode_int");
    {
        h2o_iovec_t in;
        const uint8_t *p;
        int64_t out;
#define TEST(input, output)                                                                                                        \
    in = h2o_iovec_init(H2O_STRLIT(input));                                                                                        \
    p = (const uint8_t *)in.base;                                                                                                  \
    out = h2o_hpack_decode_int(&p, p + in.len, 7);                                                                                 \
    ok(out == output);                                                                                                             \
    ok(output == H2O_HTTP2_ERROR_COMPRESSION || p == (const uint8_t *)in.base + in.len);
        TEST("\x00", 0);
        TEST("\x03", 3);
        TEST("\x81", 1);
        TEST("\x7f\x00", 127);
        TEST("\x7f\x01", 128);
        TEST("\x7f\x7f", 254);
        TEST("\x7f\x81\x00", 128);
        TEST("\x7f\x80\x01", 255);
        TEST("\x7f\xff\xff\xff\x7f", 0xfffffff + 127);
        TEST("\x7f\x80\xff\xff\xff\xff\xff\xff\xff\x7f", INT64_MAX);
        /* failures */
        TEST("", H2O_HTTP2_ERROR_INCOMPLETE);
        TEST("\x7f", H2O_HTTP2_ERROR_INCOMPLETE);
        TEST("\x7f\xff", H2O_HTTP2_ERROR_INCOMPLETE);
        TEST("\x7f\xff\xff\xff\xff", H2O_HTTP2_ERROR_INCOMPLETE);
        TEST("\x7f\x81\xff\xff\xff\xff\xff\xff\xff\x7f", H2O_HTTP2_ERROR_COMPRESSION);
        TEST("\x7f\x80\xff\xff\xff\xff\xff\xff\xff\xff", H2O_HTTP2_ERROR_COMPRESSION);
#undef TEST
    }

    note("encode_int");
    {
        uint8_t buf[16];
        size_t len;
#define TEST(encoded, value)                                                                                                       \
    memset(buf, 0, sizeof(buf));                                                                                                   \
    len = h2o_hpack_encode_int(buf, value, 7) - buf;                                                                               \
    ok(len == sizeof(encoded) - 1);                                                                                                \
    ok(memcmp(buf, encoded, sizeof(encoded) - 1) == 0);
        TEST("\x00", 0);
        TEST("\x03", 3);
        TEST("\x7e", 126);
        TEST("\x7f\x00", 127);
        TEST("\x7f\x01", 128);
        TEST("\x7f\x7f", 254);
        TEST("\x7f\x80\x01", 255);
        TEST("\x7f\xff\xff\xff\x7f", 0xfffffff + 127);
        TEST("\x7f\x80\xff\xff\xff\xff\xff\xff\xff\x7f", INT64_MAX);
#undef TEST
    }

    note("decode_huffman");
    {
        h2o_iovec_t huffcode = {H2O_STRLIT("\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff")};
        char buf[32];
        unsigned soft_errors = 0;
        const char *err_desc = NULL;
        size_t len = h2o_hpack_decode_huffman(buf, &soft_errors, (const uint8_t *)huffcode.base, huffcode.len, 0, &err_desc);
        ok(len == sizeof("www.example.com") - 1);
        ok(memcmp(buf, "www.example.com", len) == 0);
        ok(soft_errors == 0);
        ok(err_desc == NULL);
    }
    {
        /* upper case chars in header names are rejected, as is the case for names sent without huffman encoding */
        uint8_t huffcode[32];
        size_t huffcode_len = h2o_hpack_encode_huffman(huffcode, (const uint8_t *)H2O_STRLIT("x-Foo"));
        ok(huffcode_len != SIZE_MAX);
        char buf[32];
        unsigned soft_errors = 0;
        const char *err_desc = NULL;
        size_t len = h2o_hpack_decode_huffman(buf, &soft_errors, huffcode, huffcode_len, 1, &err_desc);
        ok(len == SIZE_MAX);
        ok(err_desc == h2o_hpack_err_found_upper_case_in_header_name);
    }
    h2o_mem_clear_pool(&pool);

    note("decode_string_bogus");
    {
        char *str = "\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff";
        const uint8_t *buf;
        unsigned soft_errors = 0;
        const char *errstr = NULL;
        size_t len;
        len = strlen(str);
        buf = (const uint8_t *)str;
        /* since we're only passing one byte, decode_string should fail */
        h2o_iovec_t *decoded = decode_string(&pool, &soft_errors, &buf, &buf[1], 0, &errstr);
        ok(decoded == NULL);
    }
    h2o_mem_clear_pool(&pool);

    note("decode_header (literal header field with indexing)");
    {
        h2o_hpack_header_table_t header_table;
        h2o_iovec_t in, *name, value;
        int r;

        memset(&header_table, 0, sizeof(header_table));
        header_table.hpack_capacity = 4096;
        in = h2o_iovec_init(
            H2O_STRLIT("\x40\x0a\x63\x75\x73\x74\x6f\x6d\x2d\x6b\x65\x79\x0d\x63\x75\x73\x74\x6f\x6d\x2d\x68\x65\x61\x64\x65\x72"));
        const uint8_t *p = (const uint8_t *)in.base;
        err_desc = NULL;
        r = h2o_hpack_decode_header(&pool, &header_table, &name, &value, &p, p + in.len, &err_desc);
        ok(r == 0);
        ok(name->len == 10);
        ok(strcmp(name->base, "custom-key") == 0);
        ok(value.len == 13);
        ok(strcmp(value.base, "custom-header") == 0);
        ok(header_table.hpack_size == 55);
    }
    h2o_mem_clear_pool(&pool);

    note("decode_header (literal header field without indexing)");
    {
        h2o_hpack_header_table_t header_table;
        h2o_iovec_t in, *name, value;
        int r;

        memset(&header_table, 0, sizeof(header_table));
        header_table.hpack_capacity = 4096;
        in = h2o_iovec_init(H2O_STRLIT("\x04\x0c\x2f\x73\x61\x6d\x70\x6c\x65\x2f\x70\x61\x74\x68"));
        const uint8_t *p = (const uint8_t *)in.base;
        err_desc = NULL;
        r = h2o_hpack_decode_header(&pool, &header_table, &name, &value, &p, p + in.len, &err_desc);
        ok(r == 0);
        ok(name == &H2O_TOKEN_PATH->buf);
        ok(value.len == 12);
        ok(strcmp(value.base, "/sample/path") == 0);
        ok(header_table.hpack_size == 0);
    }
    h2o_mem_clear_pool(&pool);

    note("decode_header (literal header field never indexed)");
    {
        h2o_hpack_header_table_t header_table;
        h2o_iovec_t in, *name, value;
        int r;

        memset(&header_table, 0, sizeof(header_table));
        header_table.hpack_capacity = 4096;
        in = h2o_iovec_init(H2O_STRLIT("\x10\x08\x70\x61\x73\x73\x77\x6f\x72\x64\x06\x73\x65\x63\x72\x65\x74"));
        const uint8_t *p = (const uint8_t *)in.base;
        err_desc = NULL;
        r = h2o_hpack_decode_header(&pool, &header_table, &name, &value, &p, p + in.len, &err_desc);
        ok(r == 0);
        ok(name->len == 8);
        ok(strcmp(name->base, "password") == 0);
        ok(value.len == 6);
        ok(strcmp(value.base, "secret") == 0);
        ok(header_table.hpack_size == 0);
    }
    h2o_mem_clear_pool(&pool);

    note("decode_header (indexed header field)");
    {
        h2o_hpack_header_table_t header_table;
        h2o_iovec_t in, *name, value;
        int r;

        memset(&header_table, 0, sizeof(header_table));
        header_table.hpack_capacity = 4096;
        in = h2o_iovec_init(H2O_STRLIT("\x82"));
        const uint8_t *p = (const uint8_t *)in.base;
        err_desc = NULL;
        r = h2o_hpack_decode_header(&pool, &header_table, &name, &value, &p, p + in.len, &err_desc);
        ok(r == 0);
        ok(name == &H2O_TOKEN_METHOD->buf);
        ok(value.len == 3);
        ok(strcmp(value.base, "GET") == 0);
        ok(header_table.hpack_size == 0);
    }
    h2o_mem_clear_pool(&pool);

    note("request examples without huffman coding");
    test_request(h2o_iovec_init(H2O_STRLIT("\x82\x86\x84\x41\x0f\x77\x77\x77\x2e\x65\x78\x61\x6d\x70\x6c\x65\x2e\x63\x6f\x6d")),
                 h2o_iovec_init(H2O_STRLIT("\x82\x86\x84\xbe\x58\x08\x6e\x6f\x2d\x63\x61\x63\x68\x65")),
                 h2o_iovec_init(H2O_STRLIT("\x82\x87\x85\xbf\x40\x0a\x63\x75\x73\x74\x6f\x6d\x2d\x6b\x65\x79\x0c\x63\x75\x73\x74"
                                           "\x6f\x6d\x2d\x76\x61\x6c\x75\x65")));

    note("request examples with huffman coding");
    test_request(h2o_iovec_init(H2O_STRLIT("\x82\x86\x84\x41\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff")),
                 h2o_iovec_init(H2O_STRLIT("\x82\x86\x84\xbe\x58\x86\xa8\xeb\x10\x64\x9c\xbf")),
                 h2o_iovec_init(H2O_STRLIT(
                     "\x82\x87\x85\xbf\x40\x88\x25\xa8\x49\xe9\x5b\xa9\x7d\x7f\x89\x25\xa8\x49\xe9\x5b\xb8\xe8\xb4\xbf")));

    note("encode_huffman");
    {
        h2o_iovec_t huffcode = {H2O_STRLIT("\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff")};
        char buf[sizeof("www.example.com")];
        size_t l = h2o_hpack_encode_huffman((uint8_t *)buf, (uint8_t *)H2O_STRLIT("www.example.com"));
        ok(l == huffcode.len);
        ok(memcmp(buf, huffcode.base, huffcode.len) == 0);
    }

    note("response examples with huffmann coding");
    {
        h2o_hpack_header_table_t header_table;
        h2o_res_t res;

        memset(&header_table, 0, sizeof(header_table));
        header_table.hpack_capacity = 256;

        memset(&res, 0, sizeof(res));
        res.status = 302;
        res.reason = "Found";
        h2o_add_header(&pool, &res.headers, H2O_TOKEN_CACHE_CONTROL, NULL, H2O_STRLIT("private"));
        h2o_add_header(&pool, &res.headers, H2O_TOKEN_DATE, NULL, H2O_STRLIT("Mon, 21 Oct 2013 20:13:21 GMT"));
        h2o_add_header(&pool, &res.headers, H2O_TOKEN_LOCATION, NULL, H2O_STRLIT("https://www.example.com"));
        check_flatten(&header_table, &res,
                      H2O_STRLIT("\x08\x03\x33\x30\x32\x58\x85\xae\xc3\x77\x1a\x4b\x61\x96\xd0\x7a\xbe\x94\x10"
                                 "\x54\xd4\x44\xa8\x20\x05\x95\x04\x0b\x81\x66\xe0\x82\xa6\x2d\x1b\xff\x6e\x91"
                                 "\x9d\x29\xad\x17\x18\x63\xc7\x8f\x0b\x97\xc8\xe9\xae\x82\xae\x43\xd3"));

        memset(&res, 0, sizeof(res));
        res.status = 307;
        res.reason = "Temporary Redirect";
        h2o_add_header(&pool, &res.headers, H2O_TOKEN_CACHE_CONTROL, NULL, H2O_STRLIT("private"));
        h2o_add_header(&pool, &res.headers, H2O_TOKEN_DATE, NULL, H2O_STRLIT("Mon, 21 Oct 2013 20:13:21 GMT"));
        h2o_add_header(&pool, &res.headers, H2O_TOKEN_LOCATION, NULL, H2O_STRLIT("https://www.example.com"));
        check_flatten(&header_table, &res, H2O_STRLIT("\x08\x03\x33\x30\x37\xc0\xbf\xbe"));
#if 0
        h2o_iovec_init(H2O_STRLIT("\x48\x03\x33\x30\x37\xc1\xc0\xbf")),
        h2o_iovec_init(H2O_STRLIT("\x88\xc1\x61\x1d\x4d\x6f\x6e\x2c\x20\x32\x31\x20\x4f\x63\x74\x20\x32\x30\x31\x33\x20\x32\x30\x3a\x31\x33\x3a\x32\x32\x20\x47\x4d\x54\xc0\x5a\x04\x67\x7a\x69\x70\x77\x38\x66\x6f\x6f\x3d\x41\x53\x44\x4a\x4b\x48\x51\x4b\x42\x5a\x58\x4f\x51\x57\x45\x4f\x50\x49\x55\x41\x58\x51\x57\x45\x4f\x49\x55\x3b\x20\x6d\x61\x78\x2d\x61\x67\x65\x3d\x33\x36\x30\x30\x3b\x20\x76\x65\x72\x73\x69\x6f\x6e\x3d\x31")));
#endif
    }

    h2o_mem_clear_pool(&pool);
}

static void parse_and_compare_request(h2o_hpack_header_table_t *ht, const char *promise_base, size_t promise_len,
                                      h2o_iovec_t expected_method, const h2o_url_scheme_t *expected_scheme,
                                      h2o_iovec_t expected_authority, h2o_iovec_t expected_path, ...)
{
    h2o_req_t req = {NULL};
    h2o_mem_init_pool(&req.pool);

    int pseudo_header_exists_map = 0;
    size_t content_length = SIZE_MAX;
    h2o_iovec_t expect = h2o_iovec_init(NULL, 0);
    const char *err_desc = NULL;
    int r = h2o_hpack_parse_request(&req.pool, h2o_hpack_decode_header, ht, &req.input.method, &req.input.scheme,
                                    &req.input.authority, &req.input.path, &req.upgrade, &req.headers, &pseudo_header_exists_map,
                                    &content_length, &expect, NULL, (void *)(promise_base + 13), promise_len - 13, &err_desc);
    ok(r == 0);
    ok(h2o_memis(req.input.method.base, req.input.method.len, expected_method.base, expected_method.len));
    ok(req.input.scheme == expected_scheme);
    ok(h2o_memis(req.input.authority.base, req.input.authority.len, expected_authority.base, expected_authority.len));
    ok(h2o_memis(req.input.path.base, req.input.path.len, expected_path.base, expected_path.len));

    va_list args;
    va_start(args, expected_path);
    size_t i;
    for (i = 0; i != req.headers.size; ++i) {
        h2o_iovec_t expected_name = va_arg(args, h2o_iovec_t);
        if (expected_name.base == NULL)
            break;
        h2o_iovec_t expected_value = va_arg(args, h2o_iovec_t);
        ok(h2o_memis(req.headers.entries[i].name->base, req.headers.entries[i].name->len, expected_name.base, expected_name.len));
        ok(h2o_memis(req.headers.entries[i].value.base, req.headers.entries[i].value.len, expected_value.base, expected_value.len));
    }
    ok(i == req.headers.size);
    va_end(args);

    h2o_mem_clear_pool(&req.pool);
}

static void test_hpack_push(void)
{
    const static h2o_iovec_t method = {H2O_STRLIT("GET")}, authority = {H2O_STRLIT("example.com")},
                             user_agent = {H2O_STRLIT(
                                 "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.9; rv:40.0) Gecko/20100101 Firefox/40.0")},
                             accept_root = {H2O_STRLIT("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")},
                             accept_images = {H2O_STRLIT("image/png,image/*;q=0.8,*/*;q=0.5")},
                             accept_language = {H2O_STRLIT("ja,en-US;q=0.7,en;q=0.3")},
                             accept_encoding = {H2O_STRLIT("gzip, deflate")}, referer = {H2O_STRLIT("https://example.com/")};

    h2o_hpack_header_table_t encode_table = {NULL}, decode_table = {NULL};
    encode_table.hpack_capacity = decode_table.hpack_capacity = 4096;
    h2o_req_t req = {NULL};
    h2o_mem_init_pool(&req.pool);
    h2o_buffer_t *buf;
    h2o_buffer_init(&buf, &h2o_socket_buffer_prototype);

    /* setup first request */
    req.input.method = method;
    req.input.scheme = &H2O_URL_SCHEME_HTTPS;
    req.input.authority = authority;
    req.input.path = h2o_iovec_init(H2O_STRLIT("/"));
    h2o_add_header(&req.pool, &req.headers, H2O_TOKEN_USER_AGENT, NULL, user_agent.base, user_agent.len);
    h2o_add_header(&req.pool, &req.headers, H2O_TOKEN_ACCEPT, NULL, accept_root.base, accept_root.len);
    h2o_add_header(&req.pool, &req.headers, H2O_TOKEN_ACCEPT_LANGUAGE, NULL, accept_language.base, accept_language.len);
    h2o_add_header(&req.pool, &req.headers, H2O_TOKEN_ACCEPT_ENCODING, NULL, accept_encoding.base, accept_encoding.len);

    /* serialize, deserialize, and compare */
    h2o_hpack_flatten_push_promise(&buf, &encode_table, H2O_HTTP2_SETTINGS_DEFAULT.header_table_size, 0, 16384, req.input.scheme,
                                   req.input.authority, req.input.method, req.input.path, req.headers.entries, req.headers.size, 0);
    parse_and_compare_request(&decode_table, buf->bytes, buf->size, method, &H2O_URL_SCHEME_HTTPS, authority,
                              h2o_iovec_init(H2O_STRLIT("/")), H2O_TOKEN_USER_AGENT->buf, user_agent, H2O_TOKEN_ACCEPT->buf,
                              accept_root, H2O_TOKEN_ACCEPT_LANGUAGE->buf, accept_language, H2O_TOKEN_ACCEPT_ENCODING->buf,
                              accept_encoding, (h2o_iovec_t){NULL});
    h2o_buffer_consume(&buf, buf->size);

    /* setup second request */
    req.input.path = h2o_iovec_init(H2O_STRLIT("/banner.jpg"));
    req.headers = (h2o_headers_t){NULL};
    h2o_add_header(&req.pool, &req.headers, H2O_TOKEN_USER_AGENT, NULL, user_agent.base, user_agent.len);
    h2o_add_header(&req.pool, &req.headers, H2O_TOKEN_ACCEPT, NULL, accept_images.base, accept_images.len);
    h2o_add_header(&req.pool, &req.headers, H2O_TOKEN_ACCEPT_LANGUAGE, NULL, accept_language.base, accept_language.len);
    h2o_add_header(&req.pool, &req.headers, H2O_TOKEN_ACCEPT_ENCODING, NULL, accept_encoding.base, accept_encoding.len);
    h2o_add_header(&req.pool, &req.headers, H2O_TOKEN_REFERER, NULL, referer.base, referer.len);

    /* serialize, deserialize, and compare */
    h2o_hpack_flatten_push_promise(&buf, &encode_table, H2O_HTTP2_SETTINGS_DEFAULT.header_table_size, 0, 16384, req.input.scheme,
                                   req.input.authority, req.input.method, req.input.path, req.headers.entries, req.headers.size, 0);
    parse_and_compare_request(
        &decode_table, buf->bytes, buf->size, method, &H2O_URL_SCHEME_HTTPS, authority, h2o_iovec_init(H2O_STRLIT("/banner.jpg")),
        H2O_TOKEN_USER_AGENT->buf, user_agent, H2O_TOKEN_ACCEPT->buf, accept_images, H2O_TOKEN_ACCEPT_LANGUAGE->buf,
        accept_language, H2O_TOKEN_ACCEPT_ENCODING->buf, accept_encoding, H2O_TOKEN_REFERER->buf, referer, (h2o_iovec_t){NULL});
    h2o_buffer_consume(&buf, buf->size);

    /* setup third request (headers are the same) */
    req.input.path = h2o_iovec_init(H2O_STRLIT("/icon.png"));

    /* serialize, deserialize, and compare */
    h2o_hpack_flatten_push_promise(&buf, &encode_table, H2O_HTTP2_SETTINGS_DEFAULT.header_table_size, 0, 16384, req.input.scheme,
                                   req.input.authority, req.input.method, req.input.path, req.headers.entries, req.headers.size, 0);
    parse_and_compare_request(&decode_table, buf->bytes, buf->size, method, &H2O_URL_SCHEME_HTTPS, authority,
                              h2o_iovec_init(H2O_STRLIT("/icon.png")), H2O_TOKEN_USER_AGENT->buf, user_agent, H2O_TOKEN_ACCEPT->buf,
                              accept_images, H2O_TOKEN_ACCEPT_LANGUAGE->buf, accept_language, H2O_TOKEN_ACCEPT_ENCODING->buf,
                              accept_encoding, H2O_TOKEN_REFERER->buf, referer, (h2o_iovec_t){NULL});
    h2o_buffer_consume(&buf, buf->size);

    h2o_buffer_dispose(&buf);
    h2o_mem_clear_pool(&req.pool);
}

static void test_hpack_dynamic_table(void)
{
    h2o_hpack_header_table_t header_table;
    uint8_t encoded[256], *p;
    h2o_iovec_t n, v;

    memset(&header_table, 0, sizeof(header_table));
    header_table.hpack_capacity = 4096;

    p = encoded;
    /* expected: literal header with incremental indexing (name not indexed) */
    n = h2o_iovec_init(H2O_STRLIT("x-name"));
    v = h2o_iovec_init(H2O_STRLIT("v1"));
    p = do_encode_header(&header_table, p, &n, &v, 0);
    /* expected: literal header with incremental indexing (name indexed) */
    v = h2o_iovec_init(H2O_STRLIT("v2"));
    p = do_encode_header(&header_table, p, &n, &v, 0);
    /* expected: literal header with incremental indexing (name indexed, referring to the name associated with v2) */
    v = h2o_iovec_init(H2O_STRLIT("v3"));
    p = do_encode_header(&header_table, p, &n, &v, 0);
    /* expected: indexed header field */
    v = h2o_iovec_init(H2O_STRLIT("v1"));
    p = do_encode_header(&header_table, p, &n, &v, 0);

    const h2o_iovec_t expected = h2o_iovec_init(
        H2O_STRLIT("\x40\x85"             /* literal header with incremental indexing (name not indexed, 5 bytes, huffman coded) */
                   "\xf2\xb5\x43\xa4\xbf" /* "x-name" */
                   "\x02"                 /* value not compressed, 2 bytes */
                   "v1"                   /* "v1" */
                   "\x7e"                 /* literal header with incremental indexing (name indexed) */
                   "\x02"                 /* value not compressed, 2 bytes */
                   "v2"                   /* "v2" */
                   "\x7e"                 /* literal header with incremental indexing (name indexed, referring to the last entry) */
                   "\x02"                 /* value not compressed, 2 bytes */
                   "v3"                   /* "v3" */
                   "\xc0"                 /* indexed header field */
                   ));
    ok(p - encoded == expected.len);
    ok(memcmp(encoded, expected.base, expected.len) == 0);
}

static void test_token_wo_hpack_id(void)
{
    h2o_mem_pool_t pool;
    h2o_mem_init_pool(&pool);
    h2o_hpack_header_table_t table = {NULL};
    table.hpack_capacity = 4096;
    h2o_res_t res = {0};
    h2o_buffer_t *buf;
    h2o_buffer_init(&buf, &h2o_socket_buffer_prototype);

    res.status = 200;
    res.reason = "OK";
    h2o_add_header(&pool, &res.headers, H2O_TOKEN_TE, NULL, H2O_STRLIT("test"));

    h2o_hpack_flatten_response(&buf, &table, H2O_HTTP2_SETTINGS_DEFAULT.header_table_size, 1,
                               H2O_HTTP2_SETTINGS_DEFAULT.max_frame_size, res.status, res.headers.entries, res.headers.size, NULL,
                               SIZE_MAX, 0);
    ok(h2o_memis(buf->bytes + 9, buf->size - 9,
                 H2O_STRLIT("\x88"     /* :status:200 */
                            "\x40\x02" /* literal header w. incremental indexing, raw, TE */
                            "te"
                            "\x83" /* header value, huffman */
                            "IP\x9f" /* test */)));
    h2o_buffer_consume(&buf, buf->size);
    h2o_hpack_flatten_response(&buf, &table, H2O_HTTP2_SETTINGS_DEFAULT.header_table_size, 1,
                               H2O_HTTP2_SETTINGS_DEFAULT.max_frame_size, res.status, res.headers.entries, res.headers.size, NULL,
                               SIZE_MAX, 0);
    ok(h2o_memis(buf->bytes + 9, buf->size - 9,
                 H2O_STRLIT("\x88" /* :status:200 */
                            "\xbe" /* te: test, indexed */)));

    h2o_buffer_dispose(&buf);
    h2o_hpack_dispose_header_table(&table);
    h2o_mem_clear_pool(&pool);
}

static void do_test_inherit_invalid(h2o_iovec_t first_input, h2o_iovec_t second_input, h2o_iovec_t expected_name,
                                    h2o_iovec_t expected_first_value, const char *expected_first_err_desc,
                                    h2o_iovec_t expected_second_value, const char *expected_second_err_desc)
{
    h2o_mem_pool_t pool;
    h2o_hpack_header_table_t table = {.hpack_capacity = 4096};

    h2o_mem_init_pool(&pool);

    { /* add header with invalid name, valid value */
        int status;
        h2o_headers_t headers = {};
        size_t content_length;
        const char *err_desc = NULL;
        int ret = h2o_hpack_parse_response(&pool, h2o_hpack_decode_header, &table, &status, &headers, &content_length, NULL,
                                           (const uint8_t *)first_input.base, first_input.len, &err_desc);
        ok(ret == H2O_HTTP2_ERROR_INVALID_HEADER_CHAR);
        ok(err_desc == expected_first_err_desc);
        ok(status == 200);
        ok(headers.size == 1);
        ok(h2o_memis(headers.entries[0].name->base, headers.entries[0].name->len, expected_name.base, expected_name.len));
        ok(h2o_memis(headers.entries[0].value.base, headers.entries[0].value.len, expected_first_value.base,
                     expected_first_value.len));
    }

    { /* check that the invalid_name is inherited */
        int status;
        h2o_headers_t headers = {};
        size_t content_length;
        const char *err_desc = NULL;
        int ret = h2o_hpack_parse_response(&pool, h2o_hpack_decode_header, &table, &status, &headers, &content_length, NULL,
                                           (const uint8_t *)second_input.base, second_input.len, &err_desc);
        if (expected_second_err_desc == NULL) {
            ok(ret == 0);
        } else {
            ok(ret == H2O_HTTP2_ERROR_INVALID_HEADER_CHAR);
            ok(err_desc == expected_second_err_desc);
        }
        ok(status == 200);
        ok(headers.size == 1);
        ok(h2o_memis(headers.entries[0].name->base, headers.entries[0].name->len, expected_name.base, expected_name.len));
        ok(h2o_memis(headers.entries[0].value.base, headers.entries[0].value.len, expected_second_value.base,
                     expected_second_value.len));
    }

    h2o_mem_clear_pool(&pool);
}

static void test_inherit_invalid(void)
{
    { /* inherit invalid name */
        static const uint8_t first_input[] = {
            0x88,                           /* :status: 200 */
            0x40, 3, 'a', '\n', 'b', 1, '0' /* a\nb: 0 */
        };
        static const uint8_t second_input[] = {
            0x88,        /* :status: 200 */
            0x7e, 1, '1' /* a\nb: 1 */
        };
        do_test_inherit_invalid(h2o_iovec_init(first_input, sizeof(first_input)),
                                h2o_iovec_init(second_input, sizeof(second_input)), h2o_iovec_init(H2O_STRLIT("a\nb")),
                                h2o_iovec_init(H2O_STRLIT("0")), h2o_hpack_soft_err_found_invalid_char_in_header_name,
                                h2o_iovec_init(H2O_STRLIT("1")), h2o_hpack_soft_err_found_invalid_char_in_header_name);
    }

    { /* inherit invalid name & value */
        static const uint8_t first_input[] = {
            0x88,                                      /* :status: 200 */
            0x40, 3, 'a', '\n', 'b', 3, '0', '\n', '1' /* a\nb: 0\n1 */
        };
        static const uint8_t second_input[] = {
            0x88,        /* :status: 200 */
            0x7e, 1, '1' /* a\nb: 1 */
        };
        do_test_inherit_invalid(h2o_iovec_init(first_input, sizeof(first_input)),
                                h2o_iovec_init(second_input, sizeof(second_input)), h2o_iovec_init(H2O_STRLIT("a\nb")),
                                h2o_iovec_init(H2O_STRLIT("0\n1")), h2o_hpack_soft_err_found_invalid_char_in_header_name,
                                h2o_iovec_init(H2O_STRLIT("1")), h2o_hpack_soft_err_found_invalid_char_in_header_name);
    }

    { /* do not inherit invalid value */
        static const uint8_t first_input[] = {
            0x88,                           /* :status: 200 */
            0x40, 1, 'a', 3, '0', '\n', '1' /* a: 0\n1 */
        };
        static const uint8_t second_input[] = {
            0x88,        /* :status: 200 */
            0x7e, 1, '1' /* a: 1 */
        };
        do_test_inherit_invalid(h2o_iovec_init(first_input, sizeof(first_input)),
                                h2o_iovec_init(second_input, sizeof(second_input)), h2o_iovec_init(H2O_STRLIT("a")),
                                h2o_iovec_init(H2O_STRLIT("0\n1")), h2o_hpack_soft_err_found_invalid_char_in_header_value,
                                h2o_iovec_init(H2O_STRLIT("1")), NULL);
    }
}

static void test_dynamic_table_size_update(void)
{
    h2o_hpack_header_table_t encoder = {}, decoder = {};
    encoder.hpack_capacity = encoder.hpack_max_capacity = decoder.hpack_capacity = decoder.hpack_max_capacity = 4096;
    h2o_buffer_t *buf;
    h2o_buffer_init(&buf, &h2o_socket_buffer_prototype);
    h2o_mem_pool_t pool;
    h2o_mem_init_pool(&pool);
    h2o_headers_t headers = {};
    size_t content_length;
    const char *err_desc = NULL;
    int status, ret;

    /* first response */
    h2o_hpack_flatten_response(&buf, &encoder, 1024, 1, H2O_HTTP2_SETTINGS_DEFAULT.max_frame_size, 200, NULL, 0, NULL, 12345, 0);
    ret = h2o_hpack_parse_response(&pool, h2o_hpack_decode_header, &decoder, &status, &headers, &content_length, NULL,
                                   (uint8_t *)buf->bytes + 9, buf->size - 9, &err_desc);
    ok(ret == 0);
    ok(decoder.hpack_capacity == 1024); /* check that capacity has changed */
    ok(status == 200);
    ok(headers.size == 0);
    ok(content_length == 12345);

    h2o_mem_clear_pool(&pool);
    h2o_buffer_dispose(&buf);
}

static void do_test_more_soft_error(const uint8_t *src, size_t len, int is_header_name, h2o_iovec_t expected_result)
{
    h2o_mem_pool_t pool;
    unsigned soft_errors = 0;
    const char *err_desc = NULL;
    h2o_iovec_t *result;

    h2o_mem_init_pool(&pool);

    result = decode_string(&pool, &soft_errors, &src, src + len, is_header_name, &err_desc);
    ok(result != NULL);
    ok(h2o_memis(result->base, result->len, expected_result.base, expected_result.len));
    ok((soft_errors & (H2O_HPACK_SOFT_ERROR_BIT_INVALID_NAME | H2O_HPACK_SOFT_ERROR_BIT_INVALID_VALUE)) ==
       (is_header_name ? H2O_HPACK_SOFT_ERROR_BIT_INVALID_NAME : H2O_HPACK_SOFT_ERROR_BIT_INVALID_VALUE));
    ok(err_desc == NULL);

    h2o_mem_clear_pool(&pool);
}

static void test_more_soft_errors(void)
{
    note("empty header name, huffman");
    do_test_more_soft_error((const uint8_t[]){0x80}, 1, 1, h2o_iovec_init(H2O_STRLIT("")));
    note("empty header name, no huffman");
    do_test_more_soft_error((const uint8_t[]){0x00}, 1, 1, h2o_iovec_init(H2O_STRLIT("")));

    /* whitespace around header values; see RFC 9113 8.2.1 */
    note("header value w. preceding whitespace, huffman");
    do_test_more_soft_error((const uint8_t[]){0x83, 0x50, 0x71, 0xff}, 4, 0, h2o_iovec_init(H2O_STRLIT(" ab")));
    do_test_more_soft_error((const uint8_t[]){0x85, 0xff, 0xff, 0xea, 0x1c, 0x7f}, 6, 0, h2o_iovec_init(H2O_STRLIT("\tab")));
    do_test_more_soft_error((const uint8_t[]){0x83, 0x1c, 0x6a, 0x7f}, 4, 0, h2o_iovec_init(H2O_STRLIT("ab ")));
    note("header value w. preceding whitespace, no huffman");
    do_test_more_soft_error((const uint8_t[]){0x03, 0x20, 'a', 'b'}, 4, 0, h2o_iovec_init(H2O_STRLIT(" ab")));
    do_test_more_soft_error((const uint8_t[]){0x03, 0x09, 'a', 'b'}, 4, 0, h2o_iovec_init(H2O_STRLIT("\tab")));
    do_test_more_soft_error((const uint8_t[]){0x03, 'a', 'b', 0x20}, 4, 0, h2o_iovec_init(H2O_STRLIT("ab ")));
}

static void do_test_pseudo_header_chars(const h2o_token_t *field, h2o_iovec_t decoded, h2o_iovec_t raw, h2o_iovec_t huffman,
                                        const char *expected_err_desc)
{
    for (int use_huffman = 0; use_huffman <= 1; ++use_huffman) {
        h2o_iovec_t encoded = use_huffman ? huffman : raw;
        note("%s, %s", field->buf.base, use_huffman ? "huffman" : "raw");
        assert(((encoded.base[0] & 0x80) != 0) == use_huffman);

        h2o_hpack_header_table_t table = {.hpack_capacity = 4096};
        h2o_mem_pool_t pool;
        uint8_t buf[512], *p = buf;
        h2o_mem_init_pool(&pool);

        /* build a request with the field being tested sent as a literal without indexing, others being GET https:/ */
        *p++ = 0x87; /* :scheme: https */
        if (field == H2O_TOKEN_METHOD) {
            *p++ = 0x02;
            memcpy(p, encoded.base, encoded.len);
            p += encoded.len;
        } else {
            *p++ = 0x82; /* :method: GET */
        }
        if (field == H2O_TOKEN_PATH) {
            *p++ = 0x04;
            memcpy(p, encoded.base, encoded.len);
            p += encoded.len;
        } else {
            *p++ = 0x84; /* :path: / */
        }
        if (field == H2O_TOKEN_USER_AGENT) {
            *p++ = 0x0f;
            *p++ = 0x2b;
            memcpy(p, encoded.base, encoded.len);
            p += encoded.len;
        }

        h2o_iovec_t method = {}, authority = {}, path = {}, protocol = {}, expect = {};
        const h2o_url_scheme_t *scheme = NULL;
        h2o_headers_t headers = {};
        int pseudo_header_exists_map = 0;
        size_t content_length;
        const char *err_desc = NULL;
        int ret =
            h2o_hpack_parse_request(&pool, h2o_hpack_decode_header, &table, &method, &scheme, &authority, &path, &protocol,
                                    &headers, &pseudo_header_exists_map, &content_length, &expect, NULL, buf, p - buf, &err_desc);
        if (expected_err_desc == NULL) {
            ok(ret == 0);
        } else {
            ok(ret == H2O_HTTP2_ERROR_INVALID_HEADER_CHAR);
            ok(err_desc == expected_err_desc);
        }
        h2o_iovec_t parsed = field == H2O_TOKEN_METHOD ? method : field == H2O_TOKEN_PATH ? path : headers.entries[0].value;
        ok(h2o_memis(parsed.base, parsed.len, decoded.base, decoded.len));

        h2o_hpack_dispose_header_table(&table);
        h2o_mem_clear_pool(&pool);
    }
}

static void test_pseudo_header_chars(void)
{
#define SUCCESS(field, decoded, raw, huffman)                                                                                      \
    do_test_pseudo_header_chars(field, h2o_iovec_init(H2O_STRLIT(decoded)), h2o_iovec_init(H2O_STRLIT(raw)),                       \
                                h2o_iovec_init(H2O_STRLIT(huffman)), NULL)
#define FAILURE(field, decoded, raw, huffman, err_desc)                                                                            \
    do_test_pseudo_header_chars(field, h2o_iovec_init(H2O_STRLIT(decoded)), h2o_iovec_init(H2O_STRLIT(raw)),                       \
                                h2o_iovec_init(H2O_STRLIT(huffman)), err_desc)

    /* the Huffman-encoded forms have been generated from the code table of RFC 7541 Appendix B, independently of the decoder */
    /* clang-format off */
    SUCCESS(H2O_TOKEN_METHOD, "GET", "\x03" "GET", "\x83\xc5\x83\x7f");
    SUCCESS(H2O_TOKEN_METHOD, "M-SEARCH", "\x08" "M-SEARCH", "\x87\xd0\xb6\xec\x10\xed\xbd\x8f");
    SUCCESS(H2O_TOKEN_METHOD, "!#$%&'*+-.^_`|~09azAZ", "\x15" "!#$%&'*+-.^_`|~09azAZ",
            "\x98\xfe\x3f\xeb\xff\x2a\xfc\x7f\xaf\x9f\xf6\xb2\xff\xfe\x45\xff\xf7\xfe\x7f\xf4\x0f\x8f\xdc\x3f\xbf");
    FAILURE(H2O_TOKEN_METHOD, "", "\x00", "\x80", h2o_hpack_err_invalid_pseudo_header);
    FAILURE(H2O_TOKEN_METHOD, "GET /secret", "\x0b" "GET /secret", "\x88\xc5\x83\x7a\x8c\x20\xa4\xb0\xa9",
            h2o_hpack_soft_err_found_invalid_char_in_header_value);
    FAILURE(H2O_TOKEN_METHOD, "G\tET", "\x04" "G\tET", "\x86\xc5\xff\xff\xd5\x83\x7f",
            h2o_hpack_soft_err_found_invalid_char_in_header_value);
    FAILURE(H2O_TOKEN_METHOD, "(GET)", "\x05" "(GET)", "\x86\xfe\xb1\x60\xdf\xfd\xff",
            h2o_hpack_soft_err_found_invalid_char_in_header_value);
    FAILURE(H2O_TOKEN_METHOD, "G\x80" "T", "\x03" "G\x80" "T", "\x85\xc5\xff\xfc\xdb\xff",
            h2o_hpack_soft_err_found_invalid_char_in_header_value);
    SUCCESS(H2O_TOKEN_PATH, "/", "\x01" "/", "\x81\x63");
    SUCCESS(H2O_TOKEN_PATH, "*", "\x01" "*", "\x81\xf9");
    SUCCESS(H2O_TOKEN_PATH, "/?a=%20b&c[]=\"{}|^`<>#\x80\xff", "\x18" "/?a=%20b&c[]=\"{}|^`<>#\x80\xff",
            "\xa1\x63\xfc\x1c\x0a\x88\x11\xfc\x13\xff\x7f\xfc\x83\xf9\xff\xfd\xff\xef\xfc\xff\xf3\xff\xef\xff\xcf\xfb\xff\xaf\xff\xe6"
            "\xff\xff\xfb\xbf");
    FAILURE(H2O_TOKEN_PATH, "/a b", "\x04" "/a b", "\x83\x60\x6a\x47", h2o_hpack_soft_err_found_invalid_char_in_header_value);
    FAILURE(H2O_TOKEN_PATH, "/a\tb", "\x04" "/a\tb", "\x86\x60\x7f\xff\xfd\x51\xff",
            h2o_hpack_soft_err_found_invalid_char_in_header_value);
    /* SP and HTAB are allowed in other header fields */
    SUCCESS(H2O_TOKEN_USER_AGENT, "a b", "\x03" "a b", "\x83\x1a\x91\xff");
    SUCCESS(H2O_TOKEN_USER_AGENT, "a\tb", "\x03" "a\tb", "\x85\x1f\xff\xff\x54\x7f");
    /* clang-format on */
#undef SUCCESS
#undef FAILURE

    note("soft error is retained by the dynamic table");
    {
        h2o_hpack_header_table_t table = {.hpack_capacity = 4096};
        h2o_mem_pool_t pool;
        h2o_mem_init_pool(&pool);
        for (int i = 0; i < 2; ++i) {
            /* first request adds `:path: /a b` to the dynamic table, the second one refers to it */
            static const uint8_t first[] = {0x87, 0x82, 0x44, 4, '/', 'a', ' ', 'b'}, second[] = {0x87, 0x82, 0xbe};
            h2o_iovec_t method = {}, authority = {}, path = {}, protocol = {}, expect = {};
            const h2o_url_scheme_t *scheme = NULL;
            h2o_headers_t headers = {};
            int pseudo_header_exists_map = 0;
            size_t content_length;
            const char *err_desc = NULL;
            int ret = h2o_hpack_parse_request(&pool, h2o_hpack_decode_header, &table, &method, &scheme, &authority, &path,
                                              &protocol, &headers, &pseudo_header_exists_map, &content_length, &expect, NULL,
                                              i == 0 ? first : second, i == 0 ? sizeof(first) : sizeof(second), &err_desc);
            ok(ret == H2O_HTTP2_ERROR_INVALID_HEADER_CHAR);
            ok(err_desc == h2o_hpack_soft_err_found_invalid_char_in_header_value);
            ok(h2o_memis(path.base, path.len, H2O_STRLIT("/a b")));
        }
        h2o_hpack_dispose_header_table(&table);
        h2o_mem_clear_pool(&pool);
    }
}

static int parse_response_content_length(h2o_mem_pool_t *pool, h2o_iovec_t input, size_t *content_length, h2o_headers_t *headers,
                                         const char **err_desc)
{
    h2o_hpack_header_table_t table = {.hpack_capacity = 4096};
    int status, ret;

    *headers = (h2o_headers_t){};
    *err_desc = NULL;
    ret = h2o_hpack_parse_response(pool, h2o_hpack_decode_header, &table, &status, headers, content_length, NULL,
                                   (const uint8_t *)input.base, input.len, err_desc);
    h2o_hpack_dispose_header_table(&table);
    return ret;
}

static void test_response_content_length(void)
{
#define STATUS_200 "\x88"
#define CONTENT_LENGTH(v) "\x0f\x0d" /* literal without indexing, name: content-length */ "\x01" v
#define X_FOO                                                                                                                      \
    "\x00\x05x-foo\x01"                                                                                                            \
    "a"
    h2o_mem_pool_t pool;
    h2o_headers_t headers;
    const char *err_desc;
    size_t content_length;

    h2o_mem_init_pool(&pool);

    /* valid; the value is returned rather than being included in the header fields */
    ok(parse_response_content_length(&pool, h2o_iovec_init(H2O_STRLIT(STATUS_200 CONTENT_LENGTH("5") X_FOO)), &content_length,
                                     &headers, &err_desc) == 0);
    ok(content_length == 5);
    ok(headers.size == 1);
    ok(headers.entries[0].name != &H2O_TOKEN_CONTENT_LENGTH->buf);

    /* absent */
    ok(parse_response_content_length(&pool, h2o_iovec_init(H2O_STRLIT(STATUS_200 X_FOO)), &content_length, &headers, &err_desc) ==
       0);
    ok(content_length == SIZE_MAX);

    /* duplicate is a soft error; the remaining header fields are decoded */
    ok(parse_response_content_length(&pool, h2o_iovec_init(H2O_STRLIT(STATUS_200 CONTENT_LENGTH("5") CONTENT_LENGTH("5") X_FOO)),
                                     &content_length, &headers, &err_desc) == H2O_HTTP2_ERROR_INVALID_HEADER_CHAR);
    ok(err_desc == h2o_hpack_err_invalid_content_length_header);
    ok(headers.size == 1);

    /* malformed is a soft error */
    ok(parse_response_content_length(&pool, h2o_iovec_init(H2O_STRLIT(STATUS_200 CONTENT_LENGTH("a") X_FOO)), &content_length,
                                     &headers, &err_desc) == H2O_HTTP2_ERROR_INVALID_HEADER_CHAR);
    ok(err_desc == h2o_hpack_err_invalid_content_length_header);
    ok(headers.size == 1);

    /* in trailers, content-length is dropped, even when duplicated or malformed */
    {
        h2o_hpack_header_table_t table = {.hpack_capacity = 4096};
        h2o_iovec_t input = h2o_iovec_init(H2O_STRLIT(CONTENT_LENGTH("5") CONTENT_LENGTH("a") X_FOO));
        headers = (h2o_headers_t){};
        err_desc = NULL;
        ok(h2o_hpack_parse_response(&pool, h2o_hpack_decode_header, &table, NULL, &headers, NULL, NULL, (const uint8_t *)input.base,
                                    input.len, &err_desc) == 0);
        ok(headers.size == 1);
        ok(headers.entries[0].name != &H2O_TOKEN_CONTENT_LENGTH->buf);
        h2o_hpack_dispose_header_table(&table);
    }

    h2o_mem_clear_pool(&pool);
#undef STATUS_200
#undef CONTENT_LENGTH
#undef X_FOO
}

static void do_test_response_size_limit(size_t value_len, int expected_ret)
{
    h2o_hpack_header_table_t table = {.hpack_capacity = 4096};
    h2o_mem_pool_t pool;
    h2o_headers_t headers = {};
    size_t content_length;
    const char *err_desc = NULL;
    int status;

    h2o_mem_init_pool(&pool);

    /* ":status: 200", followed by "x-a" as a literal field */
    uint8_t *src = h2o_mem_alloc_pool(&pool, uint8_t, value_len + 16), *p = src;
    *p++ = 0x88;
    *p++ = 0x00;
    *p++ = 3;
    memcpy(p, "x-a", 3);
    p += 3;
    *p = 0;
    p = h2o_hpack_encode_int(p, value_len, 7);
    memset(p, 'a', value_len);
    p += value_len;

    int ret = h2o_hpack_parse_response(&pool, h2o_hpack_decode_header, &table, &status, &headers, &content_length, NULL, src, p - src,
                                       &err_desc);
    ok(ret == expected_ret);
    ok(err_desc == (expected_ret == 0 ? NULL : h2o_hpack_err_headers_too_long));

    h2o_mem_clear_pool(&pool);
}

static void test_response_size_limit(void)
{
    size_t max_value_len = H2O_MAX_RESPLEN - (sizeof(":status200") - 1) - (sizeof("x-a") - 1);
    do_test_response_size_limit(max_value_len, 0);
    do_test_response_size_limit(max_value_len + 1, H2O_HTTP2_ERROR_INVALID_HEADER_CHAR);
}

static size_t encode_huffman_raw(uint8_t *dst, const uint8_t *src, size_t len, int append_eos, int pad_len, uint32_t pad_bits)
{
    uint64_t bits = 0;
    unsigned nbits = 0;
    size_t out_len = 0;

    for (size_t i = 0; i < len; ++i) {
        const nghttp2_huff_sym *sym = huff_sym_table + src[i];
        bits = (bits << sym->nbits) | sym->code;
        nbits += sym->nbits;
        while (nbits >= 8) {
            nbits -= 8;
            dst[out_len++] = (uint8_t)(bits >> nbits);
        }
    }
    if (append_eos) {
        bits = (bits << 30) | 0x3fffffffu;
        nbits += 30;
        while (nbits >= 8) {
            nbits -= 8;
            dst[out_len++] = (uint8_t)(bits >> nbits);
        }
    }
    if (pad_len >= 0) {
        bits = (bits << pad_len) | (pad_bits & (((uint64_t)1 << pad_len) - 1));
        nbits += (unsigned)pad_len;
        while (nbits >= 8) {
            nbits -= 8;
            dst[out_len++] = (uint8_t)(bits >> nbits);
        }
    } else if (nbits > 0) {
        unsigned pad = 8 - nbits;
        bits = (bits << pad) | (((uint64_t)1 << pad) - 1);
        dst[out_len++] = (uint8_t)bits;
    }
    return out_len;
}

static void test_decode_huffman_edge_cases(void)
{
    note("all 256 byte symbols round-trip and validation");
    {
        int all_ok = 1;
        for (int sym = 0; sym < 256; ++sym) {
            uint8_t raw[1] = {(uint8_t)sym};
            uint8_t enc[8];
            size_t el = encode_huffman_raw(enc, raw, 1, 0, -1, 0);
            char *dst = h2o_mem_alloc(el * 2);
            unsigned se_val = 0, se_ref_val = 0;
            const char *err_desc = NULL;
            size_t dl = h2o_hpack_decode_huffman(dst, &se_val, enc, el, 0, &err_desc);
            h2o_hpack_validate_header_value(&se_ref_val, (const char *)raw, 1);
            if (dl != 1 || (uint8_t)dst[0] != (uint8_t)sym || se_val != se_ref_val || err_desc != NULL)
                all_ok = 0;

            unsigned se_name = 0, se_ref_name = 0;
            const char *ed_name = NULL, *ed_ref_name = NULL;
            dl = h2o_hpack_decode_huffman(dst, &se_name, enc, el, 1, &ed_name);
            int name_ok = (sym == ':') ? 1 : h2o_hpack_validate_header_name(&se_ref_name, (const char *)raw, 1, &ed_ref_name);
            if (!name_ok) {
                if (dl != SIZE_MAX || ed_name != ed_ref_name || se_name != 0)
                    all_ok = 0;
            } else {
                if (dl != 1 || (uint8_t)dst[0] != (uint8_t)sym || se_name != se_ref_name || ed_name != NULL)
                    all_ok = 0;
            }
            free(dst);
        }
        ok(all_ok);
    }

    note("exhaustive 1-byte inputs");
    {
        int all_ok = 1;
        for (int b = 0; b < 256; ++b) {
            uint8_t in[1] = {(uint8_t)b};
            char dst[2];
            unsigned se = 0x100u;
            const char *ed = "sentinel";
            size_t dl = h2o_hpack_decode_huffman(dst, &se, in, 1, 0, &ed);
            /* Valid 1-byte inputs are exactly a 5..8-bit code followed by 0..3 trailing 1-bits */
            int expected_sym = -1;
            for (int sym = 0; sym < 256; ++sym) {
                if (huff_sym_table[sym].nbits <= 8) {
                    unsigned pad = 8 - huff_sym_table[sym].nbits;
                    uint8_t enc_b = (uint8_t)((huff_sym_table[sym].code << pad) | ((1u << pad) - 1));
                    if (enc_b == (uint8_t)b) {
                        expected_sym = sym;
                        break;
                    }
                }
            }
            if (expected_sym < 0) {
                if (dl != SIZE_MAX || se != 0x100u || strcmp(ed, "sentinel") != 0)
                    all_ok = 0;
            } else {
                unsigned exp_se = 0x100u;
                char ch = (char)expected_sym;
                h2o_hpack_validate_header_value(&exp_se, &ch, 1);
                if (dl != 1 || (uint8_t)dst[0] != (uint8_t)expected_sym || se != exp_se)
                    all_ok = 0;
            }
        }
        ok(all_ok);
    }

    note("long symbols across main loop, drain, and tail boundaries");
    {
        static const uint8_t long_probes[] = {0, 1, 2, 9, 10, 13, 22, 36, 60, 91, 92, 94, 123, 127, 128, 153, 192, 199, 203, 255};
        int all_ok = 1;
        for (size_t pi = 0; pi < sizeof(long_probes); ++pi) {
            for (size_t pre = 0; pre <= 24; ++pre) {
                uint8_t raw[64], enc[160];
                for (size_t j = 0; j < pre; ++j)
                    raw[j] = (uint8_t)('a' + (j % 10));
                raw[pre] = long_probes[pi];
                for (size_t j = 0; j < 20; ++j)
                    raw[pre + 1 + j] = (uint8_t)('0' + (j % 10));

                /* long symbol at end and mid-stream */
                size_t raw_lens[2] = {pre + 1, pre + 1 + 20};
                for (int k = 0; k < 2; ++k) {
                    size_t rl = raw_lens[k];
                    size_t el = encode_huffman_raw(enc, raw, rl, 0, -1, 0);
                    char *dst = h2o_mem_alloc(el * 2);
                    unsigned se = 0, se_ref = 0;
                    const char *ed = NULL;
                    size_t dl = h2o_hpack_decode_huffman(dst, &se, enc, el, 0, &ed);
                    h2o_hpack_validate_header_value(&se_ref, (const char *)raw, rl);
                    if (dl != rl || memcmp(dst, raw, rl) != 0 || se != se_ref || ed != NULL)
                        all_ok = 0;
                    free(dst);
                }

                /* truncated long symbol at end: >= 8 remaining bits must fail; 1..7 leading 1-bits is valid EOS padding */
                size_t el_end = encode_huffman_raw(enc, raw, pre + 1, 0, -1, 0);
                size_t pre_bits = 0;
                for (size_t j = 0; j < pre; ++j)
                    pre_bits += huff_sym_table[raw[j]].nbits;
                if (el_end > 1 && (el_end - 1) * 8 > pre_bits) {
                    size_t rem_bits = (el_end - 1) * 8 - pre_bits;
                    char *dst = h2o_mem_alloc((el_end - 1) * 2);
                    unsigned se = 0;
                    const char *ed = NULL;
                    size_t dl = h2o_hpack_decode_huffman(dst, &se, enc, el_end - 1, 0, &ed);
                    if (rem_bits >= 8) {
                        if (dl != SIZE_MAX || se != 0 || ed != NULL)
                            all_ok = 0;
                    } else {
                        if (dl != pre || memcmp(dst, raw, pre) != 0)
                            all_ok = 0;
                    }
                    free(dst);
                }

                /* EOS in main loop, drain, and tail must fail */
                size_t el_eos = encode_huffman_raw(enc, raw, pre, 1, -1, 0);
                for (size_t z = 0; z < 24; ++z)
                    enc[el_eos++] = 0x00;
                char *dst = h2o_mem_alloc(el_eos * 2);
                unsigned se = 0;
                const char *ed = NULL;
                if (h2o_hpack_decode_huffman(dst, &se, enc, el_eos, 0, &ed) != SIZE_MAX || se != 0 || ed != NULL)
                    all_ok = 0;
                if (h2o_hpack_decode_huffman(dst, &se, enc, el_eos - 24, 0, &ed) != SIZE_MAX || se != 0 || ed != NULL)
                    all_ok = 0;
                free(dst);
            }
        }
        ok(all_ok);
    }

    note("padding, max-expansion 2*len bound, and 2-symbol flag merging");
    {
        /* max-expansion 5-bit repeated '0' for every length 1..40 with exact 2*len buffer */
        int all_ok = 1;
        for (size_t n = 1; n <= 40; ++n) {
            uint8_t raw[40], enc[40];
            memset(raw, '0', n);
            size_t el = encode_huffman_raw(enc, raw, n, 0, -1, 0);
            char *dst = h2o_mem_alloc(el * 2);
            unsigned se = 0;
            const char *ed = NULL;
            size_t dl = h2o_hpack_decode_huffman(dst, &se, enc, el, 0, &ed);
            if (dl != n || memcmp(dst, raw, n) != 0 || se != 0 || ed != NULL)
                all_ok = 0;
            /* appending an extra 0xff byte (>= 8 bits padding) must fail */
            enc[el] = 0xff;
            char *dst2 = h2o_mem_alloc((el + 1) * 2);
            if (h2o_hpack_decode_huffman(dst2, &se, enc, el + 1, 0, &ed) != SIZE_MAX)
                all_ok = 0;
            free(dst);
            free(dst2);
        }
        ok(all_ok);

        /* non-1 padding (0-bit in padding) following valid symbol must fail */
        {
            uint8_t raw[1] = {'0'}; /* 5 bits -> 3 bits padding */
            uint8_t enc[4];
            char dst[8];
            unsigned se = 0;
            const char *ed = NULL;
            size_t el = encode_huffman_raw(enc, raw, 1, 0, 3, 0x5); /* 101 instead of 111 */
            ok(h2o_hpack_decode_huffman(dst, &se, enc, el, 0, &ed) == SIZE_MAX);
            el = encode_huffman_raw(enc, raw, 1, 0, 3, 0x0); /* 000 instead of 111 */
            ok(h2o_hpack_decode_huffman(dst, &se, enc, el, 0, &ed) == SIZE_MAX);
            /* 10-bit padding of all 1s after a 6-bit code must fail */
            uint8_t raw6[1] = {'-'}; /* 6 bits + 10 ones = 16 bits */
            el = encode_huffman_raw(enc, raw6, 1, 0, 10, 0x3ffu);
            ok(h2o_hpack_decode_huffman(dst, &se, enc, el, 0, &ed) == SIZE_MAX);
        }

        /* 2-symbol fast entry combining valid sym0 ('a', 5b) + uppercase sym1 ('A', 6b) */
        {
            uint8_t enc[8];
            char dst[16];
            unsigned se = 0;
            const char *ed = NULL;
            size_t el = encode_huffman_raw(enc, (const uint8_t *)H2O_STRLIT("aA"), 0, -1, 0);
            ok(h2o_hpack_decode_huffman(dst, &se, enc, el, 1, &ed) == SIZE_MAX);
            ok(ed == h2o_hpack_err_found_upper_case_in_header_name);

            /* pseudo-header ':A' skips header-name rejection during Huffman decode */
            se = 0;
            ed = NULL;
            el = encode_huffman_raw(enc, (const uint8_t *)H2O_STRLIT(":A"), 0, -1, 0);
            ok(h2o_hpack_decode_huffman(dst, &se, enc, el, 1, &ed) == 2);
            ok(memcmp(dst, ":A", 2) == 0);
            ok(se == 0 && ed == NULL);
        }

        /* validation flags merged inside the >= 16-byte main loop (fast 2-symbol path) */
        {
            uint8_t enc[64];
            char dst[128];
            unsigned se = 0;
            const char *ed = NULL;
            size_t el = encode_huffman_raw(
                enc, (const uint8_t *)H2O_STRLIT("x-Upper-header-name-long-enough-to-enter-main-loop-123456"), 0, -1, 0);
            ok(el >= 16);
            ok(h2o_hpack_decode_huffman(dst, &se, enc, el, 1, &ed) == SIZE_MAX);
            ok(ed == h2o_hpack_err_found_upper_case_in_header_name);

            se = 0;
            ed = NULL;
            el = encode_huffman_raw(enc, (const uint8_t *)H2O_STRLIT("a b-long-value-long-enough-to-enter-main-loop-1234567890"), 0,
                                    -1, 0);
            ok(el >= 16);
            size_t dl = h2o_hpack_decode_huffman(dst, &se, enc, el, 0, &ed);
            ok(dl == sizeof("a b-long-value-long-enough-to-enter-main-loop-1234567890") - 1);
            ok(se == (H2O_HPACK_SOFT_ERROR_BIT_INVALID_METHOD | H2O_HPACK_SOFT_ERROR_BIT_INVALID_PATH));
            ok(ed == NULL);
        }
    }
}

void test_lib__http2__hpack(void)
{
    subtest("hpack", test_hpack);
    subtest("hpack-push", test_hpack_push);
    subtest("hpack-dynamic-table", test_hpack_dynamic_table);
    subtest("token-wo-hpack-id", test_token_wo_hpack_id);
    subtest("inherit-invalid", test_inherit_invalid);
    subtest("dynamic-table-size-update", test_dynamic_table_size_update);
    subtest("empty-header-name", test_more_soft_errors);
    subtest("pseudo-header-chars", test_pseudo_header_chars);
    subtest("response-content-length", test_response_content_length);
    subtest("response-size-limit", test_response_size_limit);
    subtest("decode-huffman-edge-cases", test_decode_huffman_edge_cases);
}
