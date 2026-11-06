/*
 * Copyright (c) 2026 Fastly, Kazuho Oku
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
#include "../../../../lib/common/http3client.c"

static const char *on_body_errstr;

static int on_body(h2o_httpclient_t *client, const char *errstr, h2o_header_t *trailers, size_t num_trailers)
{
    on_body_errstr = errstr;
    return 0;
}

/**
 * Feeds the payload of a DATA frame to the response body decoder, as if the frame header has already been read. Returns the error
 * code returned by the decoder.
 */
static quicly_error_t feed_data(struct st_h2o_http3client_req_t *req, const char *payload, quicly_error_t err)
{
    const uint8_t *src = (const uint8_t *)payload, *src_end = src + strlen(payload);
    const char *err_desc = NULL;

    req->bytes_left_in_data_frame = strlen(payload);
    req->handle_input = handle_input_data_payload;
    on_body_errstr = NULL;
    return handle_input_data_payload(req, &src, src_end, err, &err_desc);
}

static void setup_req(struct st_h2o_http3client_req_t *req, size_t content_length, int message_body_forbidden)
{
    *req = (struct st_h2o_http3client_req_t){
        .remaining_content_length = content_length,
        .response_state = H2O_HTTP3CLIENT_RESPONSE_STATE_BODY,
        .message_body_forbidden = message_body_forbidden,
    };
    req->super._cb.on_body = on_body;
    h2o_buffer_init(&req->recvbuf.body, &h2o_socket_buffer_prototype);
}

static int body_is(struct st_h2o_http3client_req_t *req, const char *expected)
{
    return h2o_memis(req->recvbuf.body->bytes, req->recvbuf.body->size, expected, strlen(expected));
}

static void test_content_length(void)
{
    struct st_h2o_http3client_req_t req;

    /* exact */
    setup_req(&req, 2, 0);
    ok(feed_data(&req, "ab", ERROR_EOS) == 0);
    ok(on_body_errstr == h2o_httpclient_error_is_eos);
    ok(body_is(&req, "ab"));
    h2o_buffer_dispose(&req.recvbuf.body);

    /* the response ends before content-length is reached; the bytes are forwarded, then the error is reported */
    setup_req(&req, 5, 0);
    ok(feed_data(&req, "ab", 0) == 0);
    ok(on_body_errstr == NULL);
    ok(feed_data(&req, "c", ERROR_EOS) == H2O_HTTP3_ERROR_MESSAGE);
    ok(on_body_errstr == h2o_httpclient_error_protocol_violation);
    ok(body_is(&req, "abc"));
    h2o_buffer_dispose(&req.recvbuf.body);

    /* more bytes than content-length; the bytes up to content-length are forwarded, then the error is reported */
    setup_req(&req, 2, 0);
    ok(feed_data(&req, "abcd", 0) == H2O_HTTP3_ERROR_MESSAGE);
    ok(on_body_errstr == h2o_httpclient_error_protocol_violation);
    ok(body_is(&req, "ab"));
    h2o_buffer_dispose(&req.recvbuf.body);

    /* same, but the excess is in the second frame */
    setup_req(&req, 3, 0);
    ok(feed_data(&req, "ab", 0) == 0);
    ok(on_body_errstr == NULL);
    ok(feed_data(&req, "cd", 0) == H2O_HTTP3_ERROR_MESSAGE);
    ok(on_body_errstr == h2o_httpclient_error_protocol_violation);
    ok(body_is(&req, "abc"));
    h2o_buffer_dispose(&req.recvbuf.body);

    /* no content-length */
    setup_req(&req, SIZE_MAX, 0);
    ok(feed_data(&req, "abcd", ERROR_EOS) == 0);
    ok(on_body_errstr == h2o_httpclient_error_is_eos);
    ok(body_is(&req, "abcd"));
    h2o_buffer_dispose(&req.recvbuf.body);

    /* response that does not carry a body, with non-zero content-length */
    setup_req(&req, 5, 1);
    ok(feed_data(&req, "", ERROR_EOS) == 0);
    ok(on_body_errstr == h2o_httpclient_error_is_eos);
    ok(body_is(&req, ""));
    h2o_buffer_dispose(&req.recvbuf.body);

    /* response that does not carry a body, carrying content; nothing is forwarded */
    setup_req(&req, SIZE_MAX, 1);
    ok(feed_data(&req, "abc", ERROR_EOS) == H2O_HTTP3_ERROR_MESSAGE);
    ok(on_body_errstr == h2o_httpclient_error_protocol_violation);
    ok(body_is(&req, ""));
    h2o_buffer_dispose(&req.recvbuf.body);
}

static const char *on_head_errstr;

static h2o_httpclient_body_cb on_head(h2o_httpclient_t *client, const char *errstr, h2o_httpclient_on_head_t *args)
{
    on_head_errstr = errstr;
    return NULL;
}

/**
 * Feeds a frame that is not DATA to the given handler, with the stream ending with the frame. Returns the error code returned by the
 * handler.
 */
static quicly_error_t feed_last_frame(struct st_h2o_http3client_req_t *req,
                                      quicly_error_t (*handler)(struct st_h2o_http3client_req_t *, const uint8_t **,
                                                                const uint8_t *, quicly_error_t, const char **),
                                      uint8_t frame_type)
{
    const uint8_t frame[] = {frame_type, 0}, *src = frame;
    const char *err_desc = NULL;

    req->handle_input = handler;
    on_head_errstr = NULL;
    on_body_errstr = NULL;
    quicly_error_t ret = handler(req, &src, frame + sizeof(frame), ERROR_EOS, &err_desc);
    ok(src == frame + sizeof(frame));
    return ret;
}

static void test_last_frame_not_data(void)
{
    struct st_h2o_httpclient__h3_conn_t conn = {.super = {.max_frame_payload_size = 16384}};
    struct st_h2o_http3client_req_t req;
    static const uint8_t frame_types[] = {H2O_HTTP3_FRAME_TYPE_HEADERS /* trailers */, 0x21 /* reserved */};

    for (size_t i = 0; i < sizeof(frame_types); ++i) {
        /* the response is complete */
        setup_req(&req, 2, 0);
        req.conn = &conn;
        ok(feed_data(&req, "ab", 0) == 0);
        ok(feed_last_frame(&req, handle_input_expect_data_frame, frame_types[i]) == 0);
        ok(on_body_errstr == h2o_httpclient_error_is_eos);
        h2o_buffer_dispose(&req.recvbuf.body);

        /* the response ends before content-length is reached */
        setup_req(&req, 5, 0);
        req.conn = &conn;
        ok(feed_data(&req, "ab", 0) == 0);
        ok(feed_last_frame(&req, handle_input_expect_data_frame, frame_types[i]) == H2O_HTTP3_ERROR_MESSAGE);
        ok(on_body_errstr == h2o_httpclient_error_protocol_violation);
        h2o_buffer_dispose(&req.recvbuf.body);
    }

    /* the stream ends before the response head is received */
    req = (struct st_h2o_http3client_req_t){.conn = &conn, .response_state = H2O_HTTP3CLIENT_RESPONSE_STATE_HEAD};
    req.super._cb.on_head = on_head;
    ok(feed_last_frame(&req, handle_input_expect_headers, 0x21) == 0);
    ok(on_head_errstr == h2o_httpclient_error_io);
    ok(req.response_state == H2O_HTTP3CLIENT_RESPONSE_STATE_CLOSED);
}

void test_lib__common__http3client_c(void)
{
    subtest("content-length", test_content_length);
    subtest("last-frame-not-data", test_last_frame_not_data);
}
