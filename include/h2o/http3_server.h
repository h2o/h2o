/*
 * Copyright (c) 2018 Fastly, Kazuho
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
#ifndef h2o__http3_server_h
#define h2o__http3_server_h

#ifdef __cplusplus
extern "C" {
#endif

#include <sys/socket.h>
#include "quicly.h"
#include "h2o/http3_common.h"
#include "h2o.h"

typedef struct st_h2o_http3_server_ctx_t {
    h2o_quic_ctx_t super;
    h2o_accept_ctx_t *accept_ctx;
    unsigned send_retry : 1;
    h2o_http3_qpack_context_t qpack;
} h2o_http3_server_ctx_t;

extern const h2o_http3_conn_callbacks_t H2O_HTTP3_CONN_CALLBACKS;

/**
 * initializes the context
 */
void h2o_http3_server_init_context(h2o_context_t *h2o, h2o_quic_ctx_t *ctx, h2o_loop_t *loop, h2o_socket_t *sock,
                                   h2o_socket_t *sock_alt_family, quicly_context_t *quic, quicly_cid_plaintext_t *next_cid,
                                   h2o_quic_accept_cb acceptor, h2o_quic_notify_connection_update_cb notify_conn_update,
                                   uint8_t use_gso);

/**
 * the acceptor callback to be used together with h2o_http3_server_ctx_t
 * @return a pointer to a new connection object upon success, NULL or H2O_QUIC_ACCEPT_CONN_DECRYPTION_FAILED upon failure.
 */
h2o_http3_conn_t *h2o_http3_server_accept(h2o_http3_server_ctx_t *ctx, quicly_address_t *destaddr, quicly_address_t *srcaddr,
                                          quicly_decoded_packet_t *packet, quicly_address_token_plaintext_t *address_token,
                                          const h2o_http3_conn_callbacks_t *h3_callbacks);
/**
 * amends the quicly context so that it could be used for the server
 */
void h2o_http3_server_amend_quicly_context(h2o_globalconf_t *conf, quicly_context_t *quic);
/**
 * Given a QUIC connection context, returns the application-level connection context. Caller must not supply QUIC connections used
 * for other purposes than serving HTTP response (e.g., that created by http3client).
 */
h2o_conn_t *h2o_http3_get_connection(quicly_conn_t *quic);

/**
 * WebTransport over HTTP/3 (draft-ietf-webtrans-http3-02), server side.
 *
 * A session is an extended CONNECT request with `:protocol webtransport`. The handler of the request calls
 * h2o_http3_webtransport_accept, answers 200 (h2o_start_response and h2o_send with H2O_SEND_STATE_IN_PROGRESS) and from then on the
 * client opens bidirectional streams (first bytes: 0x41 and the session id) and sends datagrams. The session ends when the
 * client ends the CONNECT stream or sends a CLOSE_WEBTRANSPORT_SESSION capsule (on_close, called while the request is alive: the
 * handler answers with its capsule and the end of the response), or when the connection or the request goes away (no callback: the
 * stop callback of the handler's generator is the signal, and the session is not to be used after it). The streams and the
 * session are freed by the library. The client opens bidirectional streams (0x41) and unidirectional ones (0x54); the server opens
 * either kind with h2o_http3_webtransport_stream_open, which writes the signal value and the session id first.
 *
 * A stream is kept as long as QUIC keeps it; on_stream_dispose is the last call of a stream and comes also for a stream whose
 * session is gone (the callee frees what it hung on `data`). The other callbacks of a stream whose session is gone are not called.
 */
#define H2O_HTTP3_WEBTRANSPORT_CAPSULE_CLOSE 0x2843 /* CLOSE_WEBTRANSPORT_SESSION */
#define H2O_HTTP3_WEBTRANSPORT_CLOSE_MESSAGE_MAX 1024
/* the biggest capsule that is read; a bigger one ends the session */
#define H2O_HTTP3_WEBTRANSPORT_CAPSULE_MAX (4 + H2O_HTTP3_WEBTRANSPORT_CLOSE_MESSAGE_MAX)
#define H2O_HTTP3_WEBTRANSPORT_ERROR_BUFFERED_STREAM_REJECTED 0x3994bd84
/* the application error codes are 0 to 0xff and map into HTTP/3 error codes from FIRST on; one code is skipped after STEP of them
 * (draft-ietf-webtrans-http3-02 4.3), the reserved codes of HTTP/3 are 0x1f * N + 0x21 */
#define H2O_HTTP3_WEBTRANSPORT_ERROR_FIRST 0x52e4a40fa8dbULL
#define H2O_HTTP3_WEBTRANSPORT_ERROR_LAST 0x52e4a40fa9e2ULL
#define H2O_HTTP3_WEBTRANSPORT_ERROR_APP_MAX 0xff
#define H2O_HTTP3_WEBTRANSPORT_ERROR_STEP 0x1e
#define H2O_HTTP3_WEBTRANSPORT_ERROR_RESERVED_STEP 0x1f
#define H2O_HTTP3_WEBTRANSPORT_ERROR_RESERVED_BASE 0x21

typedef struct st_h2o_http3_webtransport_session_t h2o_http3_webtransport_session_t;
typedef struct st_h2o_http3_webtransport_stream_t h2o_http3_webtransport_stream_t;

typedef struct st_h2o_http3_webtransport_callbacks_t {
    /**
     * the client opened a stream (bidirectional); the callee may set stream->data. Required.
     */
    void (*on_stream_open)(h2o_http3_webtransport_session_t *session, h2o_http3_webtransport_stream_t *stream);
    /**
     * bytes of the stream in order; is_fin is set on the call that ends the stream (the bytes may be empty then). Required.
     */
    void (*on_stream_receive)(h2o_http3_webtransport_stream_t *stream, h2o_iovec_t bytes, int is_fin);
    /**
     * the client reset the stream; error_code is the application error code, 0 to 0xff (UINT32_MAX when it is outside the WebTransport range)
     * (optional)
     */
    void (*on_stream_reset)(h2o_http3_webtransport_stream_t *stream, uint32_t error_code);
    /**
     * the client asked to stop what the server sends on the stream; the send side is reset by the library (optional)
     */
    void (*on_stream_stop)(h2o_http3_webtransport_stream_t *stream, uint32_t error_code);
    /**
     * the stream is about to be freed (optional)
     */
    void (*on_stream_dispose)(h2o_http3_webtransport_stream_t *stream);
    /**
     * a datagram of the session (optional)
     */
    void (*on_datagram)(h2o_http3_webtransport_session_t *session, h2o_iovec_t payload);
    /**
     * the client ended the session: code and message are of the capsule, or 0 and empty when it ended the CONNECT stream. Every stream
     * is reset before this call. Required.
     */
    void (*on_close)(h2o_http3_webtransport_session_t *session, uint32_t code, h2o_iovec_t message);
} h2o_http3_webtransport_callbacks_t;

struct st_h2o_http3_webtransport_session_t {
    h2o_req_t *req;
    uint64_t id; /* the id of the CONNECT stream */
    const h2o_http3_webtransport_callbacks_t *callbacks;
    void *data;
    /* the following is private */
    h2o_linklist_t _streams;
    h2o_buffer_t *_capsules;
    h2o_timer_t _kick;
    unsigned _closed : 1;
};

struct st_h2o_http3_webtransport_stream_t {
    h2o_http3_webtransport_session_t *session; /* NULL once the session is gone */
    void *data;
    /* the following is private */
    const h2o_http3_webtransport_callbacks_t *_callbacks;
    quicly_stream_t *_quic;
    struct st_h2o_http3_server_stream_t *_owner; /* NULL for a unidirectional stream of the client, which has no request object */
    h2o_linklist_t _link;
    h2o_buffer_t *_sendbuf;
    uint64_t _written;
    unsigned _fin_written : 1, _fin_delivered : 1;
};

/**
 * Takes the extended CONNECT request `req` (`:protocol webtransport`) of an HTTP/3 connection as a session. Returns NULL if the
 * request cannot carry a session: the connection is not HTTP/3, WebTransport is off in the configuration, the client did not send
 * ENABLE_WEBTRANSPORT (or its SETTINGS have not arrived), datagrams are not available, the connection holds as many sessions as
 * http3.webtransport_max_sessions, or the request is a session already. The handler answers the request itself after this call.
 */
h2o_http3_webtransport_session_t *h2o_http3_webtransport_accept(h2o_req_t *req, const h2o_http3_webtransport_callbacks_t *callbacks,
                                                               void *data);
/**
 * Sends a datagram of the session. Returns 0, -1 when the session is gone or the connection has no datagrams (the peer sent no
 * H3_DATAGRAM, or the response has not been sent), or -2 when the payload is more than h2o_http3_webtransport_datagram_size_max (not sent).
 */
int h2o_http3_webtransport_datagram_send(h2o_http3_webtransport_session_t *session, h2o_iovec_t payload);
/**
 * The biggest payload of a datagram that the peer takes, 0 if none.
 */
size_t h2o_http3_webtransport_datagram_size_max(h2o_http3_webtransport_session_t *session);
/**
 * The number of sessions of the connection of the request, 0 when the connection is not HTTP/3.
 */
size_t h2o_http3_webtransport_session_count(h2o_req_t *req);
/**
 * Opens a stream of the session: bidirectional or unidirectional (the server writes only). Returns NULL when the session is gone or
 * the peer allows no more streams of the kind. The stream is the one the callbacks get; on_stream_open is not called for it.
 */
h2o_http3_webtransport_stream_t *h2o_http3_webtransport_stream_open(h2o_http3_webtransport_session_t *session, int is_bidirectional);
/**
 * Tells if the stream carries data both ways, and if the server opened it.
 */
int h2o_http3_webtransport_stream_is_bidirectional(h2o_http3_webtransport_stream_t *stream);
int h2o_http3_webtransport_stream_is_local(h2o_http3_webtransport_stream_t *stream);
/**
 * Writes to the stream (is_fin ends it). Returns 0, or -1 when the session or the send side is gone.
 */
int h2o_http3_webtransport_stream_write(h2o_http3_webtransport_stream_t *stream, const void *bytes, size_t len, int is_fin);
/**
 * The bytes written to the stream that the peer has not acknowledged yet.
 */
size_t h2o_http3_webtransport_stream_buffered(h2o_http3_webtransport_stream_t *stream);
/**
 * Resets the stream in both directions with the application error code.
 */
void h2o_http3_webtransport_stream_reset(h2o_http3_webtransport_stream_t *stream, uint32_t error_code);
/**
 * Ends the session on the server's side: every stream is reset with application error code 0 and no callback comes after this call except
 * on_stream_dispose; on_close is not called (the caller knows). The handler sends the capsule (below) and ends the response.
 */
void h2o_http3_webtransport_shutdown(h2o_http3_webtransport_session_t *session);
/**
 * Writes a CLOSE_WEBTRANSPORT_SESSION capsule into dst, which holds at least H2O_HTTP3_WEBTRANSPORT_CAPSULE_MAX + 8 bytes; a message
 * longer than H2O_HTTP3_WEBTRANSPORT_CLOSE_MESSAGE_MAX is cut. Returns the length.
 */
size_t h2o_http3_webtransport_encode_close(uint8_t *dst, uint32_t code, h2o_iovec_t message);
/**
 * The HTTP/3 error code that carries the application error code (a code above 0xff is taken as 0xff), and the reverse (UINT32_MAX
 * when the code is outside the range or is a reserved one).
 */
uint64_t h2o_http3_webtransport_error_to_h3(uint32_t error_code);
uint32_t h2o_http3_webtransport_error_from_h3(uint64_t h3_error_code);

#ifdef __cplusplus
}
#endif

#endif
