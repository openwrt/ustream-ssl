/*
 * ustream-ssl - library for SSL over ustream
 *
 * Copyright (C) 2012 Felix Fietkau <nbd@openwrt.org>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <libubox/ustream.h>

#include "ustream-ssl.h"
#include "ustream-internal.h"

static bool __ustream_ssl_poll(struct ustream_ssl *us);

static void ustream_ssl_error_cb(struct uloop_timeout *t)
{
	struct ustream_ssl *us = container_of(t, struct ustream_ssl, error_timer);
	static char buffer[128];
	int error = us->error;

	/* without an error, reading has been unblocked */
	if (!error) {
		if (!us->stream.read_blocked && !us->stream.eof)
			__ustream_ssl_poll(us);
		return;
	}

	if (us->notify_error)
		us->notify_error(us, error, __ustream_ssl_strerror(us->error, buffer, sizeof(buffer)));
}

static void ustream_ssl_check_conn(struct ustream_ssl *us)
{
	struct ustream *s = &us->stream;
	struct ustream_free_guard guard;
	bool connected;

	if (us->connected || us->error || us->stream.eof)
		return;

	/* the handshake may invoke notify_verify_error */
	ustream_free_guard_set(s, &guard);
	connected = __ustream_ssl_connect(us) == U_SSL_OK;
	if (ustream_free_guard_check(s, &guard))
		return;

	if (!connected)
		return;

	/* __ustream_ssl_connect() will also return U_SSL_OK when certificate
	 * verification failed!
	 *
	 * Applications may register a custom .notify_verify_error callback in the
	 * struct ustream_ssl which is called upon verification failures, but there
	 * is no straight forward way for the callback to terminate the connection
	 * initiation right away, e.g. through a true or false return value.
	 *
	 * Instead, existing implementations appear to set .eof field of the underlying
	 * ustream in the hope that this inhibits further operations on the stream.
	 *
	 * Declare this informal behaviour "official" and check for the state of the
	 * .eof member after __ustream_ssl_connect() returned, and do not write the
	 * pending data if it is set to true.
	 */

	if (us->stream.eof)
		return;

	us->connected = true;
	if (us->notify_connected) {
		ustream_free_guard_set(s, &guard);
		us->notify_connected(us);
		if (ustream_free_guard_check(s, &guard))
			return;
	}

	/* Applications also reject the peer from .notify_connected by setting
	 * .eof, e.g. on a host name mismatch. Clear .connected again, so that
	 * none of the paths which flush the write buffer sends the data queued
	 * before the handshake to this peer.
	 */
	if (us->stream.eof) {
		us->connected = false;
		return;
	}

	ustream_write_pending(s);
}

static bool __ustream_ssl_poll(struct ustream_ssl *us)
{
	struct ustream *s = &us->stream;
	struct ustream_free_guard guard;
	char *buf;
	int len, ret;
	bool more = false;

	ustream_free_guard_set(s, &guard);
	ustream_ssl_check_conn(us);
	if (ustream_free_guard_check(s, &guard))
		return false;

	if (!us->connected || us->error)
		return false;

	do {
		buf = ustream_reserve(s, 1, &len);
		if (!len)
			break;

		ret = __ustream_ssl_read(us, buf, len);
		if (ret == U_SSL_PENDING) {
			if (us->conn) {
				ustream_free_guard_set(s, &guard);
				ustream_poll(us->conn);
				if (ustream_free_guard_check(s, &guard))
					return more;
			}

			/* ustream_poll() can get back here through notify_read
			 * and fill the read buffer, so buf is outdated
			 */
			buf = ustream_reserve(s, 1, &len);
			if (!len)
				break;

			ret = __ustream_ssl_read(us, buf, len);
		}

		switch (ret) {
		case U_SSL_PENDING:
			return more;
		case U_SSL_ERROR:
			return false;
		case 0:
			s->eof = true;
			ustream_state_change(s);
			return false;
		default:
			ustream_free_guard_set(s, &guard);
			ustream_fill_read(s, ret);
			if (ustream_free_guard_check(s, &guard))
				return more;

			more = true;
			continue;
		}
	} while (1);

	return more;
}

static void ustream_ssl_notify_read(struct ustream *s, int bytes)
{
	struct ustream_ssl *us = container_of(s->next, struct ustream_ssl, stream);

	__ustream_ssl_poll(us);
}

static void ustream_ssl_notify_write(struct ustream *s, int bytes)
{
	struct ustream_ssl *us = container_of(s->next, struct ustream_ssl, stream);
	struct ustream_free_guard guard;

	ustream_free_guard_set(&us->stream, &guard);
	ustream_ssl_check_conn(us);
	if (ustream_free_guard_check(&us->stream, &guard))
		return;

	ustream_write_pending(s->next);
}

static void ustream_ssl_notify_state(struct ustream *s)
{
	s->next->write_error = true;
	ustream_state_change(s->next);
}

/* At most one TLS record per call into the SSL library, which bounds the data
 * of a blocked call that has to be passed again on the retry
 */
#define USTREAM_SSL_MAX_WRITE	16384

/* Copy the first size bytes of the write buffers, for a retry that has to
 * cover more data than the first buffer holds. buf and len must be the data
 * of the first buffer, as passed by ustream_write_pending().
 */
static char *ustream_ssl_gather(struct ustream *s, const char *buf, int len,
				int size)
{
	struct ustream_buf *b = s->w.head;
	int copied = 0;
	char *data;

	if (!b || buf != b->data || len != b->tail - b->data)
		return NULL;

	data = malloc(size);
	if (!data)
		return NULL;

	for (; b && copied < size; b = b->next) {
		int n = b->tail - b->data;

		if (n > size - copied)
			n = size - copied;

		memcpy(data + copied, b->data, n);
		copied += n;
	}

	if (copied < size) {
		free(data);
		return NULL;
	}

	return data;
}

/* Retry the blocked call with exactly its data, us->pending_write bytes.
 * Data that the ustream core did not buffer, e.g. after a failed allocation,
 * cannot be retried, so fail the write then.
 */
static int ustream_ssl_write_retry(struct ustream_ssl *us, const char *buf, int len)
{
	struct ustream *s = &us->stream;
	int pending = us->pending_write;
	char *data = NULL;
	int ret;

	if (!s->w.head || buf != s->w.head->data)
		goto nomem;

	if (len < pending) {
		data = ustream_ssl_gather(s, buf, len, pending);
		if (!data)
			goto nomem;
	}

	ret = __ustream_ssl_write(us, data ? data : buf, pending);
	free(data);

	if (ret <= 0) {
		if (ret < 0)
			us->pending_write = 0;
		return ret;
	}

	/* the SSL library accepted data beyond the first buffer: report the
	 * first buffer as written, and the rest as the next buffers come in
	 */
	us->pending_write = 0;
	if (ret > len) {
		us->pending_write = -(ret - len);
		return len;
	}

	return ret;

nomem:
	us->pending_write = 0;
	us->error = U_SSL_ERR_NOMEM;
	uloop_timeout_set(&us->error_timer, 0);

	return -1;
}

/* A blocked call can only be retried if the ustream core buffers all of its
 * data. The core drops what does not fit into the write buffers and reports
 * it as not written, so do not pass more than that to the SSL library.
 */
static int ustream_ssl_max_write(struct ustream *s)
{
	struct ustream_buf_list *l = &s->w;

	/* no limit, or called by ustream_write_pending() with buffered data */
	if (l->max_buffers <= 0 || l->data_bytes)
		return USTREAM_SSL_MAX_WRITE;

	if (l->max_buffers > USTREAM_SSL_MAX_WRITE / l->buffer_len)
		return USTREAM_SSL_MAX_WRITE;

	return l->max_buffers * l->buffer_len;
}

static int ustream_ssl_write(struct ustream *s, const char *buf, int len, bool more)
{
	struct ustream_ssl *us = container_of(s, struct ustream_ssl, stream);
	int done = 0, max, ret;

	if (!us->connected || us->error)
		return 0;

	/* Data already accepted by a retry, see ustream_ssl_write_retry().
	 * Write the rest of the buffer right away: ustream_write_pending()
	 * stops at a short count and waits for the next notification.
	 */
	if (us->pending_write < 0) {
		done = len < -us->pending_write ? len : -us->pending_write;
		us->pending_write += done;
		if (done == len)
			return done;
	}

	if (us->conn && us->conn->w.data_bytes)
		return done;

	/* When the SSL library would block, it may have taken the data of the
	 * call into a record already, and the next call has to pass the same
	 * data again: a shorter call fails with openssl ("bad length"), and
	 * mbedTLS reports it as written while it sends the whole record, so
	 * the rest is sent twice. The ustream core buffers the data and
	 * retries it one buffer at a time, so the retry may have to be
	 * gathered from several buffers.
	 */
	if (us->pending_write > 0) {
		ret = ustream_ssl_write_retry(us, buf, len);
		if (ret <= 0 || us->pending_write < 0)
			return ret;

		done = ret;
	}

	/* write until all data is consumed or the SSL library would block */
	max = ustream_ssl_max_write(s);
	while (done < len) {
		int n = len - done;

		if (n > max)
			n = max;

		ret = __ustream_ssl_write(us, buf + done, n);
		if (ret < 0)
			return ret;

		if (!ret) {
			us->pending_write = n;
			break;
		}

		done += ret;
	}

	return done;
}

static void ustream_ssl_set_read_blocked(struct ustream *s)
{
	struct ustream_ssl *us = container_of(s, struct ustream_ssl, stream);
	unsigned int ev = ULOOP_WRITE | ULOOP_EDGE_TRIGGER;

	if (us->conn) {
		ustream_set_read_blocked(us->conn, !!s->read_blocked);

		/* Data that is already buffered in the SSL library or in the
		 * underlying stream does not trigger another read event. Read
		 * it from the main loop, since the application may still be
		 * consuming data here. The error timer is free for this as
		 * long as there is no error.
		 */
		if (!s->read_blocked && !s->eof && !us->error)
			uloop_timeout_set(&us->error_timer, 0);

		return;
	}

	if (!s->read_blocked)
		ev |= ULOOP_READ;

	uloop_fd_add(&us->fd, ev);
}

static void ustream_ssl_free(struct ustream *s)
{
	struct ustream_ssl *us = container_of(s, struct ustream_ssl, stream);

	if (us->conn) {
		us->conn->next = NULL;
		us->conn->notify_read = NULL;
		us->conn->notify_write = NULL;
		us->conn->notify_state = NULL;
	} else {
		uloop_fd_delete(&us->fd);
	}

	uloop_timeout_cancel(&us->error_timer);
	__ustream_ssl_session_free(us);
	free(us->peer_cn);

	us->ctx = NULL;
	us->ssl = NULL;
	us->conn = NULL;
	us->peer_cn = NULL;
	us->connected = false;
	us->error = false;
	us->pending_write = 0;
	us->valid_cert = false;
	us->valid_cn = false;
}

static bool ustream_ssl_poll(struct ustream *s)
{
	struct ustream_ssl *us = container_of(s, struct ustream_ssl, stream);
	struct ustream_free_guard guard;
	bool fd_poll = false;

	if (us->conn) {
		ustream_free_guard_set(s, &guard);
		fd_poll = ustream_poll(us->conn);
		if (ustream_free_guard_check(s, &guard))
			return fd_poll;
	}

	return __ustream_ssl_poll(us) || fd_poll;
}

static void ustream_ssl_fd_cb(struct uloop_fd *fd, unsigned int events)
{
	struct ustream_ssl *us = container_of(fd, struct ustream_ssl, fd);

	__ustream_ssl_poll(us);

	if (!(events & ULOOP_WRITE))
		return;

	if (us->connected && !us->error && us->stream.w.data_bytes)
		ustream_write_pending(&us->stream);
}

static void ustream_ssl_stream_init(struct ustream_ssl *us)
{
	struct ustream *conn = us->conn;
	struct ustream *s = &us->stream;

	if (conn) {
		conn->notify_read = ustream_ssl_notify_read;
		conn->notify_write = ustream_ssl_notify_write;
		conn->notify_state = ustream_ssl_notify_state;
	} else {
		us->fd.cb = ustream_ssl_fd_cb;
		uloop_fd_add(&us->fd, ULOOP_READ | ULOOP_WRITE | ULOOP_EDGE_TRIGGER);
	}

	s->set_read_blocked = ustream_ssl_set_read_blocked;
	s->free = ustream_ssl_free;
	s->write = ustream_ssl_write;
	s->poll = ustream_ssl_poll;
	ustream_init_defaults(s);
}

static int _ustream_ssl_init_common(struct ustream_ssl *us)
{
	us->error_timer.cb = ustream_ssl_error_cb;

	us->ssl = __ustream_ssl_session_new(us->ctx);
	if (!us->ssl)
		return -ENOMEM;

	ustream_set_io(us);
	ustream_ssl_stream_init(us);

	if (us->server_name)
		__ustream_ssl_set_server_name(us);

	if (us->peer_cn && __ustream_ssl_update_peer_cn(us))
		return -ENOMEM;

	ustream_ssl_check_conn(us);

	return 0;
}

static int _ustream_ssl_init_fd(struct ustream_ssl *us, int fd, struct ustream_ssl_ctx *ctx, bool server)
{
	us->server = server;
	us->ctx = ctx;
	us->fd.fd = fd;

	/* Writes can block on the socket, so blocked data is buffered and
	 * written one buffer at a time. Use buffers of the maximum TLS
	 * plaintext fragment size, so that this does not split the data into
	 * small records, and a retry seldom has to be gathered from several
	 * buffers.
	 */
	if (!us->stream.w.buffer_len)
		us->stream.w.buffer_len = 16384;

	return _ustream_ssl_init_common(us);
}

static int _ustream_ssl_init(struct ustream_ssl *us, struct ustream *conn, struct ustream_ssl_ctx *ctx, bool server)
{
	int ret;

	us->server = server;
	us->ctx = ctx;

	us->conn = conn;
	conn->r.max_buffers = 4;
	conn->next = &us->stream;

	ret = _ustream_ssl_init_common(us);
	if (ret) {
		conn->next = NULL;
		us->conn = NULL;
	}

	return ret;
}

static int _ustream_ssl_set_peer_cn(struct ustream_ssl *us, const char *name)
{
	char *peer_cn = strdup(name);

	if (!peer_cn)
		return -ENOMEM;

	free(us->peer_cn);
	us->peer_cn = peer_cn;

	if (us->ssl)
		return __ustream_ssl_update_peer_cn(us);

	return 0;
}

const struct ustream_ssl_ops ustream_ssl_ops = {
	.context_new = __ustream_ssl_context_new,
	.context_set_crt_file = __ustream_ssl_set_crt_file,
	.context_set_key_file = __ustream_ssl_set_key_file,
	.context_add_ca_crt_file = __ustream_ssl_add_ca_crt_file,
	.context_set_ciphers = __ustream_ssl_set_ciphers,
	.context_set_require_validation = __ustream_ssl_set_require_validation,
	.context_set_debug = __ustream_ssl_set_debug,
	.context_free = __ustream_ssl_context_free,
	.init = _ustream_ssl_init,
	.init_fd = _ustream_ssl_init_fd,
	.set_peer_cn = _ustream_ssl_set_peer_cn,
};
