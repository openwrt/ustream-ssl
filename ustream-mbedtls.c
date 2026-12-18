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

#include <sys/types.h>
#include <sys/random.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>

#include "ustream-ssl.h"
#include "ustream-internal.h"
#include <psa/crypto.h>
#include <mbedtls/debug.h>

#if (MBEDTLS_VERSION_NUMBER >= 0x03000000)

static void ssl_conf_min_version_tls12(mbedtls_ssl_config *conf)
{
	mbedtls_ssl_conf_min_tls_version(conf, MBEDTLS_SSL_VERSION_TLS1_2);
}

static void ssl_conf_max_version_tls12(mbedtls_ssl_config *conf)
{
	mbedtls_ssl_conf_max_tls_version(conf, MBEDTLS_SSL_VERSION_TLS1_2);
}

#else

static void ssl_conf_min_version_tls12(mbedtls_ssl_config *conf)
{
	mbedtls_ssl_conf_min_version(conf, MBEDTLS_SSL_MAJOR_VERSION_3,
				     MBEDTLS_SSL_MINOR_VERSION_3);
}

static void ssl_conf_max_version_tls12(mbedtls_ssl_config *conf)
{
	mbedtls_ssl_conf_max_version(conf, MBEDTLS_SSL_MAJOR_VERSION_3,
				     MBEDTLS_SSL_MINOR_VERSION_3);
}

#endif

/* us->ssl points to this, so it can be passed as mbedtls_ssl_context */
struct ustream_mbedtls_ssl {
	mbedtls_ssl_context ssl;

	/* server_name as passed to mbedtls_ssl_set_hostname(): Mbed TLS sends
	 * it as SNI, binds TLS 1.3 tickets to it and checks the peer
	 * certificate against it
	 */
	char *hostname;

	/* name of the peer when the handshake started: the hostname, or
	 * peer_cn without one. Sessions are only resumed for the same name.
	 */
	char *hello_name;
	bool started;

	/* a cached session was offered, with the verification result and
	 * the certificate (DER) of the peer that established it
	 */
	bool offered;
	uint32_t offered_verify;
	unsigned char *offered_cert;
	size_t offered_cert_len;

	/* verification result of this connection, without the name check */
	bool verified;
	uint32_t verify;

	/* Mbed TLS has output that it could not send yet, see
	 * ssl_track_send(), and a write call returned
	 * MBEDTLS_ERR_SSL_WANT_WRITE with its data in that output
	 */
	bool out_pending;
	bool write_blocked;
};

static bool ssl_name_eq(const char *a, const char *b)
{
	if (!a || !b)
		return a == b;

	return !strcmp(a, b);
}

static int ssl_strdup(char **dest, const char *src)
{
	*dest = NULL;
	if (!src)
		return 0;

	*dest = strdup(src);

	return *dest ? 0 : -1;
}

static int ssl_memdup(unsigned char **dest, size_t *dest_len,
		      const unsigned char *src, size_t len)
{
	*dest = NULL;
	*dest_len = 0;
	if (!src)
		return 0;

	*dest = malloc(len);
	if (!*dest)
		return -1;

	memcpy(*dest, src, len);
	*dest_len = len;

	return 0;
}

static void ssl_conf_authmode(struct ustream_ssl_ctx *ctx, int authmode)
{
	ctx->authmode = authmode;
	mbedtls_ssl_conf_authmode(&ctx->conf, authmode);
}

static void debug_cb(void *ctx_p, int level,
                     const char *file, int line,
                     const char *str)
{
	struct ustream_ssl_ctx *ctx = ctx_p;
	const char *fstr;
	char buf[512];
	int len;

	if (!ctx->debug_cb)
		return;

	while ((fstr = strstr(file + 1, "library/")) != NULL)
		file = fstr;

	len = snprintf(buf, sizeof(buf), "%s:%04d: %s", file, line, str);
	if (len >= (int)sizeof(buf))
		len = (int)sizeof(buf) - 1;
	if (buf[len - 1] == '\n')
		buf[len - 1] = 0;
	ctx->debug_cb(ctx->debug_cb_priv, level, buf);
}

/* Mbed TLS always passes the output that it has not sent yet to the send
 * callback, so it is pending as long as a call did not send all of it.
 */
static int ssl_track_send(struct ustream_ssl *us, size_t len, int ret)
{
	struct ustream_mbedtls_ssl *s = us->ssl;

	s->out_pending = ret < 0 || (size_t) ret < len;

	return ret;
}

static int s_ustream_read(void *ctx, unsigned char *buf, size_t len)
{
	struct ustream_ssl *us = ctx;
	struct ustream *s = us->conn;
	char *sbuf;
	int slen;

	if (s->eof)
		return 0;

	sbuf = ustream_get_read_buf(s, &slen);
	if ((size_t) slen > len)
		slen = len;

	if (!slen)
		return MBEDTLS_ERR_SSL_WANT_READ;

	memcpy(buf, sbuf, slen);
	ustream_consume(s, slen);

	return slen;
}

static int __s_ustream_write(struct ustream *s, const unsigned char *buf, size_t len)
{
	int ret;

	ret = ustream_write(s, (const char *) buf, len, false);
	if (ret < 0 || s->write_error)
		return MBEDTLS_ERR_NET_SEND_FAILED;

	/* Nothing was accepted: the write buffer of the stream is full
	 * (w.max_buffers), or a buffer could not be allocated. Mbed TLS takes
	 * 0 as success and drops the rest of the record. If data is pending,
	 * the write is retried from notify_write once it drains, so report it
	 * as would block. Otherwise no retry would happen.
	 */
	if (!ret && s->w.data_bytes)
		return MBEDTLS_ERR_SSL_WANT_WRITE;
	if (!ret)
		return MBEDTLS_ERR_NET_SEND_FAILED;

	return ret;
}

static int s_ustream_write(void *ctx, const unsigned char *buf, size_t len)
{
	struct ustream_ssl *us = ctx;

	return ssl_track_send(us, len, __s_ustream_write(us->conn, buf, len));
}

static int s_fd_read(void *ctx, unsigned char *buf, size_t len)
{
	struct ustream_ssl *us = ctx;
	mbedtls_net_context net = {
		.fd = us->fd.fd
	};

	return mbedtls_net_recv(&net, buf, len);
}

static int s_fd_write(void *ctx, const unsigned char *buf, size_t len)
{
	struct ustream_ssl *us = ctx;
	mbedtls_net_context net = {
		.fd = us->fd.fd
	};

	return ssl_track_send(us, len, mbedtls_net_send(&net, buf, len));
}

__hidden void ustream_set_io(struct ustream_ssl *us)
{
	if (us->conn)
		mbedtls_ssl_set_bio(us->ssl, us, s_ustream_write, s_ustream_read, NULL);
	else
		mbedtls_ssl_set_bio(us->ssl, us, s_fd_write, s_fd_read, NULL);
}

/* Mbed TLS 4.x uses the PSA random generator internally */
#if MBEDTLS_VERSION_MAJOR < 4
static int _random(void *ctx, unsigned char *out, size_t len)
{
#ifdef linux
	if (getrandom(out, len, 0) != (ssize_t) len)
		return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
#else
	static FILE *f;

	if (!f)
		f = fopen("/dev/urandom", "r");
	if (!f || fread(out, len, 1, f) != 1)
		return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
#endif

	return 0;
}
#endif

#define AES_GCM_CIPHERS(v)				\
	MBEDTLS_TLS_##v##_WITH_AES_128_GCM_SHA256,	\
	MBEDTLS_TLS_##v##_WITH_AES_256_GCM_SHA384

#define AES_CBC_CIPHERS(v)				\
	MBEDTLS_TLS_##v##_WITH_AES_128_CBC_SHA,		\
	MBEDTLS_TLS_##v##_WITH_AES_256_CBC_SHA

#define AES_CIPHERS(v)					\
	AES_GCM_CIPHERS(v),				\
	AES_CBC_CIPHERS(v)

static const int default_ciphersuites_server[] =
{
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
	MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256,
	MBEDTLS_TLS1_3_AES_256_GCM_SHA384,
	MBEDTLS_TLS1_3_AES_128_GCM_SHA256,
	MBEDTLS_TLS1_3_AES_128_CCM_SHA256,
	MBEDTLS_TLS1_3_AES_128_CCM_8_SHA256,
#endif

	MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	AES_GCM_CIPHERS(ECDHE_ECDSA),
	MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	AES_GCM_CIPHERS(ECDHE_RSA),
	AES_CBC_CIPHERS(ECDHE_RSA),
/* Removed in Mbed TLS 4.0.0 */
#if MBEDTLS_VERSION_MAJOR < 4
	AES_CIPHERS(RSA),
#endif
	0
};

static const int default_ciphersuites_client[] =
{
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
	MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256,
	MBEDTLS_TLS1_3_AES_256_GCM_SHA384,
	MBEDTLS_TLS1_3_AES_128_GCM_SHA256,
	MBEDTLS_TLS1_3_AES_128_CCM_SHA256,
	MBEDTLS_TLS1_3_AES_128_CCM_8_SHA256,
#endif

	MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	AES_GCM_CIPHERS(ECDHE_ECDSA),
	MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	AES_GCM_CIPHERS(ECDHE_RSA),
/* Removed in Mbed TLS 4.0.0 */
#if MBEDTLS_VERSION_MAJOR < 4
	MBEDTLS_TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	AES_GCM_CIPHERS(DHE_RSA),
#endif
	AES_CBC_CIPHERS(ECDHE_ECDSA),
	AES_CBC_CIPHERS(ECDHE_RSA),
/* Removed in Mbed TLS 4.0.0 */
#if MBEDTLS_VERSION_MAJOR < 4
	AES_CBC_CIPHERS(DHE_RSA),
#endif
/* Removed in Mbed TLS 3.0.0 */
#ifdef MBEDTLS_TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA
	MBEDTLS_TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA,
#endif
/* Removed in Mbed TLS 4.0.0 */
#if MBEDTLS_VERSION_MAJOR < 4
	AES_CIPHERS(RSA),
#endif
/* Removed in Mbed TLS 3.0.0 */
#ifdef MBEDTLS_TLS_RSA_WITH_3DES_EDE_CBC_SHA
	MBEDTLS_TLS_RSA_WITH_3DES_EDE_CBC_SHA,
#endif
	0
};


__hidden struct ustream_ssl_ctx *
__ustream_ssl_context_new(bool server)
{
	struct ustream_ssl_ctx *ctx;
	mbedtls_ssl_config *conf;
	int ep;

#ifdef MBEDTLS_PSA_CRYPTO_C
	static bool psa_init;

	if (!psa_init && !psa_crypto_init())
		psa_init = true;
#endif

	ctx = calloc(1, sizeof(*ctx));
	if (!ctx)
		return NULL;

	ctx->server = server;
	mbedtls_pk_init(&ctx->key);
	mbedtls_x509_crt_init(&ctx->cert);
	mbedtls_x509_crt_init(&ctx->ca_cert);

#if defined(MBEDTLS_SSL_CACHE_C)
	mbedtls_ssl_cache_init(&ctx->cache);
	mbedtls_ssl_cache_set_timeout(&ctx->cache, 30 * 60);
	mbedtls_ssl_cache_set_max_entries(&ctx->cache, 5);
#endif

	conf = &ctx->conf;
	mbedtls_ssl_config_init(conf);

	ep = server ? MBEDTLS_SSL_IS_SERVER : MBEDTLS_SSL_IS_CLIENT;

	mbedtls_ssl_config_defaults(conf, ep, MBEDTLS_SSL_TRANSPORT_STREAM,
				    MBEDTLS_SSL_PRESET_DEFAULT);
#if MBEDTLS_VERSION_MAJOR < 4
	mbedtls_ssl_conf_rng(conf, _random, NULL);
#endif

	if (server) {
		ssl_conf_authmode(ctx, MBEDTLS_SSL_VERIFY_NONE);
		mbedtls_ssl_conf_ciphersuites(conf, default_ciphersuites_server);
		ssl_conf_min_version_tls12(conf);
	} else {
		ssl_conf_authmode(ctx, MBEDTLS_SSL_VERIFY_OPTIONAL);
		mbedtls_ssl_conf_ciphersuites(conf, default_ciphersuites_client);
		/* Mbed TLS 3.6.1+ only reports new session tickets, which are
		 * needed to save the session, when asked to. 4.x always does.
		 */
#if defined(MBEDTLS_SSL_TLS1_3_SIGNAL_NEW_SESSION_TICKETS_ENABLED) && \
    defined(MBEDTLS_SSL_PROTO_TLS1_3) && \
    defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_CLI_C)
		mbedtls_ssl_conf_tls13_enable_signal_new_session_tickets(conf,
			MBEDTLS_SSL_TLS1_3_SIGNAL_NEW_SESSION_TICKETS_ENABLED);
#endif
	}

#if defined(MBEDTLS_SSL_CACHE_C)
	mbedtls_ssl_conf_session_cache(conf, &ctx->cache,
				       mbedtls_ssl_cache_get,
				       mbedtls_ssl_cache_set);
#endif
	return ctx;
}

static void ustream_ssl_update_own_cert(struct ustream_ssl_ctx *ctx)
{
	if (!ctx->cert.version)
		return;

	/* mbedtls_pk_get_type() is private in Mbed TLS 4.x */
	if (mbedtls_pk_get_bitlen(&ctx->key) == 0)
		return;

	mbedtls_ssl_conf_own_cert(&ctx->conf, &ctx->cert, &ctx->key);
}

__hidden int __ustream_ssl_add_ca_crt_file(struct ustream_ssl_ctx *ctx, const char *file)
{
	int ret;

	ret = mbedtls_x509_crt_parse_file(&ctx->ca_cert, file);
	if (ret)
		return -1;

	mbedtls_ssl_conf_ca_chain(&ctx->conf, &ctx->ca_cert, NULL);
	ssl_conf_authmode(ctx, MBEDTLS_SSL_VERIFY_OPTIONAL);
	return 0;
}

__hidden int __ustream_ssl_set_crt_file(struct ustream_ssl_ctx *ctx, const char *file)
{
	int ret;

	ret = mbedtls_x509_crt_parse_file(&ctx->cert, file);
	if (ret)
		return -1;

	ustream_ssl_update_own_cert(ctx);
	return 0;
}

__hidden int __ustream_ssl_set_key_file(struct ustream_ssl_ctx *ctx, const char *file)
{
	int ret;

#if MBEDTLS_VERSION_MAJOR >= 4
	ret = mbedtls_pk_parse_keyfile(&ctx->key, file, NULL);
#elif (MBEDTLS_VERSION_NUMBER >= 0x03000000)
	ret = mbedtls_pk_parse_keyfile(&ctx->key, file, NULL, _random, NULL);
#else
	ret = mbedtls_pk_parse_keyfile(&ctx->key, file, NULL);
#endif
	if (ret)
		return -1;

	ustream_ssl_update_own_cert(ctx);
	return 0;
}

__hidden int __ustream_ssl_set_ciphers(struct ustream_ssl_ctx *ctx, const char *ciphers)
{
	int *ciphersuites = NULL, *tmp, id;
	char *cipherstr, *p, *last, c;
	size_t len = 0;

	if (ciphers == NULL)
		return -1;

	cipherstr = strdup(ciphers);

	if (cipherstr == NULL)
		return -1;

	for (p = cipherstr, last = p;; p++) {
		if (*p == ':' || *p == 0) {
			c = *p;
			*p = 0;

			id = mbedtls_ssl_get_ciphersuite_id(last);

			if (id != 0) {
				tmp = realloc(ciphersuites, (len + 2) * sizeof(int));

				if (tmp == NULL) {
					free(ciphersuites);
					free(cipherstr);

					return -1;
				}

				ciphersuites = tmp;
				ciphersuites[len++] = id;
				ciphersuites[len] = 0;
			}

			if (c == 0)
				break;

			last = p + 1;
		}

		/*
		 * mbedTLS expects cipher names with dashes while many sources elsewhere
		 * like the Firefox wiki or Wireshark specify ciphers with underscores,
		 * so simply convert all underscores to dashes to accept both notations.
		 */
		else if (*p == '_') {
			*p = '-';
		}
	}

	free(cipherstr);

	if (len == 0)
		return -1;

	mbedtls_ssl_conf_ciphersuites(&ctx->conf, ciphersuites);
	free(ctx->ciphersuites);

	ctx->ciphersuites = ciphersuites;

	return 0;
}

__hidden int __ustream_ssl_set_require_validation(struct ustream_ssl_ctx *ctx, bool require)
{
	int mode = MBEDTLS_SSL_VERIFY_OPTIONAL;

	if (!require)
		mode = MBEDTLS_SSL_VERIFY_NONE;

	/* force TLS 1.2 when not requiring validation for now */
	if (!require && !ctx->server)
		ssl_conf_max_version_tls12(&ctx->conf);
	ssl_conf_authmode(ctx, mode);

	return 0;
}

__hidden void __ustream_ssl_context_free(struct ustream_ssl_ctx *ctx)
{
	free(ctx->session_data);
	free(ctx->session_name);
	free(ctx->session_cert);
#if defined(MBEDTLS_SSL_CACHE_C)
	mbedtls_ssl_cache_free(&ctx->cache);
#endif
	mbedtls_pk_free(&ctx->key);
	mbedtls_x509_crt_free(&ctx->ca_cert);
	mbedtls_x509_crt_free(&ctx->cert);
	mbedtls_ssl_config_free(&ctx->conf);
	free(ctx->ciphersuites);
	free(ctx);
}

static void ustream_ssl_error(struct ustream_ssl *us, int ret)
{
	us->error = ret;
	uloop_timeout_set(&us->error_timer, 0);
}

#ifdef MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET
static void
__ustream_ssl_save_session(struct ustream_ssl *us)
{
	struct ustream_ssl_ctx *ctx = us->ctx;
	struct ustream_mbedtls_ssl *s = us->ssl;
	const mbedtls_x509_crt *crt;
	mbedtls_ssl_session sess;
	unsigned char *data, *cert = NULL;
	size_t len, cert_len;
	char *name;

	if (ctx->server)
		return;

	free(ctx->session_data);
	ctx->session_data = NULL;
	ctx->session_data_len = 0;
	free(ctx->session_name);
	ctx->session_name = NULL;
	free(ctx->session_cert);
	ctx->session_cert = NULL;
	ctx->session_cert_len = 0;

	/* The session is only resumed for the same peer name, and the result
	 * of its verification is kept for the resumed connections, which do
	 * not verify the peer again. Skip sessions without a name.
	 */
	if (!s->verified || !s->hello_name)
		return;

	if (ssl_strdup(&name, s->hello_name))
		return;

	mbedtls_ssl_session_init(&sess);

	/* keep the peer certificate to check the name of resumed connections */
	crt = mbedtls_ssl_get_peer_cert(&s->ssl);
	if (crt) {
		if (ssl_memdup(&cert, &cert_len, crt->raw.p, crt->raw.len))
			goto out;
	} else if (ssl_memdup(&cert, &cert_len, s->offered_cert,
			      s->offered_cert_len)) {
		goto out;
	}

	if (mbedtls_ssl_get_session(us->ssl, &sess) != 0)
		goto out;

	mbedtls_ssl_session_save(&sess, NULL, 0, &len);
	data = malloc(len);
	if (!data)
		goto out;

	if (mbedtls_ssl_session_save(&sess, data, len, &len)) {
		free(data);
		goto out;
	}

	ctx->session_data = data;
	ctx->session_data_len = len;
	ctx->session_name = name;
	ctx->session_sni = !!s->hostname;
	ctx->session_verify = s->verify;
	ctx->session_cert = cert;
	ctx->session_cert_len = cert_len;
	name = NULL;
	cert = NULL;

out:
	mbedtls_ssl_session_free(&sess);
	free(name);
	free(cert);
}
#endif

static int ssl_check_return(struct ustream_ssl *us, int ret)
{
	switch(ret) {
	case MBEDTLS_ERR_SSL_WANT_READ:
	case MBEDTLS_ERR_SSL_WANT_WRITE:
		return U_SSL_PENDING;
#ifdef MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET
	case MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET:
		__ustream_ssl_save_session(us);
		return U_SSL_RETRY;
#endif
#ifdef MBEDTLS_ECP_RESTARTABLE
	case MBEDTLS_ERR_SSL_CRYPTO_IN_PROGRESS:
		return U_SSL_RETRY;
#endif
	case MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY:
	case MBEDTLS_ERR_NET_CONN_RESET:
		return 0;
	default:
		ustream_ssl_error(us, ret);
		return U_SSL_ERROR;
	}
}

static void ustream_ssl_report_verify(struct ustream_ssl *us, uint32_t r,
				     bool have_cert)
{
	const char *msg = NULL;
	bool cn_mismatch;

	if (r & MBEDTLS_X509_BADCERT_SKIP_VERIFY)
		return;

	cn_mismatch = r & MBEDTLS_X509_BADCERT_CN_MISMATCH;
	r &= ~MBEDTLS_X509_BADCERT_CN_MISMATCH;

	if (r & MBEDTLS_X509_BADCERT_EXPIRED)
		msg = "certificate has expired";
	else if (r & MBEDTLS_X509_BADCERT_REVOKED)
		msg = "certificate has been revoked";
	else if (r & MBEDTLS_X509_BADCERT_NOT_TRUSTED)
		msg = "certificate is self-signed or not signed by a trusted CA";
	else
		msg = "unknown error";

	if (r) {
		if (us->notify_verify_error)
			us->notify_verify_error(us, r, msg);
		return;
	}

	/* mbedtls_ssl_get_verify_result() also returns 0 when no peer
	 * certificate was presented, so require a peer certificate like the
	 * openssl backend does.
	 */
	us->valid_cert = have_cert;

	/* valid_cn reports a match with peer_cn, so like the openssl
	 * backend, it is false without one.
	 */
	us->valid_cn = us->peer_cn && have_cert && !cn_mismatch;
}

/* Check the name of the peer certificate against peer_cn, and return
 * MBEDTLS_X509_BADCERT_CN_MISMATCH if it does not match.
 */
static uint32_t ustream_ssl_check_peer_cn(struct ustream_ssl *us,
					  const mbedtls_x509_crt *crt)
{
	uint32_t flags = 0;

	/* valid_cn is false without peer_cn anyway */
	if (!us->peer_cn)
		return 0;

	/* Mbed TLS has no public function to check only the name. Only use
	 * the name flag: without trusted CAs, nothing else is verified, and
	 * the chain was verified during the handshake.
	 */
	mbedtls_x509_crt_verify((mbedtls_x509_crt *) crt, NULL, NULL,
				us->peer_cn, &flags, NULL, NULL);

	return flags & MBEDTLS_X509_BADCERT_CN_MISMATCH;
}

/* Name check of a resumed connection, against the certificate of the
 * connection that established the session
 */
static uint32_t ustream_ssl_check_offered_peer_cn(struct ustream_ssl *us)
{
	struct ustream_mbedtls_ssl *s = us->ssl;
	mbedtls_x509_crt crt;
	uint32_t r = MBEDTLS_X509_BADCERT_CN_MISMATCH;

	mbedtls_x509_crt_init(&crt);
	if (!mbedtls_x509_crt_parse_der(&crt, s->offered_cert, s->offered_cert_len))
		r = ustream_ssl_check_peer_cn(us, &crt);
	mbedtls_x509_crt_free(&crt);

	return r;
}

static void ustream_ssl_verify_cert(struct ustream_ssl *us)
{
	struct ustream_mbedtls_ssl *s = us->ssl;
	const mbedtls_x509_crt *crt;
	uint32_t r;
	bool have_cert;

	r = mbedtls_ssl_get_verify_result(&s->ssl);
	crt = mbedtls_ssl_get_peer_cert(&s->ssl);
	have_cert = crt != NULL;

	if (crt) {
		/* Mbed TLS checks the name against the hostname, which is
		 * server_name. Check it against peer_cn instead, like the
		 * openssl backend, unless both are the same.
		 */
		if (!us->peer_cn || !ssl_name_eq(us->peer_cn, s->hostname)) {
			r &= ~MBEDTLS_X509_BADCERT_CN_MISMATCH;
			r |= ustream_ssl_check_peer_cn(us, crt);
		}
	} else if (s->offered) {
		/* A resumed TLS 1.3 session does not carry the peer
		 * certificate, and the peer is not verified again: Mbed TLS
		 * 4.x reports the verification as skipped, 3.6 a result that
		 * was not saved with the session. Use the result and the
		 * certificate of the connection that established the session
		 * instead.
		 */
		r = s->offered_verify;
		have_cert = s->offered_cert != NULL;
		if (have_cert)
			r |= ustream_ssl_check_offered_peer_cn(us);
	}

	/* Verification was disabled (MBEDTLS_SSL_VERIFY_NONE), which is not an
	 * error, but neither the certificate nor the name were checked. Mbed TLS
	 * 4.x also reports it with the skip flag for clients, while older
	 * versions return 0, so check the configured mode as well.
	 */
	if (us->ctx->authmode == MBEDTLS_SSL_VERIFY_NONE)
		r = MBEDTLS_X509_BADCERT_SKIP_VERIFY;

	/* the name is checked again for resumed connections */
	s->verified = true;
	s->verify = r & ~MBEDTLS_X509_BADCERT_CN_MISMATCH;

	ustream_ssl_report_verify(us, r, have_cert);
}

/* Offer the cached session if it was established with the same peer name.
 * Mbed TLS fails the handshake if the hostname of a TLS 1.3 ticket does not
 * match, and the verification result kept with it only applies to that peer.
 */
static void ustream_ssl_resume_session(struct ustream_ssl *us)
{
	struct ustream_ssl_ctx *ctx = us->ctx;
	struct ustream_mbedtls_ssl *s = us->ssl;
	const char *name = s->hostname ? s->hostname : us->peer_cn;
	mbedtls_ssl_session sess;

	s->started = true;
	if (ctx->server || !name)
		return;

	if (ssl_strdup(&s->hello_name, name))
		return;

	if (!ctx->session_data_len || !ctx->session_name ||
	    strcmp(ctx->session_name, s->hello_name) ||
	    ctx->session_sni != !!s->hostname)
		return;

	if (ssl_memdup(&s->offered_cert, &s->offered_cert_len,
		       ctx->session_cert, ctx->session_cert_len))
		return;

	mbedtls_ssl_session_init(&sess);
	if (mbedtls_ssl_session_load(&sess, ctx->session_data, ctx->session_data_len) == 0 &&
	    mbedtls_ssl_set_session(&s->ssl, &sess) == 0) {
		s->offered = true;
		s->offered_verify = ctx->session_verify;
	} else {
		free(s->offered_cert);
		s->offered_cert = NULL;
		s->offered_cert_len = 0;
	}

	/* mbedtls_ssl_set_session() copies the session */
	mbedtls_ssl_session_free(&sess);
}

__hidden enum ssl_conn_status __ustream_ssl_connect(struct ustream_ssl *us)
{
	struct ustream_mbedtls_ssl *s = us->ssl;
	void *ssl = us->ssl;
	int r;

	/* the peer name is known now, unlike when the session was created */
	if (!s->started)
		ustream_ssl_resume_session(us);

	do {
		r = mbedtls_ssl_handshake(ssl);
		if (r == 0) {
			ustream_ssl_verify_cert(us);
			return U_SSL_OK;
		}

		r = ssl_check_return(us, r);
	} while (r == U_SSL_RETRY);

	return r;
}

static bool ssl_handshake_over(mbedtls_ssl_context *ssl)
{
#if MBEDTLS_VERSION_NUMBER >= 0x03020000
	return mbedtls_ssl_is_handshake_over(ssl);
#elif MBEDTLS_VERSION_MAJOR == 3
	return ssl->MBEDTLS_PRIVATE(state) == MBEDTLS_SSL_HANDSHAKE_OVER;
#else
	return ssl->state == MBEDTLS_SSL_HANDSHAKE_OVER;
#endif
}

__hidden int __ustream_ssl_write(struct ustream_ssl *us, const char *buf, int len)
{
	struct ustream_mbedtls_ssl *s = us->ssl;
	bool handshake_over;
	int ret, max;

	/* After MBEDTLS_ERR_SSL_WANT_WRITE, the data of the call is in a record
	 * that was not sent completely, and the next call with the same data
	 * only sends the rest. Other calls send the rest as well: e.g.
	 * mbedtls_ssl_read() and mbedtls_ssl_write() continue the processing of
	 * a TLS 1.3 session ticket, which flushes the output first, and the
	 * latter then returns MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET. The
	 * next call would take the data for a new record and send it twice, so
	 * report it as written then, as Mbed TLS would have.
	 */
	for (;;) {
		if (s->write_blocked && !s->out_pending) {
			s->write_blocked = false;
			max = mbedtls_ssl_get_max_out_record_payload(&s->ssl);
			if (max > 0 && len > max)
				return max;

			return len;
		}

		/* mbedtls_ssl_write() would continue the handshake first, then
		 * take the data for a new record even if the handshake sent the
		 * record of the blocked call
		 */
		if (s->write_blocked && !ssl_handshake_over(&s->ssl)) {
			ret = mbedtls_ssl_handshake(&s->ssl);
			if (!ret)
				continue;
		} else {
			/* the data is only taken when the handshake is over */
			handshake_over = ssl_handshake_over(&s->ssl);
			ret = mbedtls_ssl_write(&s->ssl, (const unsigned char *) buf, len);
			if (ret > 0) {
				s->write_blocked = false;
				return ret;
			}

			/* mbedtls_ssl_write() only returns 0 for no data */
			if (!ret)
				return -1;

			if (handshake_over && ret == MBEDTLS_ERR_SSL_WANT_WRITE)
				s->write_blocked = true;
		}

		ret = ssl_check_return(us, ret);
		if (ret == U_SSL_RETRY)
			continue;

		if (ret == U_SSL_PENDING)
			return 0;

		return -1;
	}
}

__hidden int __ustream_ssl_read(struct ustream_ssl *us, char *buf, int len)
{
	int ret;

	do {
		ret = mbedtls_ssl_read(us->ssl, (unsigned char *) buf, len);
		if (ret >= 0)
			return ret;

		ret = ssl_check_return(us, ret);
	} while (ret == U_SSL_RETRY);

	return ret;
}

__hidden void __ustream_ssl_set_debug(struct ustream_ssl_ctx *ctx, int level,
				      ustream_ssl_debug_cb cb, void *cb_priv)
{
	ctx->debug_cb = cb;
	ctx->debug_cb_priv = cb_priv;
	mbedtls_ssl_conf_dbg(&ctx->conf, debug_cb, ctx);
#ifdef MBEDTLS_DEBUG_C
	mbedtls_debug_set_threshold(level);
#endif
}

__hidden void *__ustream_ssl_session_new(struct ustream_ssl_ctx *ctx)
{
	struct ustream_mbedtls_ssl *s;

	s = calloc(1, sizeof(*s));
	if (!s)
		return NULL;

	mbedtls_ssl_init(&s->ssl);

	if (mbedtls_ssl_setup(&s->ssl, &ctx->conf)) {
		mbedtls_ssl_free(&s->ssl);
		free(s);
		return NULL;
	}

	return s;
}

__hidden void __ustream_ssl_session_free(struct ustream_ssl *us)
{
	struct ustream_mbedtls_ssl *s = us->ssl;

	mbedtls_ssl_close_notify(&s->ssl);
	mbedtls_ssl_free(&s->ssl);
	free(s->hostname);
	free(s->hello_name);
	free(s->offered_cert);
	free(s);
}

/* Only server_name is passed to Mbed TLS as hostname, so that it is the
 * SNI, as with the openssl backend. peer_cn is checked separately, see
 * ustream_ssl_check_peer_cn().
 */
__hidden void __ustream_ssl_set_server_name(struct ustream_ssl *us)
{
	struct ustream_mbedtls_ssl *s = us->ssl;
	char *name;

	if (ssl_strdup(&name, us->server_name))
		return;

	if (mbedtls_ssl_set_hostname(&s->ssl, name)) {
		free(name);
		return;
	}

	free(s->hostname);
	s->hostname = name;
}
