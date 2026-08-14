#include "tls_ctx.h"
#include "config.h"
#include "dynkey.h"
#include <stdio.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <arpa/inet.h>

static SSL_CTX *g_ssl_ctx = NULL;

int tls_ctx_init(void) {
    threshold_config_t *cfg = config_get();

    /* TLS 1.2+ 客户端方法 */
    g_ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!g_ssl_ctx) {
        fprintf(stderr, "[threshold] SSL_CTX_new failed\n");
        return -1;
    }

    /* 最低版本 */
    SSL_CTX_set_min_proto_version(g_ssl_ctx, TLS1_2_VERSION);

    /* ─── 加载 CA 证书（验证服务端证书）─── */
	if (cfg->ca_cert_path[0] == '\0' ||
		SSL_CTX_load_verify_locations(g_ssl_ctx, cfg->ca_cert_path, NULL) != 1) {
		fprintf(stderr, "[threshold] TLS: valid CA certificate is required: %s\n",
				cfg->ca_cert_path);
		ERR_print_errors_fp(stderr);
		SSL_CTX_free(g_ssl_ctx);
		g_ssl_ctx = NULL;
		return -1;
	}
	SSL_CTX_set_verify(g_ssl_ctx, SSL_VERIFY_PEER, NULL);
	fprintf(stderr, "[threshold] TLS: server cert verification enabled (CA=%s)\n",
			cfg->ca_cert_path);

    /* ─── 加载客户端证书 + 私钥（mTLS，向服务端证明身份）─── */
	if (!dynkey_is_dynkey_mode()) {
		if (cfg->client_cert_path[0] == '\0' || cfg->client_key_path[0] == '\0') {
			fprintf(stderr, "[threshold] TLS: mTLS mode requires client certificate and key\n");
			SSL_CTX_free(g_ssl_ctx);
			g_ssl_ctx = NULL;
			return -1;
		}
		/* 加载客户端证书 */
		if (SSL_CTX_use_certificate_file(g_ssl_ctx, cfg->client_cert_path,
										 SSL_FILETYPE_PEM) != 1) {
			fprintf(stderr, "[threshold] failed to load client cert: %s\n",
					cfg->client_cert_path);
			ERR_print_errors_fp(stderr);
			SSL_CTX_free(g_ssl_ctx);
			g_ssl_ctx = NULL;
			return -1;
		}

        /* 加载客户端私钥 */
        if (SSL_CTX_use_PrivateKey_file(g_ssl_ctx, cfg->client_key_path,
                                         SSL_FILETYPE_PEM) != 1) {
			fprintf(stderr, "[threshold] failed to load client key: %s\n",
                    cfg->client_key_path);
            ERR_print_errors_fp(stderr);
			SSL_CTX_free(g_ssl_ctx);
			g_ssl_ctx = NULL;
			return -1;
        }

        /* 验证私钥和证书是否匹配 */
        if (SSL_CTX_check_private_key(g_ssl_ctx) != 1) {
			fprintf(stderr, "[threshold] client cert and key do not match\n");
            ERR_print_errors_fp(stderr);
			SSL_CTX_free(g_ssl_ctx);
			g_ssl_ctx = NULL;
			return -1;
		}
		fprintf(stderr, "[threshold] TLS: mTLS enabled (cert=%s)\n",
				cfg->client_cert_path);
	} else {
		fprintf(stderr, "[threshold] TLS: dynamic-key client authentication enabled\n");
	}

    return 0;
}

SSL *tls_connect(int fd) {
    if (!g_ssl_ctx) return NULL;

    SSL *ssl = SSL_new(g_ssl_ctx);
    if (!ssl) return NULL;

    SSL_set_fd(ssl, fd);

    /* 设置 SNI（Server Name Indication） */
    threshold_config_t *cfg = config_get();
	SSL_set_tlsext_host_name(ssl, cfg->proxy_host);
	struct in_addr ipv4;
	struct in6_addr ipv6;
	X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
	if (inet_pton(AF_INET, cfg->proxy_host, &ipv4) == 1 ||
		inet_pton(AF_INET6, cfg->proxy_host, &ipv6) == 1) {
		if (X509_VERIFY_PARAM_set1_ip_asc(param, cfg->proxy_host) != 1) {
			SSL_free(ssl);
			return NULL;
		}
	} else if (SSL_set1_host(ssl, cfg->proxy_host) != 1) {
		SSL_free(ssl);
		return NULL;
	}

    /* 执行 TLS 握手 */
	if (SSL_connect(ssl) != 1) {
        fprintf(stderr, "[threshold] TLS handshake failed: %s\n",
                ERR_error_string(ERR_get_error(), NULL));
        SSL_free(ssl);
        return NULL;
	}
	if (SSL_get_verify_result(ssl) != X509_V_OK) {
		fprintf(stderr, "[threshold] TLS certificate verification failed: %ld\n",
				SSL_get_verify_result(ssl));
		SSL_free(ssl);
		return NULL;
	}

    return ssl;
}

void tls_ctx_cleanup(void) {
    if (g_ssl_ctx) {
        SSL_CTX_free(g_ssl_ctx);
        g_ssl_ctx = NULL;
    }
}
