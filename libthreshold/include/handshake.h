#ifndef LIBTHRESHOLD_HANDSHAKE_H
#define LIBTHRESHOLD_HANDSHAKE_H

#include "protocol.h"
#include <openssl/ssl.h>

/*
 * 构造握手包并发送（客户端调用）
 * v1: 用于 mTLS 模式
 * 返回 STATUS_OK / STATUS_BLOCKED / STATUS_RATE_LIMITED / -1
 */
int handshake_send(SSL *ssl, const handshake_packet_t *pkt);

/*
 * 构造 v2 握手包并发送（动态密钥模式）
 * 在 v1 基础上追加 AuthMode + Nonce + Token
 * 返回 STATUS_OK / STATUS_BLOCKED / STATUS_AUTH_FAILED / -1
 */
int handshake_send_v2(SSL *ssl, const handshake_packet_t *pkt,
                       const unsigned char *nonce, int nonce_len,
                       const unsigned char *token, int token_len);

/* Stream V1 v3 handshake. auth_mode is AUTH_MODE_MTLS or
 * AUTH_MODE_DYNAMIC_KEY. On STATUS_OK, negotiation is fully validated. */
int handshake_send_v3(SSL *ssl, const handshake_packet_t *pkt,
                      uint8_t auth_mode,
                      const unsigned char *nonce, int nonce_len,
                      const unsigned char *token, int token_len,
                      stream_negotiation_t *negotiation);

/*
 * 从二进制数据解析握手包（服务端调用，预留）
 * 返回 0 成功，-1 解析失败
 */
int handshake_parse(const void *data, uint32_t len, handshake_packet_t *out);

#endif
