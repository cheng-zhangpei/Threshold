#include "handshake.h"
#include "device_uuid.h"
#include "config.h"
#include "framing.h"
#include <string.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdio.h>

/*
 * 握手包二进制布局:
 *
 *  v1:
 *  [0]     Magic0    (0x54)
 *  [1]     Magic1    (0x48)
 *  [2]     Version   (0x01)
 *  [3]     UUID_Len
 *  [4..]   UUID      (UUID_Len bytes)
 *  [4+L]   AddrFamily (1 byte)
 *  [5+L]   Port       (2 bytes BE)
 *  [7+L]   IP         (4 or 16 bytes, depending on family)
 *
 *  v2 (追加字段):
 *  [8+L+addr_len]   AuthMode    (1 byte: 0x01=dynamic_key)
 *  [9+L+addr_len]   NonceLen    (2 bytes BE, fixed 32)
 *  [11+L+addr_len]  Nonce       (32 bytes)
 *  [43+L+addr_len]  TokenLen    (2 bytes BE, fixed 32)
 *  [45+L+addr_len]  Token       (32 bytes)
 */

/* ---- 客户端侧：构造并发送 ---- */

int handshake_send(SSL *ssl, const handshake_packet_t *pkt) {
    uint8_t buf[256];
    int off = 0;

    /* Magic + Version */
    buf[off++] = HANDSHAKE_MAGIC_0;
    buf[off++] = HANDSHAKE_MAGIC_1;
    buf[off++] = HANDSHAKE_VERSION;

    /* UUID */
    buf[off++] = pkt->uuid_len;
    memcpy(buf + off, pkt->uuid, pkt->uuid_len);
    off += pkt->uuid_len;

    /* 目标地址 */
    buf[off++] = pkt->addr_family;
    uint16_t net_port = htons(pkt->port);
    memcpy(buf + off, &net_port, 2);
    off += 2;

    if (pkt->addr_family == ADDR_FAMILY_IPV4) {
        inet_pton(AF_INET, pkt->ip, buf + off);
        off += 4;
    } else {
        inet_pton(AF_INET6, pkt->ip, buf + off);
        off += 16;
    }

    /* 通过帧协议发送握手包 */
    if (frame_send(ssl, buf, (uint32_t)off) != 0) {
        fprintf(stderr, "[threshold] handshake send failed\n");
        return -1;
    }

    /* 接收握手响应（只关心 status 字节，无 payload） */
    uint8_t status;
    void *resp_payload = NULL;
    uint32_t resp_len = 0;
    if (frame_recv(ssl, &status, &resp_payload, &resp_len) != 0) {
        fprintf(stderr, "[threshold] handshake recv failed\n");
        return -1;
    }
    free(resp_payload);

    return (int)status;  /* STATUS_OK / BLOCKED / RATE_LIMITED */
}

int handshake_send_v2(SSL *ssl, const handshake_packet_t *pkt,
                       const unsigned char *nonce, int nonce_len,
                       const unsigned char *token, int token_len) {
    uint8_t buf[320];
    int off = 0;

    /* Magic + Version (0x02) */
    buf[off++] = HANDSHAKE_MAGIC_0;
    buf[off++] = HANDSHAKE_MAGIC_1;
    buf[off++] = HANDSHAKE_VERSION_V2;

    /* UUID */
    buf[off++] = pkt->uuid_len;
    memcpy(buf + off, pkt->uuid, pkt->uuid_len);
    off += pkt->uuid_len;

    /* 目标地址 */
    buf[off++] = pkt->addr_family;
    uint16_t net_port = htons(pkt->port);
    memcpy(buf + off, &net_port, 2);
    off += 2;

    if (pkt->addr_family == ADDR_FAMILY_IPV4) {
        inet_pton(AF_INET, pkt->ip, buf + off);
        off += 4;
    } else {
        inet_pton(AF_INET6, pkt->ip, buf + off);
        off += 16;
    }

    /* ── v2 扩展字段 ── */

    /* AuthMode */
    buf[off++] = AUTH_MODE_DYNAMIC_KEY;

    /* NonceLen(2) + Nonce(32) */
    uint16_t nlen = htons((uint16_t)nonce_len);
    memcpy(buf + off, &nlen, 2);
    off += 2;
    memcpy(buf + off, nonce, nonce_len);
    off += nonce_len;

    /* TokenLen(2) + Token(32) */
    uint16_t tlen = htons((uint16_t)token_len);
    memcpy(buf + off, &tlen, 2);
    off += 2;
    memcpy(buf + off, token, token_len);
    off += token_len;

    /* 发送 */
    if (frame_send(ssl, buf, (uint32_t)off) != 0) {
        fprintf(stderr, "[threshold] handshake v2 send failed\n");
        return -1;
    }

    /* 接收响应 */
    uint8_t status;
    void *resp_payload = NULL;
    uint32_t resp_len = 0;
    if (frame_recv(ssl, &status, &resp_payload, &resp_len) != 0) {
        fprintf(stderr, "[threshold] handshake v2 recv failed\n");
        return -1;
    }
    free(resp_payload);

    return (int)status;
}

int handshake_send_v3(SSL *ssl, const handshake_packet_t *pkt,
                      uint8_t auth_mode,
                      const unsigned char *nonce, int nonce_len,
                      const unsigned char *token, int token_len,
                      stream_negotiation_t *negotiation) {
    uint8_t buf[384];
    int off = 0;

    if (!pkt || !negotiation || pkt->uuid_len == 0 || pkt->uuid_len > MAX_UUID_LEN)
        return -1;
    if (auth_mode != AUTH_MODE_MTLS && auth_mode != AUTH_MODE_DYNAMIC_KEY)
        return -1;

    buf[off++] = HANDSHAKE_MAGIC_0;
    buf[off++] = HANDSHAKE_MAGIC_1;
    buf[off++] = HANDSHAKE_VERSION_V3;
    buf[off++] = pkt->uuid_len;
    memcpy(buf + off, pkt->uuid, pkt->uuid_len);
    off += pkt->uuid_len;

    buf[off++] = pkt->addr_family;
    uint16_t net_port = htons(pkt->port);
    memcpy(buf + off, &net_port, sizeof(net_port));
    off += (int)sizeof(net_port);
    if (pkt->addr_family == ADDR_FAMILY_IPV4) {
        if (inet_pton(AF_INET, pkt->ip, buf + off) != 1) return -1;
        off += 4;
    } else if (pkt->addr_family == ADDR_FAMILY_IPV6) {
        if (inet_pton(AF_INET6, pkt->ip, buf + off) != 1) return -1;
        off += 16;
    } else {
        return -1;
    }

    buf[off++] = auth_mode;
    uint32_t caps = htonl(STREAM_REQUIRED_CAPS);
    memcpy(buf + off, &caps, sizeof(caps));
    off += (int)sizeof(caps);
    caps = htonl(STREAM_OPTIONAL_CAPS);
    memcpy(buf + off, &caps, sizeof(caps));
    off += (int)sizeof(caps);

    int auth_len = 0;
    if (auth_mode == AUTH_MODE_DYNAMIC_KEY) {
        if (!nonce || !token || nonce_len != DYNKEY_PROTOCOL_NONCE_LEN ||
            token_len != DYNKEY_PROTOCOL_TOKEN_LEN) {
            return -1;
        }
        auth_len = 2 + nonce_len + 2 + token_len;
    }
    uint16_t net_auth_len = htons((uint16_t)auth_len);
    memcpy(buf + off, &net_auth_len, sizeof(net_auth_len));
    off += (int)sizeof(net_auth_len);
    if (auth_mode == AUTH_MODE_DYNAMIC_KEY) {
        uint16_t net_len = htons((uint16_t)nonce_len);
        memcpy(buf + off, &net_len, sizeof(net_len));
        off += (int)sizeof(net_len);
        memcpy(buf + off, nonce, (size_t)nonce_len);
        off += nonce_len;
        net_len = htons((uint16_t)token_len);
        memcpy(buf + off, &net_len, sizeof(net_len));
        off += (int)sizeof(net_len);
        memcpy(buf + off, token, (size_t)token_len);
        off += token_len;
    }

    if (frame_send(ssl, buf, (uint32_t)off) != 0)
        return -1;

    uint8_t status = STATUS_ERROR;
    void *payload = NULL;
    uint32_t payload_len = 0;
    if (frame_recv(ssl, &status, &payload, &payload_len) != 0)
        return -1;
    if (status != STATUS_OK) {
        free(payload);
        return (int)status;
    }
    if (!payload || payload_len != 11) {
        free(payload);
        return -1;
    }

    const uint8_t *p = (const uint8_t *)payload;
    if (p[0] != HANDSHAKE_MAGIC_0 || p[1] != HANDSHAKE_MAGIC_1 ||
        p[2] != STREAM_TRANSPORT_VERSION) {
        free(payload);
        return -1;
    }
    uint32_t net_selected;
    uint32_t net_max_chunk;
    memcpy(&net_selected, p + 3, sizeof(net_selected));
    memcpy(&net_max_chunk, p + 7, sizeof(net_max_chunk));
    negotiation->transport_version = p[2];
    negotiation->selected_capabilities = ntohl(net_selected);
    negotiation->max_chunk_size = ntohl(net_max_chunk);
    free(payload);

    if ((negotiation->selected_capabilities & STREAM_REQUIRED_CAPS) != STREAM_REQUIRED_CAPS ||
        (negotiation->selected_capabilities & ~(STREAM_REQUIRED_CAPS | STREAM_OPTIONAL_CAPS)) != 0 ||
        negotiation->max_chunk_size == 0 || negotiation->max_chunk_size > MAX_FRAME_PAYLOAD) {
        return -1;
    }
    return STATUS_OK;
}

/* ---- 服务端侧：解析 ---- */

int handshake_parse(const void *data, uint32_t len, handshake_packet_t *out) {
    const uint8_t *p = (const uint8_t *)data;
    int off = 0;

    if (len < 4) return -1;

    /* Magic */
    if (p[off++] != HANDSHAKE_MAGIC_0) return -1;
    if (p[off++] != HANDSHAKE_MAGIC_1) return -1;
    /* Version */
    if (p[off++] != HANDSHAKE_VERSION) return -1;
    /* UUID */
    uint8_t uuid_len = p[off++];
    if (off + uuid_len > (int)len) return -1;
    memcpy(out->uuid, p + off, uuid_len);
    out->uuid[uuid_len] = '\0';
    out->uuid_len = uuid_len;
    off += uuid_len;

    /* 地址 */
    if (off + 3 > (int)len) return -1;
    out->addr_family = p[off++];
    memcpy(&out->port, p + off, 2);
    out->port = ntohs(out->port);
    off += 2;

    if (out->addr_family == ADDR_FAMILY_IPV4) {
        if (off + 4 > (int)len) return -1;
        inet_ntop(AF_INET, p + off, out->ip, sizeof(out->ip));
        off += 4;
    } else if (out->addr_family == ADDR_FAMILY_IPV6) {
        if (off + 16 > (int)len) return -1;
        inet_ntop(AF_INET6, p + off, out->ip, sizeof(out->ip));
        off += 16;
    } else {
        return -1;
    }

    return 0;
}
