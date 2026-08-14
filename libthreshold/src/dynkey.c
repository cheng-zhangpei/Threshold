#include "dynkey.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>

static dynkey_ctx_t g_dynkey_ctx;
static int g_dynkey_loaded = 0;

int dynkey_init(dynkey_ctx_t *ctx) {
    const char *secret = getenv(DYNKEY_ENV_MASTER_SECRET);
    if (!secret || secret[0] == '\0') {
        fprintf(stderr, "[threshold] dynkey: %s not set\n",
                DYNKEY_ENV_MASTER_SECRET);
        return -1;
    }
    strncpy(ctx->master_secret, secret, sizeof(ctx->master_secret) - 1);
    ctx->master_secret[sizeof(ctx->master_secret) - 1] = '\0';

    const char *rot = getenv(DYNKEY_ENV_ROTATION_SECONDS);
    ctx->rotation_seconds = rot ? atoi(rot) : DYNKEY_DEFAULT_ROTATION;
    if (ctx->rotation_seconds <= 0)
        ctx->rotation_seconds = DYNKEY_DEFAULT_ROTATION;

    ctx->loaded = 1;
    fprintf(stderr, "[threshold] dynkey: initialized, rotation=%ds\n",
            ctx->rotation_seconds);
    return 0;
}

int64_t dynkey_current_bucket(dynkey_ctx_t *ctx) {
    return (int64_t)time(NULL) / ctx->rotation_seconds;
}

int dynkey_derive_key(dynkey_ctx_t *ctx, const char *uuid,
                       int64_t bucket, unsigned char *key_out) {
    char payload[320];
    int len = snprintf(payload, sizeof(payload), "%s:%ld",
                       uuid, (long)bucket);

    unsigned int md_len = 0;
    unsigned char *result = HMAC(EVP_sha256(),
                                ctx->master_secret,
                                (int)strlen(ctx->master_secret),
                                (unsigned char *)payload,
                                (size_t)len,
                                key_out, &md_len);
    if (result == NULL)
        return -1;
    return (int)md_len;
}

int dynkey_compute_token(dynkey_ctx_t *ctx, const char *uuid,
                          const unsigned char *nonce, int nonce_len,
                          unsigned char *token_out) {
    unsigned char session_key[32];
    if (dynkey_derive_key(ctx, uuid,
                          dynkey_current_bucket(ctx),
                          session_key) != 32) {
        return -1;
    }

    unsigned int md_len = 0;
    unsigned char *result = HMAC(EVP_sha256(),
                                session_key, 32,
                                nonce, (size_t)nonce_len,
                                token_out, &md_len);
    if (result == NULL)
        return -1;
    return (int)md_len;
}

const char *dynkey_get_auth_mode(void) {
    const char *mode = getenv(DYNKEY_ENV_AUTH_MODE);
    if (!mode || mode[0] == '\0')
        return "mtls";
    return mode;
}

int dynkey_is_dynkey_mode(void) {
    const char *mode = dynkey_get_auth_mode();
    return (strcmp(mode, "dynamic_key") == 0);
}

dynkey_ctx_t *dynkey_get_ctx(void) {
    if (!g_dynkey_loaded) {
        if (dynkey_init(&g_dynkey_ctx) != 0) {
            fprintf(stderr, "[threshold] dynkey: init failed, "
                    "dynamic key auth will not work\n");
        }
        g_dynkey_loaded = 1;
    }
    return &g_dynkey_ctx;
}
