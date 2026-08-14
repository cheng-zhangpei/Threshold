#ifndef LIBTHRESHOLD_DYNKEY_H
#define LIBTHRESHOLD_DYNKEY_H

#include <stdint.h>
#include <time.h>

/*
 * 动态密钥模块
 *
 * 通过环境变量配置:
 *   THRESHOLD_AUTH_MODE        "mtls" 或 "dynamic_key"
 *   THRESHOLD_MASTER_SECRET    master_secret 字符串
 *   THRESHOLD_ROTATION_SECONDS 轮换周期（秒），默认 60
 */

#define DYNKEY_ENV_AUTH_MODE        "THRESHOLD_AUTH_MODE"
#define DYNKEY_ENV_MASTER_SECRET    "THRESHOLD_MASTER_SECRET"
#define DYNKEY_ENV_ROTATION_SECONDS "THRESHOLD_ROTATION_SECONDS"

#define DYNKEY_NONCE_LEN  32
#define DYNKEY_TOKEN_LEN  32
#define DYNKEY_DEFAULT_ROTATION 60

typedef struct {
    char   master_secret[256];
    int    rotation_seconds;
    int    loaded;
} dynkey_ctx_t;

/* 初始化动态密钥上下文（从环境变量读取）
 * 返回 0 成功，-1 失败 */
int dynkey_init(dynkey_ctx_t *ctx);

/* 获取当前时间桶 */
int64_t dynkey_current_bucket(dynkey_ctx_t *ctx);

/* 计算 session_key = HMAC-SHA256(master_secret, "uuid:bucket")
 * key_out 必须至少 32 字节
 * 返回 32 成功，-1 失败 */
int dynkey_derive_key(dynkey_ctx_t *ctx, const char *uuid,
                       int64_t bucket, unsigned char *key_out);

/* 计算 token = HMAC-SHA256(session_key, nonce)
 * token_out 必须至少 32 字节
 * 返回 32 成功，-1 失败 */
int dynkey_compute_token(dynkey_ctx_t *ctx, const char *uuid,
                          const unsigned char *nonce, int nonce_len,
                          unsigned char *token_out);

/* 获取当前认证模式字符串（"mtls" 或 "dynamic_key"）
 * 未设置时返回 "mtls" */
const char *dynkey_get_auth_mode(void);

/* 是否为动态密钥模式 */
int dynkey_is_dynkey_mode(void);

/* 获取全局上下文（懒加载） */
dynkey_ctx_t *dynkey_get_ctx(void);

#endif /* LIBTHRESHOLD_DYNKEY_H */
