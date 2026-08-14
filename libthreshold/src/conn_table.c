#define _GNU_SOURCE
#include "conn_table.h"
#include "protocol.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static conn_entry_t g_table[CONN_TABLE_MAX_FD];
static pthread_mutex_t g_table_lock = PTHREAD_MUTEX_INITIALIZER;

void conn_table_init(void) {
    pthread_mutex_lock(&g_table_lock);
    for (int i = 0; i < CONN_TABLE_MAX_FD; i++) {
        conn_entry_t *entry = &g_table[i];
        memset(entry, 0, offsetof(conn_entry_t, io_lock));
        pthread_mutex_init(&entry->io_lock, NULL);
        pthread_mutex_init(&entry->send_lock, NULL);
        pthread_mutex_init(&entry->recv_lock, NULL);
    }
    pthread_mutex_unlock(&g_table_lock);
}

conn_entry_t *conn_table_get(int fd) {
    if (fd < 0 || fd >= CONN_TABLE_MAX_FD) return NULL;
    pthread_mutex_lock(&g_table_lock);
    conn_entry_t *entry = g_table[fd].active ? &g_table[fd] : NULL;
    pthread_mutex_unlock(&g_table_lock);
    return entry;
}

int conn_table_set(int fd, SSL *ssl,
                   const struct sockaddr *orig_addr, socklen_t orig_addrlen,
                   uint32_t max_chunk_size, int app_nonblocking) {
    if (fd < 0 || fd >= CONN_TABLE_MAX_FD || !ssl || !orig_addr ||
        orig_addrlen > sizeof(struct sockaddr_storage) || max_chunk_size == 0) {
        return -1;
    }

    pthread_mutex_lock(&g_table_lock);
    conn_entry_t *entry = &g_table[fd];
    if (entry->active) {
        pthread_mutex_unlock(&g_table_lock);
        return -1;
    }
    entry->active = 1;
    entry->fd = fd;
    entry->ssl = ssl;
    entry->orig_addrlen = orig_addrlen;
    memcpy(&entry->orig_addr, orig_addr, orig_addrlen);
    entry->recv_buf = NULL;
    entry->recv_buf_len = 0;
    entry->recv_buf_pos = 0;
    entry->tls_buf = NULL;
    entry->tls_buf_len = 0;
    entry->tls_buf_cap = 0;
    entry->max_chunk_size = max_chunk_size;
    entry->app_nonblocking = app_nonblocking;
    entry->local_fin = 0;
    entry->peer_eof = 0;
    pthread_mutex_unlock(&g_table_lock);
    return 0;
}

static int entry_active(conn_entry_t *entry) {
    return __atomic_load_n(&entry->active, __ATOMIC_ACQUIRE);
}

static int wait_for_ssl(conn_entry_t *entry, short events, int nonblocking) {
    if (nonblocking) {
        errno = EAGAIN;
        return -1;
    }
    struct pollfd pfd = {.fd = entry->fd, .events = events};
    for (;;) {
        if (!entry_active(entry)) {
            errno = EBADF;
            return -1;
        }
        int result = poll(&pfd, 1, -1);
        if (result > 0) return 0;
        if (result < 0 && errno == EINTR) continue;
        if (result == 0) continue;
        return -1;
    }
}

static int ssl_write_all(conn_entry_t *entry, const unsigned char *buf, size_t len) {
    size_t offset = 0;
    while (offset < len) {
        if (!entry_active(entry)) {
            errno = EPIPE;
            return -1;
        }
        size_t remaining = len - offset;
        int request = remaining > INT_MAX ? INT_MAX : (int)remaining;
        pthread_mutex_lock(&entry->io_lock);
        if (!entry_active(entry) || entry->ssl == NULL) {
            pthread_mutex_unlock(&entry->io_lock);
            errno = EPIPE;
            return -1;
        }
        int written = SSL_write(entry->ssl, buf + offset, request);
        int ssl_error = written > 0 ? SSL_ERROR_NONE : SSL_get_error(entry->ssl, written);
        pthread_mutex_unlock(&entry->io_lock);

        if (written > 0) {
            offset += (size_t)written;
            continue;
        }
        if (ssl_error == SSL_ERROR_WANT_READ) {
            if (wait_for_ssl(entry, POLLIN, 0) != 0) return -1;
            continue;
        }
        if (ssl_error == SSL_ERROR_WANT_WRITE) {
            if (wait_for_ssl(entry, POLLOUT, 0) != 0) return -1;
            continue;
        }
        errno = EPIPE;
        return -1;
    }
    return 0;
}

int conn_entry_send(conn_entry_t *entry, const void *payload, size_t len) {
    if (!entry || (!payload && len != 0)) {
        errno = EINVAL;
        return -1;
    }
    if (len == 0) return 0;
	pthread_mutex_lock(&entry->send_lock);
	int result = 0;
	if (entry->local_fin) {
		errno = EPIPE;
		result = -1;
	} else {
		size_t offset = 0;
		while (offset < len) {
			size_t remaining = len - offset;
			uint32_t chunk_len = remaining > entry->max_chunk_size
				? entry->max_chunk_size : (uint32_t)remaining;
			uint32_t net_len = htonl(chunk_len);
			if (ssl_write_all(entry, (const unsigned char *)&net_len, sizeof(net_len)) != 0 ||
				ssl_write_all(entry, (const unsigned char *)payload + offset, chunk_len) != 0) {
				result = -1;
				break;
			}
			offset += chunk_len;
		}
	}
	pthread_mutex_unlock(&entry->send_lock);
	return result;
}

int conn_entry_send_fin(conn_entry_t *entry) {
    if (!entry) {
        errno = EINVAL;
        return -1;
    }
    pthread_mutex_lock(&entry->send_lock);
    if (entry->local_fin) {
        pthread_mutex_unlock(&entry->send_lock);
        return 0;
    }
    static const unsigned char fin_frame[4] = {0, 0, 0, 0};
    int result = ssl_write_all(entry, fin_frame, sizeof(fin_frame));
    if (result == 0) entry->local_fin = 1;
    pthread_mutex_unlock(&entry->send_lock);
    return result;
}

static ssize_t ssl_read_some(conn_entry_t *entry, unsigned char *buf, size_t len,
                             int nonblocking) {
    for (;;) {
        if (!entry_active(entry)) {
            errno = EBADF;
            return -1;
        }
        int request = len > INT_MAX ? INT_MAX : (int)len;
        pthread_mutex_lock(&entry->io_lock);
        if (!entry_active(entry) || entry->ssl == NULL) {
            pthread_mutex_unlock(&entry->io_lock);
            errno = EBADF;
            return -1;
        }
        int received = SSL_read(entry->ssl, buf, request);
        int ssl_error = received > 0 ? SSL_ERROR_NONE : SSL_get_error(entry->ssl, received);
        pthread_mutex_unlock(&entry->io_lock);

        if (received > 0) return received;
        if (ssl_error == SSL_ERROR_ZERO_RETURN) return 0;
        if (ssl_error == SSL_ERROR_WANT_READ) {
            if (wait_for_ssl(entry, POLLIN, nonblocking) != 0) return -1;
            continue;
        }
        if (ssl_error == SSL_ERROR_WANT_WRITE) {
            if (wait_for_ssl(entry, POLLOUT, nonblocking) != 0) return -1;
            continue;
        }
        errno = ECONNRESET;
        return -1;
    }
}

static int append_tls_bytes(conn_entry_t *entry, const unsigned char *data, size_t len) {
    if (len > SIZE_MAX - entry->tls_buf_len) {
        errno = EOVERFLOW;
        return -1;
    }
    size_t needed = entry->tls_buf_len + len;
    if (needed > entry->tls_buf_cap) {
        size_t cap = entry->tls_buf_cap == 0 ? 16384 : entry->tls_buf_cap;
        while (cap < needed) {
            if (cap > SIZE_MAX / 2) {
                errno = EOVERFLOW;
                return -1;
            }
            cap *= 2;
        }
        unsigned char *grown = realloc(entry->tls_buf, cap);
        if (!grown) {
            errno = ENOMEM;
            return -1;
        }
        entry->tls_buf = grown;
        entry->tls_buf_cap = cap;
    }
    memcpy(entry->tls_buf + entry->tls_buf_len, data, len);
    entry->tls_buf_len += len;
    return 0;
}

static int decode_next_frame(conn_entry_t *entry) {
    for (;;) {
        if (entry->tls_buf_len >= 5) {
            uint32_t net_len;
            memcpy(&net_len, entry->tls_buf + 1, sizeof(net_len));
            uint32_t payload_len = ntohl(net_len);
            if (payload_len > entry->max_chunk_size) {
                errno = EMSGSIZE;
                return -1;
            }
            size_t frame_len = 5 + (size_t)payload_len;
            if (entry->tls_buf_len >= frame_len) {
                uint8_t status = entry->tls_buf[0];
                free(entry->recv_buf);
                entry->recv_buf = NULL;
                entry->recv_buf_len = 0;
                entry->recv_buf_pos = 0;
                if (payload_len > 0) {
                    entry->recv_buf = malloc(payload_len);
                    if (!entry->recv_buf) {
                        errno = ENOMEM;
                        return -1;
                    }
                    memcpy(entry->recv_buf, entry->tls_buf + 5, payload_len);
                    entry->recv_buf_len = payload_len;
                }
                size_t remaining = entry->tls_buf_len - frame_len;
                memmove(entry->tls_buf, entry->tls_buf + frame_len, remaining);
                entry->tls_buf_len = remaining;

                if (status == STATUS_OK) {
                    if (payload_len == 0) continue;
                    return 1;
                }
                if (status == STATUS_EOF && payload_len == 0) {
                    entry->peer_eof = 1;
                    return 0;
                }
                if (status == STATUS_RATE_LIMITED) errno = EAGAIN;
                else if (status == STATUS_BLOCKED || status == STATUS_AUTH_FAILED) errno = EACCES;
                else errno = ECONNRESET;
                return -1;
            }
        }

        unsigned char chunk[16384];
        ssize_t received = ssl_read_some(entry, chunk, sizeof(chunk), entry->app_nonblocking);
        if (received <= 0) {
            if (received == 0) entry->peer_eof = 1;
            return (int)received;
        }
        if (append_tls_bytes(entry, chunk, (size_t)received) != 0) return -1;
		/* One SSL_read can contain the tail of one frame plus complete following
		 * frames. Keep one read of slack; each frame is validated when decoded. */
		if (entry->tls_buf_len > (size_t)entry->max_chunk_size + 5 + sizeof(chunk)) {
			errno = EMSGSIZE;
			return -1;
        }
    }
}

ssize_t conn_entry_recv(conn_entry_t *entry, void *buf, size_t len, int flags) {
    if (!entry || (!buf && len != 0)) {
        errno = EINVAL;
        return -1;
    }
    if (len == 0) return 0;
    if (flags & MSG_OOB) {
        errno = EOPNOTSUPP;
        return -1;
    }

    pthread_mutex_lock(&entry->recv_lock);
    int saved_nonblocking = entry->app_nonblocking;
    if (flags & MSG_DONTWAIT) entry->app_nonblocking = 1;
    while ((!entry->recv_buf || entry->recv_buf_pos >= entry->recv_buf_len) && !entry->peer_eof) {
        int decoded = decode_next_frame(entry);
        if (decoded <= 0) {
            entry->app_nonblocking = saved_nonblocking;
            pthread_mutex_unlock(&entry->recv_lock);
            return decoded;
        }
    }
    entry->app_nonblocking = saved_nonblocking;
    if (entry->peer_eof && (!entry->recv_buf || entry->recv_buf_pos >= entry->recv_buf_len)) {
        pthread_mutex_unlock(&entry->recv_lock);
        return 0;
    }

    size_t available = entry->recv_buf_len - entry->recv_buf_pos;
    size_t copied = len < available ? len : available;
    memcpy(buf, entry->recv_buf + entry->recv_buf_pos, copied);
    if (!(flags & MSG_PEEK)) {
        entry->recv_buf_pos += (uint32_t)copied;
        if (entry->recv_buf_pos >= entry->recv_buf_len) {
            free(entry->recv_buf);
            entry->recv_buf = NULL;
            entry->recv_buf_len = 0;
            entry->recv_buf_pos = 0;
        }
    }
    pthread_mutex_unlock(&entry->recv_lock);
    return (ssize_t)copied;
}

void conn_table_remove(int fd) {
    if (fd < 0 || fd >= CONN_TABLE_MAX_FD) return;

    pthread_mutex_lock(&g_table_lock);
    conn_entry_t *entry = &g_table[fd];
    if (!entry->active) {
        pthread_mutex_unlock(&g_table_lock);
        return;
    }
    __atomic_store_n(&entry->active, 0, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_table_lock);

    shutdown(fd, SHUT_RDWR);
    pthread_mutex_lock(&entry->send_lock);
    pthread_mutex_lock(&entry->recv_lock);
    pthread_mutex_lock(&entry->io_lock);
    if (entry->ssl) {
        SSL_free(entry->ssl);
        entry->ssl = NULL;
    }
    free(entry->recv_buf);
    entry->recv_buf = NULL;
    entry->recv_buf_len = 0;
    entry->recv_buf_pos = 0;
    free(entry->tls_buf);
    entry->tls_buf = NULL;
    entry->tls_buf_len = 0;
    entry->tls_buf_cap = 0;
    entry->peer_eof = 1;
    pthread_mutex_unlock(&entry->io_lock);
    pthread_mutex_unlock(&entry->recv_lock);
    pthread_mutex_unlock(&entry->send_lock);
}

int conn_table_is_proxied(int fd) {
    if (fd < 0 || fd >= CONN_TABLE_MAX_FD) return 0;
    pthread_mutex_lock(&g_table_lock);
    int active = g_table[fd].active;
    pthread_mutex_unlock(&g_table_lock);
    return active;
}
