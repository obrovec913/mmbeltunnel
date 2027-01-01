/*
 * mmbeltunnel - protected TCP tunnel over BTLS (STB 34.101.65 / STB 34.101.90)
 *
 * The program forwards a plain TCP service (for example PostgreSQL or MySQL)
 * through a TLS connection protected by the Belarusian BTLS ciphersuites.
 * Cryptography is provided by the bee2evp OpenSSL engine (bee2 + bign + bash).
 *
 * Modes:
 *   -en / --client   listen on a local port and forward to a remote BTLS server
 *   -de / --server   accept BTLS connections and forward to a local service
 *
 * The old -en/-de names are kept for compatibility.  Historically -en was the
 * "encrypting" side (client) and -de the "decrypting" side (server).
 *
 * Build against OpenSSL 3.x:
 *   gcc -O2 -Wall -Wextra -o mmbeltunnel tunnel.c \
 *       -lssl -lcrypto -lconfig -lpthread
 */

#define _GNU_SOURCE 1

#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN 1
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET socket_t;
typedef int socklen_t;
#define SOCK_INVALID INVALID_SOCKET
#define sock_close closesocket
#define sock_errno() WSAGetLastError()
#define SOCK_EWOULDBLOCK WSAEWOULDBLOCK
#define SOCK_EINPROGRESS WSAEINPROGRESS
#define SOCK_EINTR WSAEINTR
#define SOCK_ENOTSOCK WSAENOTSOCK
#define SEND_FLAGS 0
#define SHUT_BOTH SD_BOTH
#define SHUT_WRITE SD_SEND
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int socket_t;
#define SOCK_INVALID (-1)
#define sock_close close
#define sock_errno() errno
#define SOCK_EWOULDBLOCK EWOULDBLOCK
#define SOCK_EINPROGRESS EINPROGRESS
#define SOCK_EINTR EINTR
#define SOCK_ENOTSOCK ENOTSOCK
#define SEND_FLAGS MSG_NOSIGNAL
#define SHUT_BOTH SHUT_RDWR
#define SHUT_WRITE SHUT_WR
#endif

#include <openssl/crypto.h>
#include <openssl/engine.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <libconfig.h>

#define MMPROG_NAME "mmbeltunnel"
#define MMPROG_VERSION "3.0"
#define MAX_CONNECTIONS 4096
#define RELAY_BUF_SIZE 16384
#define DEFAULT_HANDSHAKE_TIMEOUT_S 10
#define RELAY_DRAIN_TIMEOUT_MS 5000
#define POLL_TIMEOUT_MS 1000
#define MAX_IDENTITIES 32
#define MAX_ACL_RULES 32
#define MAX_PADDING_BUCKETS 16

/* ------------------------------------------------------------------------- */
/* Configuration                                                             */
/* ------------------------------------------------------------------------- */

typedef enum
{
    MODE_NONE = 0,
    MODE_CLIENT,
    MODE_SERVER
} AppMode;

typedef enum
{
    AUTH_PSK = 0,
    AUTH_CERT,
    AUTH_ESIM
} AuthMode;

static const char *auth_mode_name(int mode)
{
    switch (mode)
    {
    case AUTH_PSK:
        return "psk";
    case AUTH_CERT:
        return "cert";
    case AUTH_ESIM:
        return "esim";
    default:
        return "unknown";
    }
}

typedef struct
{
    char name[128];
    char psk_secret[512];
    unsigned char psk[64];
    size_t psk_len;
    /* eSIM/mTLS: bind the identity to the client certificate. */
    char cert_cn[256];
    char cert_fingerprint[65]; /* lowercase hex SHA-256, empty = not checked */
    /* Second factor: per-device challenge-response secret (HMAC-SHA256). */
    char mfa_secret[512];
    unsigned char mfa_key[64];
    size_t mfa_key_len;
    /* Third factor: TOTP (RFC 6238, HMAC-SHA256, 30 s, 6 digits). */
    char totp_secret[512];
    unsigned char totp_key[64];
    size_t totp_key_len;
    /* Fourth factor: PIN/password verifier (PBKDF2-HMAC-SHA256). */
    int pin_iterations;
    unsigned char pin_salt[32];
    size_t pin_salt_len;
    unsigned char pin_key[32];
    /* Fifth factor: device binding + source network allowlist. */
    char device_id[128];
    char source_ips[MAX_ACL_RULES][80];
    int source_ip_count;
    char allow[MAX_ACL_RULES][160];
    int allow_count;
    char target_host[256];
    int target_port;
    int max_connections;
} IdentityCfg;

typedef struct
{
    AppMode mode;
    char config_path[512];

    /* Listener (client local port or server BTLS port). */
    char bind_addr[64];
    int listen_port;

    /* Multiple PSK identities (server) / selected identity (client). */
    IdentityCfg identities[MAX_IDENTITIES];
    int identity_count;

    /* Client: local SOCKS5 listener; optional fixed target request. */
    int socks5;
    char client_target_host[256];
    int client_target_port;

    /* Admin HTTP endpoint (metrics, health, reload). */
    char admin_listen[128];

    /* Multiplexing / traffic shaping. */
    int multiplex;
    int mux_max_sessions;
    int mux_max_streams;
    int mux_window;
    int mux_keepalive_ms;
    int mux_timeout_ms;
    int padding;
    int padding_buckets[MAX_PADDING_BUCKETS];
    int padding_bucket_count;
    int cover_traffic;
    int cover_interval_ms;
    int cover_min_bytes;
    int cover_max_bytes;
    int jitter_ms;

    /* Client: remote BTLS server. */
    char remote_host[256];
    int remote_port;

    /* Server: local plaintext service (database, HTTP, ...). */
    char target_host[256];
    int target_port;

    /* BTLS settings. */
    char cert_file[512];
    char key_file[512];
    char ca_file[512];
    char server_name[256];       /* client: expected server cert name (SNI/verify) */
    char psk_secret[512];
    unsigned char psk[64];
    size_t psk_len;
    char mfa_secret[512];        /* eSIM client: factor 2 (MFA) secret */
    unsigned char mfa_key[64];
    size_t mfa_key_len;
    char totp_secret[512];       /* eSIM client: TOTP secret */
    unsigned char totp_key[64];
    size_t totp_key_len;
    char user_pin[512];          /* eSIM client: PIN/password (knowledge) */
    char device_id[128];         /* eSIM client: device binding */
    char psk_identity[128];
    char ciphers[1024];
    char ciphersuites[1024];
    char groups[256];
    int tls_min;
    int tls_max;
    AuthMode auth_mode;
    int verify_peer;
    int verify_hostname;         /* -1 = auto (on for esim, off for legacy cert) */

    /* Runtime. */
    char engine_path[512];
    char log_file[512];
    int max_queue;
    int packet_delay_ms;
    int connect_timeout_s;
} AppConfig;

static AppConfig g_cfg;
static SSL_CTX *g_ssl_ctx = NULL;
static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reload_requested = 0;
static socket_t g_listen_fd = SOCK_INVALID;

#ifdef _WIN32
static CRITICAL_SECTION g_log_lock;
static int g_log_lock_ready = 0;
#define thread_ret DWORD
#define THREAD_CALL WINAPI
typedef HANDLE thread_t;
typedef CRITICAL_SECTION mmb_mutex_t;
#else
static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
#define thread_ret void *
#define THREAD_CALL
typedef pthread_t thread_t;
typedef pthread_mutex_t mmb_mutex_t;
#define MMB_MUTEX_INITIALIZER PTHREAD_MUTEX_INITIALIZER
#endif

static void mmb_mutex_init(mmb_mutex_t *m)
{
#ifdef _WIN32
    InitializeCriticalSection(m);
#else
    pthread_mutex_init(m, NULL);
#endif
}

static void mmb_mutex_destroy(mmb_mutex_t *m)
{
#ifdef _WIN32
    DeleteCriticalSection(m);
#else
    pthread_mutex_destroy(m);
#endif
}

static void mmb_mutex_lock(mmb_mutex_t *m)
{
#ifdef _WIN32
    EnterCriticalSection(m);
#else
    pthread_mutex_lock(m);
#endif
}

static void mmb_mutex_unlock(mmb_mutex_t *m)
{
#ifdef _WIN32
    LeaveCriticalSection(m);
#else
    pthread_mutex_unlock(m);
#endif
}

static int mmb_thread_start(thread_ret (THREAD_CALL *fn)(void *), void *arg)
{
#ifdef _WIN32
    HANDLE thread = CreateThread(NULL, 0, fn, arg, 0, NULL);
    if (thread == NULL)
        return 0;
    CloseHandle(thread);
    return 1;
#else
    pthread_t thread;
    if (pthread_create(&thread, NULL, fn, arg) != 0)
        return 0;
    pthread_detach(thread);
    return 1;
#endif
}

static void sleep_ms(int milliseconds)
{
#ifdef _WIN32
    Sleep((DWORD)milliseconds);
#else
    struct timespec ts;
    ts.tv_sec = milliseconds / 1000;
    ts.tv_nsec = (long)(milliseconds % 1000) * 1000000L;
    nanosleep(&ts, NULL);
#endif
}

static long long now_ms(void)
{
#ifdef _WIN32
    return (long long)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
#endif
}

/* ------------------------------------------------------------------------- */
/* Logging                                                                   */
/* ------------------------------------------------------------------------- */

typedef enum
{
    LOG_INFO = 0,
    LOG_WARN,
    LOG_ERROR
} LogLevel;

static void log_lock(void)
{
#ifdef _WIN32
    if (g_log_lock_ready)
        EnterCriticalSection(&g_log_lock);
#else
    pthread_mutex_lock(&g_log_lock);
#endif
}

static void log_unlock(void)
{
#ifdef _WIN32
    if (g_log_lock_ready)
        LeaveCriticalSection(&g_log_lock);
#else
    pthread_mutex_unlock(&g_log_lock);
#endif
}

static void vlog_msg(LogLevel level, const char *fmt, va_list ap)
{
    const char *prefix = (level == LOG_ERROR) ? "ERROR" : (level == LOG_WARN) ? "WARNING" : "INFO";
    char message[2048];
    char timestamp[32];
    time_t rawtime;
    struct tm timeinfo_buf;
    struct tm *timeinfo;

    time(&rawtime);
#ifdef _WIN32
    timeinfo = (localtime_s(&timeinfo_buf, &rawtime) == 0) ? &timeinfo_buf : NULL;
#else
    timeinfo = localtime_r(&rawtime, &timeinfo_buf);
#endif
    if (timeinfo != NULL)
        strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", timeinfo);
    else
        snprintf(timestamp, sizeof(timestamp), "0000-00-00 00:00:00");

    vsnprintf(message, sizeof(message), fmt, ap);

    log_lock();
    {
        FILE *logfile = fopen(g_cfg.log_file[0] ? g_cfg.log_file : "server_client.log", "a");
        if (logfile != NULL)
        {
            fprintf(logfile, "[%s] [%s] %s\n", timestamp, prefix, message);
            if (level == LOG_ERROR)
                ERR_print_errors_fp(logfile);
            fclose(logfile);
        }
    }
    log_unlock();

    if (level != LOG_INFO)
        fprintf(stderr, "[%s] %s\n", prefix, message);
}

static void log_msg(LogLevel level, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vlog_msg(level, fmt, ap);
    va_end(ap);
}

static void log_ssl_error(const char *where)
{
    unsigned long e;
    char buf[256];
    int first = 1;
    char message[2048];
    size_t used = 0;

    message[0] = '\0';
    while ((e = ERR_get_error()) != 0)
    {
        ERR_error_string_n(e, buf, sizeof(buf));
        used += (size_t)snprintf(message + used, sizeof(message) - used,
                                 "%s%s", first ? "" : "; ", buf);
        first = 0;
        if (used >= sizeof(message))
            break;
    }
    log_msg(LOG_ERROR, "%s: %s", where, first ? "unknown OpenSSL error" : message);
}

/* ------------------------------------------------------------------------- */
/* Small helpers                                                             */
/* ------------------------------------------------------------------------- */

static void copy_string(char *dst, size_t dst_size, const char *src)
{
    if (dst_size == 0)
        return;
    if (src == NULL)
        src = "";
    snprintf(dst, dst_size, "%s", src);
}

static int hex_nibble(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int all_hex(const char *s)
{
    if (s == NULL || *s == '\0')
        return 0;
    for (; *s; ++s)
        if (hex_nibble((unsigned char)*s) < 0)
            return 0;
    return 1;
}

static int hex_decode(const char *s, unsigned char *out, size_t out_size, size_t *out_len)
{
    size_t n = strlen(s);
    size_t i;

    if ((n & 1U) != 0 || n / 2 > out_size)
        return 0;
    for (i = 0; i < n; i += 2)
    {
        int hi = hex_nibble((unsigned char)s[i]);
        int lo = hex_nibble((unsigned char)s[i + 1]);
        if (hi < 0 || lo < 0)
            return 0;
        out[i / 2] = (unsigned char)((hi << 4) | lo);
    }
    *out_len = n / 2;
    return 1;
}

/*
 * Convert the configured secret into BTLS PSK bytes.
 *
 *  - "hex:001122..." is always hexadecimal;
 *  - a long even hexadecimal string (>= 32 chars) is treated as hex;
 *  - anything else is raw bytes.
 *
 * TLS 1.3 external PSKs should be at least 16 bytes and at most 64 bytes.
 * Short/long legacy secrets are hashed with SHA-256, so old configurations
 * keep working (both peers use the same derivation).
 */
static int prepare_psk(const char *secret, unsigned char *out, size_t out_size,
                       size_t *out_len, char *err, size_t err_size)
{
    unsigned char raw[512];
    size_t raw_len = 0;
    size_t n;

    if (secret == NULL || *secret == '\0')
    {
        snprintf(err, err_size, "PSK is empty");
        return 0;
    }

    n = strlen(secret);
    if (strncmp(secret, "hex:", 4) == 0)
    {
        if (!hex_decode(secret + 4, raw, sizeof(raw), &raw_len))
        {
            snprintf(err, err_size, "invalid hex PSK");
            return 0;
        }
    }
    else if (n >= 32 && (n & 1U) == 0 && all_hex(secret))
    {
        if (!hex_decode(secret, raw, sizeof(raw), &raw_len))
        {
            snprintf(err, err_size, "invalid hex PSK");
            return 0;
        }
    }
    else
    {
        if (n > sizeof(raw))
            n = sizeof(raw);
        memcpy(raw, secret, n);
        raw_len = n;
    }

    if (raw_len == 0)
    {
        snprintf(err, err_size, "PSK is empty");
        return 0;
    }

    if (raw_len >= 16 && raw_len <= 64)
    {
        memcpy(out, raw, raw_len);
        *out_len = raw_len;
        return 1;
    }

    if (out_size < 32)
    {
        snprintf(err, err_size, "PSK buffer is too small");
        return 0;
    }
    if (EVP_Digest(raw, raw_len, out, NULL, EVP_sha256(), NULL) != 1)
    {
        snprintf(err, err_size, "cannot derive PSK with SHA-256");
        return 0;
    }
    *out_len = 32;
    log_msg(LOG_WARN, "PSK length %zu is not suitable for TLS 1.3; using SHA-256(secret) instead",
            raw_len);
    return 1;
}

/* ------------------------------------------------------------------------- */
/* Configuration parsing                                                     */
/* ------------------------------------------------------------------------- */

static void cfg_get_string(const config_t *cfg, const char *path, char *out,
                           size_t out_size, const char *def)
{
    const char *value = NULL;
    if (config_lookup_string(cfg, path, &value) == CONFIG_TRUE && value != NULL && *value != '\0')
        copy_string(out, out_size, value);
    else if (def != NULL)
        copy_string(out, out_size, def);
}

static void cfg_get_int(const config_t *cfg, const char *path, int *out, int def)
{
    int value = 0;
    if (config_lookup_int(cfg, path, &value) == CONFIG_TRUE)
        *out = value;
    else
        *out = def;
}

static void cfg_get_bool(const config_t *cfg, const char *path, int *out, int def)
{
    int value = 0;
    if (config_lookup_bool(cfg, path, &value) == CONFIG_TRUE)
        *out = value ? 1 : 0;
    else
        *out = def;
}

static void cfg_defaults_into(AppConfig *c)
{
    memset(c, 0, sizeof(*c));
    c->mode = MODE_NONE;
    copy_string(c->bind_addr, sizeof(c->bind_addr), "0.0.0.0");
    copy_string(c->remote_host, sizeof(c->remote_host), "127.0.0.1");
    copy_string(c->target_host, sizeof(c->target_host), "127.0.0.1");
    copy_string(c->psk_identity, sizeof(c->psk_identity), "mmbeltunnel");
    copy_string(c->groups, sizeof(c->groups), "bign-curve256v1");
    copy_string(c->log_file, sizeof(c->log_file), "server_client.log");
    c->listen_port = 12346;
    c->remote_port = 12346;
    c->target_port = 5432;
    c->tls_min = TLS1_2_VERSION;
    c->tls_max = TLS1_3_VERSION;
    c->max_queue = 128;
    c->packet_delay_ms = 0;
    c->connect_timeout_s = DEFAULT_HANDSHAKE_TIMEOUT_S;
    c->auth_mode = AUTH_PSK;
    c->verify_peer = 0;
    c->verify_hostname = -1;

    c->socks5 = 0;
    c->multiplex = 0;
    c->mux_max_sessions = 2;
    c->mux_max_streams = 256;
    c->mux_window = 256 * 1024;
    c->mux_keepalive_ms = 15000;
    c->mux_timeout_ms = 45000;
    c->padding = 0;
    c->padding_bucket_count = 4;
    c->padding_buckets[0] = 128;
    c->padding_buckets[1] = 512;
    c->padding_buckets[2] = 1500;
    c->padding_buckets[3] = 4096;
    c->cover_traffic = 0;
    c->cover_interval_ms = 5000;
    c->cover_min_bytes = 32;
    c->cover_max_bytes = 512;
    c->jitter_ms = 0;
}

static void cfg_defaults(void)
{
    cfg_defaults_into(&g_cfg);
}

static void cfg_apply_legacy_transfer(const config_t *cfg, AppConfig *c)
{
    if (config_lookup_int(cfg, "transport.max_client_queue_size", &c->max_queue) != CONFIG_TRUE)
        cfg_get_int(cfg, "transfer.max_client_queue_size", &c->max_queue, c->max_queue);
    if (config_lookup_int(cfg, "transport.packet_delay_ms", &c->packet_delay_ms) != CONFIG_TRUE)
        cfg_get_int(cfg, "transfer.packet_delay_ms", &c->packet_delay_ms, c->packet_delay_ms);
    if (config_lookup_int(cfg, "transport.connection_timedout_s", &c->connect_timeout_s) != CONFIG_TRUE)
        cfg_get_int(cfg, "transfer.connection_timedout_s", &c->connect_timeout_s,
                    c->connect_timeout_s);
}

static int parse_host_port(const char *spec, char *host, size_t host_size, int *port)
{
    const char *colon;
    const char *p = spec;
    size_t hlen;
    long value;
    char *endp;

    if (spec == NULL || host_size == 0)
        return 0;
    while (*p == ' ' || *p == '\t')
        ++p;
    if (*p == '[')
    {
        const char *close = strchr(p + 1, ']');
        if (close == NULL || close[1] != ':')
            return 0;
        hlen = (size_t)(close - p - 1);
        if (hlen == 0 || hlen >= host_size)
            return 0;
        memcpy(host, p + 1, hlen);
        host[hlen] = '\0';
        colon = close + 1;
    }
    else
    {
        colon = strrchr(p, ':');
        if (colon == NULL)
            return 0;
        hlen = (size_t)(colon - p);
        if (hlen == 0 || hlen >= host_size)
            return 0;
        memcpy(host, p, hlen);
        host[hlen] = '\0';
    }
    if (*colon != ':')
        return 0;
    ++colon;
    errno = 0;
    value = strtol(colon, &endp, 10);
    if (endp == colon || *endp != '\0' || errno != 0 || value < 1 || value > 65535)
        return 0;
    *port = (int)value;
    return 1;
}

static int parse_tls_version(const char *value, int *min_version, int *max_version)
{
    if (value == NULL || *value == '\0' || strcmp(value, "auto") == 0 ||
        strcmp(value, "1.2+1.3") == 0 || strcmp(value, "any") == 0)
    {
        *min_version = TLS1_2_VERSION;
        *max_version = TLS1_3_VERSION;
        return 1;
    }
    if (strcmp(value, "1.2") == 0 || strcmp(value, "tls1.2") == 0 ||
        strcmp(value, "TLSv1.2") == 0)
    {
        *min_version = TLS1_2_VERSION;
        *max_version = TLS1_2_VERSION;
        return 1;
    }
    if (strcmp(value, "1.3") == 0 || strcmp(value, "tls1.3") == 0 ||
        strcmp(value, "TLSv1.3") == 0)
    {
        *min_version = TLS1_3_VERSION;
        *max_version = TLS1_3_VERSION;
        return 1;
    }
    return 0;
}

static void parse_padding_buckets(AppConfig *c, const char *value)
{
    char tmp[512];
    char *p;
    int count = 0;
    int buckets[MAX_PADDING_BUCKETS];

    if (value == NULL || *value == '\0')
        return;
    copy_string(tmp, sizeof(tmp), value);
    p = tmp;
    while (*p != '\0' && count < MAX_PADDING_BUCKETS)
    {
        char *comma;
        long v;
        char *endp;
        while (*p == ' ' || *p == '\t' || *p == ',')
            ++p;
        if (*p == '\0')
            break;
        comma = p;
        while (*comma != '\0' && *comma != ',' && *comma != ' ' && *comma != '\t')
            ++comma;
        if (*comma != '\0')
        {
            *comma = '\0';
            ++comma;
        }
        errno = 0;
        v = strtol(p, &endp, 10);
        if (endp != p && *endp == '\0' && errno == 0 && v >= 16 && v <= 16384)
            buckets[count++] = (int)v;
        p = comma;
    }
    if (count == 0)
        return;
    {
        int i, j;
        for (i = 0; i < count; ++i)
            for (j = i + 1; j < count; ++j)
                if (buckets[j] < buckets[i])
                {
                    int t = buckets[i];
                    buckets[i] = buckets[j];
                    buckets[j] = t;
                }
        c->padding_bucket_count = 0;
        for (i = 0; i < count; ++i)
            if (c->padding_bucket_count == 0 ||
                c->padding_buckets[c->padding_bucket_count - 1] != buckets[i])
                c->padding_buckets[c->padding_bucket_count++] = buckets[i];
    }
}

static int normalize_cert_fingerprint(const char *input, char out[65])
{
    const char *p = input;
    char hex[65];
    size_t n = 0;

    if (input == NULL)
        return 0;
    while (*p == ' ' || *p == '\t')
        ++p;
    if (strlen(p) >= 7 &&
        tolower((unsigned char)p[0]) == 's' &&
        tolower((unsigned char)p[1]) == 'h' &&
        tolower((unsigned char)p[2]) == 'a' &&
        p[3] == '2' && p[4] == '5' && p[5] == '6' && p[6] == ':')
        p += 7;
    for (; *p != '\0'; ++p)
    {
        int h;
        if (*p == ':' || *p == '-' || *p == ' ' || *p == '\t')
            continue;
        h = hex_nibble((unsigned char)*p);
        if (h < 0 || n >= 64)
            return 0;
        hex[n++] = "0123456789abcdef"[h];
    }
    if (n != 64)
        return 0;
    hex[64] = '\0';
    memcpy(out, hex, 65);
    return 1;
}

static int parse_ip_literal(const char *text, int *family, unsigned char addr[16])
{
    struct in_addr v4;
    struct in6_addr v6;

    if (text == NULL || *text == '\0')
        return 0;
    if (inet_pton(AF_INET, text, &v4) == 1)
    {
        memset(addr, 0, 16);
        memcpy(addr, &v4, sizeof(v4));
        *family = 4;
        return 1;
    }
    if (inet_pton(AF_INET6, text, &v6) == 1)
    {
        memcpy(addr, &v6, sizeof(v6));
        *family = 6;
        return 1;
    }
    return 0;
}

static int parse_ip_cidr_rule(const char *rule, int *family,
                              unsigned char addr[16], int *prefix)
{
    char host[80];
    const char *slash;
    size_t hlen;
    long bits = -1;
    char *endp;

    if (rule == NULL)
        return 0;
    slash = strchr(rule, '/');
    if (slash != NULL)
    {
        const char *bp = slash + 1;
        if (*bp == '\0')
            return 0;
        errno = 0;
        bits = strtol(bp, &endp, 10);
        if (endp == bp || *endp != '\0' || errno != 0 || bits < 0 || bits > 128)
            return 0;
        hlen = (size_t)(slash - rule);
    }
    else
    {
        hlen = strlen(rule);
    }
    if (hlen == 0 || hlen >= sizeof(host))
        return 0;
    memcpy(host, rule, hlen);
    host[hlen] = '\0';
    if (!parse_ip_literal(host, family, addr))
        return 0;
    if (slash == NULL)
    {
        *prefix = (*family == 4) ? 32 : 128;
        return 1;
    }
    if (bits < 0 || bits > (*family == 4 ? 32 : 128))
        return 0;
    *prefix = (int)bits;
    return 1;
}

static int ip_prefix_match(const unsigned char *a, const unsigned char *b, int bits)
{
    int full = bits / 8;
    int rem = bits % 8;

    if (full > 0 && memcmp(a, b, (size_t)full) != 0)
        return 0;
    if (rem != 0)
    {
        unsigned char mask = (unsigned char)(0xFFU << (8 - rem));
        if ((a[full] & mask) != (b[full] & mask))
            return 0;
    }
    return 1;
}

static int ip_cidr_match(const char *rule, const char *ip_text)
{
    int rfamily = 0, rprefix = 0, ifamily = 0;
    unsigned char net[16];
    unsigned char ip[16];

    if (!parse_ip_cidr_rule(rule, &rfamily, net, &rprefix))
        return 0;
    if (!parse_ip_literal(ip_text, &ifamily, ip))
        return 0;
    if (rfamily != ifamily)
        return 0;
    return ip_prefix_match(net, ip, rprefix);
}

static int decode_hex_fixed(const char *hex, unsigned char *out, size_t out_len)
{
    size_t i;

    if (hex == NULL || strlen(hex) != out_len * 2)
        return 0;
    for (i = 0; i < out_len; ++i)
    {
        int hi = hex_nibble((unsigned char)hex[i * 2]);
        int lo = hex_nibble((unsigned char)hex[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return 0;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return 1;
}

/*
 * Parse a PIN/password verifier:
 *   pbkdf2-sha256$<iterations>$<salt_hex>$<derived_key_hex>
 * salt: 8..32 bytes, derived key: 32 bytes (SHA-256).
 */
static int parse_pin_hash(const char *spec, int *iterations,
                          unsigned char salt[32], size_t *salt_len,
                          unsigned char key[32])
{
    const char *p;
    const char *sep;
    char num[16];
    char salt_hex[65];
    long it;
    char *endp;
    size_t n;

    if (spec == NULL || strncmp(spec, "pbkdf2-sha256$", 14) != 0)
        return 0;
    p = spec + 14;
    sep = strchr(p, '$');
    if (sep == NULL || sep == p || (size_t)(sep - p) >= sizeof(num))
        return 0;
    memcpy(num, p, (size_t)(sep - p));
    num[sep - p] = '\0';
    errno = 0;
    it = strtol(num, &endp, 10);
    if (endp == num || *endp != '\0' || errno != 0 || it < 1000 || it > 10000000)
        return 0;
    p = sep + 1;
    sep = strchr(p, '$');
    if (sep == NULL)
        return 0;
    n = (size_t)(sep - p);
    if (n < 16 || n > 64 || (n & 1U) != 0)
        return 0;
    memcpy(salt_hex, p, n);
    salt_hex[n] = '\0';
    if (!decode_hex_fixed(salt_hex, salt, n / 2))
        return 0;
    p = sep + 1;
    if (!decode_hex_fixed(p, key, 32))
        return 0;
    *iterations = (int)it;
    *salt_len = n / 2;
    return 1;
}

static int parse_identity_setting(config_setting_t *s, IdentityCfg *id,
                                  int allow_no_psk, char *err, size_t err_size)
{
    const char *v = NULL;
    int iv = 0;

    memset(id, 0, sizeof(*id));
    if (config_setting_lookup_string(s, "name", &v) == CONFIG_TRUE && v != NULL && *v != '\0')
        copy_string(id->name, sizeof(id->name), v);
    else
        copy_string(id->name, sizeof(id->name), "unnamed");

    v = NULL;
    if (config_setting_lookup_string(s, "psk", &v) != CONFIG_TRUE || v == NULL)
    {
        v = NULL;
        (void)config_setting_lookup_string(s, "psk_key", &v);
    }
    if (v == NULL || *v == '\0')
    {
        if (!allow_no_psk)
        {
            snprintf(err, err_size, "identity '%s': psk is missing", id->name);
            return 0;
        }
        id->psk_secret[0] = '\0';
    }
    else
    {
        copy_string(id->psk_secret, sizeof(id->psk_secret), v);
    }

    v = NULL;
    if (config_setting_lookup_string(s, "cert_cn", &v) != CONFIG_TRUE || v == NULL)
    {
        v = NULL;
        (void)config_setting_lookup_string(s, "certificate_cn", &v);
    }
    if (v != NULL && *v != '\0')
        copy_string(id->cert_cn, sizeof(id->cert_cn), v);

    v = NULL;
    if (config_setting_lookup_string(s, "cert_fingerprint", &v) != CONFIG_TRUE || v == NULL)
    {
        v = NULL;
        (void)config_setting_lookup_string(s, "certificate_fingerprint", &v);
    }
    if (v == NULL || *v == '\0')
    {
        v = NULL;
        (void)config_setting_lookup_string(s, "cert_sha256", &v);
    }
    if (v == NULL || *v == '\0')
    {
        v = NULL;
        (void)config_setting_lookup_string(s, "fingerprint", &v);
    }
    if (v != NULL && *v != '\0')
    {
        if (!normalize_cert_fingerprint(v, id->cert_fingerprint))
        {
            snprintf(err, err_size,
                     "identity '%s': invalid cert_fingerprint (expected 64 hex chars SHA-256)",
                     id->name);
            return 0;
        }
    }

    v = NULL;
    if (config_setting_lookup_string(s, "mfa_key", &v) != CONFIG_TRUE || v == NULL)
    {
        v = NULL;
        (void)config_setting_lookup_string(s, "mfa_secret", &v);
    }
    if (v != NULL && *v != '\0')
        copy_string(id->mfa_secret, sizeof(id->mfa_secret), v);

    v = NULL;
    if (config_setting_lookup_string(s, "totp_secret", &v) != CONFIG_TRUE || v == NULL)
    {
        v = NULL;
        (void)config_setting_lookup_string(s, "totp_key", &v);
    }
    if (v != NULL && *v != '\0')
        copy_string(id->totp_secret, sizeof(id->totp_secret), v);

    v = NULL;
    if (config_setting_lookup_string(s, "pin_hash", &v) != CONFIG_TRUE || v == NULL)
    {
        v = NULL;
        (void)config_setting_lookup_string(s, "password_hash", &v);
    }
    if (v != NULL && *v != '\0')
    {
        if (!parse_pin_hash(v, &id->pin_iterations, id->pin_salt,
                            &id->pin_salt_len, id->pin_key))
        {
            snprintf(err, err_size,
                     "identity '%s': invalid pin_hash "
                     "(expected pbkdf2-sha256$<iterations>$<salt_hex>$<hash_hex>)",
                     id->name);
            return 0;
        }
    }

    v = NULL;
    if (config_setting_lookup_string(s, "device_id", &v) == CONFIG_TRUE &&
        v != NULL && *v != '\0')
    {
        if (strlen(v) >= sizeof(id->device_id))
        {
            snprintf(err, err_size, "identity '%s': device_id is too long (max %zu)",
                     id->name, sizeof(id->device_id) - 1);
            return 0;
        }
        copy_string(id->device_id, sizeof(id->device_id), v);
    }

    {
        config_setting_t *src_ips = config_setting_get_member(s, "source_ips");
        if (src_ips != NULL)
        {
            int n, i;
            if (!config_setting_is_list(src_ips) && !config_setting_is_array(src_ips))
            {
                snprintf(err, err_size, "identity '%s': source_ips must be a list",
                         id->name);
                return 0;
            }
            n = config_setting_length(src_ips);
            for (i = 0; i < n && id->source_ip_count < MAX_ACL_RULES; ++i)
            {
                const char *rule = config_setting_get_string_elem(src_ips, i);
                int family = 0;
                int prefix = 0;
                unsigned char addr[16];
                if (rule == NULL || *rule == '\0' ||
                    !parse_ip_cidr_rule(rule, &family, addr, &prefix) ||
                    strlen(rule) >= sizeof(id->source_ips[0]))
                {
                    snprintf(err, err_size,
                             "identity '%s': invalid source_ips rule '%s'",
                             id->name, rule != NULL ? rule : "");
                    return 0;
                }
                copy_string(id->source_ips[id->source_ip_count++],
                            sizeof(id->source_ips[0]), rule);
            }
        }
    }

    {
        config_setting_t *allow = config_setting_get_member(s, "allow");
        int allow_any = 0;
        if (allow != NULL && (config_setting_is_list(allow) || config_setting_is_array(allow)))
        {
            int n = config_setting_length(allow);
            int i;
            for (i = 0; i < n && id->allow_count < MAX_ACL_RULES; ++i)
            {
                const char *rule = config_setting_get_string_elem(allow, i);
                if (rule != NULL && *rule != '\0')
                    copy_string(id->allow[id->allow_count++], sizeof(id->allow[0]), rule);
            }
        }
        if (config_setting_lookup_bool(s, "allow_any", &allow_any) == CONFIG_TRUE && allow_any &&
            id->allow_count < MAX_ACL_RULES)
            copy_string(id->allow[id->allow_count++], sizeof(id->allow[0]), "*:*");
    }

    v = NULL;
    if (config_setting_lookup_string(s, "target", &v) == CONFIG_TRUE && v != NULL && *v != '\0')
    {
        if (!parse_host_port(v, id->target_host, sizeof(id->target_host), &id->target_port))
        {
            snprintf(err, err_size, "identity '%s': invalid target '%s' (use host:port)",
                     id->name, v);
            return 0;
        }
    }
    else
    {
        const char *host = NULL;
        int port = 0;
        if (config_setting_lookup_string(s, "ip_address", &host) == CONFIG_TRUE ||
            config_setting_lookup_string(s, "host", &host) == CONFIG_TRUE)
        {
            if (host != NULL && *host != '\0')
            {
                if (config_setting_lookup_int(s, "port", &port) != CONFIG_TRUE &&
                    config_setting_lookup_int(s, "unencrypted_port", &port) != CONFIG_TRUE)
                    port = 0;
                if (port < 1 || port > 65535)
                {
                    snprintf(err, err_size, "identity '%s': invalid port", id->name);
                    return 0;
                }
                copy_string(id->target_host, sizeof(id->target_host), host);
                id->target_port = port;
            }
        }
    }

    if (config_setting_lookup_int(s, "max_connections", &iv) == CONFIG_TRUE && iv > 0)
        id->max_connections = iv;

    return 1;
}

static int read_config_into(const char *filename, AppMode mode, AppConfig *c,
                            char *errbuf, size_t err_size)
{
    config_t cfg;
    const char *section = (mode == MODE_CLIENT) ? "client" : "server";
    char path[256];
    char auth[32] = "";
    char tls_version[32] = "";
    char buckets[512] = "";
    char tmp_text[64] = "";
    char err[256];
    int socks = 0;
    int explicit_auth = -1;

    errbuf[0] = '\0';
    cfg_defaults_into(c);

    config_init(&cfg);
    if (config_read_file(&cfg, filename) != CONFIG_TRUE)
    {
        snprintf(errbuf, err_size, "Cannot read config '%s': %s (line %d)", filename,
                 config_error_text(&cfg), config_error_line(&cfg));
        config_destroy(&cfg);
        return 0;
    }

    c->mode = mode;
    copy_string(c->config_path, sizeof(c->config_path), filename);

    /* Common transport settings. */
    cfg_get_string(&cfg, "transport.engine", c->engine_path, sizeof(c->engine_path), NULL);
    cfg_get_string(&cfg, "transport.tls_version", tls_version, sizeof(tls_version), "auto");
    cfg_get_string(&cfg, "transport.groups", c->groups, sizeof(c->groups), NULL);
    cfg_get_string(&cfg, "transport.log_file", c->log_file, sizeof(c->log_file), NULL);
    cfg_get_string(&cfg, "transport.psk_identity", c->psk_identity,
                   sizeof(c->psk_identity), NULL);
    cfg_get_string(&cfg, "transport.ciphers", c->ciphers, sizeof(c->ciphers), NULL);
    cfg_get_string(&cfg, "transport.ciphersuites", c->ciphersuites,
                   sizeof(c->ciphersuites), NULL);
    cfg_get_string(&cfg, "admin.listen", c->admin_listen, sizeof(c->admin_listen), NULL);
    if (c->admin_listen[0] == '\0')
        cfg_get_string(&cfg, "transport.admin_listen", c->admin_listen,
                       sizeof(c->admin_listen), NULL);
    cfg_apply_legacy_transfer(&cfg, c);

    cfg_get_bool(&cfg, "transport.multiplex", &c->multiplex, c->multiplex);
    if (!c->multiplex)
        cfg_get_bool(&cfg, "transport.mux", &c->multiplex, c->multiplex);
    cfg_get_int(&cfg, "transport.mux_max_sessions", &c->mux_max_sessions, c->mux_max_sessions);
    cfg_get_int(&cfg, "transport.mux_max_streams", &c->mux_max_streams, c->mux_max_streams);
    cfg_get_int(&cfg, "transport.mux_window", &c->mux_window, c->mux_window);
    cfg_get_int(&cfg, "transport.mux_keepalive_ms", &c->mux_keepalive_ms, c->mux_keepalive_ms);
    cfg_get_int(&cfg, "transport.mux_timeout_ms", &c->mux_timeout_ms, c->mux_timeout_ms);
    cfg_get_bool(&cfg, "transport.padding", &c->padding, c->padding);
    cfg_get_string(&cfg, "transport.padding_buckets", buckets, sizeof(buckets), NULL);
    parse_padding_buckets(c, buckets);
    cfg_get_bool(&cfg, "transport.cover_traffic", &c->cover_traffic, c->cover_traffic);
    cfg_get_int(&cfg, "transport.cover_interval_ms", &c->cover_interval_ms, c->cover_interval_ms);
    cfg_get_int(&cfg, "transport.cover_min_bytes", &c->cover_min_bytes, c->cover_min_bytes);
    cfg_get_int(&cfg, "transport.cover_max_bytes", &c->cover_max_bytes, c->cover_max_bytes);
    cfg_get_int(&cfg, "transport.jitter_ms", &c->jitter_ms, c->jitter_ms);

    snprintf(path, sizeof(path), "%s.bind_address", section);
    cfg_get_string(&cfg, path, c->bind_addr, sizeof(c->bind_addr), NULL);
    snprintf(path, sizeof(path), "%s.ciphers", section);
    cfg_get_string(&cfg, path, c->ciphers, sizeof(c->ciphers), NULL);
    snprintf(path, sizeof(path), "%s.ciphersuites", section);
    cfg_get_string(&cfg, path, c->ciphersuites, sizeof(c->ciphersuites), NULL);
    snprintf(path, sizeof(path), "%s.certificate", section);
    cfg_get_string(&cfg, path, c->cert_file, sizeof(c->cert_file), NULL);
    snprintf(path, sizeof(path), "%s.private_key", section);
    cfg_get_string(&cfg, path, c->key_file, sizeof(c->key_file), NULL);
    snprintf(path, sizeof(path), "%s.ca_file", section);
    cfg_get_string(&cfg, path, c->ca_file, sizeof(c->ca_file), NULL);
    snprintf(path, sizeof(path), "%s.auth", section);
    cfg_get_string(&cfg, path, auth, sizeof(auth), NULL);
    snprintf(path, sizeof(path), "%s.verify_peer", section);
    cfg_get_bool(&cfg, path, &c->verify_peer, c->verify_peer);

    if (auth[0] != '\0')
    {
        if (strcmp(auth, "psk") == 0)
            explicit_auth = AUTH_PSK;
        else if (strcmp(auth, "cert") == 0 || strcmp(auth, "certificate") == 0)
            explicit_auth = AUTH_CERT;
        else if (strcmp(auth, "esim") == 0 || strcmp(auth, "mtls") == 0 ||
                 strcmp(auth, "esim-mtls") == 0 || strcmp(auth, "mutual") == 0)
            explicit_auth = AUTH_ESIM;
        else
        {
            snprintf(errbuf, err_size,
                     "Unsupported auth mode '%s' (use psk, cert or esim/mtls)", auth);
            config_destroy(&cfg);
            return 0;
        }
    }

    if (mode == MODE_CLIENT)
    {
        cfg_get_string(&cfg, "client.server_ip", c->remote_host,
                       sizeof(c->remote_host), NULL);
        cfg_get_int(&cfg, "client.server_encrypted_port", &c->remote_port, c->remote_port);
        cfg_get_int(&cfg, "client.server_unencrypted_port", &c->listen_port,
                    c->listen_port);
        cfg_get_string(&cfg, "client.client_psk_key", c->psk_secret,
                       sizeof(c->psk_secret), NULL);
        if (c->psk_secret[0] == '\0')
            cfg_get_string(&cfg, "client.psk_key", c->psk_secret,
                           sizeof(c->psk_secret), NULL);
        cfg_get_string(&cfg, "client.client_psk_hint", c->psk_identity,
                       sizeof(c->psk_identity), NULL);
        cfg_get_string(&cfg, "client.server_name", c->server_name,
                       sizeof(c->server_name), NULL);
        cfg_get_bool(&cfg, "client.verify_hostname", &c->verify_hostname,
                     c->verify_hostname);
        cfg_get_string(&cfg, "client.mfa_key", c->mfa_secret, sizeof(c->mfa_secret), NULL);
        if (c->mfa_secret[0] == '\0')
            cfg_get_string(&cfg, "client.mfa_secret", c->mfa_secret,
                           sizeof(c->mfa_secret), NULL);
        cfg_get_string(&cfg, "client.totp_secret", c->totp_secret,
                       sizeof(c->totp_secret), NULL);
        if (c->totp_secret[0] == '\0')
            cfg_get_string(&cfg, "client.totp_key", c->totp_secret,
                           sizeof(c->totp_secret), NULL);
        cfg_get_string(&cfg, "client.user_pin", c->user_pin, sizeof(c->user_pin), NULL);
        if (c->user_pin[0] == '\0')
            cfg_get_string(&cfg, "client.pin", c->user_pin, sizeof(c->user_pin), NULL);
        cfg_get_string(&cfg, "client.device_id", c->device_id, sizeof(c->device_id), NULL);

        cfg_get_bool(&cfg, "client.socks5", &socks, 0);
        if (!socks)
            cfg_get_bool(&cfg, "client.local_socks5", &socks, 0);
        if (!socks)
        {
            cfg_get_string(&cfg, "client.local_mode", tmp_text, sizeof(tmp_text), "");
            if (strcmp(tmp_text, "socks5") == 0 || strcmp(tmp_text, "socks") == 0)
                socks = 1;
        }
        c->socks5 = socks;

        tmp_text[0] = '\0';
        cfg_get_string(&cfg, "client.target", tmp_text, sizeof(tmp_text), NULL);
        if (tmp_text[0] != '\0')
        {
            if (!parse_host_port(tmp_text, c->client_target_host,
                                 sizeof(c->client_target_host), &c->client_target_port))
            {
                snprintf(errbuf, err_size, "Invalid client.target '%s' (use host:port)", tmp_text);
                config_destroy(&cfg);
                return 0;
            }
        }
        else
        {
            cfg_get_string(&cfg, "client.target_host", c->client_target_host,
                           sizeof(c->client_target_host), NULL);
            cfg_get_int(&cfg, "client.target_port", &c->client_target_port, 0);
            if (c->client_target_host[0] != '\0' &&
                (c->client_target_port < 1 || c->client_target_port > 65535))
            {
                snprintf(errbuf, err_size, "Invalid client.target_port");
                config_destroy(&cfg);
                return 0;
            }
        }
    }
    else
    {
        config_setting_t *ids;

        cfg_get_string(&cfg, "server.ip_address", c->target_host,
                       sizeof(c->target_host), NULL);
        cfg_get_int(&cfg, "server.unencrypted_port", &c->target_port, c->target_port);
        cfg_get_int(&cfg, "server.encrypted_port", &c->listen_port, c->listen_port);
        cfg_get_string(&cfg, "server.psk_key", c->psk_secret,
                       sizeof(c->psk_secret), NULL);
        cfg_get_string(&cfg, "server.psk_hint", c->psk_identity,
                       sizeof(c->psk_identity), NULL);

        cfg_get_bool(&cfg, "server.socks5", &socks, 0);
        if (!socks)
            cfg_get_bool(&cfg, "server.allow_target_request", &socks, 0);
        if (!socks)
            cfg_get_bool(&cfg, "server.multi_service", &socks, 0);
        c->socks5 = socks;

        ids = config_lookup(&cfg, "server.identities");
        if (ids != NULL)
        {
            int n, i;
            if (!config_setting_is_list(ids) && !config_setting_is_array(ids))
            {
                snprintf(errbuf, err_size, "server.identities must be a list");
                config_destroy(&cfg);
                return 0;
            }
            n = config_setting_length(ids);
            for (i = 0; i < n && c->identity_count < MAX_IDENTITIES; ++i)
            {
                config_setting_t *elem = config_setting_get_elem(ids, i);
                if (elem == NULL || !config_setting_is_group(elem))
                {
                    snprintf(errbuf, err_size, "server.identities[%d] must be a group", i);
                    config_destroy(&cfg);
                    return 0;
                }
                if (!parse_identity_setting(elem, &c->identities[c->identity_count],
                                            explicit_auth != AUTH_PSK &&
                                                explicit_auth != AUTH_CERT,
                                            errbuf, err_size))
                {
                    config_destroy(&cfg);
                    return 0;
                }
                ++c->identity_count;
            }
        }
    }

    config_destroy(&cfg);

    if (!parse_tls_version(tls_version, &c->tls_min, &c->tls_max))
    {
        snprintf(errbuf, err_size, "Unsupported tls_version '%s' (use 1.2, 1.3 or auto)",
                 tls_version);
        return 0;
    }

    /* Decide authentication mode. */
    if (explicit_auth >= 0)
    {
        c->auth_mode = (AuthMode)explicit_auth;
    }
    else if (strstr(c->ciphers, "PSK") != NULL)
    {
        c->auth_mode = AUTH_PSK;
    }
    else
    {
        int has_cert_identity = 0;
        int has_psk_identity = 0;
        int i;
        for (i = 0; i < c->identity_count; ++i)
        {
            if (c->identities[i].psk_secret[0] != '\0')
                has_psk_identity = 1;
            if (c->identities[i].cert_cn[0] != '\0' ||
                c->identities[i].cert_fingerprint[0] != '\0')
                has_cert_identity = 1;
        }
        if (mode == MODE_SERVER && has_cert_identity && !has_psk_identity)
            c->auth_mode = AUTH_ESIM;
        else if (mode == MODE_SERVER && c->identity_count > 0)
            c->auth_mode = AUTH_PSK;
        else if (mode == MODE_CLIENT && c->psk_secret[0] != '\0')
            c->auth_mode = AUTH_PSK;
        else if (c->cert_file[0] != '\0' && c->key_file[0] != '\0' && c->ciphers[0] != '\0')
            c->auth_mode = AUTH_CERT;
        else if (mode == MODE_SERVER &&
                 (c->cert_file[0] == '\0' || c->key_file[0] == '\0') &&
                 c->psk_secret[0] == '\0')
            c->auth_mode = AUTH_PSK;
        else
            c->auth_mode = AUTH_PSK;
    }

    if (c->ciphers[0] == '\0')
    {
        if (c->auth_mode == AUTH_PSK)
            copy_string(c->ciphers, sizeof(c->ciphers),
                        "DHE-PSK-BIGN-WITH-BELT-CTR-MAC-HBELT:"
                        "DHE-PSK-BIGN-WITH-BELT-DWP-HBELT");
        else
            copy_string(c->ciphers, sizeof(c->ciphers),
                        "DHE-BIGN-WITH-BELT-CTR-MAC-HBELT:"
                        "DHE-BIGN-WITH-BELT-DWP-HBELT");
    }
    if (c->ciphersuites[0] == '\0')
        copy_string(c->ciphersuites, sizeof(c->ciphersuites),
                    "TLS_BELT_CHE256_BELT_HASH:"
                    "TLS_BASH_PRG_AE2561_BASH256");

    if (c->auth_mode != AUTH_PSK && strstr(c->ciphers, "PSK") != NULL)
    {
        snprintf(errbuf, err_size,
                 "auth mode '%s' requires certificate ciphers without PSK",
                 auth_mode_name(c->auth_mode));
        return 0;
    }

    if (c->auth_mode == AUTH_PSK)
    {
        if (mode == MODE_CLIENT)
        {
            if (c->psk_secret[0] == '\0')
            {
                snprintf(errbuf, err_size,
                         "Authentication mode is PSK, but no client PSK is configured");
                return 0;
            }
            if (c->identity_count == 0)
            {
                IdentityCfg *id = &c->identities[0];
                memset(id, 0, sizeof(*id));
                copy_string(id->name, sizeof(id->name), c->psk_identity);
                copy_string(id->psk_secret, sizeof(id->psk_secret), c->psk_secret);
                c->identity_count = 1;
            }
        }
        if (c->identity_count == 0)
        {
            if (c->psk_secret[0] != '\0')
            {
                IdentityCfg *id = &c->identities[0];
                memset(id, 0, sizeof(*id));
                copy_string(id->name, sizeof(id->name), c->psk_identity);
                copy_string(id->psk_secret, sizeof(id->psk_secret), c->psk_secret);
                c->identity_count = 1;
            }
            else
            {
                snprintf(errbuf, err_size,
                         "Authentication mode is PSK, but no PSK or identities are configured");
                return 0;
            }
        }
        {
            int i;
            for (i = 0; i < c->identity_count; ++i)
            {
                IdentityCfg *id = &c->identities[i];
                if (!prepare_psk(id->psk_secret, id->psk, sizeof(id->psk), &id->psk_len,
                                 err, sizeof(err)))
                {
                    snprintf(errbuf, err_size, "Identity '%s': invalid PSK: %s", id->name, err);
                    return 0;
                }
            }
        }
        c->psk_len = c->identities[0].psk_len;
        memcpy(c->psk, c->identities[0].psk, c->psk_len);
        copy_string(c->psk_identity, sizeof(c->psk_identity), c->identities[0].name);
    }
    else if (c->auth_mode == AUTH_ESIM)
    {
        if (c->cert_file[0] == '\0' || c->key_file[0] == '\0')
        {
            snprintf(errbuf, err_size,
                     "eSIM auth mode requires %s.certificate and %s.private_key",
                     mode == MODE_SERVER ? "server" : "client",
                     mode == MODE_SERVER ? "server" : "client");
            return 0;
        }
        if (c->ca_file[0] == '\0')
        {
            snprintf(errbuf, err_size,
                     "eSIM auth mode requires %s.ca_file to verify the peer certificate",
                     mode == MODE_SERVER ? "server" : "client");
            return 0;
        }
        if (mode == MODE_CLIENT)
        {
            if (c->mfa_secret[0] == '\0')
            {
                snprintf(errbuf, err_size,
                         "eSIM auth mode requires client.mfa_key (factor 2)");
                return 0;
            }
            if (!prepare_psk(c->mfa_secret, c->mfa_key, sizeof(c->mfa_key),
                             &c->mfa_key_len, err, sizeof(err)))
            {
                snprintf(errbuf, err_size, "Invalid client.mfa_key: %s", err);
                return 0;
            }
            if (c->totp_secret[0] == '\0')
            {
                snprintf(errbuf, err_size,
                         "eSIM auth mode requires client.totp_secret (factor 3)");
                return 0;
            }
            if (!prepare_psk(c->totp_secret, c->totp_key, sizeof(c->totp_key),
                             &c->totp_key_len, err, sizeof(err)))
            {
                snprintf(errbuf, err_size, "Invalid client.totp_secret: %s", err);
                return 0;
            }
            if (c->user_pin[0] == '\0')
            {
                snprintf(errbuf, err_size,
                         "eSIM auth mode requires client.user_pin (factor 4)");
                return 0;
            }
            if (c->device_id[0] == '\0')
            {
                snprintf(errbuf, err_size,
                         "eSIM auth mode requires client.device_id (factor 5)");
                return 0;
            }
        }
        else
        {
            int i, j;
            if (c->identity_count == 0)
            {
                snprintf(errbuf, err_size,
                         "eSIM auth mode requires at least one server.identities entry "
                         "with certificate, MFA, TOTP, PIN and device/network binding");
                return 0;
            }
            for (i = 0; i < c->identity_count; ++i)
            {
                IdentityCfg *id = &c->identities[i];
                if (id->cert_cn[0] == '\0' && id->cert_fingerprint[0] == '\0')
                {
                    snprintf(errbuf, err_size,
                             "identity '%s': eSIM mode requires cert_cn and/or cert_fingerprint",
                             id->name);
                    return 0;
                }
                if (id->mfa_secret[0] == '\0')
                {
                    snprintf(errbuf, err_size,
                             "identity '%s': eSIM mode requires mfa_key (factor 2)",
                             id->name);
                    return 0;
                }
                if (!prepare_psk(id->mfa_secret, id->mfa_key, sizeof(id->mfa_key),
                                 &id->mfa_key_len, err, sizeof(err)))
                {
                    snprintf(errbuf, err_size,
                             "identity '%s': invalid mfa_key: %s", id->name, err);
                    return 0;
                }
                if (id->totp_secret[0] == '\0')
                {
                    snprintf(errbuf, err_size,
                             "identity '%s': eSIM mode requires totp_secret (factor 3)",
                             id->name);
                    return 0;
                }
                if (!prepare_psk(id->totp_secret, id->totp_key, sizeof(id->totp_key),
                                 &id->totp_key_len, err, sizeof(err)))
                {
                    snprintf(errbuf, err_size,
                             "identity '%s': invalid totp_secret: %s", id->name, err);
                    return 0;
                }
                if (id->pin_iterations == 0 || id->pin_salt_len == 0)
                {
                    snprintf(errbuf, err_size,
                             "identity '%s': eSIM mode requires pin_hash (factor 4)",
                             id->name);
                    return 0;
                }
                if (id->device_id[0] == '\0')
                {
                    snprintf(errbuf, err_size,
                             "identity '%s': eSIM mode requires device_id (factor 5)",
                             id->name);
                    return 0;
                }
                if (id->source_ip_count == 0)
                {
                    snprintf(errbuf, err_size,
                             "identity '%s': eSIM mode requires source_ips (factor 5)",
                             id->name);
                    return 0;
                }
                for (j = 0; j < i; ++j)
                {
                    IdentityCfg *other = &c->identities[j];
                    if (strcmp(id->cert_cn, other->cert_cn) == 0 &&
                        strcmp(id->cert_fingerprint, other->cert_fingerprint) == 0)
                    {
                        snprintf(errbuf, err_size,
                                 "identities '%s' and '%s' share the same certificate binding",
                                 other->name, id->name);
                        return 0;
                    }
                    if (strcmp(id->device_id, other->device_id) == 0)
                    {
                        snprintf(errbuf, err_size,
                                 "identities '%s' and '%s' share the same device_id",
                                 other->name, id->name);
                        return 0;
                    }
                }
            }
        }
        c->verify_peer = 1;
    }
    else
    {
        if (mode == MODE_SERVER && (c->cert_file[0] == '\0' || c->key_file[0] == '\0'))
        {
            snprintf(errbuf, err_size,
                     "Certificate mode requires server.certificate and server.private_key");
            return 0;
        }
    }

    if (c->verify_hostname < 0)
        c->verify_hostname = (c->auth_mode == AUTH_ESIM) ? 1 : 0;
    if (mode == MODE_CLIENT && c->auth_mode != AUTH_PSK &&
        c->verify_hostname && !c->verify_peer)
    {
        snprintf(errbuf, err_size,
                 "client.verify_hostname requires verify_peer = true");
        return 0;
    }

    if (c->connect_timeout_s <= 0)
        c->connect_timeout_s = DEFAULT_HANDSHAKE_TIMEOUT_S;
    if (c->max_queue <= 0)
        c->max_queue = 128;
    if (c->packet_delay_ms < 0)
        c->packet_delay_ms = 0;
    if (c->mux_max_sessions < 1)
        c->mux_max_sessions = 1;
    if (c->mux_max_sessions > 16)
        c->mux_max_sessions = 16;
    if (c->mux_max_streams < 1)
        c->mux_max_streams = 1;
    if (c->mux_max_streams > 4096)
        c->mux_max_streams = 4096;
    if (c->mux_window < 16384)
        c->mux_window = 16384;
    if (c->mux_window > 16 * 1024 * 1024)
        c->mux_window = 16 * 1024 * 1024;
    if (c->mux_keepalive_ms < 1000)
        c->mux_keepalive_ms = 1000;
    if (c->mux_timeout_ms < c->mux_keepalive_ms)
        c->mux_timeout_ms = c->mux_keepalive_ms * 2;
    if (c->cover_interval_ms < 200)
        c->cover_interval_ms = 200;
    if (c->cover_min_bytes < 1)
        c->cover_min_bytes = 1;
    if (c->cover_max_bytes < c->cover_min_bytes)
        c->cover_max_bytes = c->cover_min_bytes;
    if (c->cover_max_bytes > 8192)
        c->cover_max_bytes = 8192;
    if (c->jitter_ms < 0)
        c->jitter_ms = 0;
    if (c->jitter_ms > 5000)
        c->jitter_ms = 5000;

    if (!c->multiplex && (c->padding || c->cover_traffic))
    {
        log_msg(LOG_WARN, "transport.padding/cover_traffic require transport.multiplex = true; "
                          "direct relay mode ignores them");
    }
    return 1;
}

static int read_config(const char *filename, AppMode mode)
{
    char err[512];
    if (!read_config_into(filename, mode, &g_cfg, err, sizeof(err)))
    {
        if (err[0] != '\0')
        {
            fprintf(stderr, "%s\n", err);
            log_msg(LOG_ERROR, "%s", err);
        }
        return 0;
    }
    return 1;
}
/* ------------------------------------------------------------------------- */
/* Network helpers                                                           */
/* ------------------------------------------------------------------------- */

static int net_init(void)
{
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return 0;
#endif
    return 1;
}

static void net_cleanup(void)
{
#ifdef _WIN32
    WSACleanup();
#endif
}

static int set_nonblocking(socket_t fd, int enabled)
{
#ifdef _WIN32
    u_long mode = enabled ? 1UL : 0UL;
    return ioctlsocket(fd, FIONBIO, &mode) == 0;
#else
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0)
        return 0;
    if (enabled)
        flags |= O_NONBLOCK;
    else
        flags &= ~O_NONBLOCK;
    return fcntl(fd, F_SETFL, flags) == 0;
#endif
}

static void set_socket_options(socket_t fd)
{
    int one = 1;
    struct linger lo;
    lo.l_onoff = 1;
    lo.l_linger = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_LINGER, (const char *)&lo, sizeof(lo));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
}

static int poll_wait(struct pollfd *fds, int nfds, int timeout_ms)
{
#ifdef _WIN32
    return WSAPoll(fds, (ULONG)nfds, timeout_ms);
#else
    return poll(fds, (nfds_t)nfds, timeout_ms);
#endif
}

static int would_block(void)
{
    int e = sock_errno();
    return e == SOCK_EWOULDBLOCK
#ifdef EAGAIN
           || e == EAGAIN
#endif
#ifdef WSAEAGAIN
           || e == WSAEAGAIN
#endif
        ;
}

static int wait_fd(socket_t fd, int for_write, int timeout_ms)
{
    struct pollfd pfd;
    int rc;

    pfd.fd = fd;
    pfd.events = for_write ? POLLOUT : POLLIN;
    pfd.revents = 0;

    do
    {
        rc = poll_wait(&pfd, 1, timeout_ms);
    } while (rc < 0 && sock_errno() == SOCK_EINTR);

    if (rc == 0)
        return 0; /* timeout */
    if (rc < 0)
        return -1;
    if ((pfd.revents & (POLLERR | POLLNVAL)) != 0)
        return -1;
    return 1;
}

static socket_t connect_to(const char *host, int port, int timeout_ms)
{
    struct addrinfo hints;
    struct addrinfo *result = NULL;
    struct addrinfo *rp;
    char portstr[16];
    socket_t fd = SOCK_INVALID;
    long long deadline = now_ms() + timeout_ms;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(portstr, sizeof(portstr), "%d", port);

    if (getaddrinfo(host, portstr, &hints, &result) != 0)
    {
        log_msg(LOG_ERROR, "Cannot resolve '%s': %d", host, sock_errno());
        return SOCK_INVALID;
    }

    for (rp = result; rp != NULL; rp = rp->ai_next)
    {
        int rc;
        int so_error = 0;
        socklen_t so_len = (socklen_t)sizeof(so_error);
        long long remaining;

        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd == SOCK_INVALID)
            continue;

        set_socket_options(fd);
        if (!set_nonblocking(fd, 1))
        {
            sock_close(fd);
            fd = SOCK_INVALID;
            continue;
        }

        rc = connect(fd, rp->ai_addr, (socklen_t)rp->ai_addrlen);
        if (rc == 0)
            break;

        if (!would_block() && sock_errno() != SOCK_EINPROGRESS)
        {
            sock_close(fd);
            fd = SOCK_INVALID;
            continue;
        }

        remaining = deadline - now_ms();
        if (remaining <= 0)
        {
            sock_close(fd);
            fd = SOCK_INVALID;
            continue;
        }
        rc = wait_fd(fd, 1, (int)remaining);
        if (rc <= 0)
        {
            sock_close(fd);
            fd = SOCK_INVALID;
            continue;
        }
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&so_error, &so_len) != 0 ||
            so_error != 0)
        {
            sock_close(fd);
            fd = SOCK_INVALID;
            continue;
        }
        break;
    }

    freeaddrinfo(result);
    return fd;
}

static socket_t listen_on(const char *bind_addr, int port, int backlog)
{
    struct addrinfo hints;
    struct addrinfo *result = NULL;
    struct addrinfo *rp;
    char portstr[16];
    socket_t fd = SOCK_INVALID;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    snprintf(portstr, sizeof(portstr), "%d", port);

    if (getaddrinfo((bind_addr != NULL && *bind_addr != '\0' && strcmp(bind_addr, "*") != 0)
                        ? bind_addr
                        : NULL,
                    portstr, &hints, &result) != 0)
    {
        log_msg(LOG_ERROR, "Cannot resolve bind address '%s': %d", bind_addr, sock_errno());
        return SOCK_INVALID;
    }

    for (rp = result; rp != NULL; rp = rp->ai_next)
    {
        int one = 1;
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd == SOCK_INVALID)
            continue;
#ifdef _WIN32
        /* SO_EXCLUSIVEADDRUSE and SO_REUSEADDR conflict on Windows. */
        (void)setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof(one));
#else
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
#endif
        if (bind(fd, rp->ai_addr, (socklen_t)rp->ai_addrlen) == 0 &&
            listen(fd, backlog) == 0)
            break;
        sock_close(fd);
        fd = SOCK_INVALID;
    }

    freeaddrinfo(result);
    if (fd != SOCK_INVALID && !set_nonblocking(fd, 1))
    {
        sock_close(fd);
        return SOCK_INVALID;
    }
    return fd;
}

/* ------------------------------------------------------------------------- */
/* OpenSSL / BTLS setup                                                      */
/* ------------------------------------------------------------------------- */

static void executable_dir(char *out, size_t out_size)
{
    out[0] = '\0';
#ifdef _WIN32
    {
        char path[MAX_PATH];
        DWORD n = GetModuleFileNameA(NULL, path, (DWORD)sizeof(path));
        if (n > 0 && n < sizeof(path))
        {
            char *slash = strrchr(path, '\\');
            if (slash != NULL)
            {
                *slash = '\0';
                copy_string(out, out_size, path);
            }
        }
    }
#else
    {
        char path[4096];
        ssize_t n = readlink("/proc/self/exe", path, sizeof(path) - 1);
        if (n > 0)
        {
            char *slash;
            path[n] = '\0';
            slash = strrchr(path, '/');
            if (slash != NULL)
            {
                *slash = '\0';
                copy_string(out, out_size, path);
            }
        }
    }
#endif
}

static void default_engine_path(char *out, size_t out_size)
{
    char dir[4096];
#ifdef _WIN32
    executable_dir(dir, sizeof(dir));
    if (dir[0] != '\0')
        snprintf(out, out_size, "%s\\bee2evp.dll", dir);
    else
        copy_string(out, out_size, "bee2evp.dll");
#else
    const char *candidates[] = {
        "/opt/mmbeltunnel/lib/libbee2evp.so",
        "/usr/local/lib/mmbeltunnel/libbee2evp.so",
        "./libbee2evp.so"
    };
    size_t i;
    for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i)
    {
        FILE *f = fopen(candidates[i], "rb");
        if (f != NULL)
        {
            fclose(f);
            copy_string(out, out_size, candidates[i]);
            return;
        }
    }
    copy_string(out, out_size, candidates[0]);
#endif
}

static int load_bee2evp_engine(const char *path, char *err, size_t err_size)
{
    ENGINE *engine;
    int ok;

    if (OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS |
                             OPENSSL_INIT_LOAD_CRYPTO_STRINGS |
                             OPENSSL_INIT_NO_ATEXIT |
                             OPENSSL_INIT_NO_LOAD_CONFIG,
                         NULL) != 1)
    {
        snprintf(err, err_size, "OPENSSL_init_ssl failed");
        return 0;
    }

    ENGINE_load_dynamic();
    engine = ENGINE_by_id("dynamic");
    if (engine == NULL)
    {
        snprintf(err, err_size, "cannot load the OpenSSL dynamic engine");
        return 0;
    }

    ok = ENGINE_ctrl_cmd_string(engine, "SO_PATH", path, 0) == 1 &&
         ENGINE_ctrl_cmd_string(engine, "LIST_ADD", "1", 0) == 1 &&
         ENGINE_ctrl_cmd_string(engine, "LOAD", NULL, 0) == 1;
    if (!ok)
    {
        snprintf(err, err_size, "cannot load bee2evp engine '%s'", path);
        ENGINE_free(engine);
        return 0;
    }
    if (ENGINE_init(engine) != 1)
    {
        snprintf(err, err_size, "ENGINE_init(bee2evp) failed");
        ENGINE_free(engine);
        return 0;
    }
    if (ENGINE_set_default(engine, ENGINE_METHOD_ALL) != 1)
    {
        snprintf(err, err_size, "ENGINE_set_default(bee2evp) failed");
        ENGINE_finish(engine);
        ENGINE_free(engine);
        return 0;
    }
    ENGINE_free(engine); /* ENGINE_init keeps its own functional reference. */
    return 1;
}

#include "mmb_core.inc"
#include "mmb_admin.inc"
#include "mmb_proxy.inc"

static unsigned int psk_server_callback(SSL *ssl, const char *identity,
                                        unsigned char *psk, unsigned int max_psk_len)
{
    unsigned char key[64];
    size_t key_len = 0;

    if (identity == NULL || *identity == '\0')
        return 0;
    if (!auth_lookup_psk(identity, key, &key_len))
    {
        log_msg(LOG_WARN, "BTLS client uses unknown PSK identity '%s'", identity);
        return 0;
    }
    if (key_len > max_psk_len)
        return 0;
    ssl_set_identity(ssl, identity);
    memcpy(psk, key, key_len);
    return (unsigned int)key_len;
}

static unsigned int psk_client_callback(SSL *ssl, const char *hint, char *identity,
                                        unsigned int max_identity_len,
                                        unsigned char *psk, unsigned int max_psk_len)
{
    IdentitySnapshot snap;
    size_t id_len;
    (void)ssl;
    (void)hint;
    if (!auth_client_snapshot(&snap) || snap.psk_len == 0)
        return 0;
    if (snap.psk_len > max_psk_len)
        return 0;
    id_len = strlen(snap.name);
    if (id_len + 1 > max_identity_len)
        return 0;
    memcpy(identity, snap.name, id_len + 1);
    memcpy(psk, snap.psk, snap.psk_len);
    return (unsigned int)snap.psk_len;
}

/*
 * BTLS TLS 1.3 external PSKs are only usable through the session callbacks:
 * the legacy psk_client_callback path in libssl always binds the PSK to
 * TLS_AES_128_GCM_SHA256, which is not present in a BTLS-only cipher list.
 * The handshake digest of both BTLS TLS 1.3 suites is HBELT, so either
 * ciphersuite can be used for the PSK session.
 */
static const unsigned char kTls13BeltCheId[2] = { 0xFF, 0x1D };
static const unsigned char kTls13BashId[2] = { 0xFF, 0x1E };

static const SSL_CIPHER *find_tls13_psk_cipher(SSL *ssl)
{
    const SSL_CIPHER *cipher = NULL;

    if (g_cfg.ciphersuites[0] == '\0' ||
        strstr(g_cfg.ciphersuites, "TLS_BELT_CHE256_BELT_HASH") != NULL)
        cipher = SSL_CIPHER_find(ssl, kTls13BeltCheId);
    if (cipher == NULL &&
        (g_cfg.ciphersuites[0] == '\0' ||
         strstr(g_cfg.ciphersuites, "TLS_BASH_PRG_AE2561_BASH256") != NULL))
        cipher = SSL_CIPHER_find(ssl, kTls13BashId);
    return cipher;
}

/* TLS 1.3 client PSK identity pointer must stay valid until ClientHello is built.
 * Each handshake runs in its own thread, so thread-local storage is enough. */
static _Thread_local char g_tls13_client_identity[128];

static int psk_use_session_callback(SSL *ssl, const EVP_MD *md,
                                    const unsigned char **id, size_t *idlen,
                                    SSL_SESSION **sess)
{
    SSL_SESSION *session;
    const SSL_CIPHER *cipher;
    IdentitySnapshot snap;
    (void)md;

    *sess = NULL;
    if (!auth_client_snapshot(&snap) || snap.psk_len == 0 || snap.name[0] == '\0')
        return 0;

    cipher = find_tls13_psk_cipher(ssl);
    if (cipher == NULL)
    {
        log_msg(LOG_ERROR, "No BTLS TLS 1.3 ciphersuite is available for the PSK");
        return 0;
    }

    session = SSL_SESSION_new();
    if (session == NULL)
        return 0;
    if (SSL_SESSION_set1_master_key(session, snap.psk, snap.psk_len) != 1 ||
        SSL_SESSION_set_cipher(session, cipher) != 1 ||
        SSL_SESSION_set_protocol_version(session, TLS1_3_VERSION) != 1)
    {
        SSL_SESSION_free(session);
        return 0;
    }

    /* Keep the identity in a per-handshake buffer copied into the SSL object. */
    memcpy(g_tls13_client_identity, snap.name, sizeof(g_tls13_client_identity));
    *id = (const unsigned char *)g_tls13_client_identity;
    *idlen = strlen(g_tls13_client_identity);
    *sess = session;
    return 1;
}

static int psk_find_session_callback(SSL *ssl, const unsigned char *identity,
                                     size_t identity_len, SSL_SESSION **sess)
{
    SSL_SESSION *session;
    const SSL_CIPHER *cipher;
    char name[128];
    IdentitySnapshot snap;

    *sess = NULL;
    if (identity_len == 0 || identity_len >= sizeof(name))
        return 1;
    memcpy(name, identity, identity_len);
    name[identity_len] = '\0';
    if (!auth_copy_identity(name, &snap) || snap.psk_len == 0)
    {
        int shown = identity_len > 64 ? 64 : (int)identity_len;
        log_msg(LOG_WARN, "BTLS client uses unknown PSK identity '%.*s'",
                shown, (const char *)identity);
        return 1; /* no PSK: the handshake continues without one */
    }

    cipher = find_tls13_psk_cipher(ssl);
    if (cipher == NULL)
    {
        log_msg(LOG_ERROR, "No BTLS TLS 1.3 ciphersuite is available for the PSK");
        return 1;
    }

    session = SSL_SESSION_new();
    if (session == NULL)
        return 1;
    if (SSL_SESSION_set1_master_key(session, snap.psk, snap.psk_len) != 1 ||
        SSL_SESSION_set_cipher(session, cipher) != 1 ||
        SSL_SESSION_set_protocol_version(session, TLS1_3_VERSION) != 1)
    {
        SSL_SESSION_free(session);
        return 1;
    }

    ssl_set_identity(ssl, name);
    *sess = session;
    return 1;
}

static int verify_cert_callback(int preverify_ok, X509_STORE_CTX *ctx)
{
    if (!preverify_ok)
    {
        int err = X509_STORE_CTX_get_error(ctx);
        int depth = X509_STORE_CTX_get_error_depth(ctx);
        char cn[256] = "";
        X509 *cert = X509_STORE_CTX_get_current_cert(ctx);

        if (cert != NULL &&
            X509_NAME_get_text_by_NID(X509_get_subject_name(cert), NID_commonName,
                                      cn, (int)sizeof(cn)) < 0)
            cn[0] = '\0';
        log_msg(LOG_WARN, "BTLS peer certificate rejected (depth %d, CN='%s'): %s",
                depth, cn[0] != '\0' ? cn : "(none)",
                X509_verify_cert_error_string(err));
    }
    return preverify_ok;
}

static int is_ip_literal_host(const char *host)
{
    struct in_addr v4;
    struct in6_addr v6;

    if (host == NULL || *host == '\0')
        return 0;
    return inet_pton(AF_INET, host, &v4) == 1 ||
           inet_pton(AF_INET6, host, &v6) == 1;
}

static int configure_client_hostname(SSL *ssl, const char *host)
{
    if (is_ip_literal_host(host))
    {
        X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
        if (param == NULL || X509_VERIFY_PARAM_set1_ip_asc(param, host) != 1)
            return 0;
    }
    else
    {
        if (SSL_set1_host(ssl, host) != 1)
            return 0;
        if (SSL_set_tlsext_host_name(ssl, host) != 1)
            return 0;
    }
    return 1;
}

/* Extract subject CN (optional) and SHA-256 fingerprint of the peer DER cert. */
static int esim_peer_cert_info(SSL *ssl, char *cn, size_t cn_size,
                               char *fingerprint, size_t fingerprint_size)
{
    X509 *cert;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    int i;

    if (cn != NULL && cn_size > 0)
        cn[0] = '\0';
    if (fingerprint != NULL && fingerprint_size > 0)
        fingerprint[0] = '\0';
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    cert = SSL_get1_peer_certificate(ssl);
#else
    cert = SSL_get_peer_certificate(ssl);
#endif
    if (cert == NULL)
        return 0;

    if (cn != NULL && cn_size > 0)
    {
        int n = X509_NAME_get_text_by_NID(X509_get_subject_name(cert), NID_commonName,
                                          cn, (int)cn_size);
        if (n < 0)
            cn[0] = '\0';
        else
            cn[cn_size - 1] = '\0';
    }
    if (fingerprint != NULL && fingerprint_size >= 65)
    {
        static const char hex[] = "0123456789abcdef";
        if (X509_digest(cert, EVP_sha256(), digest, &digest_len) != 1 ||
            digest_len != 32)
        {
            X509_free(cert);
            return 0;
        }
        for (i = 0; i < 32; ++i)
        {
            fingerprint[i * 2] = hex[(digest[i] >> 4) & 0x0F];
            fingerprint[i * 2 + 1] = hex[digest[i] & 0x0F];
        }
        fingerprint[64] = '\0';
    }
    X509_free(cert);
    return 1;
}

/*
 * eSIM server side: after a successful mutual handshake, bind the verified
 * client certificate to one of the configured identities.
 */
static int esim_authenticate_peer(SSL *ssl)
{
    char cn[256] = "";
    char fingerprint[65] = "";
    char identity[128] = "";
    long verify_result;
    int matches;

    verify_result = SSL_get_verify_result(ssl);
    if (verify_result != X509_V_OK)
    {
        log_msg(LOG_WARN, "eSIM client certificate verification failed: %s",
                X509_verify_cert_error_string(verify_result));
        return 0;
    }
    if (!esim_peer_cert_info(ssl, cn, sizeof(cn), fingerprint, sizeof(fingerprint)))
    {
        log_msg(LOG_WARN, "eSIM client did not present a certificate");
        return 0;
    }
    matches = auth_match_cert_identity(cn, fingerprint, identity, sizeof(identity));
    if (matches != 1)
    {
        log_msg(LOG_WARN, "eSIM client certificate CN='%s' sha256=%s %s",
                cn[0] != '\0' ? cn : "(none)", fingerprint,
                matches < 0 ? "matches several identities (ambiguous)"
                            : "is not bound to any configured identity");
        return 0;
    }
    ssl_set_identity(ssl, identity);
    log_msg(LOG_INFO, "eSIM client certificate matched identity: identity='%s' CN='%s' sha256=%s",
            identity, cn[0] != '\0' ? cn : "(none)", fingerprint);
    return 1;
}

/*
 * eSIM five-factor authentication, performed inside the mutually authenticated
 * BTLS channel right after the TLS handshake:
 *   1. device certificate (bound to the identity by CN and/or SHA-256);
 *   2. HMAC-SHA256 challenge-response with the per-device mfa_key;
 *   3. TOTP (RFC 6238: HMAC-SHA256, 30 s step, 6 digits, +/-1 step skew);
 *   4. PIN/password proof via PBKDF2-HMAC-SHA256 (salt/iterations supplied by
 *      the server, proof bound to the fresh nonce);
 *   5. device_id match plus client source IP checked against source_ips CIDR.
 * A fresh 32-byte nonce binds factors 2 and 4 to this handshake.
 */
#define ESIM_MFA_VERSION 2
#define ESIM_MFA_NONCE_LEN 32
#define ESIM_MFA_MAC_LEN 32
#define ESIM_MFA_CHALLENGE_FIXED_LEN (4 + 1 + ESIM_MFA_NONCE_LEN + 4 + 1)
#define ESIM_MFA_RESPONSE_FIXED_LEN (ESIM_MFA_MAC_LEN + 4 + ESIM_MFA_MAC_LEN + 1)
#define ESIM_TOTP_PERIOD 30
#define ESIM_TOTP_DIGITS 1000000U
#define ESIM_TOTP_SKEW_STEPS 1
#define ESIM_MAX_DEVICE_ID 127
static const unsigned char kEsimMfaMagic[4] = { 'M', 'M', 'F', 'A' };
static const char kEsimMfaLabel[] = "mmbeltunnel-esim-mfa-v2";
static const char kEsimPinLabel[] = "mmbeltunnel-esim-pin-v2";

static void esim_put_u32(unsigned char *out, unsigned int value)
{
    out[0] = (unsigned char)((value >> 24) & 0xFFU);
    out[1] = (unsigned char)((value >> 16) & 0xFFU);
    out[2] = (unsigned char)((value >> 8) & 0xFFU);
    out[3] = (unsigned char)(value & 0xFFU);
}

static unsigned int esim_get_u32(const unsigned char *in)
{
    return ((unsigned int)in[0] << 24) | ((unsigned int)in[1] << 16) |
           ((unsigned int)in[2] << 8) | (unsigned int)in[3];
}

static int esim_hmac_mac(const char *label, const unsigned char *key, size_t key_len,
                         const unsigned char nonce[ESIM_MFA_NONCE_LEN],
                         unsigned char mac[ESIM_MFA_MAC_LEN])
{
    unsigned char msg[128];
    unsigned char full[EVP_MAX_MD_SIZE];
    unsigned int full_len = 0;
    size_t label_len = strlen(label);
    int ok = 0;

    if (key == NULL || key_len == 0 || label == NULL ||
        label_len + ESIM_MFA_NONCE_LEN > sizeof(msg))
        return 0;
    memcpy(msg, label, label_len);
    memcpy(msg + label_len, nonce, ESIM_MFA_NONCE_LEN);
    if (HMAC(EVP_sha256(), key, (int)key_len, msg,
             label_len + ESIM_MFA_NONCE_LEN, full, &full_len) != NULL &&
        full_len == ESIM_MFA_MAC_LEN)
    {
        memcpy(mac, full, ESIM_MFA_MAC_LEN);
        ok = 1;
    }
    OPENSSL_cleanse(msg, sizeof(msg));
    OPENSSL_cleanse(full, sizeof(full));
    return ok;
}

static int esim_totp_code(const unsigned char *key, size_t key_len,
                          unsigned long long step, unsigned int *code)
{
    unsigned char msg[8];
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int mac_len = 0;
    unsigned int offset;
    unsigned int bin;
    int i;
    int ok = 0;

    if (key == NULL || key_len == 0 || code == NULL)
        return 0;
    for (i = 7; i >= 0; --i)
    {
        msg[i] = (unsigned char)(step & 0xFFU);
        step >>= 8;
    }
    if (HMAC(EVP_sha256(), key, (int)key_len, msg, sizeof(msg), mac, &mac_len) != NULL &&
        mac_len >= 20)
    {
        offset = mac[mac_len - 1] & 0x0FU;
        if (offset + 4U <= mac_len)
        {
            bin = ((unsigned int)(mac[offset] & 0x7FU) << 24) |
                  ((unsigned int)mac[offset + 1] << 16) |
                  ((unsigned int)mac[offset + 2] << 8) |
                  (unsigned int)mac[offset + 3];
            *code = bin % ESIM_TOTP_DIGITS;
            ok = 1;
        }
    }
    OPENSSL_cleanse(mac, sizeof(mac));
    return ok;
}

static int esim_totp_verify(const unsigned char *key, size_t key_len,
                            unsigned int supplied)
{
    time_t now = time(NULL);
    unsigned long long step;
    int delta;

    if (now == (time_t)-1)
        return 0;
    step = (unsigned long long)now / ESIM_TOTP_PERIOD;
    for (delta = -ESIM_TOTP_SKEW_STEPS; delta <= ESIM_TOTP_SKEW_STEPS; ++delta)
    {
        unsigned long long candidate_step;
        unsigned int expected = 0;

        if (delta < 0)
        {
            if (step < (unsigned long long)(-delta))
                continue;
            candidate_step = step - (unsigned long long)(-delta);
        }
        else
        {
            candidate_step = step + (unsigned long long)delta;
        }
        if (!esim_totp_code(key, key_len, candidate_step, &expected))
            return 0;
        if (CRYPTO_memcmp(&expected, &supplied, sizeof(expected)) == 0)
            return 1;
    }
    return 0;
}

static int esim_peer_ip(SSL *ssl, char *out, size_t out_size)
{
    struct sockaddr_storage addr;
    socklen_t addr_len = (socklen_t)sizeof(addr);
    char serv[16];
    int fd;

    if (ssl == NULL || out == NULL || out_size == 0)
        return 0;
    fd = SSL_get_fd(ssl);
    if (fd < 0)
        return 0;
    memset(&addr, 0, sizeof(addr));
    if (getpeername((socket_t)fd, (struct sockaddr *)&addr, &addr_len) != 0)
        return 0;
    if (getnameinfo((struct sockaddr *)&addr, addr_len, out, (socklen_t)out_size,
                    serv, (socklen_t)sizeof(serv),
                    NI_NUMERICHOST | NI_NUMERICSERV) != 0)
        return 0;
    return 1;
}

static int esim_mfa_server_handshake(SSL *ssl, int timeout_ms)
{
    unsigned char challenge[ESIM_MFA_CHALLENGE_FIXED_LEN + 32];
    unsigned char fixed[ESIM_MFA_RESPONSE_FIXED_LEN];
    unsigned char device[ESIM_MAX_DEVICE_ID + 1];
    unsigned char expected[ESIM_MFA_MAC_LEN];
    unsigned char status = 1;
    IdentitySnapshot snap;
    const char *identity = ssl_get_identity(ssl);
    char peer_ip[64] = "";
    size_t challenge_len;
    size_t device_len;
    size_t expected_device_len = 0;
    unsigned int supplied_code;
    unsigned long iterations;
    int ok = 0;

    memset(&snap, 0, sizeof(snap));
    memset(expected, 0, sizeof(expected));
    memset(device, 0, sizeof(device));
    if (identity == NULL || !auth_copy_identity(identity, &snap) ||
        snap.mfa_key_len == 0 || snap.totp_key_len == 0 ||
        snap.pin_iterations == 0 || snap.pin_salt_len == 0 ||
        snap.device_id[0] == '\0' || snap.source_ip_count == 0)
    {
        log_msg(LOG_WARN, "eSIM: identity '%s' is missing multi-factor settings",
                identity != NULL ? identity : "<none>");
        goto cleanup;
    }
    if (!esim_peer_ip(ssl, peer_ip, sizeof(peer_ip)))
        copy_string(peer_ip, sizeof(peer_ip), "unknown");
    if (!auth_source_ip_allowed(&snap, peer_ip))
    {
        log_msg(LOG_WARN,
                "eSIM factor 5 (network): source IP '%s' is not allowed for identity '%s'",
                peer_ip, identity);
        if (ssl_write_all_timeout(ssl, &status, 1, timeout_ms))
            (void)SSL_shutdown(ssl);
        goto cleanup;
    }

    memcpy(challenge, kEsimMfaMagic, sizeof(kEsimMfaMagic));
    challenge[4] = ESIM_MFA_VERSION;
    if (RAND_bytes(challenge + 5, ESIM_MFA_NONCE_LEN) != 1)
    {
        log_msg(LOG_ERROR, "eSIM MFA: cannot generate server nonce");
        goto cleanup;
    }
    iterations = (unsigned long)snap.pin_iterations;
    esim_put_u32(challenge + 5 + ESIM_MFA_NONCE_LEN, (unsigned int)iterations);
    challenge[5 + ESIM_MFA_NONCE_LEN + 4] = (unsigned char)snap.pin_salt_len;
    memcpy(challenge + ESIM_MFA_CHALLENGE_FIXED_LEN, snap.pin_salt, snap.pin_salt_len);
    challenge_len = ESIM_MFA_CHALLENGE_FIXED_LEN + snap.pin_salt_len;
    if (!ssl_write_all_timeout(ssl, challenge, challenge_len, timeout_ms))
    {
        log_msg(LOG_WARN, "eSIM: cannot send multi-factor challenge to identity '%s'",
                identity);
        goto cleanup;
    }
    if (!ssl_read_exact_timeout(ssl, fixed, sizeof(fixed), timeout_ms))
    {
        log_msg(LOG_WARN, "eSIM: identity '%s' did not answer the multi-factor challenge",
                identity);
        goto cleanup;
    }
    device_len = fixed[sizeof(fixed) - 1];
    if (device_len == 0 || device_len > ESIM_MAX_DEVICE_ID)
    {
        log_msg(LOG_WARN,
                "eSIM factor 5 (device binding): identity '%s' sent an invalid device_id length",
                identity);
        goto send_status;
    }
    if (!ssl_read_exact_timeout(ssl, device, device_len, timeout_ms))
    {
        log_msg(LOG_WARN, "eSIM: identity '%s' did not send its device_id", identity);
        goto cleanup;
    }

    if (!esim_hmac_mac(kEsimMfaLabel, snap.mfa_key, snap.mfa_key_len,
                       challenge + 5, expected) ||
        CRYPTO_memcmp(expected, fixed, ESIM_MFA_MAC_LEN) != 0)
    {
        log_msg(LOG_WARN, "eSIM factor 2 (MFA key): identity '%s' failed the challenge",
                identity);
        goto send_status;
    }
    supplied_code = esim_get_u32(fixed + ESIM_MFA_MAC_LEN);
    if (!esim_totp_verify(snap.totp_key, snap.totp_key_len, supplied_code))
    {
        log_msg(LOG_WARN, "eSIM factor 3 (TOTP): identity '%s' supplied an invalid code",
                identity);
        goto send_status;
    }
    if (!esim_hmac_mac(kEsimPinLabel, snap.pin_key, sizeof(snap.pin_key),
                       challenge + 5, expected) ||
        CRYPTO_memcmp(expected, fixed + ESIM_MFA_MAC_LEN + 4, ESIM_MFA_MAC_LEN) != 0)
    {
        log_msg(LOG_WARN, "eSIM factor 4 (PIN): identity '%s' failed the challenge",
                identity);
        goto send_status;
    }
    expected_device_len = strlen(snap.device_id);
    if (device_len != expected_device_len ||
        CRYPTO_memcmp(device, snap.device_id, device_len) != 0)
    {
        log_msg(LOG_WARN,
                "eSIM factor 5 (device binding): identity '%s' device_id mismatch",
                identity);
        goto send_status;
    }

    status = 0;
    if (!ssl_write_all_timeout(ssl, &status, 1, timeout_ms))
    {
        log_msg(LOG_WARN, "eSIM: cannot send authentication status to identity '%s'",
                identity);
        goto cleanup;
    }
    log_msg(LOG_INFO,
            "eSIM five-factor authentication passed: identity='%s' "
            "(certificate, MFA key, TOTP, PIN, device/network binding)",
            identity);
    ok = 1;
    goto cleanup;

send_status:
    if (!ssl_write_all_timeout(ssl, &status, 1, timeout_ms))
        log_msg(LOG_WARN, "eSIM: cannot send rejection status to identity '%s'",
                identity);
    else
        (void)SSL_shutdown(ssl);

cleanup:
    OPENSSL_cleanse(&snap, sizeof(snap));
    OPENSSL_cleanse(challenge, sizeof(challenge));
    OPENSSL_cleanse(fixed, sizeof(fixed));
    OPENSSL_cleanse(device, sizeof(device));
    OPENSSL_cleanse(expected, sizeof(expected));
    return ok;
}

static int esim_mfa_client_handshake(SSL *ssl, int timeout_ms)
{
    unsigned char challenge[ESIM_MFA_CHALLENGE_FIXED_LEN + 32];
    unsigned char response[ESIM_MFA_RESPONSE_FIXED_LEN + ESIM_MAX_DEVICE_ID];
    unsigned char derived[ESIM_MFA_MAC_LEN];
    unsigned char status = 1;
    unsigned int iterations;
    unsigned int code = 0;
    size_t salt_len;
    size_t device_len;
    size_t response_len;
    unsigned long long step;
    time_t now;
    int ok = 0;

    memset(challenge, 0, sizeof(challenge));
    memset(response, 0, sizeof(response));
    memset(derived, 0, sizeof(derived));
    if (g_cfg.mfa_key_len == 0 || g_cfg.totp_key_len == 0 ||
        g_cfg.user_pin[0] == '\0' || g_cfg.device_id[0] == '\0')
    {
        log_msg(LOG_ERROR, "eSIM: client multi-factor settings are incomplete");
        goto cleanup;
    }
    if (!ssl_read_exact_timeout(ssl, challenge, ESIM_MFA_CHALLENGE_FIXED_LEN, timeout_ms))
    {
        log_msg(LOG_WARN, "eSIM: server did not send a multi-factor challenge");
        goto cleanup;
    }
    if (memcmp(challenge, kEsimMfaMagic, sizeof(kEsimMfaMagic)) != 0 ||
        challenge[4] != ESIM_MFA_VERSION)
    {
        log_msg(LOG_WARN, "eSIM: unexpected multi-factor challenge from server");
        goto cleanup;
    }
    iterations = esim_get_u32(challenge + 5 + ESIM_MFA_NONCE_LEN);
    salt_len = challenge[ESIM_MFA_CHALLENGE_FIXED_LEN - 1];
    if (iterations < 1000U || iterations > 10000000U ||
        salt_len < 8 || salt_len > 32)
    {
        log_msg(LOG_WARN, "eSIM: server sent invalid PIN parameters");
        goto cleanup;
    }
    if (!ssl_read_exact_timeout(ssl, challenge + ESIM_MFA_CHALLENGE_FIXED_LEN,
                                salt_len, timeout_ms))
    {
        log_msg(LOG_WARN, "eSIM: server did not send the PIN salt");
        goto cleanup;
    }

    if (!esim_hmac_mac(kEsimMfaLabel, g_cfg.mfa_key, g_cfg.mfa_key_len,
                       challenge + 5, response))
    {
        log_msg(LOG_ERROR, "eSIM: cannot compute MFA response");
        goto cleanup;
    }
    now = time(NULL);
    if (now == (time_t)-1)
    {
        log_msg(LOG_ERROR, "eSIM: cannot read system time for TOTP");
        goto cleanup;
    }
    step = (unsigned long long)now / ESIM_TOTP_PERIOD;
    if (!esim_totp_code(g_cfg.totp_key, g_cfg.totp_key_len, step, &code))
    {
        log_msg(LOG_ERROR, "eSIM: cannot compute TOTP code");
        goto cleanup;
    }
    esim_put_u32(response + ESIM_MFA_MAC_LEN, code);
    if (PKCS5_PBKDF2_HMAC(g_cfg.user_pin, (int)strlen(g_cfg.user_pin),
                          challenge + ESIM_MFA_CHALLENGE_FIXED_LEN, (int)salt_len,
                          (int)iterations, EVP_sha256(), ESIM_MFA_MAC_LEN,
                          derived) != 1)
    {
        log_msg(LOG_ERROR, "eSIM: cannot derive PIN proof");
        goto cleanup;
    }
    if (!esim_hmac_mac(kEsimPinLabel, derived, sizeof(derived), challenge + 5,
                       response + ESIM_MFA_MAC_LEN + 4))
    {
        log_msg(LOG_ERROR, "eSIM: cannot compute PIN response");
        goto cleanup;
    }
    device_len = strlen(g_cfg.device_id);
    if (device_len == 0 || device_len > ESIM_MAX_DEVICE_ID)
    {
        log_msg(LOG_ERROR, "eSIM: invalid client device_id");
        goto cleanup;
    }
    response[ESIM_MFA_RESPONSE_FIXED_LEN - 1] = (unsigned char)device_len;
    memcpy(response + ESIM_MFA_RESPONSE_FIXED_LEN, g_cfg.device_id, device_len);
    response_len = ESIM_MFA_RESPONSE_FIXED_LEN + device_len;
    if (!ssl_write_all_timeout(ssl, response, response_len, timeout_ms))
    {
        log_msg(LOG_WARN, "eSIM: cannot send multi-factor response to server");
        goto cleanup;
    }
    if (!ssl_read_exact_timeout(ssl, &status, 1, timeout_ms))
    {
        log_msg(LOG_WARN,
                "eSIM: server rejected multi-factor authentication (status not received)");
        goto cleanup;
    }
    if (status != 0)
    {
        log_msg(LOG_WARN, "eSIM: server rejected multi-factor authentication");
        goto cleanup;
    }
    log_msg(LOG_INFO, "eSIM five-factor authentication succeeded");
    ok = 1;

cleanup:
    OPENSSL_cleanse(challenge, sizeof(challenge));
    OPENSSL_cleanse(response, sizeof(response));
    OPENSSL_cleanse(derived, sizeof(derived));
    return ok;
}

static SSL_CTX *create_ssl_context(char *err, size_t err_size)
{
    const SSL_METHOD *method;
    SSL_CTX *ctx;
    long options;

    method = (g_cfg.mode == MODE_SERVER) ? TLS_server_method() : TLS_client_method();
    ctx = SSL_CTX_new(method);
    if (ctx == NULL)
    {
        snprintf(err, err_size, "SSL_CTX_new failed");
        return NULL;
    }

    if (SSL_CTX_set_min_proto_version(ctx, g_cfg.tls_min) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, g_cfg.tls_max) != 1)
    {
        snprintf(err, err_size, "cannot set TLS version range");
        SSL_CTX_free(ctx);
        return NULL;
    }

    options = SSL_OP_NO_COMPRESSION;
#ifdef SSL_OP_NO_RENEGOTIATION
    options |= SSL_OP_NO_RENEGOTIATION;
#endif
#ifdef SSL_OP_NO_TICKET
    options |= SSL_OP_NO_TICKET;
#endif
    SSL_CTX_set_options(ctx, options);
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE |
                              SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                              SSL_MODE_RELEASE_BUFFERS);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);

    if (g_cfg.ciphers[0] != '\0' && SSL_CTX_set_cipher_list(ctx, g_cfg.ciphers) != 1)
    {
        snprintf(err, err_size, "BTLS cipher list '%s' is unavailable", g_cfg.ciphers);
        SSL_CTX_free(ctx);
        return NULL;
    }
    if (g_cfg.ciphersuites[0] != '\0' &&
        SSL_CTX_set_ciphersuites(ctx, g_cfg.ciphersuites) != 1)
    {
        snprintf(err, err_size, "BTLS TLS 1.3 ciphersuites '%s' are unavailable",
                 g_cfg.ciphersuites);
        SSL_CTX_free(ctx);
        return NULL;
    }
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    if (g_cfg.groups[0] != '\0' && SSL_CTX_set1_groups_list(ctx, g_cfg.groups) != 1)
#else
    if (g_cfg.groups[0] != '\0' && SSL_CTX_set1_curves_list(ctx, g_cfg.groups) != 1)
#endif
    {
        snprintf(err, err_size, "BTLS group list '%s' is unavailable", g_cfg.groups);
        SSL_CTX_free(ctx);
        return NULL;
    }

    if (g_cfg.auth_mode == AUTH_PSK)
    {
        if (g_cfg.mode == MODE_SERVER)
        {
            SSL_CTX_set_psk_server_callback(ctx, psk_server_callback);
            SSL_CTX_set_psk_find_session_callback(ctx, psk_find_session_callback);
            if (g_cfg.psk_identity[0] != '\0')
                SSL_CTX_use_psk_identity_hint(ctx, g_cfg.psk_identity);
        }
        else
        {
            SSL_CTX_set_psk_client_callback(ctx, psk_client_callback);
            SSL_CTX_set_psk_use_session_callback(ctx, psk_use_session_callback);
        }
    }
    else
    {
        if (g_cfg.cert_file[0] != '\0' && g_cfg.key_file[0] != '\0')
        {
            if (SSL_CTX_use_certificate_chain_file(ctx, g_cfg.cert_file) != 1)
            {
                snprintf(err, err_size, "cannot load certificate '%s'", g_cfg.cert_file);
                SSL_CTX_free(ctx);
                return NULL;
            }
            if (SSL_CTX_use_PrivateKey_file(ctx, g_cfg.key_file, SSL_FILETYPE_PEM) != 1)
            {
                snprintf(err, err_size, "cannot load private key '%s'", g_cfg.key_file);
                SSL_CTX_free(ctx);
                return NULL;
            }
            if (SSL_CTX_check_private_key(ctx) != 1)
            {
                snprintf(err, err_size, "certificate and private key do not match");
                SSL_CTX_free(ctx);
                return NULL;
            }
        }
        else if (g_cfg.mode == MODE_SERVER)
        {
            snprintf(err, err_size, "server certificate/key are not configured");
            SSL_CTX_free(ctx);
            return NULL;
        }

        if (g_cfg.verify_peer)
        {
            int verify_mode = SSL_VERIFY_PEER;
            if (g_cfg.mode == MODE_SERVER && g_cfg.auth_mode == AUTH_ESIM)
                verify_mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
            SSL_CTX_set_verify(ctx, verify_mode,
                               g_cfg.auth_mode == AUTH_ESIM ? verify_cert_callback : NULL);
            if (g_cfg.ca_file[0] != '\0')
            {
                if (SSL_CTX_load_verify_locations(ctx, g_cfg.ca_file, NULL) != 1)
                {
                    snprintf(err, err_size, "cannot load CA file '%s'", g_cfg.ca_file);
                    SSL_CTX_free(ctx);
                    return NULL;
                }
            }
            else
            {
                (void)SSL_CTX_set_default_verify_paths(ctx);
            }
        }
        else
        {
            SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
        }
    }

    return ctx;
}

/* ------------------------------------------------------------------------- */
/* TLS handshake                                                             */
/* ------------------------------------------------------------------------- */

static SSL *tls_handshake(socket_t fd, int server_side, int timeout_ms)
{
    SSL *ssl;
    long long deadline = now_ms() + timeout_ms;
    long long started = now_ms();

    ssl = SSL_new(g_ssl_ctx);
    if (ssl == NULL)
    {
        log_ssl_error("SSL_new");
        return NULL;
    }
    if (SSL_set_fd(ssl, (int)fd) != 1)
    {
        log_ssl_error("SSL_set_fd");
        SSL_free(ssl);
        return NULL;
    }

    if (server_side)
        SSL_set_accept_state(ssl);
    else
        SSL_set_connect_state(ssl);

    if (!server_side && g_cfg.auth_mode != AUTH_PSK && g_cfg.verify_hostname)
    {
        const char *expected = g_cfg.server_name[0] != '\0' ? g_cfg.server_name
                                                             : g_cfg.remote_host;
        if (expected == NULL || *expected == '\0' ||
            !configure_client_hostname(ssl, expected))
        {
            log_msg(LOG_ERROR, "Cannot set expected server certificate name '%s'",
                    expected != NULL ? expected : "");
            goto handshake_failed;
        }
    }

    for (;;)
    {
        int rc;
        int ssl_error;
        long long remaining;
        int wait_rc;

        if (g_stop)
            break;

        ERR_clear_error();
        rc = server_side ? SSL_accept(ssl) : SSL_connect(ssl);
        if (rc == 1)
        {
            if (g_cfg.auth_mode == AUTH_ESIM)
            {
                if (server_side)
                {
                    if (!esim_authenticate_peer(ssl) ||
                        !esim_mfa_server_handshake(ssl, timeout_ms))
                        goto handshake_failed;
                }
                else if (!esim_mfa_client_handshake(ssl, timeout_ms))
                {
                    goto handshake_failed;
                }
            }
            metrics_handshake(1, SSL_get_version(ssl), SSL_get_cipher_name(ssl),
                              now_ms() - started);
            log_msg(LOG_INFO, "BTLS established: %s, cipher=%s",
                    SSL_get_version(ssl), SSL_get_cipher_name(ssl));
            return ssl;
        }

        ssl_error = SSL_get_error(ssl, rc);
        if (ssl_error == SSL_ERROR_WANT_READ || ssl_error == SSL_ERROR_WANT_WRITE)
        {
            remaining = deadline - now_ms();
            if (remaining <= 0)
            {
                log_msg(LOG_ERROR, "BTLS handshake timeout");
                break;
            }
            wait_rc = wait_fd(fd, ssl_error == SSL_ERROR_WANT_WRITE, (int)remaining);
            if (wait_rc <= 0)
            {
                log_msg(LOG_ERROR, wait_rc == 0 ? "BTLS handshake timeout"
                                                : "BTLS handshake poll error");
                break;
            }
            continue;
        }
        if (ssl_error == SSL_ERROR_SYSCALL && would_block())
            continue;

        log_ssl_error("BTLS handshake failed");
        break;
    }

handshake_failed:
    if (g_cfg.auth_mode == AUTH_ESIM)
        metrics_esim_auth_failure();
    metrics_handshake(0, NULL, NULL, now_ms() - started);
    SSL_free(ssl);
    return NULL;
}

#include "mmb_mux_base.inc"
#include "mmb_mux_stream.inc"
#include "mmb_mux_session.inc"
#include "mmb_mux.inc"

/* ------------------------------------------------------------------------- */
/* Relay                                                                     */
/* ------------------------------------------------------------------------- */

static int relay_loop(socket_t plain_fd, socket_t tls_fd, SSL *ssl)
{
    unsigned char plain_buf[RELAY_BUF_SIZE];
    unsigned char tls_buf[RELAY_BUF_SIZE];
    size_t plain_len = 0, plain_off = 0;
    size_t tls_len = 0, tls_off = 0;
    int ssl_want_read = 1;
    int ssl_want_write = 0;
    int plain_read_eof = 0;    /* plaintext socket: recv() returned 0 */
    int plain_write_eof = 0;   /* plaintext socket: write side shut down */
    int tls_read_eof = 0;      /* BTLS: close_notify or EOF received */
    int tls_shutdown_sent = 0; /* BTLS: close_notify queued */
    long long drain_deadline = 0;
    int result = 0;

    while (!g_stop)
    {
        struct pollfd fds[2];
        int nfds = 0;
        int plain_idx = -1;
        int ssl_idx = -1;
        short plain_events = 0;
        short ssl_events = 0;
        int rc;
        int made_progress = 0;
        int timeout_ms = POLL_TIMEOUT_MS;

        if (plain_len == 0 && tls_len == 0)
        {
            if (tls_read_eof)
                break;
            if (plain_read_eof && tls_shutdown_sent)
            {
                if (drain_deadline == 0)
                    drain_deadline = now_ms() + RELAY_DRAIN_TIMEOUT_MS;
                if (now_ms() >= drain_deadline)
                {
                    log_msg(LOG_WARN, "BTLS peer did not close in time; dropping relay");
                    break;
                }
            }
        }

        /* The plaintext peer has stopped sending: forward the half-close. */
        if (plain_read_eof && plain_len == 0 && !tls_shutdown_sent)
        {
            int sr = SSL_shutdown(ssl);
            if (sr >= 0)
            {
                tls_shutdown_sent = 1;
                if (sr == 1)
                    tls_read_eof = 1;
                else
                {
                    ssl_want_read = 1;
                    ssl_want_write = 0;
                }
            }
            else
            {
                int e = SSL_get_error(ssl, sr);
                if (e == SSL_ERROR_WANT_WRITE)
                {
                    ssl_want_read = 0;
                    ssl_want_write = 1;
                }
                else if (e == SSL_ERROR_WANT_READ)
                {
                    /* close_notify is queued; now wait for the peer's one. */
                    tls_shutdown_sent = 1;
                    ssl_want_read = 1;
                    ssl_want_write = 0;
                }
                else if (e == SSL_ERROR_ZERO_RETURN)
                {
                    tls_shutdown_sent = 1;
                    tls_read_eof = 1;
                }
                else
                {
                    /* TLS write side is broken: nothing left to send. */
                    tls_shutdown_sent = 1;
                    tls_read_eof = 1;
                }
            }
        }

        if (!plain_read_eof && !tls_read_eof && plain_len == 0)
            plain_events |= POLLIN;
        if (tls_len > 0 && !plain_write_eof)
            plain_events |= POLLOUT;

        if (!tls_read_eof && (ssl_want_read || SSL_pending(ssl) > 0))
            ssl_events |= POLLIN;
        if (!tls_read_eof && ssl_want_write)
            ssl_events |= POLLOUT;

        if (drain_deadline != 0)
        {
            long long left = drain_deadline - now_ms();
            if (left <= 0)
                break;
            if (left < (long long)timeout_ms)
                timeout_ms = (int)left;
        }

        if (plain_events != 0)
        {
            plain_idx = nfds;
            fds[nfds].fd = plain_fd;
            fds[nfds].events = plain_events;
            fds[nfds].revents = 0;
            ++nfds;
        }
        if (ssl_events != 0)
        {
            ssl_idx = nfds;
            fds[nfds].fd = tls_fd;
            fds[nfds].events = ssl_events;
            fds[nfds].revents = 0;
            ++nfds;
        }

        if (nfds == 0)
            break;

        rc = poll_wait(fds, nfds, timeout_ms);
        if (rc < 0)
        {
            if (sock_errno() == SOCK_EINTR)
                continue;
            log_msg(LOG_ERROR, "relay poll failed: %d", sock_errno());
            break;
        }

        /* Flush decrypted TLS data to the plaintext socket. */
        if (tls_len > 0 && !plain_write_eof)
        {
            int n = (int)send(plain_fd, (const char *)tls_buf + tls_off,
                              (int)(tls_len - tls_off), SEND_FLAGS);
            if (n > 0)
            {
                tls_off += (size_t)n;
                made_progress = 1;
                if (tls_off == tls_len)
                    tls_len = tls_off = 0;
            }
            else if (n == 0)
            {
                break;
            }
            else if (!would_block())
            {
                log_msg(LOG_WARN, "plain send failed: %d", sock_errno());
                break;
            }
        }

        /* The BTLS peer finished sending: pass the EOF to the plaintext side. */
        if (tls_read_eof && tls_len == 0 && !plain_write_eof)
        {
            (void)shutdown(plain_fd, SHUT_WRITE);
            plain_write_eof = 1;
        }

        /* Flush plaintext data into BTLS. */
        if (plain_len > 0 && !tls_read_eof)
        {
            int n = SSL_write(ssl, plain_buf + plain_off, (int)(plain_len - plain_off));
            if (n > 0)
            {
                plain_off += (size_t)n;
                made_progress = 1;
                ssl_want_read = 1;
                ssl_want_write = 0;
                if (plain_off == plain_len)
                    plain_len = plain_off = 0;
            }
            else
            {
                int e = SSL_get_error(ssl, n);
                if (e == SSL_ERROR_WANT_READ)
                {
                    ssl_want_read = 1;
                    ssl_want_write = 0;
                }
                else if (e == SSL_ERROR_WANT_WRITE)
                {
                    ssl_want_read = 0;
                    ssl_want_write = 1;
                }
                else if (e == SSL_ERROR_ZERO_RETURN)
                {
                    tls_read_eof = 1;
                    plain_len = plain_off = 0;
                }
                else
                {
                    log_ssl_error("SSL_write failed");
                    break;
                }
            }
        }

        /* Read new plaintext data. */
        if (!plain_read_eof && !tls_read_eof && plain_len == 0 && plain_idx >= 0 &&
            (fds[plain_idx].revents & (POLLIN | POLLHUP)) != 0)
        {
            int n = (int)recv(plain_fd, (char *)plain_buf, sizeof(plain_buf), 0);
            if (n > 0)
            {
                plain_len = (size_t)n;
                plain_off = 0;
                made_progress = 1;
                ssl_want_read = 0;
                ssl_want_write = 1;
                atomic64_add(&g_bytes_plain_to_tls, n);
            }
            else if (n == 0)
            {
                plain_read_eof = 1;
            }
            else if (!would_block())
            {
                log_msg(LOG_WARN, "plain recv failed: %d", sock_errno());
                break;
            }
        }

        /* Read new TLS data. */
        if (!tls_read_eof && tls_len == 0 && ssl_idx >= 0 &&
            ((fds[ssl_idx].revents & (POLLIN | POLLHUP)) != 0 ||
             SSL_pending(ssl) > 0 ||
             (ssl_want_write && (fds[ssl_idx].revents & POLLOUT) != 0)))
        {
            int n = SSL_read(ssl, tls_buf, sizeof(tls_buf));
            if (n > 0)
            {
                tls_len = (size_t)n;
                tls_off = 0;
                made_progress = 1;
                ssl_want_read = 1;
                ssl_want_write = 0;
                atomic64_add(&g_bytes_tls_to_plain, n);
            }
            else
            {
                int e = SSL_get_error(ssl, n);
                if (e == SSL_ERROR_WANT_READ)
                {
                    ssl_want_read = 1;
                    ssl_want_write = 0;
                }
                else if (e == SSL_ERROR_WANT_WRITE)
                {
                    ssl_want_read = 0;
                    ssl_want_write = 1;
                }
                else if (e == SSL_ERROR_ZERO_RETURN)
                {
                    tls_read_eof = 1;
                    ssl_want_read = 0;
                    ssl_want_write = 0;
                }
                else if (e == SSL_ERROR_SYSCALL && would_block())
                {
                    ssl_want_read = 1;
                    ssl_want_write = 0;
                }
                else if (e == SSL_ERROR_SYSCALL && ERR_peek_error() == 0)
                {
                    tls_read_eof = 1;
                    ssl_want_read = 0;
                    ssl_want_write = 0;
                }
                else
                {
                    log_ssl_error("SSL_read failed");
                    break;
                }
            }
        }

        if (plain_idx >= 0 && (fds[plain_idx].revents & (POLLERR | POLLNVAL)) != 0)
            break;
        if (ssl_idx >= 0 && (fds[ssl_idx].revents & (POLLERR | POLLNVAL)) != 0)
            tls_read_eof = 1;

        if (g_cfg.packet_delay_ms > 0 && made_progress)
            sleep_ms(g_cfg.packet_delay_ms);
    }

    /* Best-effort close_notify; the socket is closed by the caller. */
    if (!tls_read_eof)
        (void)SSL_shutdown(ssl);
    return result;
}

/* ------------------------------------------------------------------------- */
/* Connection worker                                                         */
/* ------------------------------------------------------------------------- */

typedef struct
{
    socket_t fd;
    char peer[128];
} ConnArg;

#ifdef _WIN32
static volatile LONG g_active_connections = 0;
#else
static volatile long g_active_connections = 0;
#endif

static void wait_for_connections(int timeout_ms)
{
    long long deadline = now_ms() + timeout_ms;

    while (g_active_connections > 0 && now_ms() < deadline)
        sleep_ms(50);
}

static void connection_cleanup(SSL *ssl, socket_t plain_fd, socket_t tls_fd)
{
    if (ssl != NULL)
        SSL_free(ssl);
    if (plain_fd != SOCK_INVALID)
        sock_close(plain_fd);
    if (tls_fd != SOCK_INVALID)
        sock_close(tls_fd);
}

static void mux_client_handle_connection(socket_t accepted, const char *peer);

#ifdef _WIN32
static DWORD WINAPI connection_worker(LPVOID param)
#else
static void *connection_worker(void *param)
#endif
{
    ConnArg *arg = (ConnArg *)param;
    socket_t accepted = arg->fd;
    char peer[128];
    socket_t plain_fd = SOCK_INVALID;
    socket_t tls_fd = SOCK_INVALID;
    SSL *ssl = NULL;
    int timeout_ms;
    char identity_name[128] = "";
    int identity_acquired = 0;
    char req_host[256] = "";
    int req_port = 0;
    int has_request = 0;
    int socks5_mode = 0;
    char target_host[256] = "";
    int target_port = 0;

    copy_string(peer, sizeof(peer), arg->peer);
    free(arg);
    timeout_ms = g_cfg.connect_timeout_s * 1000;

    atomic64_add(&g_total_connections, 1);
    atomic64_add(&g_metric_active_connections, 1);

    log_msg(LOG_INFO, "New connection from %s", peer);

    if (g_cfg.mode == MODE_CLIENT && g_cfg.multiplex)
    {
        mux_client_handle_connection(accepted, peer);
        goto done;
    }

    if (g_cfg.mode == MODE_CLIENT)
    {
        plain_fd = accepted;
        if (g_cfg.socks5)
        {
            socks5_mode = 1;
            if (!socks5_local_handshake(plain_fd, req_host, sizeof(req_host), &req_port,
                                        timeout_ms))
            {
                log_msg(LOG_WARN, "SOCKS5 handshake failed for %s", peer);
                sock_close(plain_fd);
                goto done;
            }
            has_request = 1;
        }
        else if (g_cfg.client_target_host[0] != '\0' && g_cfg.client_target_port > 0)
        {
            copy_string(req_host, sizeof(req_host), g_cfg.client_target_host);
            req_port = g_cfg.client_target_port;
            has_request = 1;
        }

        tls_fd = connect_to(g_cfg.remote_host, g_cfg.remote_port, timeout_ms);
        if (tls_fd == SOCK_INVALID)
        {
            log_msg(LOG_WARN, "Cannot connect to BTLS server %s:%d",
                    g_cfg.remote_host, g_cfg.remote_port);
            if (socks5_mode)
                socks5_reply(plain_fd, 4);
            connection_cleanup(NULL, plain_fd, SOCK_INVALID);
            goto done;
        }
        ssl = tls_handshake(tls_fd, 0, timeout_ms);
        if (ssl == NULL)
        {
            if (socks5_mode)
                socks5_reply(plain_fd, 4);
            connection_cleanup(NULL, plain_fd, tls_fd);
            goto done;
        }
        if (has_request)
        {
            unsigned char status = 0;
            if (!mmb_request_send(ssl, req_host, req_port, timeout_ms) ||
                !mmb_status_recv(ssl, &status, timeout_ms) || status != 0)
            {
                log_msg(LOG_WARN, "BTLS server rejected target %s:%d (status %u)",
                        req_host, req_port, (unsigned)status);
                if (status == 1)
                {
                    mmb_mutex_lock(&g_metrics_lock);
                    ++g_socks5_denied;
                    mmb_mutex_unlock(&g_metrics_lock);
                }
                if (socks5_mode)
                    socks5_reply(plain_fd, status == 1 ? 2 : 5);
                connection_cleanup(ssl, plain_fd, tls_fd);
                goto done;
            }
            if (socks5_mode)
                socks5_reply(plain_fd, 0);
        }
        else if (socks5_mode)
        {
            socks5_reply(plain_fd, 0);
        }
    }
    else if (g_cfg.multiplex)
    {
        const char *id;
        MuxSession *sess;

        tls_fd = accepted;
        ssl = tls_handshake(tls_fd, 1, timeout_ms);
        if (ssl == NULL)
        {
            connection_cleanup(NULL, SOCK_INVALID, tls_fd);
            goto done;
        }
        id = ssl_get_identity(ssl);
        if (id != NULL && *id != '\0')
        {
            copy_string(identity_name, sizeof(identity_name), id);
            if (!auth_identity_acquire(identity_name))
            {
                log_msg(LOG_WARN, "Identity '%s' connection limit exceeded (peer %s)",
                        identity_name, peer);
                connection_cleanup(ssl, SOCK_INVALID, tls_fd);
                goto done;
            }
            identity_acquired = 1;
        }
        sess = mux_session_new(ssl, tls_fd, 1, peer, identity_name);
        if (sess == NULL)
        {
            log_msg(LOG_ERROR, "Cannot allocate mux session for %s", peer);
            connection_cleanup(ssl, SOCK_INVALID, tls_fd);
            goto done;
        }
        ssl = NULL;
        tls_fd = SOCK_INVALID;
        atomic64_add(&g_mux_sessions_active, 1);
        mux_session_run(sess);
        atomic64_add(&g_mux_sessions_active, -1);
        goto done;
    }
    else
    {
        const char *id;
        tls_fd = accepted;
        ssl = tls_handshake(tls_fd, 1, timeout_ms);
        if (ssl == NULL)
        {
            connection_cleanup(NULL, SOCK_INVALID, tls_fd);
            goto done;
        }
        id = ssl_get_identity(ssl);
        if (id != NULL && *id != '\0')
        {
            copy_string(identity_name, sizeof(identity_name), id);
            if (!auth_identity_acquire(identity_name))
            {
                log_msg(LOG_WARN, "Identity '%s' connection limit exceeded (peer %s)",
                        identity_name, peer);
                connection_cleanup(ssl, SOCK_INVALID, tls_fd);
                goto done;
            }
            identity_acquired = 1;
        }
        if (g_cfg.socks5)
        {
            int status = 0;
            if (!mmb_request_recv(ssl, req_host, sizeof(req_host), &req_port, timeout_ms,
                                  &has_request) ||
                !has_request)
            {
                log_msg(LOG_WARN, "Invalid target request from %s", peer);
                (void)mmb_status_send(ssl, 3, timeout_ms);
                connection_cleanup(ssl, SOCK_INVALID, tls_fd);
                goto done;
            }
            if (!server_resolve_target(identity_name, req_host, req_port, 1,
                                       target_host, sizeof(target_host), &target_port,
                                       &status))
            {
                (void)mmb_status_send(ssl, (unsigned char)(status ? status : 1), timeout_ms);
                connection_cleanup(ssl, SOCK_INVALID, tls_fd);
                goto done;
            }
            plain_fd = connect_to(target_host, target_port, timeout_ms);
            if (plain_fd == SOCK_INVALID)
            {
                log_msg(LOG_WARN, "Cannot connect to target service %s:%d", target_host,
                        target_port);
                (void)mmb_status_send(ssl, 2, timeout_ms);
                connection_cleanup(ssl, SOCK_INVALID, tls_fd);
                goto done;
            }
            if (!mmb_status_send(ssl, 0, timeout_ms))
            {
                connection_cleanup(ssl, plain_fd, tls_fd);
                goto done;
            }
        }
        else
        {
            int status = 0;
            if (!server_resolve_target(identity_name, NULL, 0, 0, target_host,
                                       sizeof(target_host), &target_port, &status))
            {
                connection_cleanup(ssl, SOCK_INVALID, tls_fd);
                goto done;
            }
            plain_fd = connect_to(target_host, target_port, timeout_ms);
            if (plain_fd == SOCK_INVALID)
            {
                log_msg(LOG_WARN, "Cannot connect to local service %s:%d",
                        target_host, target_port);
                connection_cleanup(ssl, SOCK_INVALID, tls_fd);
                goto done;
            }
        }
    }

    if (ssl == NULL)
    {
        connection_cleanup(NULL, plain_fd, tls_fd);
        goto done;
    }

    log_msg(LOG_INFO, "Tunnel established for %s (%s, %s)",
            peer, SSL_get_version(ssl), SSL_get_cipher_name(ssl));
    relay_loop(plain_fd, tls_fd, ssl);
    log_msg(LOG_INFO, "Tunnel closed for %s", peer);

    connection_cleanup(ssl, plain_fd, tls_fd);

done:
    if (identity_acquired)
        auth_identity_release(identity_name);
    atomic64_add(&g_metric_active_connections, -1);
#ifdef _WIN32
    InterlockedDecrement(&g_active_connections);
    return 0;
#else
    __sync_sub_and_fetch(&g_active_connections, 1);
    return NULL;
#endif
}

/* ------------------------------------------------------------------------- */
/* Accept loop                                                               */
/* ------------------------------------------------------------------------- */

static void spawn_connection(socket_t fd, const char *peer)
{
    ConnArg *arg;
    int active;

    arg = (ConnArg *)malloc(sizeof(*arg));
    if (arg == NULL)
    {
        sock_close(fd);
        return;
    }
    arg->fd = fd;
    copy_string(arg->peer, sizeof(arg->peer), peer);

#ifdef _WIN32
    active = (int)InterlockedIncrement(&g_active_connections);
    if (active > MAX_CONNECTIONS)
    {
        InterlockedDecrement(&g_active_connections);
        sock_close(fd);
        free(arg);
        return;
    }
    {
        HANDLE thread = CreateThread(NULL, 0, connection_worker, arg, 0, NULL);
        if (thread == NULL)
        {
            InterlockedDecrement(&g_active_connections);
            sock_close(fd);
            free(arg);
            return;
        }
        CloseHandle(thread);
    }
#else
    {
        pthread_t thread;
        active = (int)__sync_add_and_fetch(&g_active_connections, 1);
        if (active > MAX_CONNECTIONS)
        {
            __sync_sub_and_fetch(&g_active_connections, 1);
            sock_close(fd);
            free(arg);
            return;
        }
        if (pthread_create(&thread, NULL, connection_worker, arg) != 0)
        {
            __sync_sub_and_fetch(&g_active_connections, 1);
            sock_close(fd);
            free(arg);
            return;
        }
        pthread_detach(thread);
    }
#endif
}

static void run_accept_loop(void)
{
    log_msg(LOG_INFO, "%s listening on %s:%d (%s)",
            g_cfg.mode == MODE_SERVER ? "BTLS server" : "local plaintext listener",
            g_cfg.bind_addr, g_cfg.listen_port,
            g_cfg.mode == MODE_SERVER ? "BTLS" : "plain TCP");

    while (!g_stop)
    {
        struct pollfd pfd;
        int rc;

        if (g_reload_requested)
        {
            g_reload_requested = 0;
            (void)apply_reload_config();
        }

        pfd.fd = g_listen_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        rc = poll_wait(&pfd, 1, POLL_TIMEOUT_MS);
        if (rc < 0)
        {
            if (sock_errno() == SOCK_EINTR)
                continue;
            log_msg(LOG_ERROR, "poll on listen socket failed: %d", sock_errno());
            break;
        }
        if (rc == 0)
            continue;

        if ((pfd.revents & POLLIN) != 0)
        {
            for (;;)
            {
                struct sockaddr_storage addr;
                socklen_t addr_len = (socklen_t)sizeof(addr);
                socket_t fd = accept(g_listen_fd, (struct sockaddr *)&addr, &addr_len);
                char peer[128];
                char host[64];
                char serv[16];

                if (fd == SOCK_INVALID)
                    break;

                set_socket_options(fd);
                (void)set_nonblocking(fd, 1);
                if (getnameinfo((struct sockaddr *)&addr, addr_len, host, sizeof(host),
                                serv, sizeof(serv),
                                NI_NUMERICHOST | NI_NUMERICSERV) == 0)
                    snprintf(peer, sizeof(peer), "%s:%s", host, serv);
                else
                    copy_string(peer, sizeof(peer), "unknown");

                log_msg(LOG_INFO, "Accepted connection from %s", peer);
                spawn_connection(fd, peer);
            }
        }

        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0)
        {
            log_msg(LOG_ERROR, "listen socket error");
            break;
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Signals                                                                   */
/* ------------------------------------------------------------------------- */

#ifdef _WIN32
static BOOL WINAPI console_handler(DWORD ctrl_type)
{
    switch (ctrl_type)
    {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
    case CTRL_SHUTDOWN_EVENT:
        g_stop = 1;
        if (g_listen_fd != SOCK_INVALID)
            closesocket(g_listen_fd);
        return TRUE;
    default:
        return FALSE;
    }
}
#else
static void signal_handler(int sig)
{
    if (sig == SIGHUP)
        g_reload_requested = 1;
    else
        g_stop = 1;
}
#endif

static int setup_signals(void)
{
#ifdef _WIN32
    if (!SetConsoleCtrlHandler(console_handler, TRUE))
        return 0;
#else
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = signal_handler;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGINT, &sa, NULL) != 0 || sigaction(SIGTERM, &sa, NULL) != 0)
        return 0;
    (void)sigaction(SIGHUP, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
#endif
    return 1;
}

/* ------------------------------------------------------------------------- */
/* Main                                                                      */
/* ------------------------------------------------------------------------- */

static void usage(const char *argv0)
{
    fprintf(stderr,
            "%s %s - BTLS TCP tunnel (bee2evp)\n"
            "\n"
            "Usage: %s [--client|-en] [--server|-de] [-c CONFIG]\n"
            "\n"
            "  -en, --client   listen locally and forward to a remote BTLS server\n"
            "  -de, --server   accept BTLS connections and forward to a local service\n"
            "  -c, --config    configuration file\n"
            "  -h, --help      this help\n"
            "\n"
            "Configuration is read from the [client] or [server] section.\n"
            "Features: TLS 1.2/1.3 BTLS, multi-identity PSK + ACL, SOCKS5,\n"
            "multiplexing with padding/cover traffic, Admin HTTP /metrics + reload.\n"
            "See config.ini for all settings.\n",
            MMPROG_NAME, MMPROG_VERSION, argv0);
}

int main(int argc, char *argv[])
{
    AppMode mode = MODE_NONE;
    const char *config_path = NULL;
    char err[512];
    char engine_path[512];
    int i;

    cfg_defaults();

#ifdef _WIN32
    InitializeCriticalSection(&g_log_lock);
    g_log_lock_ready = 1;
#endif
    if (!core_init())
        fprintf(stderr, "Warning: cannot initialize SSL ex_data index\n");
    mux_init();

    for (i = 1; i < argc; ++i)
    {
        if (strcmp(argv[i], "-en") == 0 || strcmp(argv[i], "--client") == 0 ||
            strcmp(argv[i], "-client") == 0)
        {
            mode = MODE_CLIENT;
        }
        else if (strcmp(argv[i], "-de") == 0 || strcmp(argv[i], "--server") == 0 ||
                 strcmp(argv[i], "-server") == 0)
        {
            mode = MODE_SERVER;
        }
        else if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--config") == 0) &&
                 i + 1 < argc)
        {
            config_path = argv[++i];
        }
        else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0)
        {
            usage(argv[0]);
            return 0;
        }
        else
        {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            usage(argv[0]);
            return 1;
        }
    }

    if (mode == MODE_NONE)
    {
        usage(argv[0]);
        return 1;
    }

#ifdef _WIN32
    if (config_path == NULL)
        config_path = "../share/config.ini";
#else
    if (config_path == NULL)
        config_path = "/opt/mmbeltunnel/share/config.ini";
#endif

    if (!read_config(config_path, mode))
        return 1;
    auth_apply_config(&g_cfg);

    if (!net_init())
    {
        fprintf(stderr, "Cannot initialize sockets\n");
        return 1;
    }

    if (!setup_signals())
        log_msg(LOG_WARN, "Cannot install signal handlers");

    engine_path[0] = '\0';
    if (g_cfg.engine_path[0] != '\0')
        copy_string(engine_path, sizeof(engine_path), g_cfg.engine_path);
    else
    {
        const char *env = getenv("MMBELTUNNEL_ENGINE");
        if (env != NULL && *env != '\0')
            copy_string(engine_path, sizeof(engine_path), env);
        else
            default_engine_path(engine_path, sizeof(engine_path));
    }

    log_msg(LOG_INFO, "%s %s started in %s mode", MMPROG_NAME, MMPROG_VERSION,
            mode == MODE_CLIENT ? "client" : "server");
    log_msg(LOG_INFO, "Using bee2evp engine: %s", engine_path);

    if (!load_bee2evp_engine(engine_path, err, sizeof(err)))
    {
        log_msg(LOG_ERROR, "Cannot load bee2evp engine '%s': %s", engine_path, err);
        net_cleanup();
        return 1;
    }

    g_ssl_ctx = create_ssl_context(err, sizeof(err));
    if (g_ssl_ctx == NULL)
    {
        log_msg(LOG_ERROR, "Cannot create BTLS context: %s", err);
        log_ssl_error("BTLS context");
        net_cleanup();
        return 1;
    }

    g_listen_fd = listen_on(g_cfg.bind_addr, g_cfg.listen_port, g_cfg.max_queue);
    if (g_listen_fd == SOCK_INVALID)
    {
        log_msg(LOG_ERROR, "Cannot listen on %s:%d", g_cfg.bind_addr, g_cfg.listen_port);
        SSL_CTX_free(g_ssl_ctx);
        net_cleanup();
        return 1;
    }
    if (!admin_start(err, sizeof(err)))
    {
        log_msg(LOG_ERROR, "Admin endpoint error: %s", err);
        sock_close(g_listen_fd);
        SSL_CTX_free(g_ssl_ctx);
        net_cleanup();
        return 1;
    }

    run_accept_loop();

    log_msg(LOG_INFO, "Shutting down");
    g_stop = 1;
    if (g_listen_fd != SOCK_INVALID)
        sock_close(g_listen_fd);
    if (g_admin_fd != SOCK_INVALID)
    {
        sock_close(g_admin_fd);
        g_admin_fd = SOCK_INVALID;
    }
    if (g_active_connections > 0)
    {
        log_msg(LOG_INFO, "Waiting for %ld active connection(s)", (long)g_active_connections);
        wait_for_connections(3000);
    }
    SSL_CTX_free(g_ssl_ctx);
    net_cleanup();

#ifdef _WIN32
    DeleteCriticalSection(&g_log_lock);
#endif

    /* Do not leave secrets in memory longer than necessary. */
    OPENSSL_cleanse(g_cfg.psk, sizeof(g_cfg.psk));
    OPENSSL_cleanse(g_cfg.mfa_key, sizeof(g_cfg.mfa_key));
    OPENSSL_cleanse(g_cfg.mfa_secret, sizeof(g_cfg.mfa_secret));
    OPENSSL_cleanse(g_cfg.totp_key, sizeof(g_cfg.totp_key));
    OPENSSL_cleanse(g_cfg.totp_secret, sizeof(g_cfg.totp_secret));
    OPENSSL_cleanse(g_cfg.user_pin, sizeof(g_cfg.user_pin));
    {
        int i;
        for (i = 0; i < g_cfg.identity_count; ++i)
        {
            OPENSSL_cleanse(g_cfg.identities[i].mfa_key,
                            sizeof(g_cfg.identities[i].mfa_key));
            OPENSSL_cleanse(g_cfg.identities[i].mfa_secret,
                            sizeof(g_cfg.identities[i].mfa_secret));
            OPENSSL_cleanse(g_cfg.identities[i].totp_key,
                            sizeof(g_cfg.identities[i].totp_key));
            OPENSSL_cleanse(g_cfg.identities[i].totp_secret,
                            sizeof(g_cfg.identities[i].totp_secret));
            OPENSSL_cleanse(g_cfg.identities[i].pin_key,
                            sizeof(g_cfg.identities[i].pin_key));
            OPENSSL_cleanse(g_cfg.identities[i].pin_salt,
                            sizeof(g_cfg.identities[i].pin_salt));
        }
    }
    OPENSSL_cleanse(g_auth_identities, sizeof(g_auth_identities));
    return 0;
}
