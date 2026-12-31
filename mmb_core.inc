/* ------------------------------------------------------------------------- */
/* Runtime authentication, ACL, metrics (included into tunnel.c)              */
/* ------------------------------------------------------------------------- */

typedef struct
{
    char name[128];
    unsigned char psk[64];
    size_t psk_len;
    unsigned char mfa_key[64];
    size_t mfa_key_len;
    unsigned char totp_key[64];
    size_t totp_key_len;
    int pin_iterations;
    unsigned char pin_salt[32];
    size_t pin_salt_len;
    unsigned char pin_key[32];
    char device_id[128];
    char source_ips[MAX_ACL_RULES][80];
    int source_ip_count;
    char cert_cn[256];
    char cert_fingerprint[65];
    char allow[MAX_ACL_RULES][160];
    int allow_count;
    char target_host[256];
    int target_port;
    int max_connections;
} IdentitySnapshot;

typedef struct
{
    char name[128];
    int max_connections;
    int active;
    unsigned long long total;
    unsigned long long acl_denied;
} IdentityRuntime;

static mmb_mutex_t g_auth_lock;
static IdentitySnapshot g_auth_identities[MAX_IDENTITIES];
static int g_auth_identity_count = 0;
static IdentityRuntime g_identity_runtime[MAX_IDENTITIES];
static int g_identity_runtime_count = 0;
static int g_identity_ex_index = -1;

static void identity_ex_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int idx,
                             long argl, void *argp)
{
    (void)parent;
    (void)ad;
    (void)idx;
    (void)argl;
    (void)argp;
    free(ptr);
}

static void metrics_init_locked(void);

static int core_init(void)
{
    mmb_mutex_init(&g_auth_lock);
    g_identity_ex_index = SSL_get_ex_new_index(0, (void *)"mmbeltunnel-identity",
                                               NULL, NULL, identity_ex_free);
    metrics_init_locked();
    return g_identity_ex_index >= 0;
}

static void auth_apply_config(const AppConfig *c)
{
    int i;
    IdentityRuntime old_runtime[MAX_IDENTITIES];
    int old_count;

    mmb_mutex_lock(&g_auth_lock);
    old_count = g_identity_runtime_count;
    memcpy(old_runtime, g_identity_runtime, sizeof(old_runtime));

    g_auth_identity_count = c->identity_count;
    if (g_auth_identity_count > MAX_IDENTITIES)
        g_auth_identity_count = MAX_IDENTITIES;
    OPENSSL_cleanse(g_auth_identities, sizeof(g_auth_identities));
    memset(g_auth_identities, 0, sizeof(g_auth_identities));
    memset(g_identity_runtime, 0, sizeof(g_identity_runtime));
    g_identity_runtime_count = g_auth_identity_count;
    for (i = 0; i < g_auth_identity_count; ++i)
    {
        const IdentityCfg *src = &c->identities[i];
        IdentitySnapshot *dst = &g_auth_identities[i];
        copy_string(dst->name, sizeof(dst->name), src->name);
        memcpy(dst->psk, src->psk, sizeof(dst->psk));
        dst->psk_len = src->psk_len;
        memcpy(dst->mfa_key, src->mfa_key, sizeof(dst->mfa_key));
        dst->mfa_key_len = src->mfa_key_len;
        memcpy(dst->totp_key, src->totp_key, sizeof(dst->totp_key));
        dst->totp_key_len = src->totp_key_len;
        dst->pin_iterations = src->pin_iterations;
        memcpy(dst->pin_salt, src->pin_salt, sizeof(dst->pin_salt));
        dst->pin_salt_len = src->pin_salt_len;
        memcpy(dst->pin_key, src->pin_key, sizeof(dst->pin_key));
        copy_string(dst->device_id, sizeof(dst->device_id), src->device_id);
        dst->source_ip_count = src->source_ip_count;
        memcpy(dst->source_ips, src->source_ips, sizeof(dst->source_ips));
        copy_string(dst->cert_cn, sizeof(dst->cert_cn), src->cert_cn);
        copy_string(dst->cert_fingerprint, sizeof(dst->cert_fingerprint),
                    src->cert_fingerprint);
        dst->allow_count = src->allow_count;
        memcpy(dst->allow, src->allow, sizeof(dst->allow));
        copy_string(dst->target_host, sizeof(dst->target_host), src->target_host);
        dst->target_port = src->target_port;
        dst->max_connections = src->max_connections;

        copy_string(g_identity_runtime[i].name, sizeof(g_identity_runtime[i].name), src->name);
        g_identity_runtime[i].max_connections = src->max_connections;
        g_identity_runtime[i].active = 0;
        g_identity_runtime[i].total = 0;
        g_identity_runtime[i].acl_denied = 0;
        {
            int j;
            for (j = 0; j < old_count; ++j)
                if (strcmp(old_runtime[j].name, src->name) == 0)
                {
                    g_identity_runtime[i].active = old_runtime[j].active;
                    g_identity_runtime[i].total = old_runtime[j].total;
                    g_identity_runtime[i].acl_denied = old_runtime[j].acl_denied;
                    break;
                }
        }
    }
    mmb_mutex_unlock(&g_auth_lock);
}

static int auth_copy_identity(const char *name, IdentitySnapshot *out)
{
    int i;
    int found = 0;

    mmb_mutex_lock(&g_auth_lock);
    for (i = 0; i < g_auth_identity_count; ++i)
        if (strcmp(g_auth_identities[i].name, name) == 0)
        {
            *out = g_auth_identities[i];
            found = 1;
            break;
        }
    mmb_mutex_unlock(&g_auth_lock);
    return found;
}

static int auth_lookup_psk(const char *name, unsigned char *psk, size_t *psk_len)
{
    IdentitySnapshot snap;
    if (!auth_copy_identity(name, &snap) || snap.psk_len == 0)
        return 0;
    memcpy(psk, snap.psk, snap.psk_len);
    *psk_len = snap.psk_len;
    return 1;
}

static int auth_client_snapshot(IdentitySnapshot *out)
{
    int ok = 0;
    mmb_mutex_lock(&g_auth_lock);
    if (g_auth_identity_count > 0)
    {
        *out = g_auth_identities[0];
        ok = 1;
    }
    mmb_mutex_unlock(&g_auth_lock);
    return ok;
}

/*
 * Match a verified client certificate (subject CN and SHA-256 fingerprint)
 * against the configured identities.  An identity may specify cert_cn,
 * cert_fingerprint or both; all specified fields must match.
 * Returns 1 on a unique match, 0 on no match, -1 on an ambiguous match.
 */
static int auth_match_cert_identity(const char *cn, const char *fingerprint,
                                    char *out_name, size_t out_size)
{
    int i;
    int matches = 0;
    char chosen[128] = "";

    if (out_name != NULL && out_size > 0)
        out_name[0] = '\0';
    mmb_mutex_lock(&g_auth_lock);
    for (i = 0; i < g_auth_identity_count; ++i)
    {
        IdentitySnapshot *id = &g_auth_identities[i];
        int ok = 1;
        if (id->cert_cn[0] == '\0' && id->cert_fingerprint[0] == '\0')
            continue;
        if (id->cert_cn[0] != '\0' &&
            strcmp(id->cert_cn, cn != NULL ? cn : "") != 0)
            ok = 0;
        if (id->cert_fingerprint[0] != '\0' &&
            strcmp(id->cert_fingerprint, fingerprint != NULL ? fingerprint : "") != 0)
            ok = 0;
        if (ok)
        {
            ++matches;
            if (matches == 1)
                copy_string(chosen, sizeof(chosen), id->name);
        }
    }
    mmb_mutex_unlock(&g_auth_lock);
    if (matches == 1)
    {
        if (out_name != NULL && out_size > 0)
            copy_string(out_name, out_size, chosen);
        return 1;
    }
    return matches > 1 ? -1 : 0;
}

static int auth_source_ip_allowed(const IdentitySnapshot *id, const char *ip_text)
{
    int i;

    if (id == NULL || ip_text == NULL || *ip_text == '\0')
        return 0;
    for (i = 0; i < id->source_ip_count; ++i)
        if (ip_cidr_match(id->source_ips[i], ip_text))
            return 1;
    return 0;
}

static int auth_identity_acquire(const char *name)
{
    int i;
    int ok = 0;

    mmb_mutex_lock(&g_auth_lock);
    for (i = 0; i < g_identity_runtime_count; ++i)
        if (strcmp(g_identity_runtime[i].name, name) == 0)
        {
            IdentityRuntime *rt = &g_identity_runtime[i];
            if (rt->max_connections > 0 && rt->active >= rt->max_connections)
                break;
            ++rt->active;
            ++rt->total;
            ok = 1;
            break;
        }
    mmb_mutex_unlock(&g_auth_lock);
    return ok;
}

static void auth_identity_release(const char *name)
{
    int i;
    mmb_mutex_lock(&g_auth_lock);
    for (i = 0; i < g_identity_runtime_count; ++i)
        if (strcmp(g_identity_runtime[i].name, name) == 0)
        {
            if (g_identity_runtime[i].active > 0)
                --g_identity_runtime[i].active;
            break;
        }
    mmb_mutex_unlock(&g_auth_lock);
}

static void auth_identity_acl_denied(const char *name)
{
    int i;
    mmb_mutex_lock(&g_auth_lock);
    for (i = 0; i < g_identity_runtime_count; ++i)
        if (strcmp(g_identity_runtime[i].name, name) == 0)
        {
            ++g_identity_runtime[i].acl_denied;
            break;
        }
    mmb_mutex_unlock(&g_auth_lock);
}

static void ssl_set_identity(SSL *ssl, const char *identity)
{
    char *copy;
    char *old;
    if (ssl == NULL || g_identity_ex_index < 0 || identity == NULL)
        return;
    copy = (char *)malloc(strlen(identity) + 1);
    if (copy == NULL)
        return;
    strcpy(copy, identity);
    old = (char *)SSL_get_ex_data(ssl, g_identity_ex_index);
    if (SSL_set_ex_data(ssl, g_identity_ex_index, copy) != 1)
        free(copy);
    else if (old != NULL)
        free(old);
}

static const char *ssl_get_identity(SSL *ssl)
{
    if (ssl == NULL || g_identity_ex_index < 0)
        return NULL;
    return (const char *)SSL_get_ex_data(ssl, g_identity_ex_index);
}

/* ---- ACL helpers --------------------------------------------------------- */

static int wildcard_match_ci(const char *pat, const char *str)
{
    const char *star = NULL;
    const char *ss = str;
    while (*str != '\0')
    {
        if (*pat == '?' ||
            (tolower((unsigned char)*pat) == tolower((unsigned char)*str) && *pat != '\0'))
        {
            ++pat;
            ++str;
        }
        else if (*pat == '*')
        {
            star = pat++;
            ss = str;
        }
        else if (star != NULL)
        {
            pat = star + 1;
            str = ++ss;
        }
        else
            return 0;
    }
    while (*pat == '*')
        ++pat;
    return *pat == '\0';
}

static int cidr_match_v4(const char *cidr, const char *ip_text)
{
    char net[64];
    const char *slash;
    int bits;
    unsigned long net_addr, ip_addr;
    unsigned long mask;
    struct in_addr a;

    slash = strchr(cidr, '/');
    if (slash == NULL)
        return 0;
    if ((size_t)(slash - cidr) >= sizeof(net))
        return 0;
    memcpy(net, cidr, (size_t)(slash - cidr));
    net[slash - cidr] = '\0';
    bits = atoi(slash + 1);
    if (bits < 0 || bits > 32)
        return 0;
    if (inet_pton(AF_INET, net, &a) != 1)
        return 0;
    net_addr = ntohl(a.s_addr);
    if (inet_pton(AF_INET, ip_text, &a) != 1)
        return 0;
    ip_addr = ntohl(a.s_addr);
    mask = bits == 0 ? 0UL : (0xFFFFFFFFUL << (32 - bits)) & 0xFFFFFFFFUL;
    return (net_addr & mask) == (ip_addr & mask);
}

static int acl_host_match(const char *hostpat, const char *host)
{
    const char *slash = strchr(hostpat, '/');
    if (slash != NULL)
        return cidr_match_v4(hostpat, host);
    return wildcard_match_ci(hostpat, host);
}

static int acl_matches(const IdentitySnapshot *id, const char *host, int port)
{
    int i;
    if (id == NULL || host == NULL || *host == '\0')
        return 0;
    for (i = 0; i < id->allow_count; ++i)
    {
        char rule[160];
        char *colon;
        char *hostpat;
        int port_ok = 1;

        copy_string(rule, sizeof(rule), id->allow[i]);
        colon = strrchr(rule, ':');
        if (colon != NULL)
        {
            *colon = '\0';
            if (strcmp(colon + 1, "*") != 0)
                port_ok = (atoi(colon + 1) == port);
        }
        hostpat = rule;
        if (hostpat[0] == '[')
        {
            char *close = strchr(hostpat, ']');
            if (close != NULL)
            {
                *close = '\0';
                ++hostpat;
            }
        }
        if (!port_ok)
            continue;
        if (strcmp(hostpat, "*") == 0 || acl_host_match(hostpat, host))
            return 1;
    }
    return 0;
}

/* ---- Metrics ------------------------------------------------------------- */

#ifdef _WIN32
typedef volatile LONG64 mmb_atomic64;
static long long atomic64_add(mmb_atomic64 *p, long long v)
{
    return (long long)InterlockedExchangeAdd64(p, v) + v;
}
static long long atomic64_get(mmb_atomic64 *p)
{
    return (long long)InterlockedCompareExchange64(p, 0, 0);
}
#else
typedef volatile long long mmb_atomic64;
static long long atomic64_add(mmb_atomic64 *p, long long v)
{
    return __sync_add_and_fetch(p, v);
}
static long long atomic64_get(mmb_atomic64 *p)
{
    return __sync_add_and_fetch(p, 0);
}
#endif

#define METRIC_BUCKETS 8
static const long long kMetricBucketBounds[METRIC_BUCKETS] = { 100, 250, 500, 1000,
                                                               2500, 5000, 10000, 1000000000LL };

typedef struct
{
    char version[32];
    char cipher[160];
    unsigned long long ok;
    unsigned long long fail;
} HandshakeLabel;

static mmb_mutex_t g_metrics_lock;
static HandshakeLabel g_handshake_labels[64];
static int g_handshake_label_count = 0;
static unsigned long long g_handshake_buckets[METRIC_BUCKETS];
static unsigned long long g_handshake_count = 0;
static unsigned long long g_handshake_ms_sum = 0;
static unsigned long long g_reload_ok = 0;
static unsigned long long g_reload_fail = 0;
static unsigned long long g_admin_requests = 0;
static unsigned long long g_socks5_requests = 0;
static unsigned long long g_socks5_denied = 0;

static mmb_atomic64 g_metric_active_connections = 0;
static mmb_atomic64 g_total_connections = 0;
static mmb_atomic64 g_bytes_plain_to_tls = 0;
static mmb_atomic64 g_bytes_tls_to_plain = 0;
static mmb_atomic64 g_handshake_ok_total = 0;
static mmb_atomic64 g_handshake_fail_total = 0;
static mmb_atomic64 g_esim_auth_failures = 0;
static mmb_atomic64 g_mux_sessions_active = 0;
static mmb_atomic64 g_mux_streams_active = 0;
static mmb_atomic64 g_mux_streams_total = 0;
static mmb_atomic64 g_mux_streams_rejected = 0;
static mmb_atomic64 g_mux_frames_sent = 0;
static mmb_atomic64 g_mux_frames_recv = 0;
static mmb_atomic64 g_mux_pad_bytes_sent = 0;
static mmb_atomic64 g_mux_pad_bytes_recv = 0;
static mmb_atomic64 g_mux_cover_frames_sent = 0;
static mmb_atomic64 g_mux_cover_frames_recv = 0;
static mmb_atomic64 g_mux_jitter_ms_total = 0;

static void metrics_init_locked(void)
{
    mmb_mutex_init(&g_metrics_lock);
}

static void metrics_esim_auth_failure(void)
{
    atomic64_add(&g_esim_auth_failures, 1);
}

static void metrics_handshake(int ok, const char *version, const char *cipher,
                              long long duration_ms)
{
    int i;
    const char *ver = (version != NULL && *version != '\0') ? version : "unknown";
    const char *cip = (cipher != NULL && *cipher != '\0') ? cipher : "unknown";
    int bucket;

    atomic64_add(ok ? &g_handshake_ok_total : &g_handshake_fail_total, 1);
    if (duration_ms < 0)
        duration_ms = 0;
    for (bucket = 0; bucket < METRIC_BUCKETS - 1; ++bucket)
        if (duration_ms <= kMetricBucketBounds[bucket])
            break;

    mmb_mutex_lock(&g_metrics_lock);
    for (i = 0; i < g_handshake_label_count; ++i)
        if (strcmp(g_handshake_labels[i].version, ver) == 0 &&
            strcmp(g_handshake_labels[i].cipher, cip) == 0)
            break;
    if (i == g_handshake_label_count)
    {
        if (g_handshake_label_count < (int)(sizeof(g_handshake_labels) /
                                            sizeof(g_handshake_labels[0])))
        {
            HandshakeLabel *lbl = &g_handshake_labels[g_handshake_label_count++];
            memset(lbl, 0, sizeof(*lbl));
            copy_string(lbl->version, sizeof(lbl->version), ver);
            copy_string(lbl->cipher, sizeof(lbl->cipher), cip);
        }
        else
            i = 0;
    }
    if (i >= 0 && i < g_handshake_label_count)
    {
        if (ok)
            ++g_handshake_labels[i].ok;
        else
            ++g_handshake_labels[i].fail;
    }
    if (ok)
    {
        ++g_handshake_buckets[bucket];
        ++g_handshake_count;
        g_handshake_ms_sum += (unsigned long long)duration_ms;
    }
    mmb_mutex_unlock(&g_metrics_lock);
}

/* ---- Small dynamic string buffer ----------------------------------------- */

typedef struct
{
    char *data;
    size_t len;
    size_t cap;
} StrBuf;

static void sb_init(StrBuf *sb)
{
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static void sb_free(StrBuf *sb)
{
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static int sb_reserve(StrBuf *sb, size_t extra)
{
    size_t need = sb->len + extra + 1;
    size_t cap;
    char *p;
    if (need <= sb->cap)
        return 1;
    cap = sb->cap ? sb->cap : 1024;
    while (cap < need)
        cap *= 2;
    p = (char *)realloc(sb->data, cap);
    if (p == NULL)
        return 0;
    sb->data = p;
    sb->cap = cap;
    return 1;
}

static void sb_append(StrBuf *sb, const char *text)
{
    size_t n = strlen(text);
    if (!sb_reserve(sb, n))
        return;
    memcpy(sb->data + sb->len, text, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static void sb_appendf(StrBuf *sb, const char *fmt, ...)
{
    va_list ap;
    char tmp[1024];
    va_list ap2;
    int n;

    va_start(ap, fmt);
    va_copy(ap2, ap);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0)
    {
        va_end(ap2);
        return;
    }
    if ((size_t)n < sizeof(tmp))
    {
        va_end(ap2);
        sb_append(sb, tmp);
        return;
    }
    if (sb_reserve(sb, (size_t)n))
    {
        vsnprintf(sb->data + sb->len, sb->cap - sb->len, fmt, ap2);
        sb->len += (size_t)n;
    }
    va_end(ap2);
}

static void metrics_write_prometheus(StrBuf *sb)
{
    int i;
    long long active = atomic64_get(&g_metric_active_connections);

    sb_appendf(sb,
               "# HELP mmbeltunnel_active_connections Active tunnel connections/streams\n"
               "# TYPE mmbeltunnel_active_connections gauge\n"
               "mmbeltunnel_active_connections %lld\n"
               "# HELP mmbeltunnel_connections_total Accepted tunnel connections/streams\n"
               "# TYPE mmbeltunnel_connections_total counter\n"
               "mmbeltunnel_connections_total %lld\n"
               "# HELP mmbeltunnel_bytes_plain_to_tls_total Bytes encrypted into BTLS\n"
               "# TYPE mmbeltunnel_bytes_plain_to_tls_total counter\n"
               "mmbeltunnel_bytes_plain_to_tls_total %lld\n"
               "# HELP mmbeltunnel_bytes_tls_to_plain_total Bytes decrypted from BTLS\n"
               "# TYPE mmbeltunnel_bytes_tls_to_plain_total counter\n"
               "mmbeltunnel_bytes_tls_to_plain_total %lld\n",
               active, atomic64_get(&g_total_connections),
               atomic64_get(&g_bytes_plain_to_tls),
               atomic64_get(&g_bytes_tls_to_plain));

    sb_appendf(sb,
               "# HELP mmbeltunnel_handshakes_total BTLS handshakes by result and suite\n"
               "# TYPE mmbeltunnel_handshakes_total counter\n");
    mmb_mutex_lock(&g_metrics_lock);
    for (i = 0; i < g_handshake_label_count; ++i)
    {
        if (g_handshake_labels[i].ok > 0)
            sb_appendf(sb,
                       "mmbeltunnel_handshakes_total{result=\"ok\",version=\"%s\",cipher=\"%s\"} %llu\n",
                       g_handshake_labels[i].version, g_handshake_labels[i].cipher,
                       g_handshake_labels[i].ok);
        if (g_handshake_labels[i].fail > 0)
            sb_appendf(sb,
                       "mmbeltunnel_handshakes_total{result=\"fail\",version=\"%s\",cipher=\"%s\"} %llu\n",
                       g_handshake_labels[i].version, g_handshake_labels[i].cipher,
                       g_handshake_labels[i].fail);
    }
    sb_appendf(sb,
               "# HELP mmbeltunnel_handshake_duration_ms BTLS handshake duration\n"
               "# TYPE mmbeltunnel_handshake_duration_ms histogram\n");
    {
        unsigned long long cumulative = 0;
        for (i = 0; i < METRIC_BUCKETS; ++i)
        {
            cumulative += g_handshake_buckets[i];
            if (i == METRIC_BUCKETS - 1)
                sb_appendf(sb, "mmbeltunnel_handshake_duration_ms_bucket{le=\"+Inf\"} %llu\n",
                           cumulative);
            else
                sb_appendf(sb, "mmbeltunnel_handshake_duration_ms_bucket{le=\"%lld\"} %llu\n",
                           kMetricBucketBounds[i], cumulative);
        }
        sb_appendf(sb,
                   "mmbeltunnel_handshake_duration_ms_sum %llu\n"
                   "mmbeltunnel_handshake_duration_ms_count %llu\n",
                   g_handshake_ms_sum, g_handshake_count);
    }
    sb_appendf(sb,
               "# HELP mmbeltunnel_esim_auth_failures_total eSIM/mTLS certificate authentication failures\n"
               "# TYPE mmbeltunnel_esim_auth_failures_total counter\n"
               "mmbeltunnel_esim_auth_failures_total %lld\n",
               atomic64_get(&g_esim_auth_failures));
    sb_appendf(sb,
               "# HELP mmbeltunnel_reload_total Configuration reload attempts\n"
               "# TYPE mmbeltunnel_reload_total counter\n"
               "mmbeltunnel_reload_total{result=\"ok\"} %llu\n"
               "mmbeltunnel_reload_total{result=\"fail\"} %llu\n"
               "# HELP mmbeltunnel_admin_requests_total Admin HTTP requests\n"
               "# TYPE mmbeltunnel_admin_requests_total counter\n"
               "mmbeltunnel_admin_requests_total %llu\n"
               "# HELP mmbeltunnel_socks5_requests_total Local SOCKS5 CONNECT requests\n"
               "# TYPE mmbeltunnel_socks5_requests_total counter\n"
               "mmbeltunnel_socks5_requests_total %llu\n"
               "mmbeltunnel_socks5_denied_total %llu\n",
               g_reload_ok, g_reload_fail, g_admin_requests, g_socks5_requests, g_socks5_denied);
    mmb_mutex_unlock(&g_metrics_lock);

    sb_appendf(sb,
               "# HELP mmbeltunnel_mux_sessions_active Active multiplexed BTLS sessions\n"
               "# TYPE mmbeltunnel_mux_sessions_active gauge\n"
               "mmbeltunnel_mux_sessions_active %lld\n"
               "# HELP mmbeltunnel_mux_streams_active Active multiplexed streams\n"
               "# TYPE mmbeltunnel_mux_streams_active gauge\n"
               "mmbeltunnel_mux_streams_active %lld\n"
               "# HELP mmbeltunnel_mux_streams_total Multiplexed streams opened\n"
               "# TYPE mmbeltunnel_mux_streams_total counter\n"
               "mmbeltunnel_mux_streams_total %lld\n"
               "mmbeltunnel_mux_streams_rejected_total %lld\n"
               "# HELP mmbeltunnel_mux_frames_total Multiplexer frames\n"
               "# TYPE mmbeltunnel_mux_frames_total counter\n"
               "mmbeltunnel_mux_frames_sent_total %lld\n"
               "mmbeltunnel_mux_frames_recv_total %lld\n"
               "mmbeltunnel_mux_pad_bytes_sent_total %lld\n"
               "mmbeltunnel_mux_pad_bytes_recv_total %lld\n"
               "mmbeltunnel_mux_cover_frames_sent_total %lld\n"
               "mmbeltunnel_mux_cover_frames_recv_total %lld\n"
               "mmbeltunnel_mux_jitter_delay_ms_total %lld\n",
               atomic64_get(&g_mux_sessions_active),
               atomic64_get(&g_mux_streams_active),
               atomic64_get(&g_mux_streams_total),
               atomic64_get(&g_mux_streams_rejected),
               atomic64_get(&g_mux_frames_sent),
               atomic64_get(&g_mux_frames_recv),
               atomic64_get(&g_mux_pad_bytes_sent),
               atomic64_get(&g_mux_pad_bytes_recv),
               atomic64_get(&g_mux_cover_frames_sent),
               atomic64_get(&g_mux_cover_frames_recv),
               atomic64_get(&g_mux_jitter_ms_total));

    sb_appendf(sb,
               "# HELP mmbeltunnel_identity_active Active connections per identity\n"
               "# TYPE mmbeltunnel_identity_active gauge\n");
    mmb_mutex_lock(&g_auth_lock);
    for (i = 0; i < g_identity_runtime_count; ++i)
    {
        sb_appendf(sb,
                   "mmbeltunnel_identity_active{identity=\"%s\"} %d\n"
                   "mmbeltunnel_identity_connections_total{identity=\"%s\"} %llu\n"
                   "mmbeltunnel_identity_acl_denied_total{identity=\"%s\"} %llu\n",
                   g_identity_runtime[i].name, g_identity_runtime[i].active,
                   g_identity_runtime[i].name, g_identity_runtime[i].total,
                   g_identity_runtime[i].name, g_identity_runtime[i].acl_denied);
    }
    mmb_mutex_unlock(&g_auth_lock);
}

/* ---- Host:port target spec encoding (SOCKS5 / MMB1 / mux SYN) ------------ */

static int target_spec_encode(const char *host, int port, unsigned char *out,
                              size_t out_size, size_t *out_len)
{
    size_t hlen = strlen(host);
    struct in_addr v4;
    struct in6_addr v6;
    size_t pos = 0;

    if (port < 1 || port > 65535 || hlen == 0)
        return 0;
    if (inet_pton(AF_INET, host, &v4) == 1)
    {
        if (out_size < 1 + 4 + 2)
            return 0;
        out[pos++] = 1;
        memcpy(out + pos, &v4, 4);
        pos += 4;
    }
    else if (inet_pton(AF_INET6, host, &v6) == 1)
    {
        if (out_size < 1 + 16 + 2)
            return 0;
        out[pos++] = 4;
        memcpy(out + pos, &v6, 16);
        pos += 16;
    }
    else
    {
        if (hlen > 255 || out_size < 1 + 1 + hlen + 2)
            return 0;
        out[pos++] = 3;
        out[pos++] = (unsigned char)hlen;
        memcpy(out + pos, host, hlen);
        pos += hlen;
    }
    out[pos++] = (unsigned char)((port >> 8) & 0xFF);
    out[pos++] = (unsigned char)(port & 0xFF);
    *out_len = pos;
    return 1;
}

static int target_spec_decode(const unsigned char *data, size_t len, char *host,
                              size_t host_size, int *port, size_t *consumed)
{
    size_t pos = 0;
    unsigned char atyp;
    char buf[INET6_ADDRSTRLEN];

    if (len < 1)
        return 0;
    atyp = data[pos++];
    if (atyp == 1)
    {
        if (len < pos + 4 + 2)
            return 0;
        if (inet_ntop(AF_INET, data + pos, buf, sizeof(buf)) == NULL)
            return 0;
        copy_string(host, host_size, buf);
        pos += 4;
    }
    else if (atyp == 4)
    {
        if (len < pos + 16 + 2)
            return 0;
        if (inet_ntop(AF_INET6, data + pos, buf, sizeof(buf)) == NULL)
            return 0;
        copy_string(host, host_size, buf);
        pos += 16;
    }
    else if (atyp == 3)
    {
        size_t n;
        if (len < pos + 1)
            return 0;
        n = data[pos++];
        if (n == 0 || n >= host_size || len < pos + n + 2)
            return 0;
        memcpy(host, data + pos, n);
        host[n] = '\0';
        pos += n;
    }
    else
        return 0;
    *port = ((int)data[pos] << 8) | (int)data[pos + 1];
    pos += 2;
    if (consumed != NULL)
        *consumed = pos;
    return (*port >= 1 && *port <= 65535);
}
