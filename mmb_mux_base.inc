/* ------------------------------------------------------------------------- */
/* Mini-yamux multiplexer over a persistent BTLS session - base              */
/* ------------------------------------------------------------------------- */

#define MUX_HEADER_SIZE 12
#define MUX_MAX_PAYLOAD 16384
#define MUX_MAX_PADDING 65535
#define MUX_MAX_QUEUE_BYTES (16 * 1024 * 1024)
#define MUX_MAX_POOL 16
#define MUX_MAX_FRAME_TOTAL 131072

#define MUX_SYN 1
#define MUX_SYNACK 2
#define MUX_DATA 3
#define MUX_FIN 4
#define MUX_RST 5
#define MUX_WINDOW 6
#define MUX_PING 7
#define MUX_PONG 8
#define MUX_PAD 9
#define MUX_GOAWAY 10

typedef struct MuxFrameNode
{
    struct MuxFrameNode *next;
    unsigned char *data;
    size_t len;
    size_t off;
    unsigned char type;
    unsigned int payload_len;
    unsigned int pad_len;
} MuxFrameNode;

static void mux_frame_free(MuxFrameNode *node);

typedef struct MuxStream MuxStream;
typedef struct MuxSession MuxSession;

struct MuxStream
{
    MuxSession *sess;
    struct MuxStream *next;
    uint32_t id;
    socket_t wake_recv;
    struct sockaddr_storage wake_addr;
    socklen_t wake_addrlen;
    int wake_ok;
    mmb_mutex_t lock;
    unsigned char *rx_buf;
    size_t rx_len;
    size_t rx_off;
    size_t rx_cap;
    int rx_fin;
    int rx_rst;
    int dead;
    int synack_received;
    int synack_status;
    long long send_window;
    const char *abort_reason;
    int abort_errno;
    char peer[128];
    char req_host[256];
    int req_port;
    int has_req;
};

struct MuxSession
{
    SSL *ssl;
    socket_t fd;
    int server_side;
    char peer[128];
    char identity[128];
    char version[32];
    char cipher[128];

    mmb_atomic64 refs;
    mmb_atomic64 dead_flag;
    mmb_atomic64 active_streams;
    int in_pool;

    mmb_mutex_t qlock;
    MuxFrameNode *q_head;
    MuxFrameNode *q_tail;
    MuxFrameNode *tx_cur;
    size_t tx_off;
    int tx_want_read;
    size_t q_bytes;
    long long last_tx_ms;

    mmb_mutex_t streams_lock;
    MuxStream *streams;
    uint32_t next_stream_id;

    socket_t wake_recv;
    socket_t wake_send;
    struct sockaddr_storage wake_internal_addr;
    socklen_t wake_internal_alen;
    int wake_ok;
    long long last_rx_ms;
    long long next_cover_ms;

    int cfg_padding;
    int cfg_buckets[MAX_PADDING_BUCKETS];
    int cfg_bucket_count;
    int cfg_cover;
    int cover_interval_ms;
    int cover_min_bytes;
    int cover_max_bytes;
    int jitter_ms;
    int keepalive_ms;
    int timeout_ms;
    int max_streams;
    size_t window_size;

    unsigned char *parse_buf;
    size_t parse_len;
    size_t parse_cap;
};

static mmb_mutex_t g_mux_pool_lock;
static MuxSession *g_mux_pool[MUX_MAX_POOL];
static int g_mux_pool_count = 0;
static int g_mux_creating = 0;
static int g_mux_pool_ready = 0;

static void mux_init(void)
{
    if (!g_mux_pool_ready)
    {
        mmb_mutex_init(&g_mux_pool_lock);
        g_mux_pool_ready = 1;
    }
}

static void put_be16(unsigned char *p, unsigned int v)
{
    p[0] = (unsigned char)((v >> 8) & 0xFF);
    p[1] = (unsigned char)(v & 0xFF);
}

static void put_be32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)((v >> 24) & 0xFF);
    p[1] = (unsigned char)((v >> 16) & 0xFF);
    p[2] = (unsigned char)((v >> 8) & 0xFF);
    p[3] = (unsigned char)(v & 0xFF);
}

static unsigned int get_be16(const unsigned char *p)
{
    return ((unsigned int)p[0] << 8) | p[1];
}

static uint32_t get_be32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static unsigned int mux_rand_u32(void)
{
    unsigned int r = 0;
    if (RAND_bytes((unsigned char *)&r, (int)sizeof(r)) != 1)
        r = (unsigned int)rand();
    return r;
}

static void mux_random_fill(unsigned char *buf, size_t len)
{
    if (len == 0)
        return;
    if (RAND_bytes(buf, (int)len) != 1)
        memset(buf, 0xA5, len);
}

static void mux_sleep_jitter(const MuxSession *s)
{
    if (s->jitter_ms > 0)
    {
        unsigned int d = mux_rand_u32() % (unsigned int)(s->jitter_ms + 1);
        if (d > 0)
        {
            atomic64_add(&g_mux_jitter_ms_total, d);
            sleep_ms((int)d);
        }
    }
}

/* ---- UDP loopback wakeup sockets ----------------------------------------- */

static int mux_wake_open_recv(socket_t *fd, struct sockaddr_storage *addr, socklen_t *alen)
{
    struct sockaddr_in a;
    socklen_t l;
    socket_t s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == SOCK_INVALID)
        return 0;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (bind(s, (struct sockaddr *)&a, sizeof(a)) != 0)
    {
        sock_close(s);
        return 0;
    }
    l = (socklen_t)sizeof(a);
    if (getsockname(s, (struct sockaddr *)&a, &l) != 0)
    {
        sock_close(s);
        return 0;
    }
    (void)set_nonblocking(s, 1);
    *fd = s;
    if (addr != NULL)
        memcpy(addr, &a, sizeof(a));
    if (alen != NULL)
        *alen = (socklen_t)sizeof(a);
    return 1;
}

static socket_t mux_wake_open_sender(void)
{
    socket_t s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s != SOCK_INVALID)
        (void)set_nonblocking(s, 1);
    return s;
}

static void mux_wake_send_to(socket_t sender, const struct sockaddr_storage *addr,
                             socklen_t alen)
{
    if (sender == SOCK_INVALID || addr == NULL || alen == 0)
        return;
    (void)sendto(sender, "w", 1, 0, (const struct sockaddr *)addr, (int)alen);
}

static void mux_wake_drain(socket_t recv_fd)
{
    char tmp[256];
    if (recv_fd == SOCK_INVALID)
        return;
    for (;;)
    {
        int n = (int)recvfrom(recv_fd, tmp, sizeof(tmp), 0, NULL, NULL);
        if (n <= 0)
            break;
    }
}

/* ---- Session refcount and construction ----------------------------------- */

static void mux_session_unref(MuxSession *s);

static void mux_session_ref(MuxSession *s)
{
    atomic64_add(&s->refs, 1);
}

static int mux_session_is_dead(MuxSession *s)
{
    return atomic64_get(&s->dead_flag) != 0;
}

static void mux_session_mark_dead(MuxSession *s)
{
    if (atomic64_get(&s->dead_flag) == 0)
        atomic64_add(&s->dead_flag, 1);
}

static void mux_session_destroy(MuxSession *s)
{
    MuxFrameNode *n;
    if (s == NULL)
        return;
    if (s->wake_recv != SOCK_INVALID)
        sock_close(s->wake_recv);
    if (s->wake_send != SOCK_INVALID)
        sock_close(s->wake_send);
    while ((n = s->q_head) != NULL)
    {
        s->q_head = n->next;
        mux_frame_free(n);
    }
    if (s->tx_cur != NULL)
        mux_frame_free(s->tx_cur);
    if (s->ssl != NULL)
        SSL_free(s->ssl);
    if (s->fd != SOCK_INVALID)
        sock_close(s->fd);
    free(s->parse_buf);
    mmb_mutex_destroy(&s->qlock);
    mmb_mutex_destroy(&s->streams_lock);
    free(s);
}

static void mux_session_unref(MuxSession *s)
{
    long long refs;
    if (s == NULL)
        return;
    refs = atomic64_add(&s->refs, -1);
    if (refs == 0)
        mux_session_destroy(s);
}

static MuxSession *mux_session_new(SSL *ssl, socket_t fd, int server_side,
                                   const char *peer, const char *identity)
{
    MuxSession *s = (MuxSession *)calloc(1, sizeof(*s));
    struct sockaddr_storage wake_addr;
    socklen_t wake_alen = 0;
    int i;

    if (s == NULL)
        return NULL;
    s->ssl = ssl;
    s->fd = fd;
    s->server_side = server_side;
    copy_string(s->peer, sizeof(s->peer), peer);
    copy_string(s->identity, sizeof(s->identity), identity ? identity : "");
    copy_string(s->version, sizeof(s->version), SSL_get_version(ssl));
    copy_string(s->cipher, sizeof(s->cipher), SSL_get_cipher_name(ssl));
    mmb_mutex_init(&s->qlock);
    mmb_mutex_init(&s->streams_lock);
    s->refs = 1;
    s->next_stream_id = 1;
    s->wake_recv = SOCK_INVALID;
    s->wake_send = SOCK_INVALID;

    s->window_size = (size_t)g_cfg.mux_window;
    if (s->window_size < 16384)
        s->window_size = 16384;
    s->max_streams = g_cfg.mux_max_streams;
    if (s->max_streams < 1)
        s->max_streams = 1;
    s->cfg_padding = g_cfg.padding;
    s->cfg_bucket_count = g_cfg.padding_bucket_count;
    if (s->cfg_bucket_count < 0)
        s->cfg_bucket_count = 0;
    if (s->cfg_bucket_count > MAX_PADDING_BUCKETS)
        s->cfg_bucket_count = MAX_PADDING_BUCKETS;
    for (i = 0; i < s->cfg_bucket_count; ++i)
        s->cfg_buckets[i] = g_cfg.padding_buckets[i];
    s->cfg_cover = g_cfg.cover_traffic;
    s->cover_interval_ms = g_cfg.cover_interval_ms;
    if (s->cover_interval_ms < 200)
        s->cover_interval_ms = 200;
    s->cover_min_bytes = g_cfg.cover_min_bytes;
    s->cover_max_bytes = g_cfg.cover_max_bytes;
    if (s->cover_min_bytes < 1)
        s->cover_min_bytes = 1;
    if (s->cover_max_bytes < s->cover_min_bytes)
        s->cover_max_bytes = s->cover_min_bytes;
    if (s->cover_max_bytes > MUX_MAX_PAYLOAD)
        s->cover_max_bytes = MUX_MAX_PAYLOAD;
    if (s->cover_min_bytes > s->cover_max_bytes)
        s->cover_min_bytes = s->cover_max_bytes;
    s->jitter_ms = g_cfg.jitter_ms;
    if (s->jitter_ms < 0)
        s->jitter_ms = 0;
    s->keepalive_ms = g_cfg.mux_keepalive_ms;
    if (s->keepalive_ms < 500)
        s->keepalive_ms = 500;
    s->timeout_ms = g_cfg.mux_timeout_ms;
    if (s->timeout_ms < s->keepalive_ms * 2)
        s->timeout_ms = s->keepalive_ms * 2;

    if (mux_wake_open_recv(&s->wake_recv, &wake_addr, &wake_alen))
    {
        s->wake_send = mux_wake_open_sender();
        if (s->wake_send != SOCK_INVALID)
        {
            memcpy(&s->wake_internal_addr, &wake_addr, sizeof(wake_addr));
            s->wake_internal_alen = wake_alen;
            s->wake_ok = 1;
        }
        else
        {
            sock_close(s->wake_recv);
            s->wake_recv = SOCK_INVALID;
        }
    }
    if (!s->wake_ok)
        log_msg(LOG_WARN, "Multiplexer wakeup socket unavailable; using polling fallback");
    else
    {
        struct pollfd test;
        int trc;
        test.fd = s->wake_recv;
        test.events = POLLIN;
        test.revents = 0;
        trc = poll_wait(&test, 1, 0);
        if (trc < 0)
        {
            /* Some Winsock providers refuse WSAPoll on UDP sockets. */
            sock_close(s->wake_recv);
            sock_close(s->wake_send);
            s->wake_recv = s->wake_send = SOCK_INVALID;
            s->wake_ok = 0;
            log_msg(LOG_WARN, "Multiplexer wakeup polling unsupported; using timer fallback");
        }
    }
    return s;
}

/* ---- Frame construction / queue ------------------------------------------ */

static unsigned int mux_calc_pad_len(const MuxSession *s, size_t payload_len)
{
    size_t total = MUX_HEADER_SIZE + payload_len;
    size_t target = 0;
    int i;

    if (!s->cfg_padding)
        return 0;
    for (i = 0; i < s->cfg_bucket_count; ++i)
        if ((size_t)s->cfg_buckets[i] >= total)
        {
            target = (size_t)s->cfg_buckets[i];
            break;
        }
    if (target == 0)
    {
        size_t block = 4096;
        if (s->cfg_bucket_count > 0)
            block = (size_t)s->cfg_buckets[s->cfg_bucket_count - 1];
        if (block < 256)
            block = 256;
        target = ((total + block - 1) / block) * block;
    }
    if (target < total)
        return 0;
    if (target - total > MUX_MAX_PADDING)
        return 0;
    return (unsigned int)(target - total);
}

static void mux_frame_free(MuxFrameNode *node)
{
    if (node == NULL)
        return;
    free(node->data);
    free(node);
}

static MuxFrameNode *mux_build_frame(MuxSession *s, unsigned char type, unsigned char flags,
                                     uint32_t stream_id, const unsigned char *payload,
                                     size_t payload_len)
{
    MuxFrameNode *node;
    unsigned int pad_len = 0;
    size_t total;

    if (payload_len > MUX_MAX_PAYLOAD)
        return NULL;
    if ((type == MUX_DATA || type == MUX_PAD) && s->cfg_padding)
        pad_len = mux_calc_pad_len(s, payload_len);
    total = MUX_HEADER_SIZE + payload_len + pad_len;
    node = (MuxFrameNode *)calloc(1, sizeof(*node));
    if (node == NULL)
        return NULL;
    node->data = (unsigned char *)malloc(total);
    if (node->data == NULL)
    {
        free(node);
        return NULL;
    }
    node->len = total;
    node->type = type;
    node->payload_len = (unsigned int)payload_len;
    node->pad_len = pad_len;
    node->data[0] = type;
    node->data[1] = flags;
    put_be32(node->data + 2, stream_id);
    put_be32(node->data + 6, (uint32_t)payload_len);
    put_be16(node->data + 10, pad_len);
    if (payload_len > 0 && payload != NULL)
        memcpy(node->data + MUX_HEADER_SIZE, payload, payload_len);
    if (pad_len > 0)
        mux_random_fill(node->data + MUX_HEADER_SIZE + payload_len, pad_len);
    return node;
}

static int mux_enqueue_node(MuxSession *s, MuxFrameNode *node)
{
    int ok;
    if (node == NULL)
        return 0;
    if (mux_session_is_dead(s))
    {
        mux_frame_free(node);
        return 0;
    }
    mmb_mutex_lock(&s->qlock);
    if (atomic64_get(&s->dead_flag) != 0 ||
        (node->type == MUX_DATA && s->q_bytes + node->len > MUX_MAX_QUEUE_BYTES) ||
        (node->type != MUX_DATA && s->q_bytes + node->len > MUX_MAX_QUEUE_BYTES + 1024 * 1024))
    {
        ok = 0;
    }
    else
    {
        if (s->q_tail != NULL)
            s->q_tail->next = node;
        else
            s->q_head = node;
        s->q_tail = node;
        s->q_bytes += node->len;
        s->last_tx_ms = now_ms();
        ok = 1;
    }
    mmb_mutex_unlock(&s->qlock);
    if (!ok)
    {
        mux_frame_free(node);
        return 0;
    }
    atomic64_add(&g_mux_frames_sent, 1);
    if (node->pad_len > 0)
        atomic64_add(&g_mux_pad_bytes_sent, node->pad_len);
    if (node->type == MUX_PAD)
        atomic64_add(&g_mux_cover_frames_sent, 1);
    if (s->wake_ok)
        mux_wake_send_to(s->wake_send, &s->wake_internal_addr, s->wake_internal_alen);
    return 1;
}

static int mux_session_send_frame(MuxSession *s, unsigned char type, unsigned char flags,
                                  uint32_t stream_id, const unsigned char *payload,
                                  size_t payload_len)
{
    MuxFrameNode *node;
    if (s == NULL || mux_session_is_dead(s))
        return 0;
    if (type == MUX_DATA)
        mux_sleep_jitter(s);
    node = mux_build_frame(s, type, flags, stream_id, payload, payload_len);
    return mux_enqueue_node(s, node);
}

static void mux_pool_remove_session(MuxSession *s)
{
    int i;
    int found = 0;
    if (!g_mux_pool_ready)
        return;
    mmb_mutex_lock(&g_mux_pool_lock);
    for (i = 0; i < g_mux_pool_count; ++i)
        if (g_mux_pool[i] == s)
        {
            int j;
            for (j = i; j + 1 < g_mux_pool_count; ++j)
                g_mux_pool[j] = g_mux_pool[j + 1];
            --g_mux_pool_count;
            s->in_pool = 0;
            found = 1;
            break;
        }
    mmb_mutex_unlock(&g_mux_pool_lock);
    if (found)
        mux_session_unref(s);
}
