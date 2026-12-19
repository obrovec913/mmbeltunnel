/* ------------------------------------------------------------------------- */
/* Mini-yamux multiplexer - session I/O loop and frame dispatch              */
/* ------------------------------------------------------------------------- */

static void mux_dispatch_frame(MuxSession *s, unsigned char type, unsigned char flags,
                               uint32_t sid, const unsigned char *payload, uint32_t plen)
{
    MuxStream *st;
    (void)flags;

    if (type == MUX_PAD)
        return;
    if (type == MUX_PING)
    {
        (void)mux_session_send_frame(s, MUX_PONG, 0, 0, payload, plen);
        return;
    }
    if (type == MUX_PONG)
        return;
    if (type == MUX_GOAWAY)
    {
        mux_session_mark_dead(s);
        return;
    }
    if (type == MUX_SYN)
    {
        unsigned char stb;
        if (!s->server_side || sid == 0)
            return;
        st = mux_stream_add(s, sid, 0, "client");
        if (st == NULL)
        {
            int active;
            int duplicate = 0;
            MuxStream *it;
            mmb_mutex_lock(&s->streams_lock);
            active = (int)s->active_streams;
            for (it = s->streams; it != NULL; it = it->next)
                if (it->id == sid)
                {
                    duplicate = 1;
                    break;
                }
            mmb_mutex_unlock(&s->streams_lock);
            stb = 4;
            (void)mux_session_send_frame(s, MUX_SYNACK, 0, sid, &stb, 1);
            log_msg(LOG_WARN, "Mux SYN stream %u from %s rejected: %s (active=%d, max=%d)",
                    sid, s->peer, duplicate ? "duplicate id" : "stream limit exceeded",
                    active, s->max_streams);
            return;
        }
        if (plen > 0)
        {
            char host[256];
            int port = 0;
            size_t consumed = 0;
            if (!target_spec_decode(payload, plen, host, sizeof(host), &port, &consumed))
            {
                stb = 3;
                (void)mux_session_send_frame(s, MUX_SYNACK, 0, sid, &stb, 1);
                mux_stream_finish(st, 0);
                return;
            }
            copy_string(st->req_host, sizeof(st->req_host), host);
            st->req_port = port;
            st->has_req = 1;
        }
        if (!mmb_thread_start(mux_server_stream_worker, st))
        {
            stb = 4;
            (void)mux_session_send_frame(s, MUX_SYNACK, 0, sid, &stb, 1);
            log_msg(LOG_ERROR, "Cannot start mux stream worker");
            mux_stream_finish(st, 0);
        }
        return;
    }

    /* All remaining frame types refer to an existing stream. */
    mmb_mutex_lock(&s->streams_lock);
    for (st = s->streams; st != NULL; st = st->next)
        if (st->id == sid)
            break;
    if (st == NULL)
    {
        mmb_mutex_unlock(&s->streams_lock);
        if (type == MUX_DATA)
            (void)mux_session_send_frame(s, MUX_RST, 0, sid, NULL, 0);
        return;
    }

    if (type == MUX_DATA)
    {
        int ok;
        mmb_mutex_lock(&st->lock);
        if (!st->dead && !st->rx_rst && !st->rx_fin)
            ok = mux_stream_rx_append(st, payload, plen);
        else
            ok = 1; /* silently drop data for a finished stream */
        mmb_mutex_unlock(&st->lock);
        if (ok)
            mux_stream_signal(s, st);
        else
        {
            log_msg(LOG_WARN, "Mux stream %u buffer overflow from %s; resetting stream",
                    st->id, s->peer);
            mmb_mutex_lock(&st->lock);
            st->dead = 1;
            mmb_mutex_unlock(&st->lock);
            (void)mux_session_send_frame(s, MUX_RST, 0, st->id, NULL, 0);
            mux_stream_signal(s, st);
        }
    }
    else if (type == MUX_FIN)
    {
        mmb_mutex_lock(&st->lock);
        st->rx_fin = 1;
        mmb_mutex_unlock(&st->lock);
        mux_stream_signal(s, st);
    }
    else if (type == MUX_RST)
    {
        mmb_mutex_lock(&st->lock);
        st->rx_rst = 1;
        mmb_mutex_unlock(&st->lock);
        mux_stream_signal(s, st);
    }
    else if (type == MUX_SYNACK)
    {
        mmb_mutex_lock(&st->lock);
        st->synack_status = (plen >= 1) ? (int)payload[0] : 0;
        st->synack_received = 1;
        mmb_mutex_unlock(&st->lock);
        mux_stream_signal(s, st);
    }
    else if (type == MUX_WINDOW)
    {
        if (plen >= 4)
        {
            long long credit = (long long)get_be32(payload);
            mmb_mutex_lock(&st->lock);
            st->send_window += credit;
            if (st->send_window > (long long)s->window_size)
                st->send_window = (long long)s->window_size;
            mmb_mutex_unlock(&st->lock);
            mux_stream_signal(s, st);
        }
    }
    mmb_mutex_unlock(&s->streams_lock);
}

static void mux_session_append_parse(MuxSession *s, const unsigned char *data, size_t len)
{
    if (s->parse_len + len > s->parse_cap)
    {
        size_t cap = s->parse_cap ? s->parse_cap : 65536;
        unsigned char *p;
        while (cap < s->parse_len + len)
            cap *= 2;
        p = (unsigned char *)realloc(s->parse_buf, cap);
        if (p == NULL)
        {
            mux_session_mark_dead(s);
            return;
        }
        s->parse_buf = p;
        s->parse_cap = cap;
    }
    memcpy(s->parse_buf + s->parse_len, data, len);
    s->parse_len += len;
}

static void mux_session_process_frames(MuxSession *s)
{
    size_t off = 0;
    while (s->parse_len - off >= MUX_HEADER_SIZE)
    {
        unsigned char *h = s->parse_buf + off;
        unsigned char type = h[0];
        unsigned char flags = h[1];
        uint32_t sid = get_be32(h + 2);
        uint32_t plen = get_be32(h + 6);
        unsigned int pad = get_be16(h + 10);
        size_t total;

        if (plen > MUX_MAX_PAYLOAD || pad > MUX_MAX_PADDING)
        {
            log_msg(LOG_WARN, "Mux protocol error from %s: bad frame header", s->peer);
            mux_session_mark_dead(s);
            break;
        }
        total = (size_t)MUX_HEADER_SIZE + (size_t)plen + (size_t)pad;
        if (s->parse_len - off < total)
            break;
        atomic64_add(&g_mux_frames_recv, 1);
        if (pad > 0)
            atomic64_add(&g_mux_pad_bytes_recv, pad);
        if (type == MUX_PAD)
            atomic64_add(&g_mux_cover_frames_recv, 1);
        mux_dispatch_frame(s, type, flags, sid, h + MUX_HEADER_SIZE, plen);
        off += total;
        if (mux_session_is_dead(s))
            break;
    }
    if (off > 0)
    {
        if (off < s->parse_len)
            memmove(s->parse_buf, s->parse_buf + off, s->parse_len - off);
        s->parse_len -= off;
    }
}

static void mux_session_flush_tx(MuxSession *s)
{
    while (!mux_session_is_dead(s) && !g_stop)
    {
        int n;
        int e;
        if (s->tx_cur == NULL)
        {
            mmb_mutex_lock(&s->qlock);
            if (s->q_head != NULL)
            {
                s->tx_cur = s->q_head;
                s->q_head = s->tx_cur->next;
                if (s->q_head == NULL)
                    s->q_tail = NULL;
                if (s->q_bytes >= s->tx_cur->len)
                    s->q_bytes -= s->tx_cur->len;
                else
                    s->q_bytes = 0;
                s->tx_cur->next = NULL;
                s->tx_off = 0;
            }
            mmb_mutex_unlock(&s->qlock);
            if (s->tx_cur == NULL)
                break;
        }
        ERR_clear_error();
        n = SSL_write(s->ssl, s->tx_cur->data + s->tx_off,
                      (int)(s->tx_cur->len - s->tx_off));
        if (n > 0)
        {
            s->tx_off += (size_t)n;
            mmb_mutex_lock(&s->qlock);
            s->last_tx_ms = now_ms();
            mmb_mutex_unlock(&s->qlock);
            s->tx_want_read = 0;
            if (s->tx_off >= s->tx_cur->len)
            {
                mux_frame_free(s->tx_cur);
                s->tx_cur = NULL;
                s->tx_off = 0;
            }
            continue;
        }
        e = SSL_get_error(s->ssl, n);
        if (e == SSL_ERROR_WANT_WRITE)
        {
            s->tx_want_read = 0;
            break;
        }
        if (e == SSL_ERROR_WANT_READ)
        {
            s->tx_want_read = 1;
            break;
        }
        if (e == SSL_ERROR_SYSCALL && would_block())
            break;
        log_msg(LOG_WARN, "Mux write failed for %s", s->peer);
        mux_session_mark_dead(s);
        break;
    }
}

static void mux_session_read_rx(MuxSession *s)
{
    unsigned char buf[16384];
    for (;;)
    {
        int n;
        int e;
        if (mux_session_is_dead(s) || g_stop)
            break;
        ERR_clear_error();
        n = SSL_read(s->ssl, buf, (int)sizeof(buf));
        if (n > 0)
        {
            s->last_rx_ms = now_ms();
            mux_session_append_parse(s, buf, (size_t)n);
            if (!mux_session_is_dead(s))
                mux_session_process_frames(s);
            continue;
        }
        e = SSL_get_error(s->ssl, n);
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE ||
            (e == SSL_ERROR_SYSCALL && would_block()))
            break;
        if (e == SSL_ERROR_ZERO_RETURN)
            log_msg(LOG_INFO, "Mux peer %s closed BTLS session", s->peer);
        else
            log_msg(LOG_WARN, "Mux read failed for %s (SSL error %d)", s->peer, e);
        mux_session_mark_dead(s);
        break;
    }
}

static void mux_session_shutdown(MuxSession *s)
{
    MuxStream *st;
    mux_session_mark_dead(s);
    mmb_mutex_lock(&s->streams_lock);
    for (st = s->streams; st != NULL; st = st->next)
    {
        mmb_mutex_lock(&st->lock);
        st->dead = 1;
        mmb_mutex_unlock(&st->lock);
        if (s->wake_ok && s->wake_send != SOCK_INVALID && st->wake_ok)
            mux_wake_send_to(s->wake_send, &st->wake_addr, st->wake_addrlen);
    }
    mmb_mutex_unlock(&s->streams_lock);
    mux_pool_remove_session(s);
    if (s->fd != SOCK_INVALID)
        (void)shutdown(s->fd, SHUT_BOTH);
}

static void mux_session_run(MuxSession *s)
{
    s->last_rx_ms = now_ms();
    s->last_tx_ms = now_ms();
    s->next_cover_ms = now_ms() + (s->cover_interval_ms > 0 ? s->cover_interval_ms : 5000);
    log_msg(LOG_INFO, "Mux BTLS session active with %s (%s, %s, %s, padding=%s, cover=%s)",
            s->peer, s->version, s->cipher, s->server_side ? "server" : "client",
            s->cfg_padding ? "on" : "off", s->cfg_cover ? "on" : "off");

    while (!g_stop && !mux_session_is_dead(s))
    {
        long long now = now_ms();
        long long last_tx;
        int have_tx;
        int tx_pending;
        struct pollfd fds[2];
        int nfds = 0;
        int wake_idx = -1;
        int fd_idx = -1;
        int rc;

        /* Keepalive PING when the link has been idle. */
        mmb_mutex_lock(&s->qlock);
        last_tx = s->last_tx_ms;
        have_tx = (s->q_head != NULL || s->tx_cur != NULL);
        mmb_mutex_unlock(&s->qlock);
        if (now - last_tx >= s->keepalive_ms && !have_tx)
        {
            unsigned char pp[8];
            put_be32(pp, (uint32_t)((unsigned long long)now >> 32));
            put_be32(pp + 4, (uint32_t)((unsigned long long)now & 0xFFFFFFFFULL));
            (void)mux_session_send_frame(s, MUX_PING, 0, 0, pp, 8);
        }

        if (s->cfg_cover && now >= s->next_cover_ms)
        {
            int lo = s->cover_min_bytes;
            int hi = s->cover_max_bytes;
            int len = (hi > lo)
                          ? lo + (int)(mux_rand_u32() % (unsigned int)(hi - lo + 1))
                          : lo;
            unsigned char *pad;
            if (len < 1)
                len = 1;
            if (len > MUX_MAX_PAYLOAD)
                len = MUX_MAX_PAYLOAD;
            pad = (unsigned char *)malloc((size_t)len);
            if (pad != NULL)
            {
                mux_random_fill(pad, (size_t)len);
                (void)mux_session_send_frame(s, MUX_PAD, 0, 0, pad, (size_t)len);
                free(pad);
            }
            s->next_cover_ms = now + s->cover_interval_ms;
        }

        if (now - s->last_rx_ms >= s->timeout_ms)
        {
            log_msg(LOG_WARN, "Mux session %s timed out after %d ms idle", s->peer,
                    s->timeout_ms);
            mux_session_mark_dead(s);
            break;
        }

        mux_session_flush_tx(s);
        if (mux_session_is_dead(s))
            break;
        mux_session_read_rx(s);
        if (mux_session_is_dead(s))
            break;
        mux_session_flush_tx(s);

        mmb_mutex_lock(&s->qlock);
        tx_pending = (s->q_head != NULL || s->tx_cur != NULL);
        mmb_mutex_unlock(&s->qlock);

        if (s->wake_ok)
        {
            wake_idx = nfds;
            fds[nfds].fd = s->wake_recv;
            fds[nfds].events = POLLIN;
            fds[nfds].revents = 0;
            ++nfds;
        }
        fd_idx = nfds;
        fds[nfds].fd = s->fd;
        fds[nfds].events = POLLIN;
        if (tx_pending && !s->tx_want_read)
            fds[nfds].events |= POLLOUT;
        fds[nfds].revents = 0;
        ++nfds;

        rc = poll_wait(fds, nfds, s->wake_ok ? 50 : 10);
        if (rc < 0)
        {
            if (sock_errno() == SOCK_EINTR)
                continue;
            log_msg(LOG_WARN, "Mux poll failed for %s: %d", s->peer, sock_errno());
            mux_session_mark_dead(s);
            break;
        }
        if (wake_idx >= 0 && (fds[wake_idx].revents & POLLIN) != 0)
            mux_wake_drain(s->wake_recv);
        if (fd_idx >= 0)
        {
            short rev = fds[fd_idx].revents;
            if ((rev & POLLNVAL) != 0)
            {
                mux_session_mark_dead(s);
                break;
            }
            if ((rev & (POLLIN | POLLERR)) != 0)
                mux_session_read_rx(s);
            if (!mux_session_is_dead(s))
                mux_session_flush_tx(s);
            if ((rev & (POLLHUP | POLLERR)) != 0 && !mux_session_is_dead(s) &&
                (rev & POLLIN) == 0)
            {
                mux_session_read_rx(s);
                if (!mux_session_is_dead(s))
                    mux_session_mark_dead(s);
            }
        }
    }

    mux_session_shutdown(s);
    log_msg(LOG_INFO, "Mux BTLS session closed with %s", s->peer);
    if (s->tx_cur != NULL)
    {
        mux_frame_free(s->tx_cur);
        s->tx_cur = NULL;
        s->tx_off = 0;
    }
    if (s->ssl != NULL)
    {
        SSL_free(s->ssl);
        s->ssl = NULL;
    }
    if (s->fd != SOCK_INVALID)
    {
        sock_close(s->fd);
        s->fd = SOCK_INVALID;
    }
    mux_session_unref(s); /* loop thread reference */
}

#ifdef _WIN32
static DWORD WINAPI mux_session_thread_entry(LPVOID p)
#else
static void *mux_session_thread_entry(void *p)
#endif
{
    MuxSession *s = (MuxSession *)p;
    atomic64_add(&g_mux_sessions_active, 1);
    mux_session_run(s);
    atomic64_add(&g_mux_sessions_active, -1);
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

/* ---- Client-side session pool -------------------------------------------- */

static MuxSession *mux_client_create_session(const char *peer)
{
    int timeout_ms = g_cfg.connect_timeout_s * 1000;
    socket_t fd;
    SSL *ssl;
    MuxSession *s;
    char identity[128] = "";
    IdentitySnapshot snap;

    if (timeout_ms <= 0)
        timeout_ms = DEFAULT_HANDSHAKE_TIMEOUT_S * 1000;
    fd = connect_to(g_cfg.remote_host, g_cfg.remote_port, timeout_ms);
    if (fd == SOCK_INVALID)
    {
        log_msg(LOG_WARN, "Cannot connect to BTLS server %s:%d for mux session",
                g_cfg.remote_host, g_cfg.remote_port);
        return NULL;
    }
    ssl = tls_handshake(fd, 0, timeout_ms);
    if (ssl == NULL)
    {
        log_msg(LOG_WARN, "BTLS handshake failed while creating mux session");
        sock_close(fd);
        return NULL;
    }
    if (auth_client_snapshot(&snap))
        copy_string(identity, sizeof(identity), snap.name);
    s = mux_session_new(ssl, fd, 0, peer, identity);
    if (s == NULL)
    {
        SSL_free(ssl);
        sock_close(fd);
        return NULL;
    }
    return s;
}

/*
 * Publish a freshly created session (creation reference held by caller):
 * adds a pool reference and a thread reference, starts the I/O thread.
 * On success returns s with the caller's reference intact; on failure the
 * creation reference is consumed and NULL is returned.
 */
static MuxSession *mux_pool_install_session(MuxSession *s)
{
    int installed = 0;
    mmb_mutex_lock(&g_mux_pool_lock);
    if (g_mux_creating > 0)
        --g_mux_creating;
    if (g_mux_pool_count < MUX_MAX_POOL)
    {
        g_mux_pool[g_mux_pool_count++] = s;
        mux_session_ref(s); /* pool reference */
        s->in_pool = 1;
        mux_session_ref(s); /* I/O thread reference */
        installed = 1;
    }
    mmb_mutex_unlock(&g_mux_pool_lock);

    if (installed && mmb_thread_start(mux_session_thread_entry, s))
        return s;

    if (installed)
    {
        mux_pool_remove_session(s); /* drops pool reference */
        mux_session_unref(s);       /* drops I/O thread reference */
    }
    log_msg(LOG_WARN, "Cannot start mux session thread");
    if (s->ssl != NULL)
    {
        SSL_free(s->ssl);
        s->ssl = NULL;
    }
    if (s->fd != SOCK_INVALID)
    {
        sock_close(s->fd);
        s->fd = SOCK_INVALID;
    }
    mux_session_unref(s); /* drops creation reference */
    return NULL;
}

static MuxSession *mux_client_acquire_session(const char *peer)
{
    int max_sessions = g_cfg.mux_max_sessions;
    int timeout_ms = g_cfg.connect_timeout_s * 1000;
    long long deadline;

    if (timeout_ms <= 0)
        timeout_ms = DEFAULT_HANDSHAKE_TIMEOUT_S * 1000;
    deadline = now_ms() + (long long)timeout_ms + 5000;
    if (max_sessions < 1)
        max_sessions = 1;
    if (max_sessions > MUX_MAX_POOL)
        max_sessions = MUX_MAX_POOL;

    for (;;)
    {
        MuxSession *pick = NULL;
        int can_create = 0;
        int i;

        mmb_mutex_lock(&g_mux_pool_lock);
        for (i = 0; i < g_mux_pool_count; ++i)
        {
            MuxSession *cand = g_mux_pool[i];
            if (cand == NULL || mux_session_is_dead(cand))
                continue;
            if (atomic64_get(&cand->active_streams) >= (long long)cand->max_streams)
                continue;
            if (pick == NULL ||
                atomic64_get(&cand->active_streams) < atomic64_get(&pick->active_streams))
                pick = cand;
        }
        if (pick != NULL)
        {
            mux_session_ref(pick);
            mmb_mutex_unlock(&g_mux_pool_lock);
            return pick;
        }
        if (g_mux_pool_count + g_mux_creating < max_sessions)
        {
            ++g_mux_creating;
            can_create = 1;
        }
        mmb_mutex_unlock(&g_mux_pool_lock);

        if (can_create)
        {
            MuxSession *s = mux_client_create_session(peer);
            if (s == NULL)
            {
                mmb_mutex_lock(&g_mux_pool_lock);
                if (g_mux_creating > 0)
                    --g_mux_creating;
                mmb_mutex_unlock(&g_mux_pool_lock);
                return NULL;
            }
            s = mux_pool_install_session(s);
            if (s == NULL)
                return NULL;
            if (!mux_session_is_dead(s))
                return s;
            mux_session_unref(s);
        }
        if (g_stop || now_ms() >= deadline)
            return NULL;
        sleep_ms(20);
    }
}
