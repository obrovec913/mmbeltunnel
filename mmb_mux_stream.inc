/* ------------------------------------------------------------------------- */
/* Mini-yamux multiplexer - streams and per-stream relay                     */
/* ------------------------------------------------------------------------- */

static void mux_stream_signal(MuxSession *s, MuxStream *st)
{
    if (s->wake_ok && s->wake_send != SOCK_INVALID && st->wake_ok)
        mux_wake_send_to(s->wake_send, &st->wake_addr, st->wake_addrlen);
}

/*
 * Add a stream to the session list.  If assign_id is non-zero the next free
 * client stream id is assigned.  Duplicate ids and max_streams overflow are
 * rejected.
 */
static MuxStream *mux_stream_add(MuxSession *s, uint32_t id, int assign_id, const char *peer)
{
    MuxStream *st;
    MuxStream *it;
    uint32_t new_id = id;

    st = (MuxStream *)calloc(1, sizeof(*st));
    if (st == NULL)
        return NULL;
    mmb_mutex_init(&st->lock);
    st->sess = s;
    st->wake_recv = SOCK_INVALID;
    st->send_window = (long long)s->window_size;
    copy_string(st->peer, sizeof(st->peer), peer);
    if (mux_wake_open_recv(&st->wake_recv, &st->wake_addr, &st->wake_addrlen))
        st->wake_ok = 1;
    else
        st->wake_recv = SOCK_INVALID;

    mmb_mutex_lock(&s->streams_lock);
    if (s->active_streams >= (long long)s->max_streams)
    {
        mmb_mutex_unlock(&s->streams_lock);
        if (st->wake_ok)
            sock_close(st->wake_recv);
        mmb_mutex_destroy(&st->lock);
        free(st);
        if (!assign_id)
            atomic64_add(&g_mux_streams_rejected, 1);
        return NULL;
    }
    if (assign_id)
    {
        int guard = 0;
        for (;;)
        {
            new_id = s->next_stream_id++;
            if (new_id == 0)
                new_id = s->next_stream_id++;
            for (it = s->streams; it != NULL; it = it->next)
                if (it->id == new_id)
                    break;
            if (it == NULL || ++guard > 100000)
                break;
        }
        if (s->next_stream_id == 0)
            s->next_stream_id = 1;
    }
    else
    {
        for (it = s->streams; it != NULL; it = it->next)
            if (it->id == new_id)
                break;
        if (it != NULL)
        {
            mmb_mutex_unlock(&s->streams_lock);
            if (st->wake_ok)
                sock_close(st->wake_recv);
            mmb_mutex_destroy(&st->lock);
            free(st);
            if (!assign_id)
                atomic64_add(&g_mux_streams_rejected, 1);
            return NULL;
        }
    }
    st->id = new_id;
    st->next = s->streams;
    s->streams = st;
    s->active_streams++;
    mmb_mutex_unlock(&s->streams_lock);

    mux_session_ref(s);
    atomic64_add(&g_mux_streams_total, 1);
    atomic64_add(&g_mux_streams_active, 1);
    return st;
}

static void mux_stream_finish(MuxStream *st, int send_rst)
{
    MuxSession *s;
    MuxStream **pp;
    int unlinked = 0;

    if (st == NULL)
        return;
    s = st->sess;
    if (send_rst && !mux_session_is_dead(s))
        (void)mux_session_send_frame(s, MUX_RST, 0, st->id, NULL, 0);

    mmb_mutex_lock(&s->streams_lock);
    for (pp = &s->streams; *pp != NULL; pp = &(*pp)->next)
        if (*pp == st)
        {
            *pp = st->next;
            unlinked = 1;
            break;
        }
    if (unlinked && s->active_streams > 0)
        s->active_streams--;
    mmb_mutex_unlock(&s->streams_lock);

    /* Barrier: a concurrent frame dispatch that already found the stream
     * under streams_lock and is about to lock st->lock will be finished once
     * we acquire st->lock here (dispatch always takes streams_lock first). */
    mmb_mutex_lock(&st->lock);
    mmb_mutex_unlock(&st->lock);

    if (unlinked)
        atomic64_add(&g_mux_streams_active, -1);
    if (st->wake_ok && st->wake_recv != SOCK_INVALID)
        sock_close(st->wake_recv);
    free(st->rx_buf);
    mmb_mutex_destroy(&st->lock);
    mux_session_unref(s);
    free(st);
}

static int mux_stream_rx_append(MuxStream *st, const unsigned char *data, size_t len)
{
    size_t used;
    size_t cap;
    if (len == 0)
        return 1;
    used = st->rx_len - st->rx_off;
    if (used + len > st->sess->window_size + 65536)
        return 0;
    if (st->rx_len + len > st->rx_cap)
    {
        if (st->rx_off > 0)
        {
            memmove(st->rx_buf, st->rx_buf + st->rx_off, used);
            st->rx_len = used;
            st->rx_off = 0;
        }
        cap = st->rx_cap ? st->rx_cap : 32768;
        while (cap < st->rx_len + len)
            cap *= 2;
        {
            unsigned char *p = (unsigned char *)realloc(st->rx_buf, cap);
            if (p == NULL)
                return 0;
            st->rx_buf = p;
            st->rx_cap = cap;
        }
    }
    memcpy(st->rx_buf + st->rx_len, data, len);
    st->rx_len += len;
    return 1;
}

/* Relay between local plaintext TCP socket and the mux stream.
 * Returns 1 if aborted (RST should be sent), 0 on clean bidirectional finish. */
static int mux_stream_relay(MuxStream *st, socket_t local_fd)
{
    unsigned char rxbuf[MUX_MAX_PAYLOAD];
    unsigned char txbuf[MUX_MAX_PAYLOAD];
    MuxSession *s = st->sess;
    int local_read_eof = 0;
    int fin_sent = 0;
    int write_shutdown = 0;
    int aborted = 0;
    int local_can_read = 1;
    long long drain_deadline = 0;
    long long pending_credit = 0;
    long long credit_threshold = (long long)(s->window_size / 4);
    if (credit_threshold < 4096)
        credit_threshold = 4096;
    if (credit_threshold > 65536)
        credit_threshold = 65536;

    while (!g_stop)
    {
        int dead;
        int rx_rst;
        int rx_fin;
        size_t remaining;
        long long win;

        mmb_mutex_lock(&st->lock);
        dead = st->dead || mux_session_is_dead(s);
        rx_rst = st->rx_rst;
        mmb_mutex_unlock(&st->lock);
        if (dead || rx_rst)
        {
            aborted = rx_rst ? 1 : 0;
            if (rx_rst)
                st->abort_reason = "peer reset";
            break;
        }

        /* Flush received stream data to the local plaintext socket. */
        while (!write_shutdown)
        {
            size_t avail;
            int n;
            mmb_mutex_lock(&st->lock);
            avail = st->rx_len - st->rx_off;
            if (avail > sizeof(rxbuf))
                avail = sizeof(rxbuf);
            if (avail > 0)
                memcpy(rxbuf, st->rx_buf + st->rx_off, avail);
            mmb_mutex_unlock(&st->lock);
            if (avail == 0)
                break;
            n = (int)send(local_fd, (const char *)rxbuf, (int)avail, SEND_FLAGS);
            if (n > 0)
            {
                mmb_mutex_lock(&st->lock);
                st->rx_off += (size_t)n;
                if (st->rx_off == st->rx_len)
                    st->rx_len = st->rx_off = 0;
                mmb_mutex_unlock(&st->lock);
                atomic64_add(&g_bytes_tls_to_plain, n);
                pending_credit += n;
                if (pending_credit >= credit_threshold)
                {
                    unsigned char wb[4];
                    put_be32(wb, (uint32_t)pending_credit);
                    if (mux_session_send_frame(s, MUX_WINDOW, 0, st->id, wb, 4))
                        pending_credit = 0;
                }
                if (n < (int)avail)
                    break;
                continue;
            }
            if (n < 0 && would_block())
                break;
            aborted = 1;
            st->abort_errno = sock_errno();
            st->abort_reason = "local send failed";
            break;
        }
        if (aborted)
            break;

        if (pending_credit > 0)
        {
            unsigned char wb[4];
            put_be32(wb, (uint32_t)pending_credit);
            if (mux_session_send_frame(s, MUX_WINDOW, 0, st->id, wb, 4))
                pending_credit = 0;
        }

        mmb_mutex_lock(&st->lock);
        rx_fin = st->rx_fin;
        remaining = st->rx_len - st->rx_off;
        win = st->send_window;
        mmb_mutex_unlock(&st->lock);

        if (rx_fin && remaining == 0 && !write_shutdown)
        {
            (void)shutdown(local_fd, SHUT_WRITE);
            write_shutdown = 1;
        }

        /* Read local plaintext data and send as DATA frames within the window. */
        if (!local_read_eof && local_can_read && win > 0)
        {
            int want = (int)sizeof(txbuf);
            int n;
            if ((long long)want > win)
                want = (int)win;
            n = (int)recv(local_fd, (char *)txbuf, want, 0);
            if (n > 0)
            {
                mmb_mutex_lock(&st->lock);
                st->send_window -= n;
                mmb_mutex_unlock(&st->lock);
                while (!g_stop && !mux_session_is_dead(s))
                {
                    if (mux_session_send_frame(s, MUX_DATA, 0, st->id, txbuf, (size_t)n))
                        break;
                    sleep_ms(2);
                }
                if (g_stop || mux_session_is_dead(s))
                {
                    aborted = 0;
                    break;
                }
                atomic64_add(&g_bytes_plain_to_tls, n);
                continue;
            }
            if (n == 0)
                local_read_eof = 1;
            else if (!would_block())
            {
                int e = sock_errno();
                int peer_aborted = 0;
#ifdef _WIN32
                peer_aborted = (e == WSAECONNRESET || e == WSAECONNABORTED);
#else
                peer_aborted = (e == ECONNRESET);
#endif
                /* Once we have already shut down our write side toward the
                 * local peer, a reset from it means it closed with unread
                 * state (common on Windows after PostgreSQL Terminate);
                 * treat it as a graceful EOF. */
                if (write_shutdown && peer_aborted)
                    local_read_eof = 1;
                else
                {
                    aborted = 1;
                    st->abort_errno = e;
                    st->abort_reason = "local recv failed";
                    break;
                }
            }
            else
                local_can_read = 0;
        }

        if (local_read_eof && !fin_sent)
        {
            if (mux_session_send_frame(s, MUX_FIN, 0, st->id, NULL, 0))
            {
                fin_sent = 1;
                drain_deadline = now_ms() + RELAY_DRAIN_TIMEOUT_MS;
            }
        }

        mmb_mutex_lock(&st->lock);
        rx_rst = st->rx_rst;
        rx_fin = st->rx_fin;
        remaining = st->rx_len - st->rx_off;
        win = st->send_window;
        dead = st->dead;
        mmb_mutex_unlock(&st->lock);

        if (dead || rx_rst)
        {
            aborted = rx_rst ? 1 : 0;
            if (rx_rst)
                st->abort_reason = "peer reset";
            break;
        }
        if (local_read_eof && fin_sent)
        {
            if (rx_fin && remaining == 0)
                break; /* clean half-close both ways */
            if (drain_deadline > 0 && now_ms() >= drain_deadline)
            {
                aborted = 1;
                st->abort_reason = "drain timeout";
                break;
            }
        }

        {
            struct pollfd fds[2];
            int nfds = 0;
            int wake_idx = -1;
            int local_idx = -1;
            short ev = 0;
            int rc;

            if (st->wake_ok)
            {
                wake_idx = nfds;
                fds[nfds].fd = st->wake_recv;
                fds[nfds].events = POLLIN;
                fds[nfds].revents = 0;
                ++nfds;
            }
            if (!local_read_eof && win > 0)
                ev |= POLLIN;
            if (remaining > 0 && !write_shutdown)
                ev |= POLLOUT;
            if (ev != 0)
            {
                local_idx = nfds;
                fds[nfds].fd = local_fd;
                fds[nfds].events = ev;
                fds[nfds].revents = 0;
                ++nfds;
            }
            if (nfds == 0)
            {
                sleep_ms(5);
                continue;
            }
            rc = poll_wait(fds, nfds, st->wake_ok ? 100 : 10);
            if (rc < 0)
            {
                if (sock_errno() == SOCK_EINTR)
                    continue;
                aborted = 1;
                st->abort_errno = sock_errno();
                st->abort_reason = "poll failed";
                break;
            }
            if (wake_idx >= 0 && (fds[wake_idx].revents & POLLIN) != 0)
                mux_wake_drain(st->wake_recv);
            if (local_idx >= 0)
            {
                if ((fds[local_idx].revents & POLLIN) != 0)
                    local_can_read = 1;
                /* On Winsock POLLERR/POLLHUP may accompany a graceful FIN;
                 * let recv()/send() determine the exact socket state. */
                if ((fds[local_idx].revents & (POLLERR | POLLNVAL | POLLHUP)) != 0)
                    local_can_read = 1;
            }
        }
    }

    if (local_read_eof && !fin_sent && !mux_session_is_dead(s))
        (void)mux_session_send_frame(s, MUX_FIN, 0, st->id, NULL, 0);
    return aborted;
}

#ifdef _WIN32
static DWORD WINAPI mux_server_stream_worker(LPVOID param)
#else
static void *mux_server_stream_worker(void *param)
#endif
{
    MuxStream *st = (MuxStream *)param;
    MuxSession *s = st->sess;
    char target_host[256] = "";
    int target_port = 0;
    int status = 0;
    int timeout_ms = g_cfg.connect_timeout_s * 1000;
    socket_t local_fd = SOCK_INVALID;
    unsigned char synack;

    if (g_stop)
    {
        mux_stream_finish(st, 0);
#ifdef _WIN32
        return 0;
#else
        return NULL;
#endif
    }

    if (!server_resolve_target(s->identity, st->has_req ? st->req_host : NULL,
                               st->req_port, st->has_req, target_host,
                               sizeof(target_host), &target_port, &status))
    {
        synack = (unsigned char)(status ? status : 1);
        (void)mux_session_send_frame(s, MUX_SYNACK, 0, st->id, &synack, 1);
        log_msg(LOG_WARN, "Mux stream %u denied (status %u, identity '%s')", st->id,
                (unsigned)synack, s->identity[0] ? s->identity : "-");
        mux_stream_finish(st, 0);
#ifdef _WIN32
        return 0;
#else
        return NULL;
#endif
    }

    local_fd = connect_to(target_host, target_port, timeout_ms);
    if (local_fd == SOCK_INVALID)
    {
        synack = 2;
        (void)mux_session_send_frame(s, MUX_SYNACK, 0, st->id, &synack, 1);
        log_msg(LOG_WARN, "Mux stream %u cannot connect to target %s:%d", st->id,
                target_host, target_port);
        mux_stream_finish(st, 0);
#ifdef _WIN32
        return 0;
#else
        return NULL;
#endif
    }

    synack = 0;
    if (!mux_session_send_frame(s, MUX_SYNACK, 0, st->id, &synack, 1))
    {
        sock_close(local_fd);
        mux_stream_finish(st, 0);
#ifdef _WIN32
        return 0;
#else
        return NULL;
#endif
    }

    log_msg(LOG_INFO, "Mux stream %u established for %s (identity '%s', target %s:%d)",
            st->id, st->peer, s->identity[0] ? s->identity : "-", target_host, target_port);
    {
        int aborted = mux_stream_relay(st, local_fd);
        log_msg(LOG_INFO, "Mux stream %u closed for %s%s%s%s (errno=%d)", st->id, st->peer,
                aborted ? " (reset: " : "",
                aborted ? (st->abort_reason ? st->abort_reason : "unknown") : "",
                aborted ? ")" : "", st->abort_errno);
        if (local_fd != SOCK_INVALID)
            sock_close(local_fd);
        mux_stream_finish(st, aborted);
    }
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}
