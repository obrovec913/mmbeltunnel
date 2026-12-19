/* ------------------------------------------------------------------------- */
/* Mini-yamux multiplexer - client local connection handler                  */
/* ------------------------------------------------------------------------- */

static void mux_client_handle_connection(socket_t accepted, const char *peer)
{
    int timeout_ms = g_cfg.connect_timeout_s * 1000;
    char req_host[256] = "";
    int req_port = 0;
    int has_request = 0;
    int socks5_mode = 0;
    unsigned char spec[300];
    size_t spec_len = 0;
    MuxSession *s = NULL;
    MuxStream *st = NULL;
    int status = -1;

    if (timeout_ms <= 0)
        timeout_ms = DEFAULT_HANDSHAKE_TIMEOUT_S * 1000;

    if (g_cfg.socks5)
    {
        socks5_mode = 1;
        if (!socks5_local_handshake(accepted, req_host, sizeof(req_host), &req_port,
                                    timeout_ms))
        {
            log_msg(LOG_WARN, "SOCKS5 handshake failed for %s", peer);
            sock_close(accepted);
            return;
        }
        has_request = 1;
    }
    else if (g_cfg.client_target_host[0] != '\0' && g_cfg.client_target_port > 0)
    {
        copy_string(req_host, sizeof(req_host), g_cfg.client_target_host);
        req_port = g_cfg.client_target_port;
        has_request = 1;
    }
    if (has_request && !target_spec_encode(req_host, req_port, spec, sizeof(spec), &spec_len))
    {
        log_msg(LOG_WARN, "Invalid target for mux stream: %s:%d", req_host, req_port);
        if (socks5_mode)
            socks5_reply(accepted, 8);
        sock_close(accepted);
        return;
    }

    {
        long long ready_deadline = now_ms() + timeout_ms;
        for (;;)
        {
            s = mux_client_acquire_session(peer);
            if (s == NULL)
            {
                log_msg(LOG_WARN, "No multiplexed BTLS session available for %s", peer);
                atomic64_add(&g_mux_streams_rejected, 1);
                if (socks5_mode)
                    socks5_reply(accepted, 4);
                sock_close(accepted);
                return;
            }
            st = mux_stream_add(s, 0, 1, peer);
            if (st != NULL)
                break;
            /* All stream slots on the picked session were taken by a concurrent
             * connection between selection and insertion; drop it and retry
             * (another session may be opened or a slot may free up). */
            mux_session_unref(s);
            s = NULL;
            if (g_stop || now_ms() >= ready_deadline)
            {
                log_msg(LOG_WARN, "Mux stream limit reached for %s", peer);
                atomic64_add(&g_mux_streams_rejected, 1);
                if (socks5_mode)
                    socks5_reply(accepted, 4);
                sock_close(accepted);
                return;
            }
            sleep_ms(10);
        }
    }

    if (!mux_session_send_frame(s, MUX_SYN, 0, st->id, has_request ? spec : NULL,
                                has_request ? spec_len : 0))
    {
        log_msg(LOG_WARN, "Cannot send SYN on mux session %s", s->peer);
        if (socks5_mode)
            socks5_reply(accepted, 4);
        mux_stream_finish(st, 0);
        sock_close(accepted);
        mux_session_unref(s);
        return;
    }

    /* Wait for SYNACK: the server has connected to the target (or refused). */
    {
        long long deadline = now_ms() + (s->timeout_ms > 0 ? s->timeout_ms : 30000);
        for (;;)
        {
            int got;
            int dead;
            mmb_mutex_lock(&st->lock);
            got = st->synack_received;
            status = st->synack_status;
            dead = st->dead || st->rx_rst || mux_session_is_dead(s);
            mmb_mutex_unlock(&st->lock);
            if (got)
                break;
            if (dead || g_stop || now_ms() >= deadline)
            {
                status = -1;
                break;
            }
            if (st->wake_ok)
            {
                struct pollfd pfd;
                int rc;
                pfd.fd = st->wake_recv;
                pfd.events = POLLIN;
                pfd.revents = 0;
                rc = poll_wait(&pfd, 1, 50);
                if (rc > 0 && (pfd.revents & POLLIN) != 0)
                    mux_wake_drain(st->wake_recv);
            }
            else
                sleep_ms(10);
        }
    }

    if (status == 0)
    {
        int aborted;
        if (socks5_mode)
            socks5_reply(accepted, 0);
        log_msg(LOG_INFO, "Mux stream %u established for %s via session %s (target %s:%d)",
                st->id, peer, s->peer, has_request ? req_host : "(default)",
                has_request ? req_port : 0);
        aborted = mux_stream_relay(st, accepted);
        log_msg(LOG_INFO, "Mux stream %u closed for %s%s%s%s (errno=%d)", st->id, peer,
                aborted ? " (reset: " : "",
                aborted ? (st->abort_reason ? st->abort_reason : "unknown") : "",
                aborted ? ")" : "", st->abort_errno);
        mux_stream_finish(st, aborted);
    }
    else
    {
        log_msg(LOG_WARN, "Mux stream %u %s request failed (status %d)", st->id,
                has_request ? req_host : "(default)", status);
        if (status == 1)
            socks5_count_denied();
        if (socks5_mode)
        {
            unsigned char rep = 4;
            if (status == 1)
                rep = 2; /* connection not allowed by ruleset */
            else if (status == 2)
                rep = 5; /* connection refused */
            else if (status == 3 || status == 4)
                rep = 8; /* address type not supported / general failure */
            socks5_reply(accepted, rep);
        }
        /* On timeout/abort tell the server to release the stream; explicit
         * server refusals already removed it on the server side. */
        mux_stream_finish(st, status == -1 ? 1 : 0);
    }

    sock_close(accepted);
    mux_session_unref(s);
}
