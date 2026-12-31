/* ------------------------------------------------------------------------- */
/* Admin HTTP server, configuration hot-reload (included into tunnel.c)       */
/* ------------------------------------------------------------------------- */

static mmb_mutex_t g_reload_lock;
static socket_t g_admin_fd = SOCK_INVALID;
static int g_admin_ready = 0;

static int apply_reload_config(void)
{
    AppConfig tmp;
    char err[512];
    int i;
    int requires_restart = 0;
    long long t0 = now_ms();

    mmb_mutex_lock(&g_reload_lock);
    memset(&tmp, 0, sizeof(tmp));
    if (!read_config_into(g_cfg.config_path, g_cfg.mode, &tmp, err, sizeof(err)))
    {
        mmb_mutex_lock(&g_metrics_lock);
        ++g_reload_fail;
        mmb_mutex_unlock(&g_metrics_lock);
        log_msg(LOG_ERROR, "Configuration reload failed: %s", err[0] ? err : "unknown error");
        mmb_mutex_unlock(&g_reload_lock);
        return 0;
    }

    if (strcmp(tmp.bind_addr, g_cfg.bind_addr) != 0 ||
        tmp.listen_port != g_cfg.listen_port ||
        tmp.remote_port != g_cfg.remote_port ||
        strcmp(tmp.remote_host, g_cfg.remote_host) != 0 ||
        tmp.tls_min != g_cfg.tls_min || tmp.tls_max != g_cfg.tls_max ||
        strcmp(tmp.ciphers, g_cfg.ciphers) != 0 ||
        strcmp(tmp.ciphersuites, g_cfg.ciphersuites) != 0 ||
        strcmp(tmp.groups, g_cfg.groups) != 0 ||
        strcmp(tmp.cert_file, g_cfg.cert_file) != 0 ||
        strcmp(tmp.key_file, g_cfg.key_file) != 0 ||
        strcmp(tmp.ca_file, g_cfg.ca_file) != 0 ||
        strcmp(tmp.server_name, g_cfg.server_name) != 0 ||
        strcmp(tmp.mfa_secret, g_cfg.mfa_secret) != 0 ||
        strcmp(tmp.totp_secret, g_cfg.totp_secret) != 0 ||
        strcmp(tmp.user_pin, g_cfg.user_pin) != 0 ||
        strcmp(tmp.device_id, g_cfg.device_id) != 0 ||
        tmp.verify_peer != g_cfg.verify_peer ||
        tmp.verify_hostname != g_cfg.verify_hostname ||
        tmp.auth_mode != g_cfg.auth_mode ||
        strcmp(tmp.admin_listen, g_cfg.admin_listen) != 0)
        requires_restart = 1;

    /* Publish reloadable settings. */
    g_cfg.socks5 = tmp.socks5;
    copy_string(g_cfg.client_target_host, sizeof(g_cfg.client_target_host),
                tmp.client_target_host);
    g_cfg.client_target_port = tmp.client_target_port;
    g_cfg.multiplex = tmp.multiplex;
    g_cfg.mux_max_sessions = tmp.mux_max_sessions;
    g_cfg.mux_max_streams = tmp.mux_max_streams;
    g_cfg.mux_window = tmp.mux_window;
    g_cfg.mux_keepalive_ms = tmp.mux_keepalive_ms;
    g_cfg.mux_timeout_ms = tmp.mux_timeout_ms;
    g_cfg.padding = tmp.padding;
    g_cfg.padding_bucket_count = tmp.padding_bucket_count;
    memcpy(g_cfg.padding_buckets, tmp.padding_buckets, sizeof(g_cfg.padding_buckets));
    g_cfg.cover_traffic = tmp.cover_traffic;
    g_cfg.cover_interval_ms = tmp.cover_interval_ms;
    g_cfg.cover_min_bytes = tmp.cover_min_bytes;
    g_cfg.cover_max_bytes = tmp.cover_max_bytes;
    g_cfg.jitter_ms = tmp.jitter_ms;
    g_cfg.packet_delay_ms = tmp.packet_delay_ms;
    g_cfg.connect_timeout_s = tmp.connect_timeout_s;
    g_cfg.identity_count = tmp.identity_count;
    memcpy(g_cfg.identities, tmp.identities, sizeof(g_cfg.identities));
    g_cfg.psk_len = tmp.psk_len;
    memcpy(g_cfg.psk, tmp.psk, sizeof(g_cfg.psk));
    copy_string(g_cfg.psk_identity, sizeof(g_cfg.psk_identity), tmp.psk_identity);

    log_lock();
    copy_string(g_cfg.log_file, sizeof(g_cfg.log_file), tmp.log_file);
    log_unlock();

    auth_apply_config(&tmp);

    mmb_mutex_lock(&g_metrics_lock);
    ++g_reload_ok;
    mmb_mutex_unlock(&g_metrics_lock);

    log_msg(LOG_INFO, "Configuration reloaded in %lld ms: auth=%s, %d identit%s, "
                      "multiplex=%s, padding=%s, cover=%s%s",
            now_ms() - t0, auth_mode_name(tmp.auth_mode), tmp.identity_count,
            tmp.identity_count == 1 ? "y" : "ies",
            tmp.multiplex ? "on" : "off", tmp.padding ? "on" : "off",
            tmp.cover_traffic ? "on" : "off",
            requires_restart ? "; some listener/TLS changes require a restart" : "");
    if (requires_restart)
        log_msg(LOG_WARN, "Reload changed bind/TLS/admin settings; restart is required for them");
    (void)i;
    mmb_mutex_unlock(&g_reload_lock);
    return 1;
}

static int http_send_all(socket_t fd, const char *data, size_t len)
{
    size_t off = 0;
    while (off < len && !g_stop)
    {
        int n = (int)send(fd, data + off, (int)(len - off), SEND_FLAGS);
        if (n > 0)
            off += (size_t)n;
        else if (n < 0 && would_block())
        {
            if (wait_fd(fd, 1, 5000) <= 0)
                return 0;
        }
        else
            return 0;
    }
    return off == len;
}

static void http_respond(socket_t fd, int status, const char *reason, const char *ctype,
                         const char *body, size_t body_len)
{
    char header[512];
    int hlen = snprintf(header, sizeof(header),
                        "HTTP/1.1 %d %s\r\n"
                        "Server: %s/%s\r\n"
                        "Content-Type: %s\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n"
                        "Cache-Control: no-store\r\n"
                        "\r\n",
                        status, reason, MMPROG_NAME, MMPROG_VERSION, ctype, body_len);
    if (hlen > 0)
        (void)http_send_all(fd, header, (size_t)hlen);
    if (body_len > 0)
        (void)http_send_all(fd, body, body_len);
}

static void http_handle_request(socket_t fd)
{
    char req[8192];
    size_t used = 0;
    char method[16] = "";
    char path[256] = "";
    char *q;
    StrBuf sb;

    while (used < sizeof(req) - 1)
    {
        int n;
        if (wait_fd(fd, 0, 5000) <= 0)
            return;
        n = (int)recv(fd, req + used, (int)(sizeof(req) - 1 - used), 0);
        if (n <= 0)
        {
            if (n < 0 && would_block())
                continue;
            break;
        }
        used += (size_t)n;
        req[used] = '\0';
        if (strstr(req, "\r\n\r\n") != NULL || strstr(req, "\n\n") != NULL)
            break;
    }
    if (used == 0)
        return;
    req[used] = '\0';
    if (sscanf(req, "%15s %255s", method, path) != 2)
    {
        const char *msg = "bad request\n";
        http_respond(fd, 400, "Bad Request", "text/plain", msg, strlen(msg));
        return;
    }
    q = strchr(path, '?');
    if (q != NULL)
        *q = '\0';

    mmb_mutex_lock(&g_metrics_lock);
    ++g_admin_requests;
    mmb_mutex_unlock(&g_metrics_lock);

    if (strcmp(path, "/metrics") == 0 && strcmp(method, "GET") == 0)
    {
        sb_init(&sb);
        metrics_write_prometheus(&sb);
        http_respond(fd, 200, "OK", "text/plain; version=0.0.4; charset=utf-8",
                     sb.data ? sb.data : "", sb.len);
        sb_free(&sb);
        return;
    }
    if (strcmp(path, "/healthz") == 0 && strcmp(method, "GET") == 0)
    {
        const char *msg = "ok\n";
        http_respond(fd, 200, "OK", "text/plain", msg, strlen(msg));
        return;
    }
    if (strcmp(path, "/status") == 0 && strcmp(method, "GET") == 0)
    {
        int i;
        sb_init(&sb);
        sb_appendf(&sb,
                   "{\"program\":\"%s\",\"version\":\"%s\",\"mode\":\"%s\","
                   "\"auth_mode\":\"%s\","
                   "\"active_connections\":%lld,\"connections_total\":%lld,"
                   "\"handshakes_ok_total\":%lld,\"handshakes_fail_total\":%lld,"
                   "\"esim_auth_failures_total\":%lld,"
                   "\"mux_sessions_active\":%lld,\"mux_streams_active\":%lld,"
                   "\"identities\":[",
                   MMPROG_NAME, MMPROG_VERSION,
                   g_cfg.mode == MODE_SERVER ? "server" : "client",
                   auth_mode_name(g_cfg.auth_mode),
                   atomic64_get(&g_metric_active_connections),
                   atomic64_get(&g_total_connections),
                   atomic64_get(&g_handshake_ok_total),
                   atomic64_get(&g_handshake_fail_total),
                   atomic64_get(&g_esim_auth_failures),
                   atomic64_get(&g_mux_sessions_active),
                   atomic64_get(&g_mux_streams_active));
        mmb_mutex_lock(&g_auth_lock);
        for (i = 0; i < g_identity_runtime_count; ++i)
            sb_appendf(&sb, "%s{\"name\":\"%s\",\"active\":%d,\"total\":%llu,\"acl_denied\":%llu}",
                       i == 0 ? "" : ",", g_identity_runtime[i].name,
                       g_identity_runtime[i].active, g_identity_runtime[i].total,
                       g_identity_runtime[i].acl_denied);
        mmb_mutex_unlock(&g_auth_lock);
        sb_append(&sb, "]}\n");
        http_respond(fd, 200, "OK", "application/json", sb.data ? sb.data : "{}\n", sb.len);
        sb_free(&sb);
        return;
    }
    if ((strcmp(path, "/reload") == 0 || strcmp(path, "/config/reload") == 0) &&
        strcmp(method, "POST") == 0)
    {
        if (apply_reload_config())
        {
            const char *msg = "reloaded\n";
            http_respond(fd, 200, "OK", "text/plain", msg, strlen(msg));
        }
        else
        {
            const char *msg = "reload failed; see log\n";
            http_respond(fd, 500, "Internal Server Error", "text/plain", msg, strlen(msg));
        }
        return;
    }
    {
        const char *msg = "not found\n";
        http_respond(fd, 404, "Not Found", "text/plain", msg, strlen(msg));
    }
}

#ifdef _WIN32
static DWORD WINAPI admin_worker(LPVOID arg)
#else
static void *admin_worker(void *arg)
#endif
{
    (void)arg;
    while (!g_stop)
    {
        struct pollfd pfd;
        int rc;

        if (g_admin_fd == SOCK_INVALID)
            break;
        pfd.fd = g_admin_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        rc = poll_wait(&pfd, 1, 500);
        if (rc < 0)
        {
            if (sock_errno() == SOCK_EINTR)
                continue;
            break;
        }
        if (rc == 0)
            continue;
        if ((pfd.revents & POLLIN) != 0)
        {
            for (;;)
            {
                socket_t cfd = accept(g_admin_fd, NULL, NULL);
                if (cfd == SOCK_INVALID)
                    break;
                (void)set_nonblocking(cfd, 1);
                http_handle_request(cfd);
                sock_close(cfd);
            }
        }
        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0)
            break;
    }
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

static int admin_start(char *err, size_t err_size)
{
    char host[128];
    int port = 0;
    int rc;

    mmb_mutex_init(&g_reload_lock);
    if (g_cfg.admin_listen[0] == '\0')
        return 1;
    if (!parse_host_port(g_cfg.admin_listen, host, sizeof(host), &port))
    {
        snprintf(err, err_size, "invalid admin.listen '%s' (use host:port)", g_cfg.admin_listen);
        return 0;
    }
    g_admin_fd = listen_on(host, port, 64);
    if (g_admin_fd == SOCK_INVALID)
    {
        snprintf(err, err_size, "cannot listen on admin endpoint %s:%d", host, port);
        return 0;
    }
    rc = mmb_thread_start(admin_worker, NULL);
    if (!rc)
    {
        snprintf(err, err_size, "cannot start admin thread");
        sock_close(g_admin_fd);
        g_admin_fd = SOCK_INVALID;
        return 0;
    }
    g_admin_ready = 1;
    log_msg(LOG_INFO, "Admin HTTP listening on %s (metrics=/metrics, health=/healthz, reload=POST /reload)",
            g_cfg.admin_listen);
    return 1;
}
