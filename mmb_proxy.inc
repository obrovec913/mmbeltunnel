/* ------------------------------------------------------------------------- */
/* Direct-mode target request (MMB1) and local SOCKS5 proxy helpers           */
/* ------------------------------------------------------------------------- */

static int sock_read_exact_timeout(socket_t fd, unsigned char *buf, size_t len, int timeout_ms)
{
    size_t off = 0;
    long long deadline = now_ms() + timeout_ms;
    while (off < len)
    {
        int n;
        long long left = deadline - now_ms();
        if (left <= 0)
            return 0;
        if (!g_stop && wait_fd(fd, 0, (int)left) <= 0)
            return 0;
        n = (int)recv(fd, (char *)buf + off, (int)(len - off), 0);
        if (n > 0)
            off += (size_t)n;
        else if (n == 0)
            return 0;
        else if (!would_block())
            return 0;
    }
    return 1;
}

static int sock_write_all_timeout(socket_t fd, const unsigned char *buf, size_t len,
                                  int timeout_ms)
{
    size_t off = 0;
    long long deadline = now_ms() + timeout_ms;
    while (off < len)
    {
        int n;
        long long left = deadline - now_ms();
        if (left <= 0)
            return 0;
        n = (int)send(fd, (const char *)buf + off, (int)(len - off), SEND_FLAGS);
        if (n > 0)
            off += (size_t)n;
        else if (n < 0 && would_block())
        {
            if (wait_fd(fd, 1, (int)left) <= 0)
                return 0;
        }
        else
            return 0;
    }
    return 1;
}

static int ssl_read_exact_timeout(SSL *ssl, unsigned char *buf, size_t len, int timeout_ms)
{
    size_t off = 0;
    long long deadline = now_ms() + timeout_ms;
    socket_t fd = (socket_t)SSL_get_fd(ssl);
    while (off < len)
    {
        int n;
        long long left = deadline - now_ms();
        if (left <= 0)
            return 0;
        n = SSL_read(ssl, buf + off, (int)(len - off));
        if (n > 0)
        {
            off += (size_t)n;
            continue;
        }
        {
            int e = SSL_get_error(ssl, n);
            if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE)
            {
                if (wait_fd(fd, e == SSL_ERROR_WANT_WRITE, (int)left) <= 0)
                    return 0;
                continue;
            }
            if (e == SSL_ERROR_SYSCALL && would_block())
                continue;
        }
        return 0;
    }
    return 1;
}

static int ssl_write_all_timeout(SSL *ssl, const unsigned char *buf, size_t len,
                                 int timeout_ms)
{
    size_t off = 0;
    long long deadline = now_ms() + timeout_ms;
    socket_t fd = (socket_t)SSL_get_fd(ssl);
    while (off < len)
    {
        int n;
        long long left = deadline - now_ms();
        if (left <= 0)
            return 0;
        n = SSL_write(ssl, buf + off, (int)(len - off));
        if (n > 0)
        {
            off += (size_t)n;
            continue;
        }
        {
            int e = SSL_get_error(ssl, n);
            if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE)
            {
                if (wait_fd(fd, e == SSL_ERROR_WANT_WRITE, (int)left) <= 0)
                    return 0;
                continue;
            }
            if (e == SSL_ERROR_SYSCALL && would_block())
                continue;
        }
        return 0;
    }
    return 1;
}

static int mmb_request_send(SSL *ssl, const char *host, int port, int timeout_ms)
{
    unsigned char spec[300];
    unsigned char frame[320];
    size_t spec_len = 0;

    if (!target_spec_encode(host, port, spec, sizeof(spec), &spec_len))
        return 0;
    memcpy(frame, "MMB1", 4);
    memcpy(frame + 4, spec, spec_len);
    return ssl_write_all_timeout(ssl, frame, 4 + spec_len, timeout_ms);
}

static int mmb_request_recv(SSL *ssl, char *host, size_t host_size, int *port,
                            int timeout_ms, int *got_request)
{
    unsigned char magic[5];
    unsigned char atyp;
    unsigned char spec[300];
    size_t spec_len;
    size_t consumed = 0;

    if (got_request != NULL)
        *got_request = 0;
    if (!ssl_read_exact_timeout(ssl, magic, 4, timeout_ms))
        return 0;
    if (memcmp(magic, "MMB1", 4) != 0)
        return 0;
    if (!ssl_read_exact_timeout(ssl, magic, 1, timeout_ms))
        return 0;
    atyp = magic[0];
    spec[0] = atyp;
    if (atyp == 1)
        spec_len = 1 + 4 + 2;
    else if (atyp == 4)
        spec_len = 1 + 16 + 2;
    else if (atyp == 3)
    {
        if (!ssl_read_exact_timeout(ssl, magic, 1, timeout_ms))
            return 0;
        spec[1] = magic[0];
        spec_len = 2 + magic[0] + 2;
        if (spec_len > sizeof(spec))
            return 0;
        if (!ssl_read_exact_timeout(ssl, spec + 2, spec_len - 2, timeout_ms))
            return 0;
    }
    else
        return 0;
    if (atyp != 3 && !ssl_read_exact_timeout(ssl, spec + 1, spec_len - 1, timeout_ms))
        return 0;
    if (!target_spec_decode(spec, spec_len, host, host_size, port, &consumed))
        return 0;
    if (got_request != NULL)
        *got_request = 1;
    return 1;
}

static int mmb_status_send(SSL *ssl, unsigned char status, int timeout_ms)
{
    return ssl_write_all_timeout(ssl, &status, 1, timeout_ms);
}

static int mmb_status_recv(SSL *ssl, unsigned char *status, int timeout_ms)
{
    return ssl_read_exact_timeout(ssl, status, 1, timeout_ms);
}

/*
 * Choose the effective server-side target for an authenticated identity.
 * Returns 1 and fills out_host/out_port; status_out receives the wire status
 * (0 = ok, 1 = ACL denied, 2 = invalid target).  Returns 0 on denial.
 */
static int server_resolve_target(const char *identity_name,
                                 const char *requested_host, int requested_port,
                                 int has_requested,
                                 char *out_host, size_t out_host_size, int *out_port,
                                 int *status_out)
{
    IdentitySnapshot snap;
    int have_snap = (identity_name != NULL && auth_copy_identity(identity_name, &snap));

    if (status_out != NULL)
        *status_out = 0;

    /* An identity may be pinned to a dedicated service. */
    if (have_snap && snap.target_host[0] != '\0')
    {
        copy_string(out_host, out_host_size, snap.target_host);
        *out_port = snap.target_port;
        return 1;
    }

    if (has_requested)
    {
        if (!have_snap || !acl_matches(&snap, requested_host, requested_port))
        {
            if (identity_name != NULL)
                auth_identity_acl_denied(identity_name);
            log_msg(LOG_WARN, "ACL denied target %s:%d for identity '%s'", requested_host,
                    requested_port, identity_name ? identity_name : "<none>");
            if (status_out != NULL)
                *status_out = 1;
            return 0;
        }
        copy_string(out_host, out_host_size, requested_host);
        *out_port = requested_port;
        return 1;
    }

    copy_string(out_host, out_host_size, g_cfg.target_host);
    *out_port = g_cfg.target_port;
    if (have_snap && snap.allow_count > 0 && !acl_matches(&snap, out_host, *out_port))
    {
        if (identity_name != NULL)
            auth_identity_acl_denied(identity_name);
        log_msg(LOG_WARN, "ACL denied default target %s:%d for identity '%s'", out_host,
                *out_port, identity_name ? identity_name : "<none>");
        if (status_out != NULL)
            *status_out = 1;
        return 0;
    }
    return 1;
}

/* ---- Local SOCKS5 (client side) ------------------------------------------ */

static void socks5_reply(socket_t fd, unsigned char rep)
{
    unsigned char resp[10];
    memset(resp, 0, sizeof(resp));
    resp[0] = 5;
    resp[1] = rep;
    resp[3] = 1; /* IPv4 0.0.0.0:0 */
    (void)sock_write_all_timeout(fd, resp, sizeof(resp), 2000);
}

/* Returns 1 with host/port filled; caller must later call socks5_reply(). */
static int socks5_local_handshake(socket_t fd, char *host, size_t host_size, int *port,
                                  int timeout_ms)
{
    unsigned char hdr[2];
    unsigned char methods[255];
    unsigned char req[4];
    unsigned char reply[2];
    unsigned char addr[16];
    size_t n;
    int i;

    if (!sock_read_exact_timeout(fd, hdr, 2, timeout_ms) || hdr[0] != 5)
        return 0;
    n = hdr[1];
    if (n == 0 || !sock_read_exact_timeout(fd, methods, n, timeout_ms))
    {
        unsigned char bad[2] = { 5, 0xFF };
        (void)sock_write_all_timeout(fd, bad, 2, 2000);
        return 0;
    }
    {
        int has_noauth = 0;
        for (i = 0; i < (int)n; ++i)
            if (methods[i] == 0)
                has_noauth = 1;
        if (!has_noauth)
        {
            unsigned char bad[2] = { 5, 0xFF };
            (void)sock_write_all_timeout(fd, bad, 2, 2000);
            return 0;
        }
    }
    reply[0] = 5;
    reply[1] = 0;
    if (!sock_write_all_timeout(fd, reply, 2, 2000))
        return 0;
    if (!sock_read_exact_timeout(fd, req, 4, timeout_ms))
        return 0;
    if (req[0] != 5)
        return 0;
    if (req[1] != 1) /* CONNECT only */
    {
        socks5_reply(fd, 7);
        return 0;
    }
    host[0] = '\0';
    if (req[3] == 1)
    {
        char buf[INET_ADDRSTRLEN];
        if (!sock_read_exact_timeout(fd, addr, 4, timeout_ms) ||
            inet_ntop(AF_INET, addr, buf, sizeof(buf)) == NULL)
        {
            socks5_reply(fd, 8);
            return 0;
        }
        copy_string(host, host_size, buf);
    }
    else if (req[3] == 4)
    {
        char buf[INET6_ADDRSTRLEN];
        if (!sock_read_exact_timeout(fd, addr, 16, timeout_ms) ||
            inet_ntop(AF_INET6, addr, buf, sizeof(buf)) == NULL)
        {
            socks5_reply(fd, 8);
            return 0;
        }
        copy_string(host, host_size, buf);
    }
    else if (req[3] == 3)
    {
        unsigned char len = 0;
        if (!sock_read_exact_timeout(fd, &len, 1, timeout_ms) || len == 0 ||
            len >= host_size || !sock_read_exact_timeout(fd, addr, len, timeout_ms))
        {
            socks5_reply(fd, 8);
            return 0;
        }
        memcpy(host, addr, len);
        host[len] = '\0';
    }
    else
    {
        socks5_reply(fd, 8);
        return 0;
    }
    if (!sock_read_exact_timeout(fd, addr, 2, timeout_ms))
        return 0;
    *port = ((int)addr[0] << 8) | (int)addr[1];
    if (*port < 1 || *port > 65535)
    {
        socks5_reply(fd, 8);
        return 0;
    }
    mmb_mutex_lock(&g_metrics_lock);
    ++g_socks5_requests;
    mmb_mutex_unlock(&g_metrics_lock);
    return 1;
}

static void socks5_count_denied(void)
{
    mmb_mutex_lock(&g_metrics_lock);
    ++g_socks5_denied;
    mmb_mutex_unlock(&g_metrics_lock);
}
