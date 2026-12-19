import concurrent.futures, hashlib, json, os, socket, sys, time, urllib.request

PROXY = ("127.0.0.1", 19080)
HOST = "127.0.0.1"
PORT = 17004


def socks_connect(host, port, timeout=15):
    s = socket.create_connection(PROXY, timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    r = s.recv(2)
    assert r == b"\x05\x00", f"greeting resp {r!r}"
    try:
        ip = socket.inet_aton(host)
        addr = b"\x01" + ip
    except OSError:
        hb = host.encode()
        addr = b"\x03" + bytes([len(hb)]) + hb
    s.sendall(b"\x05\x01\x00" + addr + port.to_bytes(2, "big"))
    rep = b""
    while len(rep) < 4:
        c = s.recv(4 - len(rep))
        if not c:
            raise RuntimeError("socks closed")
        rep += c
    if rep[1] != 0:
        s.close()
        raise PermissionError(f"socks reply code {rep[1]}")
    atyp = rep[3]
    need = 6 if atyp == 1 else (18 if atyp == 4 else 1)
    if atyp == 3:
        l = s.recv(1)
        need = 1 + l[0] + 2
    buf = b""
    while len(buf) < need:
        c = s.recv(need - len(buf))
        if not c:
            break
        buf += c
    return s


def recv_http(s):
    data = b""
    while b"\r\n\r\n" not in data:
        c = s.recv(65536)
        if not c:
            raise RuntimeError("eof in headers")
        data += c
    head, rest = data.split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    status = int(lines[0].split()[1])
    hdrs = {}
    for ln in lines[1:]:
        k, v = ln.split(b":", 1)
        hdrs[k.strip().lower().decode()] = v.strip().decode()
    clen = int(hdrs.get("content-length", "0"))
    body = rest
    while len(body) < clen:
        c = s.recv(min(65536, clen - len(body)))
        if not c:
            raise RuntimeError("eof in body")
        body += c
    return status, body[:clen]


def http_get(path, host=HOST, port=PORT):
    s = socks_connect(host, port)
    try:
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        return recv_http(s)
    finally:
        s.close()


def http_post(path, payload):
    s = socks_connect(HOST, PORT)
    try:
        s.sendall(f"POST {path} HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode() + payload)
        return recv_http(s)
    finally:
        s.close()


def admin_status(port):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/status", timeout=5) as r:
        return json.loads(r.read().decode())


def wait_idle(port, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        st = admin_status(port)
        if st["mux_streams_active"] == 0:
            return st
        time.sleep(0.05)
    return admin_status(port)


def main():
    t0 = time.time()
    st = admin_status(19090)
    print("before:", {k: st[k] for k in ("active_connections", "mux_sessions_active", "mux_streams_active")})
    expected_sha = http_get("/bigsha")[1].decode()
    print("bigsha:", expected_sha[:16], f"({time.time()-t0:.2f}s)")

    # 1) Large download (8 MiB) - exercises per-stream window/credit.
    t = time.time()
    status, body = http_get("/big")
    sha = hashlib.sha256(body).hexdigest()
    assert status == 200 and len(body) == 8388608 and sha == expected_sha, (status, len(body), sha)
    dl = time.time() - t
    print(f"download 8MiB: OK {dl:.2f}s ({8/dl:.1f} MiB/s)")

    # 2) Large upload (2 MiB) with half-close then response.
    payload = os.urandom(2 * 1024 * 1024)
    t = time.time()
    status, body = http_post("/echo", payload)
    exp = f"{len(payload)}:{hashlib.sha256(payload).hexdigest()}"
    assert status == 200 and body.decode() == exp, (status, body[:80])
    up = time.time() - t
    print(f"upload 2MiB: OK {up:.2f}s ({2/up:.1f} MiB/s)")

    # 3) 8 concurrent downloads + 8 concurrent uploads (1 MiB each).
    small = [os.urandom(1024 * 1024) for _ in range(8)]
    t = time.time()

    def job_dl(_):
        st_, b = http_get("/big")
        assert st_ == 200 and hashlib.sha256(b).hexdigest() == expected_sha
        return len(b)

    def job_up(i):
        st_, b = http_post("/echo", small[i])
        assert st_ == 200 and b.decode() == f"{len(small[i])}:{hashlib.sha256(small[i]).hexdigest()}"
        return len(small[i])

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        futs = [ex.submit(job_dl, i) for i in range(8)] + [ex.submit(job_up, i) for i in range(8)]
        total = sum(f.result() for f in futs)
    dt = time.time() - t
    print(f"concurrent 8x8MiB down + 8x1MiB up: OK {dt:.2f}s ({total/dt/1048576:.1f} MiB/s aggregate)")

    # 4) 24 small requests concurrently (mix of /hello and /slow).
    t = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
        res = list(ex.map(lambda i: http_get("/slow" if i % 4 == 0 else "/hello"), range(24)))
    assert all(st_ == 200 for st_, _ in res)
    print(f"24 concurrent small requests: OK {time.time()-t:.2f}s")

    # 5) Keep-alive stream: two GETs on same stream.
    s = socks_connect(HOST, PORT)
    try:
        s.sendall(b"GET /hello HTTP/1.1\r\nHost: x\r\n\r\n")
        st1, b1 = recv_http(s)
        s.sendall(b"GET /hello HTTP/1.1\r\nHost: x\r\n\r\n")
        st2, b2 = recv_http(s)
        assert st1 == 200 and st2 == 200 and b1 == b2 == b"hello-echo\n"
    finally:
        s.close()
    print("keep-alive two requests on one stream: OK")

    # 6) Abrupt client close mid-download: server stream should be reset/cleaned.
    s = socks_connect(HOST, PORT)
    s.sendall(b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n")
    got = s.recv(4096)
    assert got
    s.close()
    time.sleep(0.3)

    st = wait_idle(19090)
    cst = wait_idle(19091)
    print("after server:", {k: st[k] for k in ("active_connections", "mux_sessions_active", "mux_streams_active")})
    print("after client:", {k: cst[k] for k in ("active_connections", "mux_sessions_active", "mux_streams_active")})
    assert st["mux_streams_active"] == 0 and cst["mux_streams_active"] == 0
    assert st["mux_sessions_active"] == 1, st["mux_sessions_active"]
    print("ALL MUX STRESS TESTS PASSED")


if __name__ == "__main__":
    main()
