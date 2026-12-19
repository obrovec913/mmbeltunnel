import concurrent.futures, json, socket, sys, time, urllib.request

socks_port = int(sys.argv[1])
n = int(sys.argv[2])
path = sys.argv[3] if len(sys.argv) > 3 else "/slow"
target_port = int(sys.argv[4]) if len(sys.argv) > 4 else 17004
admins = [int(x) for x in sys.argv[5:]]
HOST = "127.0.0.1"


def socks_connect(host, port, timeout=15):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    r = s.recv(2)
    assert r == b"\x05\x00", r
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
            s.close()
            raise RuntimeError("socks closed before reply")
        rep += c
    if rep[1] != 0:
        s.close()
        raise PermissionError(f"socks reply code {rep[1]}")
    atyp = rep[3]
    if atyp == 1:
        need = 6
    elif atyp == 4:
        need = 18
    else:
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


def one(i):
    try:
        s = socks_connect(HOST, target_port)
    except Exception as e:
        return ("socks-fail", repr(e))
    try:
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
        st, body = recv_http(s)
        return ("ok", st, body[:32])
    except Exception as e:
        return ("fail", repr(e))
    finally:
        s.close()


t0 = time.time()
with concurrent.futures.ThreadPoolExecutor(max_workers=n) as ex:
    results = list(ex.map(one, range(n)))
dt = time.time() - t0
ok = sum(1 for r in results if r[0] == "ok")
print(f"n={n} ok={ok} failed={n - ok} elapsed={dt:.2f}s")
for r in results:
    if r[0] != "ok":
        print("  ", r)
for a in admins:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{a}/status", timeout=5) as r:
            st = json.loads(r.read().decode())
        with urllib.request.urlopen(f"http://127.0.0.1:{a}/metrics", timeout=5) as r:
            met = r.read().decode()
        mux = {ln.split()[0]: ln.split()[-1] for ln in met.splitlines()
               if ln.startswith("mmbeltunnel_mux_")}
        print(f"admin {a}: mode={st['mode']} sessions_active={st['mux_sessions_active']} "
              f"streams_active={st['mux_streams_active']} total={st['connections_total']} "
              f"mux_rejected={mux.get('mmbeltunnel_mux_streams_rejected_total')} "
              f"mux_total={mux.get('mmbeltunnel_mux_streams_total')}")
    except Exception as e:
        print(f"admin {a}: error {e!r}")
