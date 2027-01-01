#!/usr/bin/env python3
"""End-to-end tests for mmbeltunnel eSIM/mTLS five-factor auth mode.

Uses certificates produced by tests/gen_esim_certs.py (generated on demand if
missing).  Covers positive TLS 1.2/1.3, CN and fingerprint identity binding,
mux, all five factors (certificate, MFA key, TOTP, PIN, device/network),
admin status/metrics, failure cases, PSK and legacy cert regressions, and
config validation.

Example (from the repository root):
    python tests/gen_esim_certs.py
    python tests/esim_test.py --exe ./mmbeltunnel.exe
"""

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MFA1 = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
MFA2 = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
TOTP1 = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
TOTP2 = "f0e0d0c0b0a0908070605040302010000102030405060708090a0b0c0d0e0f10"
PIN1 = "device-pin-001"
PIN2 = "device-pin-002"
PIN_HASH1 = (
    "pbkdf2-sha256$100000$00112233445566778899aabbccddeeff$"
    "633bde15ad2f1d70bc00f9831de6fcb3b21fc2d95dade290a3682cc3bb5a84db"
)
PIN_HASH2 = (
    "pbkdf2-sha256$100000$ffeeddccbbaa99887766554433221100$"
    "9e148cf696e9a2c1750fc680fd2130783826d6413d7cd5ef339f02d0fa5730a3"
)
DEVICE1 = "ESIM-DEV-001"
DEVICE2 = "ESIM-DEV-002"
SOURCE_IPS = ["127.0.0.1/32", "::1/128"]
BIGN_CIPHERS = "DHE-BIGN-WITH-BELT-CTR-MAC-HBELT:DHE-BIGN-WITH-BELT-DWP-HBELT"
PSK_CIPHERS = (
    "DHE-PSK-BIGN-WITH-BELT-CTR-MAC-HBELT:DHE-PSK-BIGN-WITH-BELT-DWP-HBELT"
)
CIPHERSUITES = "TLS_BELT_CHE256_BELT_HASH:TLS_BASH_PRG_AE2561_BASH256"

G = {}


def p(name):
    return os.path.join(G["certs"], name).replace("\\", "/")


def cfg_path(path):
    return path.replace("\\", "/")


def engine_line():
    if G["engine"]:
        return f'    engine = "{cfg_path(G["engine"])}";\n'
    return ""


class EchoServer:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.closed = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self.closed:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                conn.sendall(b"ECHO:" + data)
        except OSError:
            pass
        finally:
            conn.close()

    def close(self):
        self.closed = True
        try:
            self.sock.close()
        except OSError:
            pass


USED_PORTS = set()


def free_port():
    while True:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        if port not in USED_PORTS:
            USED_PORTS.add(port)
            return port


def write_file(path, text):
    with open(path, "w", encoding="ascii") as f:
        f.write(text)


def esim_server_cfg(port, target, log_file, admin=0, tls="1.2", multiplex=False,
                    identities=None):
    if identities is None:
        identities = [
            {"name": "dev-001", "cert_cn": "device-001", "mfa_key": MFA1,
             "totp_secret": TOTP1, "pin_hash": PIN_HASH1,
             "device_id": DEVICE1, "source_ips": SOURCE_IPS},
            {"name": "dev-002", "cert_fingerprint": G["fp"]["device-002"],
             "mfa_key": MFA2, "totp_secret": TOTP2, "pin_hash": PIN_HASH2,
             "device_id": DEVICE2, "source_ips": SOURCE_IPS},
        ]
    ident_text = []
    for ident in identities:
        fields = [f'name = "{ident["name"]}"']
        for key in ("cert_cn", "cert_fingerprint", "mfa_key", "totp_secret",
                    "pin_hash", "device_id"):
            if ident.get(key):
                fields.append(f'{key} = "{ident[key]}"')
        if ident.get("source_ips"):
            rules = ", ".join(f'"{rule}"' for rule in ident["source_ips"])
            fields.append(f"source_ips = ({rules})")
        ident_text.append("        { " + "; ".join(fields) + "; }")
    ids = ",\n".join(ident_text)
    admin_cfg = f'admin: {{ listen = "127.0.0.1:{admin}"; }};\n' if admin else ""
    mux_line = "    multiplex = true;\n" if multiplex else ""
    return f'''version = "3.0";
transport: {{
{engine_line()}    tls_version = "{tls}";
    log_file = "{cfg_path(log_file)}";
    connection_timedout_s = 5;
{mux_line}}};
{admin_cfg}server: {{
    bind_address = "127.0.0.1";
    ip_address = "127.0.0.1";
    unencrypted_port = {target};
    encrypted_port = {port};
    auth = "esim";
    certificate = "{p("server.pem")}";
    private_key = "{p("server.key")}";
    ca_file = "{p("ca.pem")}";
    ciphers = "{BIGN_CIPHERS}";
    ciphersuites = "{CIPHERSUITES}";
    identities = (
{ids}
    );
}};
'''


def esim_client_cfg(local, remote, log_file, cert="device-001", mfa=MFA1,
                    totp=TOTP1, pin=PIN1, device_id=DEVICE1,
                    server_name="localhost", tls="1.2", multiplex=False,
                    ca_file=None, auth="esim", verify_peer=None):
    ca_file = ca_file or p("ca.pem")
    verify_line = ""
    if verify_peer is True:
        verify_line = "    verify_peer = true;\n"
    elif verify_peer is False:
        verify_line = "    verify_peer = false;\n"
    name_line = f'    server_name = "{server_name}";\n' if server_name else ""
    mux_line = "    multiplex = true;\n" if multiplex else ""
    return f'''version = "3.0";
transport: {{
{engine_line()}    tls_version = "{tls}";
    log_file = "{cfg_path(log_file)}";
    connection_timedout_s = 5;
{mux_line}}};
client: {{
    bind_address = "127.0.0.1";
    server_ip = "127.0.0.1";
    server_encrypted_port = {remote};
    server_unencrypted_port = {local};
    auth = "{auth}";
    certificate = "{p(cert + ".pem")}";
    private_key = "{p(cert + ".key")}";
    ca_file = "{ca_file}";
{name_line}{verify_line}    mfa_key = "{mfa}";
    totp_secret = "{totp}";
    user_pin = "{pin}";
    device_id = "{device_id}";
    ciphers = "{BIGN_CIPHERS}";
    ciphersuites = "{CIPHERSUITES}";
}};
'''


def psk_server_cfg(port, target, log_file, admin=0):
    return f'''version = "3.0";
transport: {{
{engine_line()}    tls_version = "1.2";
    log_file = "{cfg_path(log_file)}";
}};
server: {{
    bind_address = "127.0.0.1";
    ip_address = "127.0.0.1";
    unencrypted_port = {target};
    encrypted_port = {port};
    psk_key = "hex:00112233445566778899aabbccddeeff";
}};
'''


def psk_client_cfg(local, remote, log_file):
    return f'''version = "3.0";
transport: {{
{engine_line()}    tls_version = "1.2";
    log_file = "{cfg_path(log_file)}";
}};
client: {{
    bind_address = "127.0.0.1";
    server_ip = "127.0.0.1";
    server_encrypted_port = {remote};
    server_unencrypted_port = {local};
    client_psk_key = "hex:00112233445566778899aabbccddeeff";
}};
'''


def legacy_cert_server_cfg(port, target, log_file, admin=0):
    return f'''version = "3.0";
transport: {{
{engine_line()}    tls_version = "1.2";
    log_file = "{cfg_path(log_file)}";
}};
server: {{
    bind_address = "127.0.0.1";
    ip_address = "127.0.0.1";
    unencrypted_port = {target};
    encrypted_port = {port};
    auth = "cert";
    certificate = "{p("server.pem")}";
    private_key = "{p("server.key")}";
    verify_peer = false;
    ciphers = "{BIGN_CIPHERS}";
    ciphersuites = "{CIPHERSUITES}";
}};
'''


def legacy_cert_client_cfg(local, remote, log_file):
    return f'''version = "3.0";
transport: {{
{engine_line()}    tls_version = "1.2";
    log_file = "{cfg_path(log_file)}";
}};
client: {{
    bind_address = "127.0.0.1";
    server_ip = "127.0.0.1";
    server_encrypted_port = {remote};
    server_unencrypted_port = {local};
    auth = "cert";
    verify_peer = false;
    ciphers = "{BIGN_CIPHERS}";
    ciphersuites = "{CIPHERSUITES}";
}};
'''


def kill_proc(proc):
    if proc is None:
        return
    if proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass


def wait_listening(proc, log_file, timeout=5):
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            return False
        if os.path.exists(log_file):
            try:
                text = open(log_file, encoding="utf-8", errors="replace").read()
            except OSError:
                text = ""
            if "listening on" in text:
                return True
        time.sleep(0.05)
    return False


def try_echo(port, timeout=4):
    try:
        sock = socket.create_connection(("127.0.0.1", port), timeout)
        sock.settimeout(timeout)
        sock.sendall(b"esim-test")
        data = sock.recv(4096)
        sock.close()
        return data
    except OSError as exc:
        return b"ERR:" + str(exc).encode()


def metric_value(metrics, name):
    for line in metrics.splitlines():
        if line.startswith(name + " "):
            try:
                return float(line.split()[1])
            except (IndexError, ValueError):
                return None
    return None


def start_proc(cfg_file, mode):
    return subprocess.Popen(
        [G["exe"], mode, "-c", cfg_file],
        cwd=G["workdir"], env=G["env"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def run_pair(name, srv_builder, cli_builder, expect_ok, admin=False,
             expect_version=None, expect_srv=None, expect_cli=None,
             status_check=None):
    idx = len(G["results"]) + 1
    base = f"case{idx:02d}"
    srv_log = os.path.join(G["workdir"], base + "_server.log")
    cli_log = os.path.join(G["workdir"], base + "_client.log")
    for path in (srv_log, cli_log):
        try:
            os.remove(path)
        except OSError:
            pass
    sport = free_port()
    cport = free_port()
    aport = free_port() if admin else 0
    srv_cfg = os.path.join(G["workdir"], base + "_srv.ini")
    cli_cfg = os.path.join(G["workdir"], base + "_cli.ini")
    write_file(srv_cfg, srv_builder(sport, G["echo"].port, srv_log, aport))
    write_file(cli_cfg, cli_builder(cport, sport, cli_log))

    srv = cli = None
    data = b""
    status = None
    metrics = ""
    reasons = []
    try:
        srv = start_proc(srv_cfg, "-de")
        if not wait_listening(srv, srv_log):
            reasons.append("server did not start")
        else:
            cli = start_proc(cli_cfg, "-en")
            if not wait_listening(cli, cli_log):
                reasons.append("client did not start")
            else:
                data = try_echo(cport)
                if admin and reasons == []:
                    try:
                        status = json.loads(
                            urllib.request.urlopen(
                                f"http://127.0.0.1:{aport}/status", timeout=2
                            ).read().decode()
                        )
                        metrics = urllib.request.urlopen(
                            f"http://127.0.0.1:{aport}/metrics", timeout=2
                        ).read().decode()
                    except Exception as exc:
                        reasons.append(f"admin request failed: {exc}")
    finally:
        kill_proc(cli)
        kill_proc(srv)
        time.sleep(0.1)

    srv_text = ""
    cli_text = ""
    for path, slot in ((srv_log, "srv"), (cli_log, "cli")):
        if os.path.exists(path):
            text = open(path, encoding="utf-8", errors="replace").read()
            if slot == "srv":
                srv_text = text
            else:
                cli_text = text

    got_ok = data == b"ECHO:esim-test"
    if got_ok != expect_ok:
        reasons.append(f"data={data!r}, expected_ok={expect_ok}")
    if expect_version and got_ok and f"BTLS established: {expect_version}" not in srv_text:
        reasons.append(f"server log lacks BTLS established: {expect_version}")
    if expect_srv:
        expected = expect_srv if isinstance(expect_srv, (tuple, list)) else (expect_srv,)
        if not any(substr in srv_text for substr in expected):
            reasons.append(f"server log lacks any of {list(expected)!r}")
    if expect_cli:
        expected = expect_cli if isinstance(expect_cli, (tuple, list)) else (expect_cli,)
        if not any(substr in cli_text for substr in expected):
            reasons.append(f"client log lacks any of {list(expected)!r}")
    if status_check is not None and reasons == []:
        try:
            if not status_check(status or {}, metrics):
                reasons.append("status/metrics check failed")
        except Exception as exc:
            reasons.append(f"status/metrics check error: {exc}")

    ok = not reasons
    result = {"name": name, "ok": ok, "reasons": reasons,
              "srv_log": srv_text, "cli_log": cli_text}
    G["results"].append(result)
    return result


def run_bad_config(name, args, config_text, expect_substr):
    cfg = os.path.join(G["workdir"], "invalid.ini")
    write_file(cfg, config_text)
    proc = subprocess.Popen(
        [G["exe"]] + args + ["-c", cfg],
        cwd=G["workdir"], env=G["env"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        out, err = proc.communicate(timeout=5)
        text = (out + err).decode(errors="replace")
        ok = proc.returncode != 0 and expect_substr in text
        reasons = [] if ok else [f"rc={proc.returncode}, output={text.strip()!r}"]
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        ok = False
        reasons = ["process did not exit"]
    G["results"].append({"name": name, "ok": ok, "reasons": reasons})


def ensure_certs(args):
    fp_file = os.path.join(args.cert_dir, "fingerprints.txt")
    if not os.path.isfile(fp_file):
        gen = os.path.join(ROOT, "tests", "gen_esim_certs.py")
        cmd = [sys.executable, gen, "--out", args.cert_dir,
               "--openssl", args.openssl]
        if args.engine:
            cmd += ["--engine", args.engine]
        print("Generating test PKI:", " ".join(cmd))
        proc = subprocess.run(cmd)
        if proc.returncode != 0:
            sys.exit("certificate generation failed")
    fps = {}
    with open(fp_file, encoding="ascii") as f:
        for line in f:
            parts = line.split()
            if len(parts) == 2:
                fps[parts[0]] = parts[1]
    if "device-002" not in fps:
        sys.exit(f"fingerprint for device-002 not found in {fp_file}")
    return fps


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--exe", default=os.path.join(
        ROOT, "mmbeltunnel.exe" if os.name == "nt" else "mmbeltunnel"))
    ap.add_argument("--cert-dir", default=os.path.join(ROOT, "tests", "certs_esim"))
    ap.add_argument("--openssl", default=os.environ.get("OPENSSL", "openssl"))
    ap.add_argument("--engine", default=os.environ.get("MMBELTUNNEL_ENGINE"),
                    help="bee2evp engine path written to transport.engine")
    ap.add_argument("--work-dir", default=None,
                    help="directory for generated configs/logs (default: temp)")
    ap.add_argument("--keep-workdir", action="store_true")
    args = ap.parse_args()

    G["exe"] = os.path.abspath(args.exe)
    if not os.path.isfile(G["exe"]):
        sys.exit(f"executable not found: {G['exe']}")
    G["certs"] = os.path.abspath(args.cert_dir)
    G["engine"] = os.path.abspath(args.engine) if args.engine else None
    G["fp"] = ensure_certs(args)
    if args.work_dir:
        G["workdir"] = os.path.abspath(args.work_dir)
        os.makedirs(G["workdir"], exist_ok=True)
        keep = True
    else:
        G["workdir"] = tempfile.mkdtemp(prefix="mmbeltunnel-esim-test-")
        keep = args.keep_workdir
    G["env"] = os.environ.copy()
    G["results"] = []
    G["echo"] = EchoServer()

    try:
        # Positive paths.
        run_pair(
            "eSIM TLS1.2 CN binding (server_name=localhost)",
            lambda p_, t, l, a: esim_server_cfg(p_, t, l, a),
            lambda l, r, lf: esim_client_cfg(l, r, lf),
            True, admin=True, expect_version="TLSv1.2",
            expect_srv="eSIM five-factor authentication passed: identity='dev-001'",
            status_check=lambda st, m: (
                st.get("auth_mode") == "esim"
                and st.get("esim_auth_failures_total") == 0
                and st.get("handshakes_ok_total", 0) >= 1
                and metric_value(m, "mmbeltunnel_esim_auth_failures_total") == 0
                and any(i.get("name") == "dev-001" and i.get("total", 0) >= 1
                        for i in st.get("identities", []))
            ),
        )
        run_pair(
            "eSIM TLS1.3 CN binding",
            lambda p_, t, l, a: esim_server_cfg(p_, t, l, a, tls="1.3"),
            lambda l, r, lf: esim_client_cfg(l, r, lf, tls="1.3"),
            True, expect_version="TLSv1.3",
        )
        run_pair(
            "eSIM TLS1.3 fingerprint binding + IP SAN",
            lambda p_, t, l, a: esim_server_cfg(p_, t, l, a, tls="1.3"),
            lambda l, r, lf: esim_client_cfg(
                l, r, lf, cert="device-002", mfa=MFA2, totp=TOTP2, pin=PIN2,
                device_id=DEVICE2, server_name="127.0.0.1", tls="1.3"),
            True, expect_version="TLSv1.3",
        )
        run_pair(
            "eSIM mux TLS1.2",
            lambda p_, t, l, a: esim_server_cfg(p_, t, l, a, multiplex=True),
            lambda l, r, lf: esim_client_cfg(l, r, lf, multiplex=True),
            True, expect_version="TLSv1.2",
        )
        run_pair(
            "eSIM auth alias mtls",
            lambda p_, t, l, a: esim_server_cfg(p_, t, l, a),
            lambda l, r, lf: esim_client_cfg(l, r, lf, auth="mtls"),
            True,
        )

        # Negative handshake/MFA paths.
        run_pair(
            "eSIM wrong MFA key (admin metrics)",
            lambda p_, t, l, a: esim_server_cfg(p_, t, l, a),
            lambda l, r, lf: esim_client_cfg(l, r, lf, mfa=MFA2),
            False, admin=True,
            expect_srv="factor 2 (MFA key): identity 'dev-001' failed the challenge",
            expect_cli="server rejected multi-factor authentication",
            status_check=lambda st, m: (
                st.get("auth_mode") == "esim"
                and st.get("esim_auth_failures_total", 0) >= 1
                and st.get("handshakes_fail_total", 0) >= 1
                and (metric_value(m, "mmbeltunnel_esim_auth_failures_total") or 0) >= 1
            ),
        )
        run_pair(
            "eSIM wrong TOTP secret",
            lambda p_, t, l, a: esim_server_cfg(p_, t, l, a),
            lambda l, r, lf: esim_client_cfg(l, r, lf, totp=TOTP2),
            False,
            expect_srv="factor 3 (TOTP): identity 'dev-001' supplied an invalid code",
            expect_cli="server rejected multi-factor authentication",
        )
        run_pair(
            "eSIM wrong PIN",
            lambda p_, t, l, a: esim_server_cfg(p_, t, l, a),
            lambda l, r, lf: esim_client_cfg(l, r, lf, pin="wrong-pin"),
            False,
            expect_srv="factor 4 (PIN): identity 'dev-001' failed the challenge",
            expect_cli="server rejected multi-factor authentication",
        )
        run_pair(
            "eSIM wrong device_id",
            lambda p_, t, l, a: esim_server_cfg(p_, t, l, a),
            lambda l, r, lf: esim_client_cfg(l, r, lf, device_id="OTHER-DEVICE"),
            False,
            expect_srv="factor 5 (device binding): identity 'dev-001' device_id mismatch",
            expect_cli="server rejected multi-factor authentication",
        )
        run_pair(
            "eSIM source network not allowed",
            lambda p_, t, l, a: esim_server_cfg(
                p_, t, l, a,
                identities=[{
                    "name": "dev-001", "cert_cn": "device-001", "mfa_key": MFA1,
                    "totp_secret": TOTP1, "pin_hash": PIN_HASH1,
                    "device_id": DEVICE1, "source_ips": ["10.0.0.0/8"],
                }],
            ),
            lambda l, r, lf: esim_client_cfg(l, r, lf),
            False,
            expect_srv="factor 5 (network): source IP '127.0.0.1' is not allowed "
                       "for identity 'dev-001'",
            # On Linux the RST from the server can arrive while the client is
            # still finishing the TLS handshake; both outcomes mean rejection.
            expect_cli=("server did not send a multi-factor challenge",
                        "BTLS handshake"),
        )
        run_pair(
            "eSIM unknown client certificate",
            lambda p_, t, l, a: esim_server_cfg(p_, t, l, a),
            lambda l, r, lf: esim_client_cfg(
                l, r, lf, cert="device-unknown", mfa=MFA1),
            False,
            expect_srv="not bound to any configured identity",
        )
        run_pair(
            "eSIM client cert from rogue CA",
            lambda p_, t, l, a: esim_server_cfg(p_, t, l, a),
            lambda l, r, lf: esim_client_cfg(l, r, lf, cert="rogue", mfa=MFA1),
            False,
            expect_srv="certificate verify failed",
            expect_cli="unknown ca",
        )
        run_pair(
            "eSIM client rejects untrusted server CA",
            lambda p_, t, l, a: esim_server_cfg(p_, t, l, a),
            lambda l, r, lf: esim_client_cfg(
                l, r, lf, ca_file=p("rogue-ca.pem")),
            False,
            expect_cli="self-signed certificate in certificate chain",
        )
        run_pair(
            "eSIM client forces verify_peer on",
            lambda p_, t, l, a: esim_server_cfg(p_, t, l, a),
            lambda l, r, lf: esim_client_cfg(
                l, r, lf, ca_file=p("rogue-ca.pem"), verify_peer=False),
            False,
            expect_cli="certificate verify failed",
        )
        run_pair(
            "eSIM wrong server hostname",
            lambda p_, t, l, a: esim_server_cfg(p_, t, l, a),
            lambda l, r, lf: esim_client_cfg(
                l, r, lf, server_name="wrong.example.com"),
            False,
            expect_cli="hostname mismatch",
        )
        run_pair(
            "eSIM missing client certificate",
            lambda p_, t, l, a: esim_server_cfg(p_, t, l, a),
            lambda l, r, lf: legacy_cert_client_cfg(l, r, lf),
            False,
            expect_srv="BTLS handshake failed",
        )

        # Backward compatibility.
        run_pair(
            "PSK regression (direct)",
            lambda p_, t, l, a: psk_server_cfg(p_, t, l, a),
            lambda l, r, lf: psk_client_cfg(l, r, lf),
            True, expect_version="TLSv1.2",
        )
        run_pair(
            "legacy auth=cert regression",
            lambda p_, t, l, a: legacy_cert_server_cfg(p_, t, l, a),
            lambda l, r, lf: legacy_cert_client_cfg(l, r, lf),
            True, expect_version="TLSv1.2",
        )

        # Config validation.
        base_srv = esim_server_cfg(12446, G["echo"].port, "srv.log")
        base_cli = esim_client_cfg(19084, 12446, "cli.log")
        run_bad_config(
            "config: eSIM server missing ca_file", ["-de"],
            base_srv.replace(f'    ca_file = "{p("ca.pem")}";\n', ""),
            "ca_file",
        )
        run_bad_config(
            "config: eSIM client missing mfa_key", ["-en"],
            base_cli.replace(f'    mfa_key = "{MFA1}";\n', ""),
            "mfa_key",
        )
        full_ident = {
            "name": "dev-001", "cert_cn": "device-001", "mfa_key": MFA1,
            "totp_secret": TOTP1, "pin_hash": PIN_HASH1, "device_id": DEVICE1,
            "source_ips": SOURCE_IPS,
        }
        run_bad_config(
            "config: identity missing cert binding", ["-de"],
            esim_server_cfg(
                12446, G["echo"].port, "srv.log",
                identities=[dict(full_ident, cert_cn="")],
            ),
            "cert_cn and/or cert_fingerprint",
        )
        run_bad_config(
            "config: invalid cert_fingerprint", ["-de"],
            esim_server_cfg(
                12446, G["echo"].port, "srv.log",
                identities=[dict(full_ident, cert_fingerprint="ABCD")],
            ),
            "invalid cert_fingerprint",
        )
        run_bad_config(
            "config: duplicate certificate binding", ["-de"],
            esim_server_cfg(
                12446, G["echo"].port, "srv.log",
                identities=[
                    full_ident,
                    dict(full_ident, name="b", mfa_key=MFA2, totp_secret=TOTP2,
                         pin_hash=PIN_HASH2, device_id=DEVICE2),
                ],
            ),
            "share the same certificate binding",
        )
        run_bad_config(
            "config: eSIM client missing totp_secret", ["-en"],
            base_cli.replace(f'    totp_secret = "{TOTP1}";\n', ""),
            "client.totp_secret (factor 3)",
        )
        run_bad_config(
            "config: eSIM client missing user_pin", ["-en"],
            base_cli.replace(f'    user_pin = "{PIN1}";\n', ""),
            "client.user_pin (factor 4)",
        )
        run_bad_config(
            "config: eSIM client missing device_id", ["-en"],
            base_cli.replace(f'    device_id = "{DEVICE1}";\n', ""),
            "client.device_id (factor 5)",
        )
        run_bad_config(
            "config: identity missing totp_secret", ["-de"],
            esim_server_cfg(
                12446, G["echo"].port, "srv.log",
                identities=[dict(full_ident, totp_secret="")],
            ),
            "totp_secret (factor 3)",
        )
        run_bad_config(
            "config: identity invalid pin_hash", ["-de"],
            esim_server_cfg(
                12446, G["echo"].port, "srv.log",
                identities=[dict(full_ident, pin_hash="plaintext-pin")],
            ),
            "invalid pin_hash",
        )
        run_bad_config(
            "config: identity missing pin_hash", ["-de"],
            esim_server_cfg(
                12446, G["echo"].port, "srv.log",
                identities=[dict(full_ident, pin_hash="")],
            ),
            "pin_hash (factor 4)",
        )
        run_bad_config(
            "config: identity missing source_ips", ["-de"],
            esim_server_cfg(
                12446, G["echo"].port, "srv.log",
                identities=[dict(full_ident, source_ips=[])],
            ),
            "source_ips (factor 5)",
        )
        run_bad_config(
            "config: identity invalid source_ips rule", ["-de"],
            esim_server_cfg(
                12446, G["echo"].port, "srv.log",
                identities=[dict(full_ident, source_ips=["not-a-cidr"])],
            ),
            "invalid source_ips rule",
        )
        run_bad_config(
            "config: duplicate device_id", ["-de"],
            esim_server_cfg(
                12446, G["echo"].port, "srv.log",
                identities=[
                    full_ident,
                    dict(full_ident, name="b", cert_cn="device-002",
                         mfa_key=MFA2, totp_secret=TOTP2,
                         pin_hash=PIN_HASH2),
                ],
            ),
            "share the same device_id",
        )
        run_bad_config(
            "config: PSK ciphers in eSIM mode", ["-de"],
            base_srv.replace(f'    ciphers = "{BIGN_CIPHERS}";',
                             f'    ciphers = "{PSK_CIPHERS}";'),
            "certificate ciphers without PSK",
        )
        run_bad_config(
            "config: unsupported auth mode", ["-en"],
            base_cli.replace('auth = "esim";', 'auth = "bogus";'),
            "Unsupported auth mode",
        )
    finally:
        G["echo"].close()

    failures = [r for r in G["results"] if not r["ok"]]
    print("\n=== eSIM/MFA TEST RESULTS ===")
    for r in G["results"]:
        print(f"[{'PASS' if r['ok'] else 'FAIL'}] {r['name']}")
        if not r["ok"]:
            for reason in r.get("reasons", []):
                print("    ", reason)
            for slot in ("srv_log", "cli_log"):
                text = r.get(slot, "")
                if text:
                    print(f"     {slot} tail:")
                    for line in text.splitlines()[-10:]:
                        print("       ", line)
    print(f"TOTAL: {len(G['results'])}, FAILURES: {len(failures)}")
    if not keep:
        shutil.rmtree(G["workdir"], ignore_errors=True)
    else:
        print(f"Work directory kept: {G['workdir']}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
