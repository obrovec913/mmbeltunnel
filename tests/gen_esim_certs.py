#!/usr/bin/env python3
"""Generate a test PKI for mmbeltunnel eSIM/mTLS five-factor auth (BIGN).

Creates a test CA, a rogue CA, a server certificate (CN=localhost with
SAN DNS:localhost,IP:127.0.0.1), per-device client certificates and a
certificate whose CN is not bound in the sample identities.  Also writes
fingerprints.txt with SHA-256 fingerprints of the generated certificates and
prints demo values for factors 2-5 (mfa_key, totp_secret, pin_hash, device_id).

Requires an OpenSSL with the BTLS/BIGN patch and a bee2evp engine.
Override the engine/OpenSSL paths with --engine / --openssl or the
MMBELTUNNEL_ENGINE / OPENSSL environment variables.
"""

import argparse
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MFA_DEV_001 = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
MFA_DEV_002 = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
TOTP_DEV_001 = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
TOTP_DEV_002 = "f0e0d0c0b0a0908070605040302010000102030405060708090a0b0c0d0e0f10"
PIN_DEV_001 = "device-pin-001"
PIN_DEV_002 = "device-pin-002"
PIN_HASH_DEV_001 = (
    "pbkdf2-sha256$100000$00112233445566778899aabbccddeeff$"
    "633bde15ad2f1d70bc00f9831de6fcb3b21fc2d95dade290a3682cc3bb5a84db"
)
PIN_HASH_DEV_002 = (
    "pbkdf2-sha256$100000$ffeeddccbbaa99887766554433221100$"
    "9e148cf696e9a2c1750fc680fd2130783826d6413d7cd5ef339f02d0fa5730a3"
)
DEVICE_ID_001 = "ESIM-DEV-001"
DEVICE_ID_002 = "ESIM-DEV-002"

OPENSSL_CONF = """\
openssl_conf = openssl_init
[openssl_init]
engines = engine_section
[engine_section]
bee2evp = bee2evp_section
[bee2evp_section]
engine_id = bee2evp
dynamic_path = {engine}
default_algorithms = ALL
[req]
distinguished_name = req_dn
prompt = no
[req_dn]
CN = placeholder
O = placeholder
C = BY
"""


def find_engine(explicit):
    candidates = []
    if explicit:
        candidates.append(explicit)
    env_engine = os.environ.get("MMBELTUNNEL_ENGINE")
    if env_engine:
        candidates.append(env_engine)
    names = ("bee2evp.dll", "msys-bee2evp-1.0.dll", "libbee2evp.so")
    dirs = [
        os.getcwd(),
        ROOT,
        os.path.join(ROOT, "lib"),
        os.path.join(ROOT, "bin"),
        r"C:\Temp\opencode\mmbeltunnel",
        r"C:\opt\w64mmbeltunnel\lib",
        "/opt/mmbeltunnel/lib",
        "/usr/local/lib/mmbeltunnel",
    ]
    for d in dirs:
        for name in names:
            candidates.append(os.path.join(d, name))
    for cand in candidates:
        if cand and os.path.isfile(cand):
            return os.path.abspath(cand)
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=os.path.join(ROOT, "tests", "certs_esim"),
                    help="output directory (default: tests/certs_esim)")
    ap.add_argument("--openssl", default=os.environ.get("OPENSSL", "openssl"),
                    help="openssl executable (default: from PATH or $OPENSSL)")
    ap.add_argument("--engine", default=None,
                    help="bee2evp engine library (default: auto-detect or $MMBELTUNNEL_ENGINE)")
    args = ap.parse_args()

    openssl = shutil.which(args.openssl) or args.openssl
    if not openssl or not os.path.isfile(openssl):
        print(f"error: openssl executable not found: {args.openssl}", file=sys.stderr)
        return 1
    engine = find_engine(args.engine)
    if engine is None:
        print("error: bee2evp engine not found; pass --engine PATH or set "
              "MMBELTUNNEL_ENGINE", file=sys.stderr)
        return 1

    out_dir = os.path.abspath(args.out)
    os.makedirs(out_dir, exist_ok=True)
    conf_path = os.path.join(out_dir, "openssl.cnf")
    with open(conf_path, "w", encoding="ascii") as f:
        f.write(OPENSSL_CONF.format(engine=engine.replace("\\", "/")))

    env = os.environ.copy()
    env["OPENSSL_CONF"] = conf_path
    env["PATH"] = (os.path.dirname(engine) + os.pathsep +
                   os.path.dirname(openssl) + os.pathsep +
                   env.get("PATH", ""))
    if os.name != "nt":
        lib_dir = os.path.dirname(engine)
        old_ld = env.get("LD_LIBRARY_PATH", "")
        env["LD_LIBRARY_PATH"] = lib_dir + (os.pathsep + old_ld if old_ld else "")
    env.pop("OPENSSL_MODULES", None)

    def run(*cmd):
        proc = subprocess.run([openssl] + list(cmd), capture_output=True,
                              text=True, env=env)
        if proc.returncode != 0:
            print("FAILED:", " ".join([openssl] + list(cmd)), file=sys.stderr)
            if proc.stdout:
                print(proc.stdout, file=sys.stderr)
            if proc.stderr:
                print(proc.stderr, file=sys.stderr)
            sys.exit(proc.returncode or 1)
        return proc.stdout.strip()

    def path(name):
        return os.path.join(out_dir, name)

    def cert(name, subject, ca=None, ext=None, selfsign=False):
        key = path(name + ".key")
        csr = path(name + ".csr")
        pem = path(name + ".pem")
        run("genpkey", "-algorithm", "bign",
            "-pkeyopt", "params:bign-curve256v1", "-out", key)
        if selfsign:
            cmd = ["req", "-x509", "-new", "-key", key, "-out", pem,
                   "-subj", subject, "-days", "3650"]
            if ext:
                cmd += ["-addext", ext]
            run(*cmd)
            return
        run("req", "-new", "-key", key, "-out", csr, "-subj", subject)
        cmd = ["x509", "-req", "-in", csr, "-CA", path(ca + ".pem"),
               "-CAkey", path(ca + ".key"), "-CAcreateserial",
               "-out", pem, "-days", "3650"]
        if ext:
            extfile = path(name + ".ext")
            with open(extfile, "w", encoding="ascii") as f:
                f.write(ext + "\n")
            cmd += ["-extfile", extfile]
        run(*cmd)

    cert("ca", "/CN=mmbeltunnel eSIM Test CA/O=Test/C=BY",
         ext="basicConstraints=critical,CA:TRUE", selfsign=True)
    cert("rogue-ca", "/CN=Rogue Test CA/O=Test/C=BY",
         ext="basicConstraints=critical,CA:TRUE", selfsign=True)
    cert("server", "/CN=localhost/O=Test/C=BY", ca="ca",
         ext="subjectAltName=DNS:localhost,IP:127.0.0.1\n"
             "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature")
    cert("device-001", "/CN=device-001/O=Test/C=BY", ca="ca",
         ext="basicConstraints=CA:FALSE\nkeyUsage=digitalSignature")
    cert("device-002", "/CN=device-002/O=Test/C=BY", ca="ca",
         ext="basicConstraints=CA:FALSE\nkeyUsage=digitalSignature")
    cert("device-unknown", "/CN=device-999/O=Test/C=BY", ca="ca",
         ext="basicConstraints=CA:FALSE\nkeyUsage=digitalSignature")
    cert("rogue", "/CN=device-001/O=Test/C=BY", ca="rogue-ca",
         ext="basicConstraints=CA:FALSE\nkeyUsage=digitalSignature")

    fingerprints = {}
    for name in ("server", "device-001", "device-002", "device-unknown", "rogue"):
        out = run("x509", "-in", path(name + ".pem"), "-noout",
                  "-fingerprint", "-sha256")
        fp = out.split("=", 1)[1].strip().replace(":", "").lower()
        fingerprints[name] = fp
        print(f"{name:15s} CN {run('x509', '-in', path(name + '.pem'), '-noout', '-subject')}")
        print(f"{'':15s} SHA-256 {fp}")

    with open(path("fingerprints.txt"), "w", encoding="ascii") as f:
        for name, fp in fingerprints.items():
            f.write(f"{name} {fp}\n")

    run("verify", "-CAfile", path("ca.pem"), path("server.pem"))
    run("verify", "-CAfile", path("ca.pem"), path("device-001.pem"))
    run("verify", "-CAfile", path("ca.pem"), path("device-002.pem"))

    print(f"\nTest PKI written to {out_dir}")
    print("Server SAN: DNS:localhost, IP:127.0.0.1")
    print(f"Identity dev-001: cert_cn = \"device-001\", mfa_key = \"{MFA_DEV_001}\"")
    print(f"  totp_secret = \"{TOTP_DEV_001}\"")
    print(f"  pin_hash = \"{PIN_HASH_DEV_001}\" (client user_pin = \"{PIN_DEV_001}\")")
    print(f"  device_id = \"{DEVICE_ID_001}\", source_ips = (\"127.0.0.1/32\", \"::1/128\")")
    print(f"Identity dev-002: cert_cn = \"device-002\" (or cert_fingerprint = "
          f"\"{fingerprints['device-002']}\"), mfa_key = \"{MFA_DEV_002}\"")
    print(f"  totp_secret = \"{TOTP_DEV_002}\"")
    print(f"  pin_hash = \"{PIN_HASH_DEV_002}\" (client user_pin = \"{PIN_DEV_002}\")")
    print(f"  device_id = \"{DEVICE_ID_002}\", source_ips = (\"127.0.0.1/32\", \"::1/128\")")
    return 0


if __name__ == "__main__":
    sys.exit(main())
