#!/usr/bin/env python3
"""W14 crypto-posture check of the dRAX management interfaces (read-only, from the laptop).

For each endpoint an SSH port forward through the server (ssh du2) is opened and:
  * a normal TLS handshake is made with the openssl client -> TLS version, cipher, key-exchange group, certificate;
  * if the client is OpenSSL 3.5 or newer, a handshake offering ONLY the hybrid post-quantum group X25519MLKEM768 ->
    whether the endpoint supports quantum-safe key exchange;
  * for the Kafka Databus: whether it speaks plaintext Kafka (an ApiVersions request, which changes nothing).
Writes posture.json (findings for run_pipeline_drax.py --posture) and prints a summary. No credentials are used or stored.

  python drax_crypto_check.py --host du2 --out results\\w14\\posture.json
  python drax_crypto_check.py --openssl "C:\\Program Files\\Git\\usr\\bin\\openssl.exe" ...   (if openssl is not found)
"""
import argparse, datetime as dt, json, os, re, shutil, socket, struct, subprocess, sys, time

TARGETS = [  # name, host, port, app, asset key
    ("dashboard", "192.168.122.100", 443, "tls", None),
    ("databus", "192.168.122.100", 31090, "kafka", "drax-databus"),
]
WIN_OPENSSL = [r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",            # winget ShiningLight.OpenSSL.Light (3.5+)
               r"C:\Program Files\Git\usr\bin\openssl.exe", r"C:\Program Files\Git\mingw64\bin\openssl.exe"]


def find_openssl(given):
    for c in ([given] if given else []) + WIN_OPENSSL[:1] + [shutil.which("openssl")] + WIN_OPENSSL[1:]:
        if c and os.path.exists(c): return c
    sys.exit("openssl not found: winget install -e --id ShiningLight.OpenSSL.Light  (or pass --openssl PATH)")


def openssl_version(exe):
    out = subprocess.run([exe, "version"], capture_output=True, text=True).stdout.strip()
    m = re.search(r"OpenSSL (\d+)\.(\d+)\.(\d+)", out)
    return out, (tuple(int(x) for x in m.groups()) if m else (0, 0, 0))


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def wait_port(port, timeout=20):
    t = time.time()
    while time.time() - t < timeout:
        try:
            socket.create_connection(("127.0.0.1", port), 1).close(); return True
        except OSError: time.sleep(0.5)
    return False


def tls_probe(exe, port, groups=None):
    cmd = [exe, "s_client", "-connect", f"127.0.0.1:{port}"] + (["-groups", groups] if groups else [])
    try:
        r = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=25)
    except subprocess.TimeoutExpired:
        return {"handshake": False, "error": "timeout"}
    out = r.stdout + "\n" + r.stderr

    def g(p, flags=0):
        m = re.search(p, out, flags); return m.group(1).strip() if m else None
    proto = g(r"New, (TLSv[\d.]+|SSLv3), Cipher is") or g(r"Protocol\s*:\s*(TLSv[\d.]+)")
    cipher = g(r"Cipher is (\S+)") or g(r"Cipher\s*:\s*(\S+)")
    ok = bool(proto) and cipher not in (None, "(NONE)", "0000")
    return {"handshake": ok, "protocol": proto, "cipher": cipher,
            "group": g(r"Negotiated TLS1\.3 group:\s*(\S+)") or g(r"(?:Server|Peer) Temp Key:\s*([^,\n]+)"),
            "cert_subject": g(r"^subject=(.*)$", re.M), "cert_key_bits": g(r"Server public key is (\d+) bit"),
            "signature": g(r"Peer signature type:\s*(\S+)"),
            "error": None if ok else (g(r"(alert[^\n]*)") or g(r"(errno=\d+)") or g(r"(handshake failure)") or "no TLS handshake")}


def kafka_plaintext(port):
    """Send a Kafka ApiVersions v0 request (read-only); True if a Kafka response with our correlation id comes back."""
    cid, client = 4242, b"mbp-crypto-check"
    body = struct.pack(">hhih", 18, 0, cid, len(client)) + client
    try:
        s = socket.create_connection(("127.0.0.1", port), 10); s.settimeout(10)
        s.sendall(struct.pack(">i", len(body)) + body); hdr = s.recv(8); s.close()
        return len(hdr) >= 8 and struct.unpack(">ii", hdr[:8])[1] == cid
    except OSError:
        return False


def check(name, host, port, app, asset, a, exe, pqc_ok):
    lp, proc = (port, None) if a.direct else (free_port(), None)
    if not a.direct:
        proc = subprocess.Popen(["ssh", "-N", "-o", "ExitOnForwardFailure=yes", "-o", "BatchMode=yes",
                                 "-L", f"127.0.0.1:{lp}:{host}:{port}", a.host],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not wait_port(lp):
            proc.terminate(); return {"endpoint": name, "host": host, "port": port, "error": "port forward failed"}
    try:
        res = {"endpoint": name, "host": host, "port": port, "app": app, "asset_key": asset,
               "observed": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "tls": tls_probe(exe, lp)}
        res["tls_enabled"] = res["tls"]["handshake"]
        if res["tls_enabled"] and pqc_ok:
            h = tls_probe(exe, lp, "X25519MLKEM768"); res["pqc_hybrid_accepted"] = h["handshake"]; res["pqc_probe"] = h
        else:
            res["pqc_hybrid_accepted"] = None
        if app == "kafka": res["kafka_plaintext"] = kafka_plaintext(lp)
    finally:
        if proc: proc.terminate()
    t = res["tls"]
    if app == "kafka" and not res["tls_enabled"]:
        res["finding"] = "plaintext-unauthenticated-mgmt-bus"
        res["summary"] = (f"{name} ({host}:{port}): no TLS" + (" - plaintext Kafka protocol answered" if res.get("kafka_plaintext") else "")
                          + ". No authentication is required either: the MBP sensors read CU state and configuration "
                            "messages (incl. DU/RU connection details) without credentials. Everything on the bus can be "
                            "read, and possibly written, by any host that reaches it.")
    elif not res["tls_enabled"]:
        res["finding"] = "no-tls-on-management-interface"; res["summary"] = f"{name} ({host}:{port}): no TLS handshake ({t.get('error')})."
    elif t["protocol"] in ("SSLv3", "TLSv1", "TLSv1.1"):
        res["finding"] = "legacy-tls"; res["summary"] = f"{name}: legacy {t['protocol']} negotiated ({t['cipher']})."
    elif res["pqc_hybrid_accepted"] is False:
        res["finding"] = "no-pqc-key-exchange"
        res["summary"] = (f"{name} ({host}:{port}): {t['protocol']}, {t['cipher']}, key exchange {t['group']}; the hybrid "
                          f"post-quantum group X25519MLKEM768 is NOT accepted -> sessions are open to harvest-now-decrypt-later. "
                          f"Certificate {t.get('cert_subject')} ({t.get('cert_key_bits')} bit, {t.get('signature')}).")
    else:
        res["finding"] = None
        res["summary"] = (f"{name}: {t['protocol']}, {t['cipher']}, key exchange {t['group']}; "
                          + ("hybrid PQC X25519MLKEM768 accepted." if res["pqc_hybrid_accepted"] else
                             "PQC support not tested (needs an OpenSSL 3.5+ client)."))
    return res


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="du2"); ap.add_argument("--out", required=True); ap.add_argument("--openssl")
    ap.add_argument("--direct", action="store_true", help="connect to host:port directly (testing), no SSH forward")
    ap.add_argument("--target", action="append", help="name=host:port:app[:asset_key] (repeatable; replaces defaults)")
    a = ap.parse_args()
    exe = find_openssl(a.openssl); ver, vt = openssl_version(exe); pqc_ok = vt >= (3, 5, 0)
    print(f"client: {ver} ({exe}); post-quantum probe {'ON' if pqc_ok else 'OFF (needs OpenSSL 3.5+)'}")
    targets = TARGETS
    if a.target:
        targets = []
        for t in a.target:
            n, rest = t.split("=", 1); p = rest.split(":")
            targets.append((n, p[0], int(p[1]), p[2], p[3] if len(p) > 3 else None))
    res = [check(*t, a, exe, pqc_ok) for t in targets]
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    json.dump({"generated": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "client": ver,
               "pqc_probe": pqc_ok, "findings": res}, open(a.out, "w"), indent=1)
    for r in res:
        print(f"\n[{r['endpoint']}] {r.get('host')}:{r.get('port')}  finding: {r.get('finding') or '-'}")
        print("  " + r.get("summary", r.get("error", "")))
    print(f"\n-> {a.out}")


if __name__ == "__main__":
    main()
