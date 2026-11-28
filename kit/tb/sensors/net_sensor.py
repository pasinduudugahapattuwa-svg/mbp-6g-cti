#!/usr/bin/env python3
"""Core-network sensor on the Open5GS docker bridge (everything the UE sends to the host services crosses it).

Writes two files into --out:
  flows.jsonl : every --every seconds, bytes/packets per (src, dst, protocol, destination port)
  tls.jsonl   : one line per TLS 1.3 handshake: groups the client offered, group the server selected, and whether a
                post-quantum (ML-KEM hybrid) group was offered but not selected (= downgrade, W9 Q-3)

Live:    net_sensor.py --iface br-xxxx --out RUN_DIR        (tshark; user in group wireshark, or run with sudo)
Offline: net_sensor.py --pcap capture.pcapng --out RUN_DIR
"""
import argparse, os, selectors, subprocess, sys, time
from collections import defaultdict
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tb_common import append_jsonl, iso

PQ_GROUPS = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
             0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024", 0x6399: "X25519Kyber768Draft00"}
NAMES = {0x001D: "x25519", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x001E: "x448", **PQ_GROUPS}
FIELDS = ["frame.time_epoch", "ip.src", "ip.dst", "ip.proto", "tcp.srcport", "tcp.dstport", "udp.dstport", "frame.len",
          "tls.handshake.type", "tls.handshake.extensions_supported_group", "tls.handshake.extensions_key_share_group"]


def groups(s):
    out = []
    for x in s.replace(",", ";").split(";"):
        x = x.strip()
        if x:
            try: out.append(int(x, 0))
            except ValueError: pass
    return out


class NetSensor:
    def __init__(self, out, every=5.0):
        self.out, self.every = out, every
        self.flows = defaultdict(lambda: [0, 0]); self.t0 = None; self.hello = {}

    def packet(self, line):
        f = line.rstrip("\n").split("\t")
        if len(f) < len(FIELDS): f += [""] * (len(FIELDS) - len(f))
        d = dict(zip(FIELDS, f))
        try: t = float(d["frame.time_epoch"]); n = int(d["frame.len"] or 0)
        except ValueError: return
        if self.t0 is None: self.t0 = t
        if t - self.t0 >= self.every: self.flush(t)
        proto = {"6": "tcp", "17": "udp", "132": "sctp", "1": "icmp"}.get(d["ip.proto"], d["ip.proto"])
        dport = d["tcp.dstport"] or d["udp.dstport"] or ""
        fl = self.flows[(d["ip.src"], d["ip.dst"], proto, dport)]; fl[0] += n; fl[1] += 1
        types = d["tls.handshake.type"].split(";") if d["tls.handshake.type"] else []
        if "1" in types:                                   # ClientHello
            self.hello[(d["ip.src"], d["tcp.srcport"])] = (t, d["ip.dst"], d["tcp.dstport"], groups(d["tls.handshake.extensions_supported_group"]))
        if "2" in types:                                   # ServerHello: selected key share (to client ip/port)
            ch = self.hello.pop((d["ip.dst"], d["tcp.dstport"]), None)
            sel = groups(d["tls.handshake.extensions_key_share_group"])
            sel = sel[0] if sel else None
            offered = ch[3] if ch else []
            pq_sel = sel in PQ_GROUPS
            # A TLS 1.3 server can only select a group the client offered, so a selected ML-KEM group proves it was
            # offered even when the ClientHello was not decoded (seen for large ML-KEM ClientHellos split over
            # several TCP segments). offered_seen records whether the ClientHello itself was decoded.
            pq_off = any(g in PQ_GROUPS for g in offered) or pq_sel
            append_jsonl(os.path.join(self.out, "tls.jsonl"), {
                "t": t, "t_iso": iso(t), "client": d["ip.dst"], "server": d["ip.src"],
                "server_port": ch[2] if ch else d["tcp.srcport"], "offered": [NAMES.get(g, hex(g)) for g in offered],
                "selected": NAMES.get(sel, hex(sel)) if sel is not None else None,
                "offered_seen": bool(ch), "pq_offered": pq_off, "pq_selected": pq_sel, "downgrade": bool(pq_off and not pq_sel)})

    def flush(self, t):
        fl = sorted(({"src": k[0], "dst": k[1], "proto": k[2], "dport": k[3], "bytes": v[0], "pkts": v[1]}
                     for k, v in self.flows.items()), key=lambda r: -r["bytes"])
        append_jsonl(os.path.join(self.out, "flows.jsonl"), {
            "t": self.t0, "t_iso": iso(self.t0), "seconds": round(t - self.t0, 2), "n_flows": len(fl),
            "total_bytes": sum(r["bytes"] for r in fl), "flows": fl[:50]})
        self.flows.clear(); self.t0 = t


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface"); ap.add_argument("--pcap"); ap.add_argument("--out", required=True)
    ap.add_argument("--every", type=float, default=5.0); ap.add_argument("--exclude-port", default="")
    a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
    cmd = ["tshark", "-n", "-l", "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=;"]
    for f in FIELDS: cmd += ["-e", f]
    cmd += ["-r", a.pcap] if a.pcap else ["-i", a.iface, "-f", "ip" + (f" and not port {a.exclude_port}" if a.exclude_port else "")]
    s = NetSensor(a.out, a.every)
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, bufsize=1)
    sel = selectors.DefaultSelector(); sel.register(p.stdout, selectors.EVENT_READ)
    while True:
        if sel.select(timeout=1.0):
            line = p.stdout.readline()
            if not line: break
            s.packet(line)
        elif s.t0 is not None and time.time() - s.t0 >= s.every:
            s.flush(time.time())                           # quiet link: still write an (empty) interval
    if s.t0 is not None: s.flush(time.time())


if __name__ == "__main__":
    main()
