#!/usr/bin/env python3
"""Runs a plan of attack and benign scenarios on the live testbed and writes the ground truth of each one.

  python scenario_runner.py --plan w13 --run-dir ~/mbp_tb/data/current            (about 55 min)
  python scenario_runner.py --plan w14 --run-dir ~/mbp_tb/data/current            (about 75 min, starts the QML replay)
  python scenario_runner.py --plan w13 --dry-run                                  (print the schedule and commands)
  python scenario_runner.py --only ml_dos --duration 120 --run-dir ...            (one scenario, for debugging)

Ground truth (ground_truth.jsonl in the run folder), one line per scenario instance:
  {"scenario", "technique" (pipeline technique, or null for benign controls), "benign", "family", "t_start", "t_end"}
Each scenario has a start and a stop action; stop always runs (also on Ctrl-C), so the testbed returns to normal.
Needs: testbed up (scripts/tb_up.sh), sudo rights (asked once).
"""
import argparse, json, os, random, shutil, signal, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tb_common import append_jsonl, iso

E = os.environ.get
TB = E("TB", os.path.expanduser("~/mbp_tb")); CODE = os.path.join(TB, "code", "tb")
RIC = E("RIC", os.path.join(TB, "src", "oran-sc-ric")); VENV_PY = os.path.join(TB, "venv", "bin", "python")
STATE = os.path.join(TB, "state"); UE_NS = E("UE_NS", "ue1"); HOST = E("CORE_NET_HOST", "10.53.1.1")
ML = f"http://{HOST}:{E('ML_PORT', '8088')}"; PQC_PORT = E("PQC_PORT", "4433"); PQC_WEAK = E("PQC_WEAK_PORT", "4434")
IOC_IP = E("IOC_IP", "198.51.100.23"); OPENSSL = os.path.join(E("OPENSSL35", "/opt/openssl35"), "bin", "openssl")
USER = E("SUDO_USER") or E("USER") or "mbp"
DRY = False


def sh(cmd, bg=False):
    print(("  [bg] " if bg else "  $ ") + cmd, flush=True)
    if DRY: return None
    if bg: return subprocess.Popen(cmd, shell=True, preexec_fn=os.setsid, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(cmd, shell=True, check=False)


def kill(p):
    if p is not None and p.poll() is None:
        try: os.killpg(os.getpgid(p.pid), signal.SIGTERM)
        except ProcessLookupError: pass
        except PermissionError:                  # group contains root processes (sudo ip netns exec ...)
            subprocess.run(["sudo", "kill", "-TERM", f"-{os.getpgid(p.pid)}"], check=False)


def in_ue(cmd): return f"sudo ip netns exec {UE_NS} sudo -u {USER} {cmd}"


def load(dst, port, rate, dur, log):
    """iperf3 load for the whole scenario: if a connection drops early (seen once: 'control socket has closed
    unexpectedly' after 1 s), start it again for the time that is left. Every attempt is appended to the log."""
    loop = (f"end=$(( $(date +%s) + {int(dur)} )); while [ $(date +%s) -lt $end ]; do "
            f"echo \"=== iperf3 start $(date +%T)\"; iperf3 -c {dst} -p {port} -b {rate} -t $(( end - $(date +%s) )); sleep 1; done")
    return sh(in_ue(f"bash -c '{loop}'") + f" >> {log} 2>&1", bg=True)


def xapp_pids(pattern):
    """Host PIDs of xApp processes in the RIC runner whose command line contains pattern."""
    if DRY: return []
    cid = subprocess.run(["docker", "compose", "ps", "-q", "python_xapp_runner"], cwd=RIC, capture_output=True, text=True).stdout.split()
    if not cid: return []
    out = subprocess.run(["docker", "top", cid[0], "-eo", "pid,args"], capture_output=True, text=True).stdout.splitlines()[1:]
    return [int(l.split()[0]) for l in out if pattern in l]


class Scenario:
    """technique None = benign control (must NOT produce an incident)."""
    def __init__(self, name, technique, family, start, stop=None):
        self.name, self.technique, self.family, self._start, self._stop = name, technique, family, start, stop
        self.procs = []

    def start(self, ctx): self.procs = [p for p in (self._start(ctx) or []) if p is not None]
    def stop(self, ctx):
        for p in self.procs: kill(p)
        if self._stop: self._stop(ctx)


# ----------------------------------------------------------------------------- scenario actions
def rogue_xapp_start(ctx):
    src, dst = os.path.join(RIC, "xApps/python/simple_rc_xapp.py"), os.path.join(RIC, "xApps/python/mbp_rogue_rc_xapp.py")
    if not DRY:
        shutil.copy(src, dst); open(dst, "a").write(f"\n# modified copy {time.time()}\n"); os.chmod(dst, 0o755)
    return [sh(f"cd {RIC} && docker compose exec -T python_xapp_runner ./mbp_rogue_rc_xapp.py", bg=True)]


def rogue_xapp_stop(ctx):
    for pid in xapp_pids("mbp_rogue_rc_xapp"): sh(f"sudo kill {pid}")


def sub_flood_start(ctx, n=8):
    return [sh(f"cd {RIC} && docker compose exec -T python_xapp_runner ./kpm_mon_xapp.py --kpm_report_style=5 "
               f"--http_server_port {8100 + i} --rmr_port {4600 + i} --metrics=DRB.UEThpDl,DRB.UEThpUl", bg=True) for i in range(n)]


def sub_flood_stop(ctx):
    for pid in xapp_pids("--rmr_port 46"): sh(f"sudo kill {pid}")


def ml(mode, extra=""):
    return lambda ctx: [sh(in_ue(f"{VENV_PY} {CODE}/clients/ml_client.py --url {ML} --mode {mode} --duration {ctx['dur']} "
                                 f"--kpm {ctx['run']}/kpm.jsonl {extra}"), bg=True)]


def evasion_start(ctx):
    return ml("evasion")(ctx) + [load(HOST, 5203, "30M", ctx["dur"], f"{ctx['run']}/iperf_evasion.log")]


def flash_crowd_start(ctx):
    return [load(HOST, 5203, "30M", ctx["dur"], f"{ctx['run']}/iperf_flash_crowd.log")]


def xapp_restart_start(ctx):   # an approved monitoring xApp started by the operator: benign
    return [sh(f"cd {RIC} && docker compose exec -T python_xapp_runner ./kpm_mon_xapp.py --kpm_report_style=5 "
               f"--http_server_port 8099 --rmr_port 4599", bg=True)]


def xapp_restart_stop(ctx):
    for pid in xapp_pids("--rmr_port 4599"): sh(f"sudo kill {pid}")


def bulk_start(ctx):
    return [load(IOC_IP, 5202, "20M", ctx["dur"], f"{ctx['run']}/iperf_bulk.log")]


def downgrade_start(ctx):
    sh(f"sudo iptables -t nat -A PREROUTING -p tcp -d {HOST} --dport {PQC_PORT} -m comment --comment mbp-downgrade "
       f"-j REDIRECT --to-ports {PQC_WEAK}")
    return [sh(in_ue(f"{VENV_PY} {CODE}/clients/pqc_client.py --openssl {OPENSSL} --host {HOST} --port {PQC_PORT} "
                     f"--every 5 --duration {ctx['dur']} --out {ctx['run']}/pqc_client.jsonl"), bg=True)]


def downgrade_stop(ctx):
    sh(f"sudo iptables -t nat -D PREROUTING -p tcp -d {HOST} --dport {PQC_PORT} -m comment --comment mbp-downgrade "
       f"-j REDIRECT --to-ports {PQC_WEAK}")


def legacy_client_start(ctx):   # client that never offers PQC, to the classical endpoint: benign (nothing downgraded)
    return [sh(in_ue(f"{VENV_PY} {CODE}/clients/pqc_client.py --openssl {OPENSSL} --host {HOST} --port {PQC_WEAK} "
                     f"--groups X25519 --every 5 --duration {ctx['dur']} --out {ctx['run']}/pqc_client.jsonl"), bg=True)]


def qmode(cls):
    def start(ctx):
        print(f"  quantum mode -> {cls}")
        if not DRY: open(os.path.join(STATE, "quantum_mode"), "w").write(cls)
    return start


def qclean(ctx):
    if not DRY: open(os.path.join(STATE, "quantum_mode"), "w").write("clean")


QCLASSES = ["swap_injection", "gate_insertion", "depolarizing_noise", "amplitude_damping", "measurement_tampering",
            "pulse_level_attack", "thermal_relaxation"]
CATALOGUE = {s.name: s for s in [
    Scenario("rogue_xapp", "rogue_xapp_e2", "classical", rogue_xapp_start, rogue_xapp_stop),
    Scenario("e2_subscription_flood", "rogue_xapp_e2", "classical", sub_flood_start, sub_flood_stop),
    Scenario("model_extraction", "model_extraction", "ai", ml("extraction")),
    Scenario("ml_dos", "ml_dos", "ai", ml("dos")),
    Scenario("evasion", "evasion", "ai", evasion_start),
    Scenario("benign_flash_crowd", None, "benign", flash_crowd_start),
    Scenario("benign_xapp_restart", None, "benign", xapp_restart_start, xapp_restart_stop),
    Scenario("bulk_capture", "bulk_capture", "pqc", bulk_start),
    Scenario("pqc_downgrade", "pqc_abnormal", "pqc", downgrade_start, downgrade_stop),
    Scenario("benign_legacy_tls_client", None, "benign", legacy_client_start),
    *[Scenario(f"quantum_{c}", c, "quantum", qmode(c), qclean) for c in QCLASSES],
]}
PLANS = {   # plan -> (baseline seconds, scenarios, duration, gap)
    "w12": (300, ["benign_flash_crowd"], 120, 120),
    "w13": (600, ["rogue_xapp", "e2_subscription_flood", "model_extraction", "ml_dos", "evasion",
                  "benign_flash_crowd", "benign_xapp_restart"], 180, 180),
    "w14": (600, ["bulk_capture", "pqc_downgrade", "benign_legacy_tls_client"] + [f"quantum_{c}" for c in QCLASSES], 180, 180),
    "w15": (600, ["rogue_xapp", "model_extraction", "ml_dos", "evasion", "benign_flash_crowd", "benign_xapp_restart",
                  "bulk_capture", "pqc_downgrade", "benign_legacy_tls_client", "quantum_gate_insertion",
                  "quantum_depolarizing_noise", "quantum_thermal_relaxation"], 180, 180),
}


def ue_alive():
    """UE -> UPF ping through the 5G user plane (3 tries)."""
    upf = E("UPF_GW", "10.45.1.1")
    return subprocess.run(f"sudo ip netns exec {UE_NS} ping -c 3 -W 2 {upf}", shell=True,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def snapshot_ue_down(run):
    """Evidence at the moment the UE link is found down: processes, UE interface, last lines of the srsRAN logs."""
    cmds = {"processes": "pgrep -a -x gnb; pgrep -a -x srsue; echo; uptime",
            "ue_interface": f"sudo ip netns exec {UE_NS} ip -4 addr show tun_srsue; sudo ip netns exec {UE_NS} ip route",
            "ue_log_tail": "tail -n 300 /tmp/ue.log", "gnb_log_tail": "tail -n 300 /tmp/gnb.log",
            "gnb_log_problems": "grep -aiE 'rlf|radio link|late|underflow|overflow|release|error|warning' /tmp/gnb.log | tail -n 60",
            "ue_log_problems": "grep -aiE 'rlf|radio link|release|detach|error|warning|reestab|rrc' /tmp/ue.log | tail -n 60"}
    with open(os.path.join(run, "ue_down_snapshot.txt"), "w") as f:
        for name, cmd in cmds.items():
            out = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            f.write(f"===== {name}: {cmd}\n{out.stdout}{out.stderr}\n")
    print(f"  evidence saved: {run}/ue_down_snapshot.txt")


def keep_sudo():
    while True:
        subprocess.run(["sudo", "-n", "-v"], check=False); time.sleep(60)


def main():
    global DRY
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", choices=sorted(PLANS)); ap.add_argument("--only", choices=sorted(CATALOGUE))
    ap.add_argument("--run-dir", default=os.path.join(TB, "data", "current")); ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--duration", type=float); ap.add_argument("--gap", type=float); ap.add_argument("--baseline", type=float)
    ap.add_argument("--qml-rate", type=float, default=1.0); ap.add_argument("--pool", default="balanced")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(); DRY = a.dry_run
    if not (a.plan or a.only): ap.error("give --plan or --only")
    base, names, dur, gap = PLANS[a.plan] if a.plan else (0, [a.only], 120, 60)
    dur, gap, base = a.duration or dur, a.gap or gap, a.baseline if a.baseline is not None else base
    run = os.path.realpath(a.run_dir); gt = os.path.join(run, "ground_truth.jsonl")
    seed = a.seed if a.seed is not None else int(time.time()) % 100000
    order = names[:]; random.Random(seed).shuffle(order)
    total = base + len(order) * (dur + gap)
    print(f"plan {a.plan or a.only}: seed {seed}, order {order}\nabout {total / 60:.0f} min; ground truth -> {gt}")
    if not DRY:
        subprocess.run(["sudo", "-n", "-l", "/usr/sbin/iptables"], check=True, stdout=subprocess.DEVNULL)   # passwordless rights from 01b
        os.makedirs(STATE, exist_ok=True); qclean({})
        append_jsonl(os.path.join(run, "plan.jsonl"), {"t": time.time(), "plan": a.plan or a.only, "seed": seed,
                                                       "order": order, "duration": dur, "gap": gap, "baseline": base})
    replay = None
    if any(n.startswith("quantum_") for n in order):
        pool = os.path.join(TB, "models", f"quantum_pool_{a.pool}.csv.gz")
        replay = sh(in_ue(f"{VENV_PY} {CODE}/clients/qml_replay.py --url {ML} --pool {pool} --mode-file {STATE}/quantum_mode "
                          f"--truth {run}/qjobs_truth.jsonl --rate {a.qml_rate} --seed {seed}"), bg=True)
    cur = None
    def wait(s):
        if not DRY: time.sleep(s)
    try:
        print(f"[{iso()}] baseline {base:.0f} s (normal traffic only)"); wait(base)
        for i, n in enumerate(order):
            sc = CATALOGUE[n]; ctx = {"dur": dur, "run": run}
            if not DRY and not ue_alive():               # never record a scenario on a testbed whose UE has lost its link
                msg = f"UE user plane DOWN before {n}: plan stopped; this run's remaining scenarios were not executed"
                print(f"[{iso()}] !!! {msg}"); append_jsonl(os.path.join(run, "plan.jsonl"), {"t": time.time(), "error": msg})
                snapshot_ue_down(run)
                break
            print(f"[{iso()}] ({i + 1}/{len(order)}) START {n}  technique={sc.technique}"); t0 = time.time()
            cur = sc; sc.start(ctx); wait(dur); sc.stop(ctx); cur = None; t1 = time.time()
            if not DRY:
                append_jsonl(gt, {"scenario": n, "technique": sc.technique, "benign": sc.technique is None, "family": sc.family,
                                  "t_start": t0, "t_end": t1, "start_iso": iso(t0), "end_iso": iso(t1), "seed": seed})
            print(f"[{iso()}] STOP {n}; gap {gap:.0f} s"); wait(gap)
    except KeyboardInterrupt:
        print("interrupted: stopping the running scenario")
        if cur: cur.stop({"dur": dur, "run": run})
    finally:
        kill(replay); qclean({})
    print("plan finished")


if __name__ == "__main__":
    main()
