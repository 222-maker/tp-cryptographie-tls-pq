#!/usr/bin/env python3
"""
Orchestrateur du banc TLS 1.3 post-quantique (sujet 7, §7.1 et §7.2).

S'exécute sur l'HÔTE (Linux, macOS ou Windows), avec Docker et Python >= 3.9.
Il pilote les deux conteneurs avec « docker compose » :

  1. build de l'image figée, génération des chaînes de certificats ;
  2. démarrage client/serveur, désactivation des offloads (TSO/GSO/GRO) pour
     que la capture voie les segments réels de 1460 octets ;
  3. campagne « coût sur le fil » (tailles, segments, groupe négocié) ;
  4. campagne latence : groupes x conditions netem (RTT, perte) ;
  5. campagne certificats : ECDSA / RSA / ML-DSA-44/65/87 x RTT ;
  6. campagne débit (openssl s_time) et coût de calcul (openssl speed) ;
  7. environnement de mesure (versions, CPU, noyau) puis courbes.

netem est appliqué sur l'interface des DEUX conteneurs : RTT/2 de délai et
le taux de perte dans chaque sens, de sorte que le RTT ajouté est bien le RTT
annoncé et que la perte touche aussi le vol du serveur.

Usage :
  python3 scripts/run_all_benchmarks.py            # campagne complète
  python3 scripts/run_all_benchmarks.py --quick    # 3 répétitions, pour tester
  python3 scripts/run_all_benchmarks.py --only sizes latency
"""

import argparse
import json
import platform
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import bench_config as cfg  # noqa: E402

CONTAINERS = ("tls-client", "tls-server")
STEPS = ("sizes", "latency", "certs", "throughput", "speed", "plots")


def sh(cmd, check=True, capture=False):
    print("$ " + " ".join(cmd), flush=True)
    return subprocess.run(cmd, cwd=ROOT, check=check, text=True,
                          capture_output=capture)


def compose(*args, **kw):
    return sh(["docker", "compose", *args], **kw)


def in_client(*args, **kw):
    return sh(["docker", "exec", "tls-client", *args], **kw)


# --------------------------------------------------------------------------
# netem
# --------------------------------------------------------------------------
def set_netem(rtt_ms: float, loss_pct: float):
    if NO_NETEM:
        return
    for c in CONTAINERS:
        sh(["docker", "exec", c, "tc", "qdisc", "del", "dev", "eth0", "root"],
           check=False, capture=True)
        if rtt_ms == 0 and loss_pct == 0:
            continue
        cmd = ["docker", "exec", c, "tc", "qdisc", "add", "dev", "eth0", "root", "netem",
               "limit", "10000"]
        if rtt_ms:
            cmd += ["delay", f"{rtt_ms / 2:g}ms"]
        if loss_pct:
            cmd += ["loss", f"{loss_pct:g}%"]
        sh(cmd)
    time.sleep(0.5)


def netem_available() -> bool:
    r = sh(["docker", "exec", "tls-client", "tc", "qdisc", "add", "dev", "eth0", "root",
            "netem", "delay", "1ms"], check=False, capture=True)
    sh(["docker", "exec", "tls-client", "tc", "qdisc", "del", "dev", "eth0", "root"],
       check=False, capture=True)
    return r.returncode == 0


NO_NETEM = False   # positionné par --no-netem : seules les conditions sans netem tournent


def wanted(cond) -> bool:
    return not NO_NETEM or (cond["rtt_ms"] == 0 and cond["loss_pct"] == 0)


def condition(name):
    return next(c for c in cfg.NET_CONDITIONS if c["name"] == name)


# --------------------------------------------------------------------------
# Étapes
# --------------------------------------------------------------------------
def setup(skip_build: bool):
    if not skip_build:
        compose("build")
    # Certificats : générés dans un conteneur jetable, montage en écriture.
    sh(["docker", "run", "--rm", "--entrypoint", "bash",
        "-v", f"{ROOT / 'certs'}:/tls/certs",
        "-v", f"{ROOT / 'scripts'}:/tls/scripts:ro",
        "tls-pq-bench:latest", "/tls/scripts/generate_certs.sh"])
    compose("up", "-d", "--force-recreate")
    time.sleep(2)
    for c in CONTAINERS:
        sh(["docker", "exec", c, "ethtool", "-K", "eth0", "tso", "off", "gso", "off",
            "gro", "off"], check=False)
    if not NO_NETEM and not netem_available():
        sys.exit("tc netem indisponible dans ce noyau (module sch_netem absent).\n"
                 "Relancer avec --no-netem pour ne faire que les mesures sans RTT ajouté.")
    set_netem(0, 0)
    # Le serveur doit répondre sur les cinq ports avant de commencer.
    for profile, port in cfg.CERT_PROFILES.items():
        for _ in range(20):
            r = in_client("sh", "-c", f"nc -z tls-server {port}", check=False, capture=True)
            if r.returncode == 0:
                break
            time.sleep(0.5)
        else:
            sys.exit(f"serveur injoignable sur le port {port} ({profile})")


def handshakes(group, profile, cond, n, out, pcap, expect=None):
    args = ["python3", "/tls/scripts/tls_measure.py", "handshakes",
            "--group", group, "--profile", profile, "--n", str(n),
            "--tag", cond["name"], "--rtt", str(cond["rtt_ms"]),
            "--loss", str(cond["loss_pct"]),
            "--out", f"/tls/results/{out}", "--pcap", f"/tls/captures/{pcap}"]
    if expect:
        args += ["--expect", expect]
    in_client(*args)


def step_sizes(reps):
    c0 = condition("rtt0")
    set_netem(0, 0)
    for g, _ in cfg.GROUPS:
        handshakes(g, cfg.DEFAULT_PROFILE, c0, reps,
                   f"sizes/{g}.json", f"sizes/{g}.pcap")
    for name, groups, expect in cfg.CH_SCENARIOS:
        handshakes(groups, cfg.DEFAULT_PROFILE, c0, reps,
                   f"sizes/scenario_{name}.json", f"sizes/scenario_{name}.pcap", expect)


def step_latency(reps):
    for cond in filter(wanted, cfg.NET_CONDITIONS):
        set_netem(cond["rtt_ms"], cond["loss_pct"])
        for g, _ in cfg.GROUPS:
            handshakes(g, cfg.DEFAULT_PROFILE, cond, reps,
                       f"latency/{cond['name']}_{g}.json",
                       f"raw/latency_{cond['name']}_{g}.pcap")
    set_netem(0, 0)


def step_certs(reps):
    for rtt in cfg.CERT_RTTS_MS:
        cond = {"name": f"rtt{rtt}", "rtt_ms": rtt, "loss_pct": 0}
        if not wanted(cond):
            continue
        set_netem(rtt, 0)
        for profile in cfg.CERT_PROFILES:
            handshakes(cfg.CERT_GROUP, profile, cond, reps,
                       f"certs/{cond['name']}_{profile}.json",
                       f"raw/certs_{cond['name']}_{profile}.pcap")
    set_netem(0, 0)
    # Tailles DER de chaque certificat (ce qui circule dans le message Certificate).
    r = in_client("sh", "-c",
                  "for p in /tls/certs/*/; do n=$(basename $p); "
                  "for c in leaf intermediate root; do "
                  "printf '%s %s %s\\n' $n $c $(openssl x509 -in $p/$c.crt -outform DER | wc -c); "
                  "done; done", capture=True)
    sizes = {}
    for line in r.stdout.split("\n"):
        if line.strip():
            p, c, n = line.split()
            sizes.setdefault(p, {})[c] = int(n)
    (ROOT / "results" / "certs" / "cert_der_sizes.json").write_text(json.dumps(sizes, indent=1))


def step_throughput(reps, seconds):
    for cname in cfg.STIME_CONDITIONS:
        cond = condition(cname)
        if not wanted(cond):
            continue
        set_netem(cond["rtt_ms"], cond["loss_pct"])
        jobs = [(g, cfg.DEFAULT_PROFILE) for g, _ in cfg.GROUPS]
        if cname == "rtt0":
            jobs += [(cfg.CERT_GROUP, p) for p in cfg.CERT_PROFILES if p != cfg.DEFAULT_PROFILE]
        for g, profile in jobs:
            in_client("python3", "/tls/scripts/tls_measure.py", "stime",
                      "--group", g, "--profile", profile, "--tag", cname,
                      "--rtt", str(cond["rtt_ms"]), "--loss", str(cond["loss_pct"]),
                      "--reps", str(reps), "--seconds", str(seconds),
                      "--out", f"/tls/results/throughput/{cname}_{g}_{profile}.json")
    set_netem(0, 0)


def step_speed(reps):
    in_client("python3", "/tls/scripts/tls_measure.py", "speed",
              "--reps", str(reps), "--out", "/tls/results/speed.json")


def record_environment():
    def out(cmd):
        r = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
        return (r.stdout or r.stderr).strip()

    image = out(["docker", "image", "inspect", "tls-pq-bench:latest",
                 "--format", "{{.Id}}"])
    env = {
        "date_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "host": {"os": platform.platform(), "python": platform.python_version()},
        "docker": out(["docker", "version", "--format", "{{.Server.Version}}"]),
        "image_id": image,
        "container": {
            "openssl": out(["docker", "exec", "tls-client", "openssl", "version"]),
            "tshark": out(["docker", "exec", "tls-client", "sh", "-c",
                           "tshark --version | head -1"]),
            "tcpdump": out(["docker", "exec", "tls-client", "sh", "-c",
                            "tcpdump --version 2>&1 | head -1"]),
            "kernel": out(["docker", "exec", "tls-client", "uname", "-r"]),
            "cpu": out(["docker", "exec", "tls-client", "sh", "-c",
                        "grep -m1 'model name' /proc/cpuinfo | cut -d: -f2"]),
            "nproc": out(["docker", "exec", "tls-client", "nproc"]),
            "mtu": out(["docker", "exec", "tls-client", "cat", "/sys/class/net/eth0/mtu"]),
        },
        "config": {k: getattr(cfg, k) for k in dir(cfg) if k.isupper()},
    }
    (ROOT / "results" / "environment.json").write_text(
        json.dumps(env, indent=1, ensure_ascii=False, default=str))


def step_plots():
    in_client("python3", "/tls/analysis/generate_plots.py")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--quick", action="store_true", help="3 répétitions partout (test)")
    ap.add_argument("--only", nargs="+", choices=STEPS, help="n'exécuter que ces étapes")
    ap.add_argument("--skip-build", action="store_true")
    ap.add_argument("--no-netem", action="store_true",
                    help="noyau sans netem : ignorer les conditions avec RTT ou perte")
    ap.add_argument("--keep-up", action="store_true", help="ne pas arrêter les conteneurs")
    a = ap.parse_args()
    if not shutil.which("docker"):
        sys.exit("docker introuvable")

    global NO_NETEM
    NO_NETEM = a.no_netem
    steps = a.only or STEPS
    q = a.quick
    for d in ("sizes", "latency", "certs", "throughput"):
        (ROOT / "results" / d).mkdir(parents=True, exist_ok=True)
    (ROOT / "captures" / "sizes").mkdir(parents=True, exist_ok=True)
    (ROOT / "captures" / "raw").mkdir(parents=True, exist_ok=True)

    t0 = time.time()
    setup(a.skip_build)
    try:
        record_environment()
        if "sizes" in steps:
            step_sizes(3 if q else cfg.REPS_SIZES)
        if "latency" in steps:
            step_latency(3 if q else cfg.REPS_LATENCY)
        if "certs" in steps:
            step_certs(3 if q else cfg.REPS_CERTS)
        if "throughput" in steps:
            step_throughput(1 if q else cfg.STIME_REPS, 2 if q else cfg.STIME_SECONDS)
        if "speed" in steps:
            step_speed(1 if q else 3)
        if "plots" in steps:
            step_plots()
    finally:
        set_netem(0, 0)
        if not a.keep_up:
            compose("down")
    print(f"\n[OK] Campagne terminée en {time.time() - t0:.0f} s. "
          f"Résultats : {ROOT / 'results'}")


if __name__ == "__main__":
    main()
