"""Campagne isolée 7.3 : python scripts/run_degradation.py [--quick] [--skip-build]."""
import argparse
import json
import platform
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from degradation_measure import CASES

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = ["docker", "compose", "-f", str(ROOT / "docker-compose.degradation.yml")]


def command(args, check=True):
    result = subprocess.run(args, cwd=ROOT, text=True, capture_output=True)
    if check and result.returncode:
        raise RuntimeError(f"{args}\n{result.stdout}\n{result.stderr}")
    return result


def inside(service, *args, check=True):
    return command([*COMPOSE, "exec", "-T", service, *args], check)


def network(rtt):
    for service in ("client", "server"):
        inside(service, "tc", "qdisc", "del", "dev", "eth0", "root", check=False)
        if rtt:
            inside(service, "tc", "qdisc", "add", "dev", "eth0", "root", "netem",
                   "delay", f"{rtt / 2:g}ms")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--quick", action="store_true", help="3 répétitions au lieu de 10")
    ap.add_argument("--skip-build", action="store_true")
    ap.add_argument("--only", nargs="+", choices=CASES)
    a = ap.parse_args()
    for folder in ("captures/degradation", "results/degradation"):
        (ROOT / folder).mkdir(parents=True, exist_ok=True)
    if not a.skip_build:
        print("Construction de l'image du projet...", flush=True)
        command(["docker", "compose", "build"])
    try:
        print("Initialisation du banc isolé...", flush=True)
        command([*COMPOSE, "run", "--rm", "init"])
        command([*COMPOSE, "up", "-d", "server", "client"])
        for service in ("client", "server"):
            inside(service, "ethtool", "-K", "eth0", "tso", "off", "gso", "off", "gro", "off")
        for port in (4443, 4444, 4445, 4446, 4447, 4448, 4449):
            for _ in range(30):
                if inside("client", "nc", "-z", "server", str(port), check=False).returncode == 0:
                    break
                time.sleep(.2)
            else:
                raise RuntimeError(f"Serveur indisponible sur {port}")
        env = {"date_utc": datetime.now(timezone.utc).isoformat(), "host": platform.platform(),
               "openssl": inside("client", "openssl", "version").stdout.strip(),
               "tshark": inside("client", "tshark", "--version").stdout.splitlines()[0],
               "mtu": inside("client", "cat", "/sys/class/net/eth0/mtu").stdout.strip(),
               "offloads": {s: inside(s, "ethtool", "-k", "eth0").stdout for s in ("client", "server")},
               "kernel": inside("client", "uname", "-r").stdout.strip(),
               "image": command(["docker", "image", "inspect", "tls-pq-bench:latest", "--format", "{{.Id}}"]).stdout.strip(),
               "repetitions": 3 if a.quick else 10, "rtt_conditions_ms": [0, 50],
               "cases": a.only or list(CASES), "netem": {}}
        (ROOT / "results/degradation/environment.json").write_text(json.dumps(env, indent=2), encoding="utf-8")
        for rtt in (0, 50):
            network(rtt)
            env["netem"][str(rtt)] = {s: inside(s, "tc", "qdisc", "show", "dev", "eth0").stdout for s in ("client", "server")}
            (ROOT / "results/degradation/environment.json").write_text(json.dumps(env, indent=2), encoding="utf-8")
            for case in a.only or CASES:
                result = inside("client", "python3", "/tls/scripts/degradation_measure.py",
                                "--case", case, "--n", str(env["repetitions"]), "--rtt", str(rtt))
                print(result.stdout.strip(), flush=True)
    finally:
        command([*COMPOSE, "down"], check=False)


if __name__ == "__main__":
    main()
