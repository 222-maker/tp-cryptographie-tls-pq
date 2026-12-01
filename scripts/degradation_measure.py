"""Mesures 7.3 dans le client Docker ; validation explicite du HRR et du Finished."""
import argparse
import json
import signal
import statistics
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

HRR_RANDOM = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
GROUPS = {29: "X25519", 23: "P-256", 4588: "X25519MLKEM768"}
FIELDS = ["frame.number", "frame.time_epoch", "tcp.stream", "tcp.srcport",
          "tcp.flags.syn", "tcp.flags.ack", "tcp.flags.reset", "tcp.len",
          "tcp.analysis.retransmission", "tls.handshake.type", "tls.handshake.random",
          "tls.handshake.extensions_key_share_group", "tls.handshake.length", "tls.alert_message.desc"]
CASES = {
    "hrr_baseline": (4443, "X25519MLKEM768", "X25519MLKEM768", 0, "success"),
    "hrr_forced": (4443, "*P-256:X25519MLKEM768", "X25519MLKEM768", 1, "success"),
    "fallback_x25519": (4444, "*X25519MLKEM768:*X25519", "X25519", 0, "success"),
    "fallback_p256": (4445, "*X25519MLKEM768:*P-256", "P-256", 0, "success"),
    "fallback_hrr": (4444, "*X25519MLKEM768:X25519", "X25519", 1, "success"),
    "fallback_no_common": (4444, "X25519MLKEM768", None, 0, "alert"),
    "middlebox_classic_pass": (4446, "X25519", "X25519", 0, "success"),
    "middlebox_classic_rst": (4447, "X25519", "X25519", 0, "success"),
    "middlebox_classic_drop": (4448, "X25519", "X25519", 0, "success"),
    "middlebox_hybrid_small": (4447, "X25519MLKEM768", "X25519MLKEM768", 0, "success"),
    "middlebox_large_pass": (4446, "*X25519MLKEM768:*X25519:*P-256", "X25519MLKEM768", 0, "success"),
    "middlebox_large_rst": (4447, "*X25519MLKEM768:*X25519:*P-256", None, 0, "rst"),
    "middlebox_large_drop": (4448, "*X25519MLKEM768:*X25519:*P-256", None, 0, "drop"),
}


def values(row, field):
    return [int(v, 0) for v in row[field].split(",") if v]


def analyse(rows, port):
    """Un flux TCP. Le HRR est un type 2 mais PAS le ServerHello final."""
    rows = sorted(rows, key=lambda r: int(r["frame.number"]))
    client = [r for r in rows if int(r["tcp.srcport"]) != port]
    fresh = [r for r in rows if not r["tcp.analysis.retransmission"]]
    ch = [r for r in fresh if r in client and 1 in values(r, "tls.handshake.type")]
    server_hellos = [r for r in fresh if r not in client and 2 in values(r, "tls.handshake.type")]
    hrr = [r for r in server_hellos if HRR_RANDOM in r["tls.handshake.random"].replace(":", "").lower()]
    final = [r for r in server_hellos if r not in hrr]
    finished = [r for r in client if 20 in values(r, "tls.handshake.type")]
    syn = next((r for r in client if r["tcp.flags.syn"] in ("1", "True") and r["tcp.flags.ack"] in ("0", "False")), None)
    group = values(final[-1], "tls.handshake.extensions_key_share_group") if final else []
    result = {
        "client_hellos": len(ch), "hrr_count": len(hrr), "server_hellos": len(final),
        "client_port": int(client[0]["tcp.srcport"]) if client else None,
        "negotiated_group": GROUPS.get(group[0], str(group[0])) if group else None,
        "client_finished": bool(finished),
        "reset": any(r["tcp.flags.reset"] in ("1", "True") for r in rows),
        "server_reset": any(r["tcp.flags.reset"] in ("1", "True") for r in rows if r not in client),
        "alerts": [v for r in rows for v in values(r, "tls.alert_message.desc")],
        "first_keyshares": values(ch[0], "tls.handshake.extensions_key_share_group") if ch else [],
        "t_total_ms": None,
        "evidence_frames": {"client_hello": [int(r["frame.number"]) for r in ch],
                            "hrr": [int(r["frame.number"]) for r in hrr],
                            "server_hello": [int(r["frame.number"]) for r in final],
                            "client_finished": [int(r["frame.number"]) for r in finished]},
    }
    if syn and finished:
        result["t_total_ms"] = round(1000 * (float(finished[0]["frame.time_epoch"]) - float(syn["frame.time_epoch"])), 3)
    if ch:
        lengths = values(ch[0], "tls.handshake.length")
        result["client_hello_bytes"] = lengths[values(ch[0], "tls.handshake.type").index(1)] + 4
        result["first_client_flight_segments"] = sum(
            int(r["tcp.len"] or 0) > 0 and not r["tcp.analysis.retransmission"]
            for r in client if int(r["frame.number"]) <= int(ch[0]["frame.number"]))
    return result


def read_capture(pcap, keylog, port):
    cmd = ["tshark", "-r", str(pcap), "-n", "-d", f"tcp.port=={port},tls",
           "-o", f"tls.keylog_file:{keylog}", "-o", "tcp.desegment_tcp_streams:TRUE",
           "-o", "tls.desegment_ssl_records:TRUE", "-T", "fields", "-E", "occurrence=a",
           "-E", "aggregator=,"]
    for field in FIELDS:
        cmd += ["-e", field]
    output = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
    streams = {}
    for line in output.splitlines():
        row = dict(zip(FIELDS, line.split("\t")))
        if row.get("tcp.stream"):
            streams.setdefault(int(row["tcp.stream"]), []).append(row)
    return [dict(analyse(rows, port), tcp_stream=sid) for sid, rows in sorted(streams.items())]


def run_case(name, n, rtt):
    port, groups, expected, retries, outcome = CASES[name]
    stem = f"{name}_rtt{rtt:g}"
    pcap = Path(f"/tls/captures/degradation/{stem}.pcap")
    dest = Path(f"/tls/results/degradation/{stem}.json")
    pcap.parent.mkdir(parents=True, exist_ok=True)
    dest.parent.mkdir(parents=True, exist_ok=True)
    attempts = []
    # Secrets TLS uniquement dans /tmp, détruits après extraction des Finished.
    with tempfile.TemporaryDirectory() as tmp:
        keylog = Path(tmp) / "keys.txt"
        keylog.touch()
        cap = subprocess.Popen(["tcpdump", "-Z", "root", "-i", "eth0", "-U",
                                "--immediate-mode", "-w", str(pcap), f"tcp port {port}"],
                               stderr=subprocess.PIPE, stdout=subprocess.DEVNULL, text=True)
        try:
            while True:
                line = cap.stderr.readline()
                if "listening on" in line:
                    break
                if not line:
                    raise RuntimeError("Impossible de démarrer tcpdump")
            time.sleep(.2)
            for _ in range(n):
                command = ["openssl", "s_client", "-connect", f"server:{port}",
                           "-servername", "tls-server", "-verify_hostname", "tls-server",
                           "-tls1_3", "-groups", groups, "-CAfile", "/tls/certs/ecdsa-p256/root.crt",
                           "-verify_return_error", "-brief", "-keylogfile", str(keylog)]
                started = time.monotonic()
                try:
                    p = subprocess.run(command, input="", capture_output=True, text=True, timeout=4)
                    output = p.stdout + p.stderr
                    attempts.append({"returncode": p.returncode, "timeout": False,
                                     "verified": p.returncode == 0 and "Verification: OK" in output,
                                     "output": output, "elapsed_ms": round(1000*(time.monotonic()-started), 3)})
                except subprocess.TimeoutExpired:
                    attempts.append({"returncode": None, "timeout": True, "verified": False,
                                     "output": "client deadline exceeded (4 s)",
                                     "elapsed_ms": round(1000*(time.monotonic()-started), 3)})
                time.sleep(.05)
        finally:
            time.sleep(.3)
            cap.send_signal(signal.SIGTERM)
            cap.communicate(timeout=5)
        metrics = read_capture(pcap, keylog, port)
    valid = len(metrics) == n
    events_path = Path("/tls/results/degradation/middlebox_events.jsonl")
    events = [json.loads(line) for line in events_path.read_text().splitlines()] if name.startswith("middlebox_") else []
    for attempt, metric in zip(attempts, metrics):
        if outcome == "success":
            passed = (attempt["verified"] and metric["client_finished"] and metric["t_total_ms"] is not None and
                      metric["negotiated_group"] == expected and metric["hrr_count"] == retries and
                      metric["client_hellos"] == retries + 1 and metric["server_hellos"] == 1)
        elif outcome == "alert":
            passed = (not attempt["verified"] and not attempt["timeout"] and not metric["client_finished"]
                      and 40 in metric["alerts"] and metric["server_hellos"] == 0)
        else:
            passed = (not attempt["verified"] and not metric["client_finished"] and
                      metric["server_hellos"] == 0 and metric["client_hellos"] == 1)
            if outcome == "rst":
                passed = passed and metric["server_reset"] and not attempt["timeout"]
            elif outcome == "drop":
                passed = passed and attempt["timeout"] and not metric["server_reset"]
        if name.startswith("middlebox_large"):
            passed = passed and metric.get("first_client_flight_segments", 0) >= 2 and metric.get("client_hello_bytes", 0) > 1460
        if name.startswith("middlebox_"):
            event = next((e for e in reversed(events) if e["client_port"] == metric["client_port"] and e["listen_port"] == port), None)
            metric["middlebox_event"] = event
            passed = passed and event is not None and event["action"] == (outcome if outcome in ("rst", "drop") else "pass")
        metric["passed"] = passed
        valid = valid and passed
    times = [m["t_total_ms"] for m in metrics if m["t_total_ms"] is not None]
    result = {"case": name, "measured_at_utc": datetime.now(timezone.utc).isoformat(),
              "rtt_added_ms": rtt, "groups_offered": groups,
              "expected_group": expected, "expected_hrr": retries, "expected_outcome": outcome,
              "attempts": attempts, "measurements": metrics, "passed": valid,
              "median_total_ms": statistics.median(times) if times else None,
              "pcap": f"captures/degradation/{stem}.pcap"}
    dest.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"{stem}: {'PASS' if valid else 'FAIL'}, median={result['median_total_ms']}", flush=True)
    return valid


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=CASES, required=True)
    parser.add_argument("--n", type=int, default=10)
    parser.add_argument("--rtt", type=float, default=0)
    args = parser.parse_args()
    if args.n < 1:
        parser.error("--n doit être positif")
    raise SystemExit(0 if run_case(args.case, args.n, args.rtt) else 1)
