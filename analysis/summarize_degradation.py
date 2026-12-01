"""Vérifie les résultats 7.3 et produit CSV/JSON sans inventer de mesures."""
import csv
import hashlib
import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from degradation_measure import CASES


def main():
    folder = ROOT / "results/degradation"
    rows = []
    hashes = {}
    for rtt in (0, 50):
        for case in CASES:
            path = folder / f"{case}_rtt{rtt}.json"
            result = json.loads(path.read_text(encoding="utf-8"))
            attempts, measures = result["attempts"], result["measurements"]
            if not (result["passed"] and len(attempts) == len(measures) and
                    all(m["passed"] for m in measures)):
                raise ValueError(f"Résultats invalides : {path}")
            pcap = ROOT / result["pcap"]
            if pcap.stat().st_size <= 24:
                raise ValueError(f"Capture vide : {pcap}")
            hashes[result["pcap"]] = hashlib.sha256(pcap.read_bytes()).hexdigest()
            times = [m["t_total_ms"] for m in measures if m["t_total_ms"] is not None]
            quartiles = statistics.quantiles(times, n=4, method="inclusive") if len(times) > 1 else [None]*3
            rows.append({"case": case, "rtt_added_ms": rtt, "attempts": len(attempts),
                         "expected_behavior_observed": sum(m["passed"] for m in measures),
                         "verified_connections": sum(a["verified"] for a in attempts),
                         "hrr_count": sum(m["hrr_count"] for m in measures),
                         "server_resets": sum(m["server_reset"] for m in measures),
                         "timeouts": sum(a["timeout"] for a in attempts),
                         "median_total_ms": round(statistics.median(times), 3) if times else None,
                         "q1_total_ms": round(quartiles[0], 3) if times and quartiles[0] is not None else None,
                         "q3_total_ms": round(quartiles[2], 3) if times and quartiles[2] is not None else None,
                         "median_client_hello_bytes": statistics.median(m["client_hello_bytes"] for m in measures),
                         "median_first_flight_segments": statistics.median(m["first_client_flight_segments"] for m in measures)})
    with (folder / "summary.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)
    deltas = {}
    for rtt in (0, 50):
        by_case = {r["case"]: r for r in rows if r["rtt_added_ms"] == rtt}
        deltas[str(rtt)] = round(by_case["hrr_forced"]["median_total_ms"] - by_case["hrr_baseline"]["median_total_ms"], 3)
    summary = {"attempts": sum(r["attempts"] for r in rows),
               "expected_behavior_observed": sum(r["expected_behavior_observed"] for r in rows),
               "hrr_overhead_ms": deltas, "pcap_sha256": hashes}
    (folder / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "pcap_sha256"}, indent=2))


if __name__ == "__main__":
    main()
