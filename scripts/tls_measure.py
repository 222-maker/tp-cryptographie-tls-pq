#!/usr/bin/env python3
"""
Mesures TLS 1.3 exécutées DANS le conteneur client (sujet 7, §7.1 et §7.2).

Sous-commandes :
  handshakes  N handshakes complets (un processus s_client chacun) capturés
              par tcpdump, puis découpés par flux TCP avec tshark. Toutes les
              tailles et tous les temps viennent de la capture, pas d'un modèle.
  stime       débit en handshakes/s avec « openssl s_time -new ».
  speed       coût de calcul brut des primitives avec « openssl speed ».

Aucune valeur de repli : si le serveur est injoignable, si tshark ne trouve
pas le ClientHello ou si le groupe négocié n'est pas celui demandé, le
handshake est compté en échec et le script sort avec un code non nul lorsque
plus de 10 % des tentatives échouent.

Définitions (toutes mesurées dans la capture faite côté client) :
  client_hello_len   taille du message ClientHello, en-tête handshake inclus
                     (4 + tls.handshake.length) ;
  client_hello_segs  segments TCP portant des données du client jusqu'au
                     segment qui termine le ClientHello ;
  hs_segments        tous les segments TCP (SYN et ACK purs compris) depuis
                     le SYN jusqu'au Finished du client inclus ;
  hs_tcp_payload     octets de charge utile TCP (enregistrements TLS) dans les
                     deux sens jusqu'au Finished du client inclus ;
  hs_wire_bytes      octets de trames Ethernet sur la même fenêtre ;
  server_flight_*    ce que le serveur envoie entre le ClientHello et le
                     Finished du client (ServerHello ... Finished serveur) ;
  t_tls_ms           début du ClientHello -> envoi du Finished client ;
  t_total_ms         premier SYN -> envoi du Finished client (TCP + TLS).
"""

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_config as cfg  # noqa: E402

SERVER_HOST = os.environ.get("SERVER_HOST", "tls-server")
CERTS = Path("/tls/certs")
IFACE = os.environ.get("TLS_IFACE", "eth0")
PORT_RANGE = f"{min(cfg.CERT_PROFILES.values())}-{max(cfg.CERT_PROFILES.values())}"


# --------------------------------------------------------------------------
# Capture
# --------------------------------------------------------------------------
class Capture:
    """tcpdump en arrière-plan, arrêté proprement par SIGTERM (flush du pcap)."""

    def __init__(self, pcap: Path):
        self.pcap = pcap
        self.proc = None

    def __enter__(self):
        self.pcap.parent.mkdir(parents=True, exist_ok=True)
        self.pcap.unlink(missing_ok=True)
        self.proc = subprocess.Popen(
            ["tcpdump", "-Z", "root", "-i", IFACE, "--immediate-mode", "-U",
             "-w", str(self.pcap),
             f"tcp portrange {PORT_RANGE}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        # Attendre que tcpdump écoute réellement (« listening on ... » sur stderr)
        # avant le premier SYN, sinon les premiers handshakes manquent à la capture.
        seen = []
        while True:
            line = self.proc.stderr.readline()
            if not line:
                raise RuntimeError("tcpdump n'a pas démarré :\n" + "".join(seen))
            seen.append(line)
            if "listening on" in line:
                break
        time.sleep(0.5)
        return self

    def __exit__(self, *exc):
        # Sans --immediate-mode, libpcap garde les derniers paquets dans le tampon
        # circulaire du noyau et SIGTERM les perd : la fin de capture serait tronquée.
        time.sleep(1.0)  # laisser passer les derniers segments (FIN, ACK)
        self.proc.send_signal(signal.SIGTERM)
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        return False


# --------------------------------------------------------------------------
# Handshake unique
# --------------------------------------------------------------------------
def s_client(group: str, profile: str, timeout: float = 30.0):
    port = cfg.CERT_PROFILES[profile]
    # group == "DEFAULT" : on laisse la liste de groupes par défaut d'OpenSSL.
    grp = [] if group == "DEFAULT" else ["-groups", group]
    cmd = ["openssl", "s_client",
           "-connect", f"{SERVER_HOST}:{port}",
           "-servername", "tls-server",
           "-tls1_3", *grp,
           "-CAfile", str(CERTS / profile / "root.crt"),
           "-verify_return_error", "-brief"]
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=timeout)
        out = p.stdout + p.stderr
        ok = p.returncode == 0 and "Verification: OK" in out
        return ok, out
    except subprocess.TimeoutExpired:
        return False, "timeout"


# --------------------------------------------------------------------------
# Analyse tshark
# --------------------------------------------------------------------------
TSHARK_FIELDS = [
    "frame.number", "frame.time_epoch", "frame.len", "tcp.stream",
    "ip.src", "tcp.srcport", "tcp.flags.syn", "tcp.flags.ack", "tcp.len",
    "tcp.analysis.retransmission", "tls.handshake.type",
    "tls.handshake.length", "tls.handshake.extensions_key_share_group",
]


def tshark_rows(pcap: Path):
    cmd = ["tshark", "-r", str(pcap), "-n",
           "-d", f"tcp.port=={PORT_RANGE},tls",
           "-o", "tcp.desegment_tcp_streams:TRUE",
           "-o", "tcp.reassemble_out_of_order:TRUE",
           "-o", "tls.desegment_ssl_records:TRUE",
           "-o", "tcp.relative_sequence_numbers:TRUE",
           "-T", "fields", "-E", "separator=\t",
           "-E", "occurrence=a", "-E", "aggregator=,"]
    for f in TSHARK_FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines():
        v = line.split("\t")
        v += [""] * (len(TSHARK_FIELDS) - len(v))
        r = dict(zip(TSHARK_FIELDS, v))
        rows.append({
            "n": int(r["frame.number"]),
            "t": float(r["frame.time_epoch"]),
            "flen": int(r["frame.len"]),
            "stream": int(r["tcp.stream"]) if r["tcp.stream"] else -1,
            # (adresse, port) source : distingue client et serveur même sur lo
            "src": (r["ip.src"], r["tcp.srcport"]),
            "syn": r["tcp.flags.syn"] in ("1", "True"),
            "ack": r["tcp.flags.ack"] in ("1", "True"),
            "len": int(r["tcp.len"] or 0),
            "retx": bool(r["tcp.analysis.retransmission"]),
            "hs_types": [int(x) for x in r["tls.handshake.type"].split(",") if x],
            "hs_lens": [int(x) for x in r["tls.handshake.length"].split(",") if x],
            "ks_groups": [int(x, 0) for x in
                          r["tls.handshake.extensions_key_share_group"].split(",") if x],
        })
    return rows


def analyse_stream(frames):
    """Métriques d'un flux TCP = un handshake. Renvoie None si incomplet."""
    frames.sort(key=lambda f: f["n"])
    syns = [f for f in frames if f["syn"] and not f["ack"]]
    if not syns:
        return None
    client = syns[0]["src"]
    t_syn = syns[0]["t"]

    def from_client(f):
        return f["src"] == client

    ch = next((f for f in frames if from_client(f) and 1 in f["hs_types"]), None)
    sh = next((f for f in frames if not from_client(f) and 2 in f["hs_types"]), None)
    if ch is None or sh is None:
        return None
    c_payload = [f for f in frames if from_client(f) and f["len"] > 0 and not f["retx"]]
    t_ch = c_payload[0]["t"]
    fin = next((f for f in c_payload if f["n"] > ch["n"]), None)
    if fin is None:
        return None
    window = [f for f in frames if f["n"] <= fin["n"]]
    s_flight = [f for f in window if not from_client(f) and f["len"] > 0
                and f["n"] > ch["n"] and not f["retx"]]

    ch_len = ch["hs_lens"][ch["hs_types"].index(1)] + 4
    sh_len = sh["hs_lens"][sh["hs_types"].index(2)] + 4
    group_code = sh["ks_groups"][0] if sh["ks_groups"] else None

    return {
        "client_hello_len": ch_len,
        "client_hello_segs": sum(1 for f in c_payload if f["n"] <= ch["n"]),
        "server_hello_len": sh_len,
        "negotiated_group_code": group_code,
        "negotiated_group": cfg.GROUP_CODES.get(group_code, hex(group_code or 0)),
        "hs_segments": len(window),
        "hs_payload_segments": sum(1 for f in window if f["len"] > 0),
        "hs_tcp_payload": sum(f["len"] for f in window if not f["retx"]),
        "hs_wire_bytes": sum(f["flen"] for f in window),
        "server_flight_bytes": sum(f["len"] for f in s_flight),
        "server_flight_segs": len(s_flight),
        "retransmissions": sum(1 for f in window if f["retx"]),
        "t_tls_ms": round((fin["t"] - t_ch) * 1000, 3),
        "t_total_ms": round((fin["t"] - t_syn) * 1000, 3),
    }


def analyse_pcap(pcap: Path):
    streams = {}
    for r in tshark_rows(pcap):
        if r["stream"] >= 0:
            streams.setdefault(r["stream"], []).append(r)
    out = []
    for sid in sorted(streams):
        m = analyse_stream(streams[sid])
        if m is not None:
            m["tcp_stream"] = sid
            out.append(m)
    return out


# --------------------------------------------------------------------------
# Sous-commandes
# --------------------------------------------------------------------------
def cmd_handshakes(a):
    pcap = Path(a.pcap)
    attempts, client_fail = a.n, 0
    with Capture(pcap):
        for _ in range(a.n):
            ok, _out = s_client(a.group, a.profile)
            client_fail += 0 if ok else 1
            time.sleep(0.05)
    hs = analyse_pcap(pcap)
    # Groupe attendu : --expect, sinon le premier de la liste proposée.
    expect = a.expect or a.group.split(":")[0].lstrip("*?")
    wrong_group = [h for h in hs if h["negotiated_group"] != expect]
    good = [h for h in hs if h["negotiated_group"] == expect]
    failures = attempts - len(good)
    result = {
        "group": a.group, "expected_group": expect, "profile": a.profile,
        "condition": a.tag, "rtt_ms": a.rtt, "loss_pct": a.loss,
        "attempts": attempts, "client_failures": client_fail,
        "wrong_group": len(wrong_group), "failures": failures,
        "pcap": str(pcap.relative_to("/tls")) if str(pcap).startswith("/tls") else str(pcap),
        "handshakes": good,
    }
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(result, indent=1))
    print(f"[{a.tag}] {a.group:18s} {a.profile:10s} ok={len(good)}/{attempts}"
          + (f" (groupe inattendu: {len(wrong_group)})" if wrong_group else ""))
    if failures > 0.1 * attempts:
        sys.exit(f"trop d'échecs pour {a.group}/{a.profile}/{a.tag}")


STIME_RE = re.compile(r"(\d+) connections in ([\d.]+)s;\s*([\d.]+) connections/user sec")
STIME_REAL_RE = re.compile(r"(\d+) connections in (\d+) real seconds")


def openssl_conf_for(group: str) -> str:
    """s_time n'a pas d'option -groups : on impose le groupe via OPENSSL_CONF."""
    fd, path = tempfile.mkstemp(suffix=".cnf")
    with os.fdopen(fd, "w") as f:
        f.write("openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_sect\n"
                "[ssl_sect]\nsystem_default = sys_default\n"
                f"[sys_default]\nMinProtocol = TLSv1.3\nGroups = {group}\n")
    return path


def cmd_stime(a):
    port = cfg.CERT_PROFILES[a.profile]
    conf = openssl_conf_for(a.group)
    env = dict(os.environ, OPENSSL_CONF=conf)
    # Vérifie d'abord que la configuration impose bien le groupe voulu.
    chk = subprocess.run(["openssl", "s_client", "-connect", f"{SERVER_HOST}:{port}",
                          "-brief"], stdin=subprocess.DEVNULL, capture_output=True,
                         text=True, env=env, timeout=30)
    txt = chk.stdout + chk.stderr
    # s_client -brief affiche « Negotiated TLS1.3 group: X » pour les groupes
    # ML-KEM et « Peer Temp Key: X25519 / ECDH, prime256v1 » pour les classiques.
    m = re.search(r"Negotiated TLS1.3 group:\s*([\w-]+)", txt)
    t = re.search(r"Peer Temp Key:\s*([^\n]+)", txt)
    if m:
        seen = m.group(1)
    elif t and "X25519" in t.group(1):
        seen = "X25519"
    elif t and "prime256v1" in t.group(1):
        seen = "P-256"
    else:
        seen = "?"
    if seen != a.group:
        sys.exit(f"s_time : groupe négocié {seen!r} au lieu de {a.group!r}\n{txt}")
    runs = []
    for _ in range(a.reps):
        p = subprocess.run(["openssl", "s_time", "-connect", f"{SERVER_HOST}:{port}",
                            "-new", "-time", str(a.seconds)],
                           capture_output=True, text=True, env=env)
        real = STIME_REAL_RE.search(p.stdout)
        if not real:
            sys.exit(f"s_time a échoué ({a.group}) :\n{p.stdout}\n{p.stderr}")
        n, secs = int(real.group(1)), int(real.group(2))
        runs.append({"connections": n, "seconds": secs,
                     "handshakes_per_s": round(n / secs, 2)})
    os.unlink(conf)
    res = {"group": a.group, "profile": a.profile, "condition": a.tag,
           "rtt_ms": a.rtt, "loss_pct": a.loss, "check_output_group": seen,
           "runs": runs}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(res, indent=1))
    print(f"[stime {a.tag}] {a.group:18s} {a.profile:10s} "
          + " ".join(str(r["handshakes_per_s"]) for r in runs) + " hs/s")


SPEED_ALGS = {
    # nom affiché : (argument openssl speed, nature)
    "X25519": ("ecdhx25519", "kex"),
    "P-256": ("ecdhp256", "kex"),
    "ML-KEM-768": ("ML-KEM-768", "kem"),
    "X25519MLKEM768": ("X25519MLKEM768", "kem"),
    "SecP256r1MLKEM768": ("SecP256r1MLKEM768", "kem"),
    "ECDSA-P256": ("ecdsap256", "sig"),
    "RSA-2048": ("rsa2048", "sig"),
    "ML-DSA-44": ("ML-DSA-44", "sig"),
    "ML-DSA-65": ("ML-DSA-65", "sig"),
    "ML-DSA-87": ("ML-DSA-87", "sig"),
}


def cmd_speed(a):
    res = []
    for name, (arg, kind) in SPEED_ALGS.items():
        for rep in range(a.reps):
            p = subprocess.run(["openssl", "speed", "-mr", "-seconds", str(a.seconds), arg],
                               capture_output=True, text=True)
            f = [l for l in p.stdout.splitlines() if l.startswith("+F")]
            if not f:
                sys.exit(f"openssl speed {arg} : pas de résultat\n{p.stderr}")
            # Formats -mr : +F5:i:bits:op/s:s/op (ECDH)  +F4:i:bits:sign/s:verify/s (ECDSA)
            #               +F9:i:keygen/s:encaps/s:decaps/s (KEM)
            #               +F10:i:keygen/s:sign/s:verify/s (signatures « nouvelle API »)
            tag, *fields = f[-1].split(":")
            vals = [float(x) for x in fields[1:]]
            row = {"alg": name, "kind": kind, "rep": rep + 1}
            if tag == "+F5":
                row["derive_per_s"] = vals[1]
            elif tag == "+F4":
                row.update(sign_per_s=vals[1], verify_per_s=vals[2])
            elif tag == "+F9":
                row.update(keygen_per_s=vals[0], encaps_per_s=vals[1], decaps_per_s=vals[2])
            elif tag == "+F10":
                row.update(keygen_per_s=vals[0], sign_per_s=vals[1], verify_per_s=vals[2])
            else:
                sys.exit(f"format openssl speed inattendu : {f[-1]}")
            res.append(row)
            print(row)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(res, indent=1))


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("handshakes", "stime"):
        p = sub.add_parser(name)
        p.add_argument("--group", required=True)
        p.add_argument("--profile", default=cfg.DEFAULT_PROFILE, choices=cfg.CERT_PROFILES)
        p.add_argument("--tag", default="rtt0")
        p.add_argument("--rtt", type=float, default=0)
        p.add_argument("--loss", type=float, default=0)
        p.add_argument("--out", required=True)
    sub.choices["handshakes"].add_argument("--n", type=int, default=cfg.REPS_LATENCY)
    sub.choices["handshakes"].add_argument("--pcap", required=True)
    sub.choices["handshakes"].add_argument("--expect", help="groupe attendu dans le ServerHello")
    sub.choices["stime"].add_argument("--seconds", type=int, default=cfg.STIME_SECONDS)
    sub.choices["stime"].add_argument("--reps", type=int, default=cfg.STIME_REPS)
    p = sub.add_parser("speed")
    p.add_argument("--seconds", type=int, default=3)
    p.add_argument("--reps", type=int, default=3)
    p.add_argument("--out", required=True)
    a = ap.parse_args()
    if a.cmd != "speed" and not shutil.which("tshark"):
        sys.exit("tshark introuvable : lancer ce script dans le conteneur client")
    {"handshakes": cmd_handshakes, "stime": cmd_stime, "speed": cmd_speed}[a.cmd](a)


if __name__ == "__main__":
    main()
