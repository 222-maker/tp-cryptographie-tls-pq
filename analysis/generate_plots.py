#!/usr/bin/env python3
"""
Synthèse statistique et courbes du banc TLS 1.3 post-quantique (sujet 7, §7.2).

Lit UNIQUEMENT les mesures produites par scripts/run_all_benchmarks.py
(results/{sizes,latency,certs,throughput}/*.json, results/speed.json) et écrit :

  results/summary_*.csv        une ligne par configuration, avec la dispersion
                               (médiane, quartiles, p5/p95, écart-type, n) ;
  results/dataset_stats.json   volume du jeu de données : handshakes réussis,
                               échecs, ce qui a été mesuré et ce qui ne l'a pas été ;
  results/plots/*.svg          courbes vectorielles (incluables dans le rapport).

Python standard uniquement (aucune dépendance) : le script tourne dans le
conteneur client comme sur l'hôte. Une configuration absente (par exemple les
conditions netem quand le noyau ne fournit pas sch_netem) est simplement omise
des courbes et signalée dans dataset_stats.json.
"""

import csv
import json
import statistics as st
import sys
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import bench_config as cfg  # noqa: E402

RES = ROOT / "results"
PLOTS = RES / "plots"

GROUPS = [g for g, _ in cfg.GROUPS]
# Couleur et forme suivent l'entité (le groupe), jamais son rang.
COLOR = {
    "X25519": "#257de0", "P-256": "#f47230", "X25519MLKEM768": "#00b894",
    "SecP256r1MLKEM768": "#f2a600", "MLKEM768": "#ee7fac",
}
MARKER = {"X25519": "circle", "P-256": "square", "X25519MLKEM768": "diamond",
          "SecP256r1MLKEM768": "triangle", "MLKEM768": "cross"}
DASH = {"X25519": "", "P-256": "", "X25519MLKEM768": "6,3",
        "SecP256r1MLKEM768": "6,3", "MLKEM768": "2,3"}
NEUTRAL = "#257de0"
TEXT, TEXT2, GRID, AXIS, SURFACE = "#191919", "#666666", "#e6e6e6", "#999999", "#ffffff"
PROFILE_LABEL = {"ecdsa-p256": "ECDSA P-256", "rsa2048": "RSA-2048", "mldsa44": "ML-DSA-44",
                 "mldsa65": "ML-DSA-65", "mldsa87": "ML-DSA-87"}
PROFILES = ["ecdsa-p256", "rsa2048", "mldsa44", "mldsa65", "mldsa87"]


# --------------------------------------------------------------------------
# Statistiques
# --------------------------------------------------------------------------
def pct(xs, p):
    """Percentile par interpolation linéaire (méthode « inclusive »)."""
    xs = sorted(xs)
    if not xs:
        return float("nan")
    k = (len(xs) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def describe(xs):
    return {
        "n": len(xs), "median": pct(xs, 50), "q1": pct(xs, 25), "q3": pct(xs, 75),
        "p5": pct(xs, 5), "p95": pct(xs, 95), "mean": st.mean(xs) if xs else float("nan"),
        "std": st.stdev(xs) if len(xs) > 1 else 0.0, "min": min(xs) if xs else float("nan"),
        "max": max(xs) if xs else float("nan"),
    }


def load(pattern):
    out = []
    for f in sorted(RES.glob(pattern)):
        d = json.loads(f.read_text())
        d["_file"] = str(f.relative_to(ROOT))
        out.append(d)
    return out


def write_csv(name, rows):
    if not rows:
        return
    path = RES / name
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        for r in rows:
            w.writerow({k: (round(v, 3) if isinstance(v, float) else v) for k, v in r.items()})
    print(f"[csv] {path.relative_to(ROOT)}")


# --------------------------------------------------------------------------
# Mini-bibliothèque SVG
# --------------------------------------------------------------------------
class Svg:
    def __init__(self, w, h, title, subtitle=""):
        self.w, self.h = w, h
        self.parts = [
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" '
            f'width="{w}" height="{h}" font-family="Helvetica, Arial, sans-serif">',
            f'<title>{escape(title)}</title>',
            f'<rect width="{w}" height="{h}" fill="{SURFACE}"/>',
            f'<text x="16" y="26" font-size="16" font-weight="bold" fill="{TEXT}">{escape(title)}</text>',
        ]
        if subtitle:
            self.parts.append(f'<text x="16" y="46" font-size="12" fill="{TEXT2}">{escape(subtitle)}</text>')

    def add(self, s):
        self.parts.append(s)

    def text(self, x, y, s, size=11, anchor="start", color=TEXT2, weight="normal", rotate=None):
        tr = f' transform="rotate({rotate} {x:.1f} {y:.1f})"' if rotate else ""
        self.add(f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" text-anchor="{anchor}" '
                 f'fill="{color}" font-weight="{weight}"{tr}>{escape(str(s))}</text>')

    def line(self, x1, y1, x2, y2, color=AXIS, width=1, dash=""):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
                 f'stroke="{color}" stroke-width="{width}"{d}/>')

    def marker(self, kind, x, y, color, r=4.5):
        ring = f'stroke="{SURFACE}" stroke-width="1.5"'
        if kind == "circle":
            self.add(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r}" fill="{color}" {ring}/>')
        elif kind == "square":
            self.add(f'<rect x="{x - r:.1f}" y="{y - r:.1f}" width="{2 * r}" height="{2 * r}" fill="{color}" {ring}/>')
        elif kind == "diamond":
            self.add(f'<polygon points="{x:.1f},{y - r - 1:.1f} {x + r + 1:.1f},{y:.1f} {x:.1f},{y + r + 1:.1f} '
                     f'{x - r - 1:.1f},{y:.1f}" fill="{color}" {ring}/>')
        elif kind == "triangle":
            self.add(f'<polygon points="{x:.1f},{y - r - 1:.1f} {x + r + 1:.1f},{y + r:.1f} '
                     f'{x - r - 1:.1f},{y + r:.1f}" fill="{color}" {ring}/>')
        else:  # cross
            self.add(f'<path d="M{x - r:.1f},{y - r:.1f}L{x + r:.1f},{y + r:.1f}M{x - r:.1f},{y + r:.1f}'
                     f'L{x + r:.1f},{y - r:.1f}" stroke="{color}" stroke-width="2.5"/>')

    def bar(self, x, y0, y1, w, color):
        """Barre ancrée sur la ligne de base y0, coins arrondis (4 px) à l'extrémité."""
        top, h = min(y0, y1), abs(y0 - y1)
        r = min(4, h / 2, w / 2)
        self.add(f'<path d="M{x:.1f},{y0:.1f}V{top + r:.1f}Q{x:.1f},{top:.1f} {x + r:.1f},{top:.1f}'
                 f'H{x + w - r:.1f}Q{x + w:.1f},{top:.1f} {x + w:.1f},{top + r:.1f}V{y0:.1f}Z" fill="{color}"/>')

    def legend(self, x, y, items):
        """items : [(libellé, couleur, marqueur)] sur une ligne."""
        for label, color, mk in items:
            self.line(x, y - 4, x + 18, y - 4, color, 2)
            if mk:
                self.marker(mk, x + 9, y - 4, color, 3.5)
            self.text(x + 24, y, label, 11, color=TEXT)
            x += 34 + 6.6 * len(label)

    def save(self, name):
        self.add("</svg>")
        PLOTS.mkdir(parents=True, exist_ok=True)
        (PLOTS / name).write_text("\n".join(self.parts), encoding="utf-8")
        print(f"[svg] results/plots/{name}")


class Axes:
    """Repère cartésien : x catégoriel ou numérique, y numérique (axe unique)."""

    def __init__(self, svg, x0, y0, w, h, ymax, ylabel, ymin=0, xmin=None, xmax=None,
                 ticks=5, fmt="{:g}"):
        self.s, self.x0, self.y0, self.w, self.h = svg, x0, y0, w, h
        self.ymin, self.ymax, self.xmin, self.xmax = ymin, ymax, xmin, xmax
        for i in range(ticks + 1):
            v = ymin + (ymax - ymin) * i / ticks
            y = self.Y(v)
            svg.line(x0, y, x0 + w, y, GRID)
            svg.text(x0 - 8, y + 4, fmt.format(v), 10, "end")
        svg.line(x0, y0 + h, x0 + w, y0 + h, AXIS)
        svg.text(x0 - 48, y0 + h / 2, ylabel, 11, "middle", TEXT, rotate=-90)

    def Y(self, v):
        return self.y0 + self.h - (v - self.ymin) / (self.ymax - self.ymin) * self.h

    def X(self, v):
        return self.x0 + (v - self.xmin) / (self.xmax - self.xmin) * self.w


def nice_max(v):
    if v <= 0:
        return 1
    import math
    e = 10 ** math.floor(math.log10(v))
    for m in (1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10):
        if m * e >= v:
            return m * e
    return 10 * e


def grouped_bars(name, title, subtitle, cats, series, ylabel, refs=(), err=None, fmt="{:g}",
                 cat_label=lambda c: c, value_fmt="{:.0f}"):
    """series : [(libellé, couleur, [valeurs par catégorie])]
    err : même forme que series, [(bas, haut)] pour une barre d'erreur.
    refs : [(valeur, libellé)] lignes de référence horizontales."""
    W, H = 860, 440
    s = Svg(W, H, title, subtitle)
    vmax = max([v for _, _, vs in series for v in vs if v is not None]
               + [r for r, _ in refs]
               + ([hi for e in (err or []) for _, hi in e if hi is not None]))
    ax = Axes(s, 80, 80, W - 110, H - 160, nice_max(vmax * 1.08), ylabel, fmt=fmt)
    gw = ax.w / len(cats)
    bw = min(46, gw * 0.75 / len(series))
    for i, c in enumerate(cats):
        cx = ax.x0 + gw * (i + 0.5)
        for j, (_, color, vs) in enumerate(series):
            v = vs[i]
            if v is None:
                continue
            x = cx - bw * len(series) / 2 + j * bw + 1
            s.bar(x, ax.Y(0), ax.Y(v), bw - 2, color)
            if err and err[j][i] is not None:
                lo, hi = err[j][i]
                xm = x + (bw - 2) / 2
                s.line(xm, ax.Y(lo), xm, ax.Y(hi), TEXT, 1.2)
                s.line(xm - 4, ax.Y(lo), xm + 4, ax.Y(lo), TEXT, 1.2)
                s.line(xm - 4, ax.Y(hi), xm + 4, ax.Y(hi), TEXT, 1.2)
            if len(series) <= 2:
                top = v
                if err and err[j][i] is not None:
                    top = max(v, err[j][i][1])
                s.text(x + (bw - 2) / 2, ax.Y(top) - 5, value_fmt.format(v), 10, "middle", TEXT)
        s.text(cx, ax.y0 + ax.h + 18, cat_label(c), 11, "middle", TEXT)
    for v, label in refs:
        s.line(ax.x0, ax.Y(v), ax.x0 + ax.w, ax.Y(v), "#ec4647", 1.5, "6,4")
        s.text(ax.x0 + 4, ax.Y(v) - 5, label, 10, "start", TEXT)
    if len(series) > 1:
        s.legend(ax.x0, H - 22, [(l, c, None) for l, c, _ in series])
    s.save(name)


# --------------------------------------------------------------------------
# 1. Coût sur le fil
# --------------------------------------------------------------------------
def sizes():
    rows = []
    for d in load("sizes/*.json"):
        hs = d["handshakes"]
        if not hs:
            continue
        label = d["group"] if d["group"] in GROUPS else f"scénario {Path(d['_file']).stem[9:]}"
        row = {"configuration": label, "offered_groups": d["group"],
               "negotiated_group": hs[0]["negotiated_group"], "n": len(hs),
               "failures": d["failures"]}
        for k in ("client_hello_len", "client_hello_segs", "server_hello_len", "hs_segments",
                  "hs_payload_segments", "hs_tcp_payload", "hs_wire_bytes",
                  "server_flight_bytes", "server_flight_segs"):
            vals = [h[k] for h in hs]
            row[k] = st.median(vals)
            if min(vals) != max(vals):
                row[k + "_min"], row[k + "_max"] = min(vals), max(vals)
        rows.append(row)
    order = {g: i for i, g in enumerate(GROUPS)}
    rows.sort(key=lambda r: order.get(r["configuration"], 99))
    write_csv("summary_sizes.csv", [{k: r.get(k) for k in rows[0]} for r in rows] if rows else [])
    if not rows:
        return rows
    cats = [r["configuration"] for r in rows]
    short = lambda c: (c.replace("scénario ", "")
                       .replace("defaut-openssl", "défaut OpenSSL\n(2 key_share)")
                       .replace("3-keyshares", "3 key_share").replace("SecP256r1", "P256"))
    grouped_bars(
        "plot_message_sizes.svg", "Taille du ClientHello et du ServerHello",
        "Message handshake, en-tête inclus. Ligne : MSS TCP (1460 o) au-delà duquel le ClientHello "
        "occupe 2 segments.",
        cats, [("ClientHello", "#257de0", [r["client_hello_len"] for r in rows]),
               ("ServerHello", "#f47230", [r["server_hello_len"] for r in rows])],
        "octets", refs=[(1460, "MSS 1460 o")], cat_label=lambda c: short(c).split("\n")[0])
    grouped_bars(
        "plot_handshake_volume.svg", "Volume total du handshake (SYN → Finished client)",
        "Charge utile TCP dans les deux sens, certificat ECDSA P-256.",
        cats, [("octets TLS", NEUTRAL, [r["hs_tcp_payload"] for r in rows])],
        "octets", cat_label=lambda c: short(c).split("\n")[0])
    grouped_bars(
        "plot_tcp_segments.svg", "Segments TCP avant la fin du handshake",
        "Tous les segments du SYN au Finished client (ACK purs compris) et segments du seul ClientHello.",
        cats, [("tous les segments", "#257de0", [r["hs_segments"] for r in rows]),
               ("segments du ClientHello", "#f47230", [r["client_hello_segs"] for r in rows])],
        "segments", cat_label=lambda c: short(c).split("\n")[0])
    return rows


# --------------------------------------------------------------------------
# 2. Latence selon le RTT et la perte
# --------------------------------------------------------------------------
def latency():
    rows = []
    for d in load("latency/*.json"):
        tot = [h["t_total_ms"] for h in d["handshakes"]]
        tls = [h["t_tls_ms"] for h in d["handshakes"]]
        if not tot:
            continue
        a, b = describe(tot), describe(tls)
        rows.append({"condition": d["condition"], "rtt_ms": d["rtt_ms"], "loss_pct": d["loss_pct"],
                     "group": d["group"], "n": a["n"], "failures": d["failures"],
                     **{f"total_{k}": v for k, v in a.items() if k != "n"},
                     **{f"tls_{k}": v for k, v in b.items() if k != "n"},
                     "retransmissions": sum(h["retransmissions"] for h in d["handshakes"])})
    rows.sort(key=lambda r: (r["loss_pct"], r["rtt_ms"], GROUPS.index(r["group"])))
    write_csv("summary_latency.csv", rows)

    noloss = [r for r in rows if r["loss_pct"] == 0]
    rtts = sorted({r["rtt_ms"] for r in noloss})
    if len(rtts) >= 2:
        # Latence relative au RTT : on trace (médiane - RTT x nb d'allers-retours attendu)
        # n'aurait pas de sens général ; on trace la médiane brute, axe unique.
        W, H = 860, 470
        s = Svg(W, H, "Latence du handshake (SYN → Finished client) selon le RTT",
                "Médiane et intervalle interquartile, "
                f"{cfg.REPS_LATENCY} handshakes par point, sans perte, certificat ECDSA P-256.")
        ymax = nice_max(max(r["total_q3"] for r in noloss) * 1.05)
        ax = Axes(s, 80, 80, W - 250, H - 150, ymax, "latence (ms)", xmin=0, xmax=max(rtts))
        for v in rtts:
            s.text(ax.X(v), ax.y0 + ax.h + 18, f"{v:g}", 10, "middle")
        s.text(ax.x0 + ax.w / 2, ax.y0 + ax.h + 38, "RTT ajouté par netem (ms)", 11, "middle", TEXT)
        for gi, g in enumerate(GROUPS):
            pts = sorted((r["rtt_ms"], r) for r in noloss if r["group"] == g)
            if not pts:
                continue
            off = (gi - 2) * 3  # léger décalage horizontal pour que les barres ne se masquent pas
            path = " ".join(f"{'M' if i == 0 else 'L'}{ax.X(x) + off:.1f},{ax.Y(r['total_median']):.1f}"
                            for i, (x, r) in enumerate(pts))
            dash = f' stroke-dasharray="{DASH[g]}"' if DASH[g] else ""
            s.add(f'<path d="{path}" fill="none" stroke="{COLOR[g]}" stroke-width="2"{dash}/>')
            for x, r in pts:
                s.line(ax.X(x) + off, ax.Y(r["total_q1"]), ax.X(x) + off, ax.Y(r["total_q3"]), COLOR[g], 1.5)
                s.marker(MARKER[g], ax.X(x) + off, ax.Y(r["total_median"]), COLOR[g])
            # étiquette directe en bout de courbe
            x, r = pts[-1]
            s.text(ax.X(x) + 12, ax.Y(r["total_median"]) + 4 + (gi - 2) * 11, g, 10, color=TEXT)
        s.legend(ax.x0, H - 18, [(g, COLOR[g], MARKER[g]) for g in GROUPS])
        s.save("plot_latency_vs_rtt.svg")

    lossy = [r for r in rows if r["rtt_ms"] == 50]
    losses = sorted({r["loss_pct"] for r in lossy})
    if len(losses) >= 2:
        cats = [f"perte {l:g} %" for l in losses]
        ser, err = [], []
        for g in GROUPS:
            vals, e = [], []
            for l in losses:
                r = next((r for r in lossy if r["group"] == g and r["loss_pct"] == l), None)
                vals.append(r["total_median"] if r else None)
                e.append((r["total_q1"], r["total_p95"]) if r else None)
            ser.append((g, COLOR[g], vals))
            err.append(e)
        grouped_bars("plot_latency_loss.svg", "Latence du handshake à RTT 50 ms selon la perte",
                     "Barre : médiane. Trait : du premier quartile au 95e percentile "
                     "(la perte allonge surtout la queue de distribution).",
                     cats, ser, "latence (ms)", err=err)
    return rows


# --------------------------------------------------------------------------
# 3. Certificats : taille de chaîne et premier RTT
# --------------------------------------------------------------------------
def certs():
    der = {}
    p = RES / "certs" / "cert_der_sizes.json"
    if p.exists():
        der = json.loads(p.read_text())
    rows = []
    for d in load("certs/rtt*.json"):
        hs = d["handshakes"]
        if not hs:
            continue
        a = describe([h["t_total_ms"] for h in hs])
        prof = d["profile"]
        rows.append({"profile": prof, "rtt_ms": d["rtt_ms"], "group": d["group"], "n": a["n"],
                     "failures": d["failures"],
                     "leaf_der": der.get(prof, {}).get("leaf"),
                     "intermediate_der": der.get(prof, {}).get("intermediate"),
                     "chain_sent_der": (der[prof]["leaf"] + der[prof]["intermediate"]) if prof in der else None,
                     "server_flight_bytes": st.median(h["server_flight_bytes"] for h in hs),
                     "server_flight_segs": st.median(h["server_flight_segs"] for h in hs),
                     "hs_segments": st.median(h["hs_segments"] for h in hs),
                     **{f"total_{k}": v for k, v in a.items() if k != "n"}})
    rows.sort(key=lambda r: (r["rtt_ms"], PROFILES.index(r["profile"])))
    write_csv("summary_certs.csv", rows)
    base = [r for r in rows if r["rtt_ms"] == 0] or rows
    if base:
        grouped_bars("plot_cert_chain_impact.svg",
                     "Vol du serveur selon le certificat (X25519MLKEM768)",
                     "ServerHello … Finished serveur, mesuré dans la capture. Ligne : fenêtre de congestion "
                     "initiale (10 × 1448 o).",
                     [r["profile"] for r in base],
                     [("vol du serveur", NEUTRAL, [r["server_flight_bytes"] for r in base])],
                     "octets", refs=[(10 * 1448, "initcwnd = 10 segments")],
                     cat_label=lambda c: PROFILE_LABEL[c])
    rtts = sorted({r["rtt_ms"] for r in rows})
    if rtts:
        ser, err = [], []
        palette = ["#257de0", "#f47230", "#00b894"]
        for i, rtt in enumerate(rtts):
            vals, e = [], []
            for prof in PROFILES:
                r = next((r for r in rows if r["profile"] == prof and r["rtt_ms"] == rtt), None)
                vals.append(r["total_median"] if r else None)
                e.append((r["total_q1"], r["total_q3"]) if r else None)
            ser.append((f"RTT {rtt:g} ms", palette[i % 3], vals))
            err.append(e)
        grouped_bars("plot_cert_latency.svg",
                     "Latence du handshake selon le certificat (X25519MLKEM768)",
                     "Médiane et intervalle interquartile. Un vol serveur > initcwnd coûte un RTT de plus.",
                     PROFILES, ser, "latence (ms)", err=err, cat_label=lambda c: PROFILE_LABEL[c],
                     value_fmt="{:.1f}")
    return rows


# --------------------------------------------------------------------------
# 4. Débit et coût de calcul
# --------------------------------------------------------------------------
def throughput():
    rows = []
    for d in load("throughput/*.json"):
        v = [r["handshakes_per_s"] for r in d["runs"]]
        a = describe(v)
        rows.append({"condition": d["condition"], "rtt_ms": d["rtt_ms"], "loss_pct": d["loss_pct"],
                     "group": d["group"], "profile": d["profile"], "runs": a["n"],
                     "hs_per_s_mean": a["mean"], "hs_per_s_std": a["std"],
                     "hs_per_s_min": a["min"], "hs_per_s_max": a["max"]})
    rows.sort(key=lambda r: (r["loss_pct"], r["rtt_ms"], r["profile"], r["group"]))
    write_csv("summary_throughput.csv", rows)
    conds = [c for c in cfg.STIME_CONDITIONS
             if any(r["condition"] == c and r["profile"] == cfg.DEFAULT_PROFILE for r in rows)]
    if conds:
        ser, err = [], []
        for g in GROUPS:
            vals, e = [], []
            for c in conds:
                r = next((r for r in rows if r["condition"] == c and r["group"] == g
                          and r["profile"] == cfg.DEFAULT_PROFILE), None)
                vals.append(r["hs_per_s_mean"] if r else None)
                e.append((r["hs_per_s_mean"] - r["hs_per_s_std"], r["hs_per_s_mean"] + r["hs_per_s_std"])
                         if r else None)
            ser.append((g, COLOR[g], vals))
            err.append(e)
        grouped_bars("plot_throughput.svg", "Débit séquentiel en handshakes complets par seconde",
                     f"openssl s_time -new, {cfg.STIME_SECONDS} s par mesure, moyenne ± écart-type "
                     f"sur {cfg.STIME_REPS} mesures, certificat ECDSA P-256.",
                     conds, ser, "handshakes / s", err=err)
    return rows


def speed():
    p = RES / "speed.json"
    if not p.exists():
        return []
    data = json.loads(p.read_text())
    rows = []
    for alg in dict.fromkeys(r["alg"] for r in data):
        rs = [r for r in data if r["alg"] == alg]
        row = {"alg": alg, "kind": rs[0]["kind"], "reps": len(rs)}
        for k in ("derive_per_s", "keygen_per_s", "encaps_per_s", "decaps_per_s",
                  "sign_per_s", "verify_per_s"):
            vals = [r[k] for r in rs if k in r]
            if vals:
                row[k] = st.mean(vals)
                row[k + "_std"] = st.stdev(vals) if len(vals) > 1 else 0.0
                # coût en microsecondes par opération
                row[k.replace("_per_s", "_us")] = 1e6 / st.mean(vals)
        rows.append(row)
    keys = list(dict.fromkeys(k for r in rows for k in r))
    write_csv("summary_speed.csv", [{k: r.get(k) for k in keys} for r in rows])

    # Coût côté client d'un échange de clé : keygen + décapsulation (KEM) ou
    # 2 opérations (génération de clé éphémère + dérivation) pour ECDH.
    kex = []
    for r in rows:
        if r["kind"] == "kem":
            kex.append((r["alg"], r["keygen_us"] + r["decaps_us"], r["encaps_us"]))
        elif r["kind"] == "kex":
            kex.append((r["alg"], 2 * r["derive_us"], 2 * r["derive_us"]))
    if kex:
        grouped_bars("plot_crypto_cost.svg", "Coût de calcul de l'échange de clé (openssl speed)",
                     "Client : génération + décapsulation (KEM) ou 2 multiplications scalaires (ECDH, "
                     "approximation). Serveur : encapsulation.",
                     [k[0] for k in kex], [("client", "#257de0", [k[1] for k in kex]),
                                           ("serveur", "#f47230", [k[2] for k in kex])],
                     "µs par handshake", cat_label=lambda c: c.replace("SecP256r1", "P256"),
                     value_fmt="{:.0f}")
    return rows


# --------------------------------------------------------------------------
# Statistiques du jeu de données
# --------------------------------------------------------------------------
def dataset_stats(sz, lat, crt, thr):
    def count(pattern):
        files = load(pattern)
        return {"configurations": len(files),
                "handshakes_reussis": sum(len(d.get("handshakes", [])) for d in files),
                "tentatives": sum(d.get("attempts", 0) for d in files),
                "echecs": sum(d.get("failures", 0) for d in files)}

    measured = {(r["rtt_ms"], r["loss_pct"]) for r in lat}
    missing = [c["name"] for c in cfg.NET_CONDITIONS
               if (c["rtt_ms"], c["loss_pct"]) not in measured]
    stats = {
        "campagne_cout_sur_le_fil": count("sizes/*.json"),
        "campagne_latence": count("latency/*.json"),
        "campagne_certificats": count("certs/rtt*.json"),
        "campagne_debit": {"configurations": len(thr),
                           "mesures_s_time": sum(r["runs"] for r in thr)},
        "conditions_netem_non_mesurees": missing,
        "contenu": "Handshakes TLS 1.3 complets entre deux conteneurs (même hôte, pont Docker, "
                   "MTU 1500), un processus s_client par handshake, capture côté client.",
        "hors_perimetre": [
            "pas de reprise de session (PSK) ni de 0-RTT : uniquement des handshakes complets",
            "pas de vrai réseau physique : RTT et pertes émulés par tc netem",
            "client OpenSSL uniquement : les ClientHello de navigateurs (GREASE, ECH, ...) "
            "ne sont pas reproduits",
            "débit séquentiel (un client à la fois) : la capacité multi-cœur du serveur n'est pas mesurée",
        ],
    }
    (RES / "dataset_stats.json").write_text(json.dumps(stats, indent=1, ensure_ascii=False))
    print("[json] results/dataset_stats.json")


def main():
    sz, lat, crt = sizes(), latency(), certs()
    thr = throughput()
    speed()
    dataset_stats(sz, lat, crt, thr)


if __name__ == "__main__":
    main()
