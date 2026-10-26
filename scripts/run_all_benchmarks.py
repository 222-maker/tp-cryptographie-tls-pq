#!/usr/bin/env python3
"""
Orchestration complète du banc de mesure TLS 1.3 Post-Quantique
Sujet 7 - Sections 7.1 & 7.2

Exécute séquentiellement :
1. Génération et vérification des certificats X.509
2. Mesure sur le fil des paquets (ClientHello, ServerHello, Segments TCP, MTU)
3. Campagne de benchmark de latence, débit et dispersion avec tc netem
4. Analyse des métriques et rendu des graphiques vectoriels (SVG/PNG)
"""

import sys
import subprocess
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = BASE_DIR / "scripts"
ANALYSIS_DIR = BASE_DIR / "analysis"
RESULTS_DIR = BASE_DIR / "results"

def run_step(step_num, title, script_path):
    print(f"\n=======================================================")
    print(f"[{step_num}/4] {title}")
    print(f"=======================================================")
    res = subprocess.run([sys.executable, str(script_path)], cwd=str(BASE_DIR))
    if res.returncode != 0:
        print(f"[ERREUR] Échec de l'étape {step_num}: {script_path.name}", file=sys.stderr)
        return False
    return True

def main():
    print("#######################################################")
    print("#  BANC DE MESURE REPRODUCTIBLE : TLS 1.3 POST-QUANTIQUE #")
    print("#  Sujet 7 - Cryptographie Appliquée                   #")
    print("#######################################################")

    # 1. Certificats
    if not run_step(1, "Génération des Certificats X.509", SCRIPTS_DIR / "generate_certs.py"):
        sys.exit(1)

    # 2. Mesure des tailles de paquets et détection de MTU
    if not run_step(2, "Mesure sur le fil (ClientHello, ServerHello, MTU)", SCRIPTS_DIR / "measure_packet_sizes.py"):
        sys.exit(1)

    # 3. Benchmark de latence et dispersion
    if not run_step(3, "Benchmark de performance (Latence & Débit sous tc netem)", SCRIPTS_DIR / "benchmark_latency.py"):
        sys.exit(1)

    # 4. Génération des graphiques
    if not run_step(4, "Génération des graphiques et courbes statistiques", ANALYSIS_DIR / "generate_plots.py"):
        sys.exit(1)

    print("\n#######################################################")
    print("# [SUCCÈS] TOUTES LES MESURES ONT ÉTÉ EXÉCUTÉES !     #")
    print(f"# Fichiers de résultats disponibles dans:             #")
    print(f"# -> {RESULTS_DIR}                                   #")
    print(f"# -> {RESULTS_DIR / 'plots'}                          #")
    print("#######################################################\n")

if __name__ == "__main__":
    main()
