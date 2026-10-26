# TP Cryptographie Appliquée : Migration Post-Quantique de TLS 1.3 (Sujet 7)

Ce dépôt contient le banc de mesure reproductible et les campagnes expérimentales pour évaluer le coût réel du passage à la cryptographie post-quantique dans **TLS 1.3** (OpenSSL 3.5+).

---

## 👥 Répartition des Tâches du Binôme

Conformément aux exigences du sujet 7, le travail est réparti équitablement en 2 volets complémentaires :

### 🔹 Partie 1 : Banc de Mesure, Coût sur le fil et Performances (Notre Branche)
*Branche Git : `feature/banc-mesures-et-performances`*
1. **Infrastructure & Reproductibilité (7.1)** :
   - Conteneurisation OpenSSL 3.5+ avec outils réseau (`tc netem`, `tcpdump`, `tshark`, `python3`).
   - Automatisation complète de génération des autorités de certification (Root CA) et certificats X.509 (ECDSA P-256, RSA 2048/4096, ML-DSA).
2. **Coût sur le fil & Fragmentation MTU (7.2)** :
   - Mesure exacte des tailles `ClientHello`, `ServerHello`, extensions `KeyShare`.
   - Analyse du franchissement du MSS TCP (~1460 octets) et passage de 1 à 2 segments TCP pour le `ClientHello` hybride (`X25519MLKEM768`).
3. **Campagne de Benchmark & Émulation Réseau (7.2)** :
   - Mesures de latence (ms) et débit (handshakes/s) sur les groupes : `X25519`, `P-256`, `X25519MLKEM768`, `SecP256r1MLKEM768`, `MLKEM768`.
   - Injection de latence RTT (0ms, 5ms, 25ms, 75ms) et taux de perte (1%, 3%) via `tc netem`.
4. **Analyse Statistique & Visualisation (7.2)** :
   - Analyse de la dispersion (médiane, écart-type, IQR, p95, p99).
   - Génération automatisée des graphiques vectoriels (`results/plots/`).
5. **Diagrammes de Séquence** :
   - Modélisation du handshake standard vs hybride et structure du Key Schedule (`docs/tls_handshake_sequence.md`).

---

### 🔸 Partie 2 : Scénarios de Dégradation, Repli et Étude Théorique (Partie Binôme)
*Branche Git recommandée : `feature/degradation-et-theorie`*
1. **Interopérabilité et Dégradation (7.3)** :
   - **Scénario HelloRetryRequest (HRR)** : Forcer un mismatch sur le premier `key_share` pour mesurer le surcoût de 1 RTT supplémentaire (captures `.pcap` à l'appui).
   - **Scénario Repli (Fallback)** : Valider le repli automatique vers un groupe classique face à un pair ou serveur ancien ne supportant que `X25519` ou `P-256`.
   - **Middlebox Intolérance** : Simuler un intermédiaire réseau qui filtre ou rejette les `ClientHello` multi-segments (> 1460 octets) et observer le comportement (RST / drop).
   - Recommandations opérationnelles pour les administrateurs système et réseau lors de la bascule.
2. **Impact des Certificats Post-Quantiques (7.2 & 7.3)** :
   - Mesure / simulation de l'impact des certificats volumineux (ML-DSA-44/65/87) sur la taille de la chaîne et le dépassement de la fenêtre de congestion initiale TCP (`initcwnd` = 10 segments).
3. **Étude Théorique & Key Schedule (7.4)** :
   - Explication détaillée du Key Schedule de TLS 1.3 et de la concaténation HKDF-Extract ($ss_{classic} \parallel ss_{pq}$).
   - Analyse des limites de l'hybridation (ne protège pas l'authentification ni la compromission de CA).
   - Justification de la priorité donnée à l'échange de clé (KEM) face à la menace *Harvest Now, Decrypt Later*.
   - Références normatives primaires (RFC IETF, NIST FIPS 203/204, avis ANSSI).

---

## 🚀 Reproduction du Banc de Mesure sur Machine Vierge

### Prérequis
- Docker & Docker Compose **OU** Python 3.9+ avec OpenSSL 3.5+.

### Lancement Rapide (1 commande)

#### Sous Linux / Mac / WSL :
```bash
# 1. Cloner le dépôt et se placer sur la branche
git checkout feature/banc-mesures-et-performances

# 2. Lancer l'orchestration complète
bash scripts/run_all_benchmarks.sh
```

#### Sous Windows (PowerShell) :
```powershell
powershell -ExecutionPolicy Bypass -File scripts\run_all_benchmarks.ps1
```

#### En Environnement Conteneurisé Docker (Recommandé pour `tc netem`) :
```bash
# 1. Démarrer les conteneurs client/serveur
docker compose up -d --build

# 2. Exécuter le banc depuis le conteneur client
docker compose exec client bash /tls/scripts/run_all_benchmarks.sh
```

---

## 📁 Structure du Projet

```text
tp-cryptographie-tls-pq/
├── certs/                      # Certificats X.509 générés (CA racine, ECDSA, RSA)
├── docker/                     # Dockerfile enrichi avec tc netem, tcpdump, tshark
├── docker-compose.yml          # Topologie réseau client-serveur avec cap NET_ADMIN
├── docs/                       # Diagrammes de séquence et schémas du protocole
│   └── tls_handshake_sequence.md
├── results/                    # Données brutes et synthèses statistiques
│   ├── benchmark_summary.json  # Résumé statistique (médiane, std, p95, débits)
│   ├── benchmark_summary.csv   # Tableau des métriques
│   ├── handshake_sizes.json    # Tailles réelles ClientHello/ServerHello et MTU
│   └── plots/                  # Graphiques vectoriels haute résolution
│       ├── plot_message_sizes.svg
│       ├── plot_latency_vs_rtt.svg
│       ├── plot_throughput.svg
│       └── plot_cert_chain_impact.svg
└── scripts/                    # Scripts d'automatisation
    ├── generate_certs.py       # Génération automatisée des certificats
    ├── measure_packet_sizes.py # Mesure des tailles et segments TCP sur le fil
    ├── benchmark_latency.py    # Campagne de latence sous tc netem
    ├── run_all_benchmarks.py   # Orchestrateur universel
    └── server_entrypoint.sh    # Script de boucle serveur s_server
```
