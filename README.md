# TP Cryptographie Appliquée : Migration Post-Quantique de TLS 1.3 (Sujet 7)

Ce dépôt contient le banc de mesure reproductible et les campagnes expérimentales pour évaluer le coût réel du passage à la cryptographie post-quantique dans **TLS 1.3** (OpenSSL 3.5+).

## Version intégrée et remise

Utiliser **`dev`** pour le projet complet (sections 7.1 à 7.4).

- [Tester depuis un clone neuf](docs/reproduction_complete.md)
- [Préparer le rapport : plan, résultats et figures](report/README.md)
- [Vérifications locales et limites](docs/validation_2026_12_02.md)

Les campagnes réécrivent leurs résultats : utiliser une copie séparée pour
les tests rapides si les données historiques doivent être conservées.

---

## 👥 Répartition des Tâches du Binôme

Conformément aux exigences du sujet 7, le travail est réparti équitablement en 2 volets complémentaires :

### 🔹 Partie 1 : Banc de Mesure, Coût sur le fil et Performances 
*Branche de développement initiale : `feature/banc-mesures-et-performances` ; contenu intégré dans `dev`.*
1. **Infrastructure & Reproductibilité (7.1)** :
   - Image Docker figée (OpenSSL 3.5, `tc netem`, `tcpdump`, `tshark`, `python3`) et topologie client/serveur avec `docker compose`.
   - Génération automatique de cinq chaînes de certificats (racine, intermédiaire, feuille) : ECDSA P-256, RSA 2048, ML-DSA-44, ML-DSA-65 et ML-DSA-87.
2. **Coût sur le fil & Fragmentation (7.1)** :
   - Tailles réelles du `ClientHello`, du `ServerHello` et du vol du serveur, mesurées sur les captures tshark.
   - Nombre de segments TCP, et vérification du groupe réellement négocié dans chaque handshake.
3. **Latence, perte et débit (7.2)** :
   - Groupes : `X25519`, `P-256`, `X25519MLKEM768`, `SecP256r1MLKEM768`, `MLKEM768`.
   - RTT ajoutés de 0, 10, 50, 100 et 200 ms, puis 1 % et 5 % de perte à RTT 50 ms, appliqués par `tc netem` sur les **deux** conteneurs.
   - Effet de la taille de la chaîne de certificats sur la latence, débit en handshakes/s (`openssl s_time`) et coût de calcul (`openssl speed`).
4. **Analyse statistique & courbes (7.2)** :
   - Médiane, quartiles, p5/p95, moyenne et écart-type, calculés uniquement à partir des mesures.
   - Courbes vectorielles générées dans `results/plots/`.
5. **Diagrammes de séquence** :
   - Handshake classique, hybride et effet d'une chaîne ML-DSA, avec les tailles mesurées (`docs/tls_handshake_sequence.md`).

---

### 🔸 Partie 2 : Scénarios de Dégradation, Repli et Étude Théorique 
*Branche initialement prévue : `feature/degradation-et-theorie` ; réalisation finale des sections 7.3/7.4 intégrée dans `dev`.*
1. **Interopérabilité et Dégradation (7.3)** :
   - **Scénario HelloRetryRequest (HRR)** : Forcer un mismatch sur le premier `key_share` pour mesurer le surcoût de 1 RTT supplémentaire (captures `.pcap` à l'appui).
   - **Scénario Repli (Fallback)** : Valider le repli automatique vers un groupe classique face à un pair ou serveur ancien ne supportant que `X25519` ou `P-256`.
   - **Middlebox Intolérance** : Simuler un intermédiaire réseau qui filtre ou rejette les `ClientHello` multi-segments (> 1460 octets) et observer le comportement (RST / drop).
   - Recommandations opérationnelles pour les administrateurs système et réseau lors de la bascule.
2. **Impact des Certificats Post-Quantiques (7.2 & 7.3)** :
   - Mesure / simulation de l'impact des certificats volumineux (ML-DSA-44/65/87) sur la taille de la chaîne et le dépassement de la fenêtre de congestion initiale TCP (`initcwnd` = 10 segments).
3. **Étude Théorique & Key Schedule (7.4)** :
   - Explication détaillée du Key Schedule de TLS 1.3 et de la concaténation HKDF-Extract (ordre des composantes défini par le groupe, voir section 7.4).
   - Analyse des limites de l'hybridation (ne protège pas l'authentification ni la compromission de CA).
   - Justification de la priorité donnée à l'échange de clé (KEM) face à la menace *Harvest Now, Decrypt Later*.
   - Références normatives primaires (RFC IETF, NIST FIPS 203/204, avis ANSSI).

---

## 🚀 Reproduction du Banc de Mesure

### Prérequis
- Docker avec Docker Compose (Docker Desktop sous Windows ou macOS, ou Docker Engine sous Linux).
- Python 3.9 ou plus récent sur l'hôte, sans dépendance externe.

L'orchestrateur tourne **sur l'hôte** et pilote les deux conteneurs. Toutes les mesures sont faites dans les conteneurs, avec la même image figée.

### Lancement

```bash
git switch dev
python3 scripts/run_all_benchmarks.py            # campagne complète (~30 min)
python3 scripts/run_all_benchmarks.py --quick    # 3 répétitions, pour tester (~6 min)
```

Sous Windows, `python` remplace `python3`, et `scripts\run_all_benchmarks.ps1` lance la campagne complète. Options utiles :

| Option | Effet |
|---|---|
| `--quick` | 3 répétitions partout |
| `--only sizes latency certs throughput speed plots` | n'exécuter que certaines étapes |
| `--skip-build` | réutiliser l'image déjà construite |
| `--no-netem` | ignorer les conditions avec RTT ou perte (noyau sans netem) |
| `--keep-up` | laisser les conteneurs démarrés à la fin |

Les courbes seules se regénèrent avec `python3 analysis/generate_plots.py`.

> **Windows :** le fichier `.gitattributes` force les fins de ligne LF sur les scripts `*.sh`. Sans lui, `core.autocrlf=true` les extrait en CRLF et bash échoue dans le conteneur.

---

## 📊 Résultats de la campagne

Campagne complète du 27/11/2026 : Docker Desktop (noyau WSL2 6.18), OpenSSL 3.5.9, AMD Ryzen 5 3600, MTU 1500. L'environnement exact est dans `results/environment.json`. Sauf mention contraire, la chaîne de certificats est ECDSA P-256 et les valeurs sont des médianes.

### Coût sur le fil (7.1), 10 handshakes par groupe

| Groupe | ClientHello | ServerHello | Vol du serveur | Handshake complet |
|---|---|---|---|---|
| X25519 | 231 o (1 seg.) | 122 o | 1 409 o (1 seg.) | 2 269 o |
| P-256 | 264 o (1 seg.) | 155 o | 1 442 o (1 seg.) | 2 335 o |
| X25519MLKEM768 | 1 407 o (1 seg.) | 1 210 o | 2 481 o (2 seg.) | 4 649 o |
| SecP256r1MLKEM768 | 1 440 o (1 seg.) | 1 243 o | 2 531 o (2 seg.) | 4 732 o |
| MLKEM768 | 1 375 o (1 seg.) | 1 178 o | 2 465 o (2 seg.) | 4 601 o |
| Config. par défaut d'OpenSSL (2 key_share) | 1 465 o (**2 seg.**) | 1 210 o | 2 481 o (2 seg.) | 4 839 o |

L'hybride double le volume du handshake. Le ClientHello hybride seul tient encore dans un segment, mais la configuration par défaut d'OpenSSL, qui envoie deux key_share, dépasse le MSS de 1 460 octets.

### Latence du handshake (7.2), 50 handshakes par groupe et par condition

| RTT ajouté | X25519 | P-256 | X25519MLKEM768 | SecP256r1MLKEM768 | MLKEM768 |
|---|---|---|---|---|---|
| 0 ms | 2,21 ms | 2,36 ms | 2,73 ms | 2,80 ms | 2,40 ms |
| 10 ms | 22,8 ms | 23,0 ms | 23,4 ms | 23,4 ms | 23,0 ms |
| 50 ms | 102,9 ms | 102,9 ms | 103,5 ms | 103,5 ms | 103,2 ms |
| 200 ms | 402,9 ms | 403,1 ms | 403,6 ms | 403,6 ms | 403,2 ms |

Dans ces essais sans HRR avec chaîne ECDSA, le handshake complet (TCP + TLS) est proche de 2 RTT, quel que soit le groupe. L'hybride ajoute environ **0,5 ms**, une valeur constante qui devient négligeable dès qu'il y a du réseau.

**Perte (RTT 50 ms).** À 1 % de perte, les médianes ne bougent pas. À 5 %, la médiane reste vers 103 ms mais le p95 monte entre 260 et 870 ms pour tous les groupes, à cause des retransmissions TCP. On ne voit pas de pénalité nette liée au post-quantique. L'analyseur historique n'a pas reconnu 1 mesure sur 50 pour chaque hybride et 2 sur 50 pour MLKEM768, alors que les compteurs d'échec OpenSSL sont nuls. Ces mesures manquantes ne prouvent donc pas des échecs de connexion. Un défaut de réassemblage a été reproduit et corrigé le 2 décembre ; les anciennes captures brutes de latence ne sont pas versionnées et les statistiques historiques sont conservées sans réattribution rétrospective. Voir la [validation](docs/validation_2026_12_02.md).

### Taille de la chaîne de certificats (groupe X25519MLKEM768), 30 handshakes par cas

| Chaîne | Taille (DER) | Vol du serveur | Latence RTT 0 | Latence RTT 50 ms |
|---|---|---|---|---|
| ECDSA P-256 | 1 017 o | 2 481 o (2 seg.) | 2,8 ms | 103,4 ms |
| RSA 2048 | 1 799 o | 3 448 o (3 seg.) | 3,1 ms | 103,8 ms |
| ML-DSA-44 | 8 201 o | 12 014 o (9 seg.) | 3,4 ms | 103,7 ms |
| ML-DSA-65 | 11 257 o | 15 959 o (12 seg.) | 4,5 ms | **152,9 ms** |
| ML-DSA-87 | 15 174 o | 21 194 o (15 à 17 seg.) | 4,6 ms | **154,6 ms** |

C'est là qu'est le vrai coût. Au-delà de 10 segments, le vol du serveur dépasse la fenêtre de congestion initiale de TCP et le handshake prend **un RTT de plus**. ML-DSA-44 passe encore juste en dessous.

### Débit et coût de calcul

| | X25519 | P-256 | X25519MLKEM768 | SecP256r1MLKEM768 | MLKEM768 |
|---|---|---|---|---|---|
| Handshakes/s à RTT 0 | 407 | 394 | 325 | 296 | 358 |
| Handshakes/s à RTT 10 ms | 42,7 | 42,0 | 41,4 | 40,9 | 41,9 |

Sans latence réseau, l'hybride réduit le débit d'environ 20 %. Avec X25519MLKEM768, le débit tombe à 249 handshakes/s avec une chaîne ML-DSA-44 et à 200 avec ML-DSA-87. Dès 10 ms de RTT, tous les groupes sont équivalents.

D'après `openssl speed`, ML-KEM-768 coûte 59 µs à l'encapsulation et 89 µs à la décapsulation, contre 36 µs pour une dérivation X25519. Une signature ML-DSA-44 prend 1,05 ms et une vérification 0,19 ms, contre 26 µs et 75 µs pour ECDSA P-256.

### Courbes

Toutes les courbes sont dans `results/plots/` :
`plot_message_sizes.svg`, `plot_handshake_volume.svg`, `plot_tcp_segments.svg`, `plot_latency_vs_rtt.svg`, `plot_latency_loss.svg`, `plot_cert_chain_impact.svg`, `plot_cert_latency.svg`, `plot_throughput.svg`, `plot_crypto_cost.svg`.

### Diagramme du handshake

Les diagrammes complets (classique, hybride, chaîne ML-DSA, key schedule) sont dans [`docs/tls_handshake_sequence.md`](docs/tls_handshake_sequence.md). Version courte du handshake hybride mesuré :

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Serveur
    C->>S: SYN
    S->>C: SYN + ACK
    C->>S: ACK + ClientHello (1 407 o, key_share hybride 1 216 o)
    S->>C: ServerHello (1 210 o) + EncryptedExtensions, Certificate,<br/>CertificateVerify, Finished : 2 481 o en 2 segments
    C->>S: Finished
    Note over C,S: 2 RTT au total, comme en classique
```

---

## 📁 Structure du Projet

```text
tp-cryptographie-tls-pq/
├── .gitattributes              # Fins de ligne LF forcées sur les scripts shell
├── docker/Dockerfile           # Image figée : OpenSSL 3.5, tc netem, tcpdump, tshark
├── docker-compose.yml          # Conteneurs client et serveur (cap NET_ADMIN)
├── docker-compose.degradation.yml  # Banc isolé de la section 7.3 (HRR, repli, middlebox)
├── .gitlab-ci.yml              # Pipeline : syntaxe, tests, certificats, test de fumée
├── certs/                      # Chaînes de certificats (régénérées, non versionnées)
├── captures/
│   ├── sizes/                  # Captures pcap de la campagne « coût sur le fil »
│   ├── degradation/            # Captures des scénarios 7.3
│   └── raw/                    # Captures des autres campagnes (non versionnées)
├── docs/
│   ├── tls_handshake_sequence.md   # Diagrammes de séquence avec tailles mesurées
│   ├── degradation_7_3.md      # Rapport 7.3 : HRR, repli, middlebox
│   ├── key_schedule_7_4.md     # Key schedule TLS 1.3 et hybridation
│   ├── securite_7_4.md         # Menaces et priorité de migration
│   ├── reproduction_complete.md    # Tester depuis un clone neuf
│   └── validation_2026_12_02.md    # Vérifications locales et limites
├── report/README.md            # Plan du rapport, résultats et figures
├── scripts/
│   ├── run_all_benchmarks.py   # Orchestrateur hôte 7.1/7.2 (aussi en .sh et .ps1)
│   ├── bench_config.py         # Groupes, conditions réseau, répétitions
│   ├── tls_measure.py          # Mesures dans le conteneur client (s_client + tshark)
│   ├── generate_certs.sh       # Génération des cinq chaînes de certificats
│   ├── server_entrypoint.sh    # Un s_server par profil de certificat
│   ├── run_degradation.py      # Orchestrateur des scénarios 7.3
│   └── degradation_*.py        # Serveur, client de mesure et middlebox simulée (7.3)
├── analysis/
│   ├── generate_plots.py       # Statistiques et courbes à partir des mesures
│   └── summarize_degradation.py    # Synthèse des scénarios 7.3
├── tests/                      # Tests unitaires : HKDF (vecteurs RFC), HRR, middlebox, réassemblage
└── results/
    ├── summary_*.csv           # Synthèses : sizes, latency, certs, throughput, speed
    ├── sizes/ latency/ certs/ throughput/   # Mesures brutes (JSON, un fichier par cas)
    ├── speed.json              # Sorties d'openssl speed
    ├── environment.json        # Versions, CPU, noyau, configuration du banc
    ├── dataset_stats.json      # Nombre de mesures et d'échecs par campagne
    ├── degradation/            # Mesures et synthèses des scénarios 7.3
    ├── validation/             # Traces de la validation du 2 décembre
    └── plots/                  # Courbes SVG
```

---

## Section 7.3 — HRR, repli et middlebox

La section 7.3 dispose d'un banc Docker isolé et d'un [rapport reproductible](docs/degradation_7_3.md).
La campagne du 1er décembre 2026 couvre 13 scénarios, 2 RTT et 10 répétitions :
**260 comportements attendus observés sur 260 essais**, dont 200 connexions vérifiées
et 60 échecs volontairement provoqués (absence de groupe commun, RST ou timeout).

- HRR : environ **50,1 ms supplémentaires** avec 50 ms de RTT ajouté.
- Repli : X25519/P-256 négociés en TLS 1.3 ; HRR si la key_share classique manque.
- Middlebox : ClientHello de 1524 octets sur 2 segments, accepté par le proxy permissif,
  rejeté par RST ou bloqué jusqu'au timeout selon la politique simulée.
  Le proxy modélise une limite de taille ; il ne représente pas un pare-feu réel.

```powershell
python scripts/run_degradation.py
python analysis/summarize_degradation.py
python -m unittest discover -s tests
```

Options : `--quick` pour 3 répétitions, `--skip-build` pour réutiliser l'image.
Captures : `captures/degradation/`. Mesures et synthèses : `results/degradation/`.
La section 7.4 est documentée ci-dessous ; les résultats des campagnes précédentes sont conservés.


## Section 7.4 — Key schedule et analyse de sécurité

- [Dérivation des clés et hybridation](docs/key_schedule_7_4.md) : étapes HKDF,
  transcript, Finished et ordre exact des secrets pour chaque groupe.
- [Menaces et priorité de migration](docs/securite_7_4.md) : confidentialité,
  authentification, compromission de CA et Harvest Now, Decrypt Later.
- [Validation du 2 décembre 2026](docs/validation_2026_12_02.md) : commandes,
  résultats et limites des vérifications.

Références : RFC 8446/9846, RFC 9954 et 10024, RFC 5869/8448,
NIST FIPS 203/204 et avis ANSSI. Pour X25519MLKEM768, le secret ML-KEM
précède le secret X25519 ; l'ordre est inverse pour SecP256r1MLKEM768.

Les tests de `tests/test_key_schedule.py` utilisent des vecteurs publics RFC,
sans dépendance Python externe : `python -m unittest discover -s tests -v`.
Ils vérifient les calculs présentés, pas une preuve de sécurité quantique.
