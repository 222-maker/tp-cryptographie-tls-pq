"""
Paramètres communs du banc (lus par l'orchestrateur hôte et par les scripts
exécutés dans le conteneur client). Une seule source de vérité.
"""

# Groupes d'échange de clé étudiés (noms OpenSSL 3.5).
GROUPS = [
    ("X25519", "classique"),
    ("P-256", "classique"),
    ("X25519MLKEM768", "hybride"),
    ("SecP256r1MLKEM768", "hybride"),
    ("MLKEM768", "post-quantique pur"),
]

# Codes IANA du registre « TLS Supported Groups », pour vérifier dans la
# capture le groupe réellement négocié (extension key_share du ServerHello).
GROUP_CODES = {
    0x001D: "X25519",
    0x0017: "P-256",
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x0201: "MLKEM768",
}

# Profils de certificat -> port du s_server (voir scripts/server_entrypoint.sh).
CERT_PROFILES = {
    "ecdsa-p256": 4433,
    "mldsa44": 4434,
    "mldsa65": 4435,
    "mldsa87": 4436,
    "rsa2048": 4437,
}
DEFAULT_PROFILE = "ecdsa-p256"

# Conditions réseau : RTT total ajouté (réparti moitié/moitié sur les deux
# interfaces) et taux de perte appliqué dans CHAQUE sens.
NET_CONDITIONS = [
    {"name": "rtt0", "rtt_ms": 0, "loss_pct": 0},
    {"name": "rtt10", "rtt_ms": 10, "loss_pct": 0},
    {"name": "rtt50", "rtt_ms": 50, "loss_pct": 0},
    {"name": "rtt100", "rtt_ms": 100, "loss_pct": 0},
    {"name": "rtt200", "rtt_ms": 200, "loss_pct": 0},
    {"name": "rtt50_loss1", "rtt_ms": 50, "loss_pct": 1},
    {"name": "rtt50_loss5", "rtt_ms": 50, "loss_pct": 5},
]

# Répétitions (handshakes indépendants, un processus s_client chacun).
REPS_SIZES = 10          # campagne « coût sur le fil »
REPS_LATENCY = 50        # campagne latence (par groupe et par condition)
REPS_CERTS = 30          # campagne certificats (par profil et par RTT)
CERT_RTTS_MS = [0, 50]   # RTT testés pour l'effet de la chaîne de certificats
CERT_GROUP = "X25519MLKEM768"

# Débit : durée d'une mesure s_time et nombre de répétitions.
STIME_SECONDS = 10
STIME_REPS = 3

# Scénarios de ClientHello (campagne « coût sur le fil ») : ce que le client
# propose en key_share. « DEFAULT » = liste par défaut d'OpenSSL 3.5, qui envoie
# deux key_share (X25519MLKEM768 et X25519). Le préfixe « * » demande un key_share.
CH_SCENARIOS = [
    ("defaut-openssl", "DEFAULT", "X25519MLKEM768"),
    ("3-keyshares", "*X25519MLKEM768:*SecP256r1MLKEM768:*X25519", "X25519MLKEM768"),
]

# Conditions réseau de la campagne de débit (s_time).
STIME_CONDITIONS = ["rtt0", "rtt10", "rtt50", "rtt50_loss1"]
