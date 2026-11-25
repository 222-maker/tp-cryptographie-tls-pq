#!/bin/bash
# Lance un s_server TLS 1.3 par profil de certificat, chacun sur son port.
# Tous acceptent les mêmes groupes (variable TLS_GROUPS) ; le client choisit.
set -euo pipefail

TLS_GROUPS="${TLS_GROUPS:-X25519MLKEM768:SecP256r1MLKEM768:MLKEM768:X25519:P-256}"
CERTS=/tls/certs

# profil:port — doit rester synchronisé avec scripts/bench_config.py
PROFILES="ecdsa-p256:4433 mldsa44:4434 mldsa65:4435 mldsa87:4436 rsa2048:4437"

echo "[SERVER] $(openssl version)"
echo "[SERVER] Groupes acceptés : $TLS_GROUPS"

for entry in $PROFILES; do
    profile="${entry%%:*}"
    port="${entry##*:}"
    dir="$CERTS/$profile"
    if [[ ! -f "$dir/leaf.crt" ]]; then
        echo "[SERVER] $profile absent ($dir/leaf.crt) : lancer d'abord scripts/generate_certs.sh" >&2
        continue
    fi
    echo "[SERVER] $profile -> port $port"
    # Boucle de relance : s_server ne doit jamais rester arrêté pendant une campagne.
    (
        while true; do
            openssl s_server -quiet \
                -accept "$port" -tls1_3 \
                -groups "$TLS_GROUPS" \
                -cert "$dir/leaf.crt" -key "$dir/leaf.key" \
                -cert_chain "$dir/intermediate.crt" \
                </dev/null >/dev/null 2>>"/tmp/s_server_${profile}.log" || true
            sleep 0.2
        done
    ) &
done

wait
