#!/bin/bash
# Génère, pour chaque profil, une chaîne racine -> intermédiaire -> feuille
# où les trois certificats utilisent le même algorithme de signature.
# Le serveur envoie feuille + intermédiaire (la racine est connue du client).
#
# Profils : ecdsa-p256, rsa2048, mldsa44, mldsa65, mldsa87 (FIPS 204).
# À lancer dans le conteneur (OpenSSL >= 3.5), via scripts/run_all_benchmarks.py.
set -euo pipefail

CERTS_DIR="${1:-/tls/certs}"
DAYS=365
SUBJ="/C=FR/O=TP-Crypto-PQC"

keygen() {   # keygen <profil> <fichier>
    case "$1" in
        ecdsa-p256) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$2" ;;
        rsa2048)    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$2" ;;
        mldsa44)    openssl genpkey -algorithm ML-DSA-44 -out "$2" ;;
        mldsa65)    openssl genpkey -algorithm ML-DSA-65 -out "$2" ;;
        mldsa87)    openssl genpkey -algorithm ML-DSA-87 -out "$2" ;;
        *) echo "profil inconnu: $1" >&2; exit 1 ;;
    esac
}

digest_opt() {   # ML-DSA signe le message entier : pas d'option de hachage
    case "$1" in mldsa*) echo "" ;; *) echo "-sha256" ;; esac
}

openssl version
for profile in ecdsa-p256 rsa2048 mldsa44 mldsa65 mldsa87; do
    d="$CERTS_DIR/$profile"
    mkdir -p "$d"
    dg=$(digest_opt "$profile")
    echo "=== $profile ==="

    # Racine (auto-signée)
    keygen "$profile" "$d/root.key"
    openssl req -x509 -new $dg -key "$d/root.key" -out "$d/root.crt" -days $DAYS \
        -subj "$SUBJ/CN=Root CA $profile" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign"

    # Intermédiaire
    keygen "$profile" "$d/intermediate.key"
    openssl req -new -key "$d/intermediate.key" -out "$d/intermediate.csr" \
        -subj "$SUBJ/CN=Intermediate CA $profile"
    openssl x509 -req $dg -in "$d/intermediate.csr" -CA "$d/root.crt" -CAkey "$d/root.key" \
        -set_serial 0x$(openssl rand -hex 8) -days $DAYS -out "$d/intermediate.crt" \
        -extfile <(printf "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n")

    # Feuille serveur
    keygen "$profile" "$d/leaf.key"
    openssl req -new -key "$d/leaf.key" -out "$d/leaf.csr" -subj "$SUBJ/CN=tls-server"
    openssl x509 -req $dg -in "$d/leaf.csr" -CA "$d/intermediate.crt" -CAkey "$d/intermediate.key" \
        -set_serial 0x$(openssl rand -hex 8) -days $DAYS -out "$d/leaf.crt" \
        -extfile <(printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:tls-server\n")

    rm -f "$d"/*.csr
    openssl verify -CAfile "$d/root.crt" -untrusted "$d/intermediate.crt" "$d/leaf.crt"

    # Tailles DER (ce qui circule réellement dans le message Certificate)
    leaf=$(openssl x509 -in "$d/leaf.crt" -outform DER | wc -c)
    inter=$(openssl x509 -in "$d/intermediate.crt" -outform DER | wc -c)
    echo "$profile leaf_der=$leaf intermediate_der=$inter chaine_envoyee=$((leaf + inter))"
done
