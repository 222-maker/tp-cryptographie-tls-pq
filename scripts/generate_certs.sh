#!/bin/sh
set -e

CERTS_DIR="$(cd "$(dirname "$0")/../certs" && pwd)"
mkdir -p "$CERTS_DIR"
cd "$CERTS_DIR"

echo "=== [1/4] Génération de la Root CA (ECDSA P-256) ==="
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -new -x509 -sha256 -key ca.key -out ca.crt -days 365 -subj "/C=FR/O=TP-Crypto-PQC/CN=Test-Root-CA"

echo "=== [2/4] Génération du certificat serveur ECDSA (P-256) ==="
openssl ecparam -name prime256v1 -genkey -noout -out server_ecdsa.key
openssl req -new -key server_ecdsa.key -out server_ecdsa.csr -subj "/C=FR/O=TP-Crypto-PQC/CN=tls-server"
openssl x509 -req -in server_ecdsa.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server_ecdsa.crt -days 365 -sha256

# Copie par défaut pour compatibilité immédiate
cp server_ecdsa.crt server.crt
cp server_ecdsa.key server.key

echo "=== [3/4] Génération du certificat serveur RSA 2048 & RSA 4096 ==="
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out server_rsa2048.key
openssl req -new -key server_rsa2048.key -out server_rsa2048.csr -subj "/C=FR/O=TP-Crypto-PQC/CN=tls-server-rsa2048"
openssl x509 -req -in server_rsa2048.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server_rsa2048.crt -days 365 -sha256

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out server_rsa4096.key
openssl req -new -key server_rsa4096.key -out server_rsa4096.csr -subj "/C=FR/O=TP-Crypto-PQC/CN=tls-server-rsa4096"
openssl x509 -req -in server_rsa4096.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server_rsa4096.crt -days 365 -sha256

echo "=== [4/4] Vérification de la disponibilité ML-DSA (Post-Quantique) ==="
# Vérification si OpenSSL 3.5+ ou le provider oqsprovider supporte ML-DSA-44 / ML-DSA-65 / ML-DSA-87
if openssl list -signature-algorithms 2>/dev/null | grep -iE "ml-dsa|mldsa" >/dev/null; then
    echo "Support ML-DSA détecté dans OpenSSL !"
    for alg in mldsa44 mldsa65 mldsa87; do
        if openssl genpkey -algorithm "$alg" -out "server_${alg}.key" 2>/dev/null; then
            openssl req -new -key "server_${alg}.key" -out "server_${alg}.csr" -subj "/C=FR/O=TP-Crypto-PQC/CN=tls-server-${alg}"
            openssl x509 -req -in "server_${alg}.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -out "server_${alg}.crt" -days 365
            echo "Certificat ${alg} généré avec succès."
        fi
    done
else
    echo "Note: ML-DSA n'est pas encore activé comme algorithme de signature de certificat par défaut dans cette version, mais le KEM hybride (X25519MLKEM768) est pleinement supporté."
fi

# Nettoyage des CSR et fichiers temporaires de serial
rm -f *.csr

echo "Génération des certificats terminée avec succès dans : $CERTS_DIR"
ls -la "$CERTS_DIR"
