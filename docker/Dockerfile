# Image figée par empreinte (digest) : mêmes binaires sur toute machine.
# nicolaka/netshoot (Alpine 3.24) embarque déjà tous les outils du banc :
#   OpenSSL 3.5.9, tshark 4.6.9, tcpdump 4.99.6, iproute2 7.0.0 (tc netem), Python 3.14.
# Aucun « apk add » au build : rien n'est téléchargé en dehors de l'image figée.
FROM nicolaka/netshoot@sha256:7c6d613e96cbd29bc74f2d1d35035eeb2ec5e7b1cfbbc3277bd697bc3db7b40a

# Échoue au build si l'OpenSSL de l'image ne connaît pas ML-KEM / ML-DSA.
RUN openssl version \
 && openssl list -kem-algorithms | grep -q X25519MLKEM768 \
 && openssl list -signature-algorithms | grep -q ML-DSA-65

WORKDIR /tls
RUN mkdir -p /tls/certs /tls/captures /tls/results /tls/scripts /tls/analysis

CMD ["openssl", "version"]
