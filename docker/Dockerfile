FROM alpine/openssl:3.5.8

# Installation des outils nécessaires pour les mesures réseau (tc netem), captures (tcpdump), scripts et benchs
RUN apk add --no-cache \
    bash \
    iproute2 \
    tcpdump \
    tshark \
    python3 \
    py3-pip \
    curl \
    jq \
    coreutils \
    procps \
    bind-tools

WORKDIR /tls

# Création des points de montage et répertoires de données
RUN mkdir -p /tls/certs /tls/captures /tls/results /tls/scripts

CMD ["openssl", "version"]