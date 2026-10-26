# Diagrammes de séquence TLS 1.3 : Classique vs Hybride Post-Quantique

Ce document présente les diagrammes de séquence du handshake TLS 1.3 selon les exigences de la section **7.1** et **7.2** du sujet.

---

## 1. Handshake TLS 1.3 Classique (Groupe X25519)

Dans une configuration classique avec le groupe `X25519`, la clé publique du client ne fait que 32 octets. L'intégralité du message `ClientHello` tient confortablement dans un seul segment TCP (MSS standard ~1460 octets sur Ethernet MTU 1500).

```mermaid
sequenceDiagram
    autonumber
    participant Client as Client TLS 1.3
    participant Reseau as Réseau (MTU 1500 / MSS 1460)
    participant Server as Serveur OpenSSL 3.5

    Note over Client,Server: Établissement TCP (1 RTT)
    Client->>Server: [TCP] SYN
    Server->>Client: [TCP] SYN + ACK
    Client->>Server: [TCP] ACK

    Note over Client,Server: Handshake TLS 1.3 (1 RTT)
    Note over Client: Génération clé éphémère X25519 (32 o)<br/>Taille ClientHello: ~312 octets
    Client->>Server: [1 Segment TCP] ClientHello (KeyShare: X25519)

    Note over Server: Négociation groupe X25519<br/>Génération clé éphémère serveur (32 o)<br/>Calcul Secret Partagé ECDH (32 o)
    Server->>Client: [TCP Segment 1] ServerHello (KeyShare: X25519)
    Server->>Client: [TCP Segment 2] EncryptedExtensions, Certificate (ECDSA P-256), CertificateVerify, Finished

    Note over Client: Vérification certificat & Finished<br/>Dérivation des clés de session (HKDF)
    Client->>Server: [TCP] Finished
    Client->>Server: [Données Applicatives Chiffrées] HTTP GET /

    Server->>Client: [Données Applicatives Chiffrées] HTTP 200 OK
```

---

## 2. Handshake TLS 1.3 Hybride Post-Quantique (Groupe X25519MLKEM768)

Dans la configuration hybride recommandée par l'ANSSI et activée par défaut dans OpenSSL 3.5 (`X25519MLKEM768`), le client envoie à la fois sa clé publique X25519 (32 octets) et sa clé publique ML-KEM-768 (1184 octets), soit un KeyShare de **1216 octets**.
Le message `ClientHello` total dépasse alors **1500 octets** et **doit être fragmenté en 2 segments TCP** avant d'arriver au serveur.

```mermaid
sequenceDiagram
    autonumber
    participant Client as Client TLS 1.3 Hybride
    participant Middlebox as Équipement Réseau (Firewall / Middlebox)
    participant Server as Serveur OpenSSL 3.5 Hybride

    Note over Client,Server: Établissement TCP (1 RTT)
    Client->>Server: [TCP] SYN
    Server->>Client: [TCP] SYN + ACK
    Client->>Server: [TCP] ACK

    Note over Client: Clé X25519 (32 o) + Clé ML-KEM-768 (1184 o)<br/>Taille ClientHello: ~1548 octets (> MSS 1460)
    Note over Client,Middlebox: Fragmentation TCP en 2 segments
    Client->>Middlebox: [TCP Segment 1 - 1460 o] ClientHello (Partie 1)
    Client->>Middlebox: [TCP Segment 2 - ~150 o] ClientHello (Partie 2)
    Middlebox->>Server: Réassemblage et transmission à s_server

    Note over Server: Calcul Secret X25519 + Encapsulation ML-KEM-768<br/>Ciphertext ML-KEM-768: 1088 octets<br/>KeyShare ServerHello: 1120 octets
    Server->>Client: [TCP Segment 1] ServerHello (KeyShare Hybride ~1238 octets)
    Server->>Client: [TCP Segment 2 & 3] EncryptedExtensions, Certificate, Finished

    Note over Client: Décapsulation ML-KEM-768 + Calcul X25519<br/>Key Schedule: SharedSecret = ss_x25519 || ss_mlkem
    Client->>Server: [TCP] Finished
    Client->>Server: [Données Applicatives Chiffrées] HTTP GET /
    Server->>Client: [Données Applicatives Chiffrées] HTTP 200 OK
```

---

## 3. Schéma du Key Schedule Hybride (Combiner KEM + ECDH)

Le draft IETF `draft-ietf-tls-hybrid-design` spécifie l'injection conjointe des deux secrets partagés dans le `Early Secret` de TLS 1.3 :

```text
       +-----------------------+     +--------------------------+
       | Secret X25519 (32 o)  |     | Secret ML-KEM-768 (32 o) |
       +-----------------------+     +--------------------------+
                   \                             /
                    \                           /
                     +-------------------------+
                     |  Concaténation directe  |
                     |  Shared_Secret = s1||s2 | (64 octets)
                     +-------------------------+
                                  |
                                  v
                +----------------------------------+
                |     HKDF-Extract(salt, IKM)      |
                |   IKM = ss_x25519 || ss_mlkem   |
                +----------------------------------+
                                  |
                                  v
                    +---------------------------+
                    |      Handshake Secret     |
                    +---------------------------+
                                  |
                    +-------------+-------------+
                    |                           |
                    v                           v
        [client_handshake_key]      [server_handshake_key]
```

**Propriété de sécurité fondamentale :**
Grâce aux propriétés pseudo-aléatoires de la fonction d'extraction HKDF, la clé résultante `Handshake Secret` reste cryptographiquement sûre dès lors qu'**au moins un** des deux secrets ($ss_{x25519}$ ou $ss_{mlkem}$) demeure inviolé par l'attaquant.
