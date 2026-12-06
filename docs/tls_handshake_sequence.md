# Diagrammes de séquence TLS 1.3 : classique et hybride post-quantique

Ces diagrammes illustrent les parties **7.1** et **7.2** du sujet. Toutes les tailles indiquées sont celles **mesurées** sur le fil par le banc (captures tshark, campagne du 27/11/2026, OpenSSL 3.5.9, MTU 1500 donc MSS 1460 octets). Les valeurs viennent de `results/summary_sizes.csv` et `results/summary_certs.csv`.

Le certificat serveur utilisé dans les deux premiers diagrammes est une chaîne ECDSA P-256 (feuille + intermédiaire, 1 017 octets en DER).

---

## 1. Handshake TLS 1.3 classique (groupe X25519)

Le client n'envoie qu'une clé publique X25519 de 32 octets. Tout le handshake tient en **2 269 octets** sur le fil, et le vol du serveur tient dans **un seul segment TCP**.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client (s_client)
    participant S as Serveur (s_server)

    Note over C,S: Établissement TCP : 1 RTT
    C->>S: SYN
    S->>C: SYN + ACK
    C->>S: ACK

    Note over C,S: Handshake TLS 1.3 : 1 RTT
    C->>S: ClientHello : 231 o, 1 segment<br/>key_share X25519 (32 o)
    Note over S: ECDH X25519, signature ECDSA
    S->>C: 1 segment, 1 409 o : ServerHello (122 o)<br/>+ EncryptedExtensions, Certificate,<br/>CertificateVerify, Finished
    Note over C: ECDH X25519, vérification de la chaîne<br/>et du Finished, dérivation des clés
    C->>S: Finished
    Note over C,S: Données applicatives chiffrées
```

---

## 2. Handshake TLS 1.3 hybride (groupe X25519MLKEM768)

Le client envoie sa clé ML-KEM-768 (1 184 o) et sa clé X25519 (32 o), soit un key_share de 1 216 octets. Le serveur répond avec le chiffré ML-KEM-768 (1 088 o) et sa clé X25519 (32 o), soit 1 120 octets.

- Avec **un seul** key_share proposé, le ClientHello fait **1 407 octets** et tient encore dans un segment.
- Avec la configuration **par défaut d'OpenSSL 3.5**, le client propose deux key_share (X25519MLKEM768 et X25519). Le ClientHello monte alors à **1 465 octets**, dépasse le MSS et part en **2 segments**.
- Le vol du serveur passe de 1 à **2 segments** (2 481 octets). Le handshake complet double, à **4 649 octets**.

Le nombre d'allers-retours ne change pas : la fragmentation reste à l'intérieur de la fenêtre de congestion initiale (10 segments).

```mermaid
sequenceDiagram
    autonumber
    participant C as Client (s_client)
    participant S as Serveur (s_server)

    Note over C,S: Établissement TCP : 1 RTT
    C->>S: SYN
    S->>C: SYN + ACK
    C->>S: ACK

    Note over C,S: Handshake TLS 1.3 : 1 RTT
    Note over C: Génération des clés X25519 et ML-KEM-768
    C->>S: ClientHello : 1 407 o, 1 segment<br/>(1 465 o en 2 segments avec la config par défaut)<br/>key_share X25519MLKEM768 (1 216 o)
    Note over S: Encapsulation ML-KEM-768 + ECDH X25519<br/>signature ECDSA
    S->>C: Segment 1 : ServerHello (1 210 o)<br/>key_share hybride (1 120 o)
    S->>C: Segment 2 : EncryptedExtensions, Certificate,<br/>CertificateVerify, Finished (vol total 2 481 o)
    Note over C: Décapsulation ML-KEM-768 + ECDH X25519<br/>vérification, dérivation des clés
    C->>S: Finished
    Note over C,S: Données applicatives chiffrées
```

---

## 3. Chaîne de certificats ML-DSA : le RTT supplémentaire

L'échange de clé hybride ne coûte pas d'aller-retour. Les certificats post-quantiques, eux, si. Avec ML-DSA-65, la chaîne envoyée fait 11 257 octets et le vol du serveur **15 959 octets, soit 12 segments**. Cela dépasse la fenêtre de congestion initiale de 10 segments : le serveur doit attendre l'acquittement du client avant d'envoyer la fin de son vol.

Mesuré à RTT 50 ms (groupe X25519MLKEM768) : **103 ms** avec ECDSA P-256 ou ML-DSA-44 (9 segments), **153 ms** avec ML-DSA-65 et **155 ms** avec ML-DSA-87 (15 à 17 segments). Le diagramme est schématique : le découpage exact des messages entre segments varie.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant S as Serveur (chaîne ML-DSA-65)

    Note over C,S: TCP établi (1 RTT)
    C->>S: ClientHello (X25519MLKEM768)
    S->>C: Segments 1 à 10 : ServerHello, EncryptedExtensions,<br/>début de Certificate
    Note over S: Fenêtre initiale (10 segments) épuisée :<br/>attente de l'ACK du client
    C->>S: ACK
    Note over C,S: +1 RTT
    S->>C: Segments 11 et 12 : fin de Certificate,<br/>CertificateVerify, Finished
    C->>S: Finished
```

---

## 4. Combinaison des secrets dans le key schedule

Dans un groupe hybride, les deux secrets partagés sont **concaténés** puis utilisés comme entrée unique de l'échange de clé du key schedule de TLS 1.3 (RFC 10024, §4.3). Pour `X25519MLKEM768`, l'ordre est `ss_mlkem || ss_x25519` (64 octets).

```text
   ss_ML-KEM-768 (32 o)        ss_X25519 (32 o)
            \                       /
             +---- concaténation --+
                        |
                        v   (64 o, à la place du secret ECDHE)
  Derive-Secret(Early Secret, "derived") --salt--> HKDF-Extract
                        |
                        v
                 Handshake Secret
                  /            \
   client_handshake_traffic   server_handshake_traffic
```

La construction vise à préserver la confidentialité si au moins une composante reste sûre, sous les hypothèses du combineur et avec une implémentation correcte. Voir [le key schedule 7.4](key_schedule_7_4.md) et [ses limites de sécurité](securite_7_4.md) ; l'authentification n'est pas rendue post-quantique par le seul KEM hybride.
