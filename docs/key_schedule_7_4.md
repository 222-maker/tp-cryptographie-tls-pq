# Section 7.4 — Hybridation et key schedule TLS 1.3

## Périmètre et références

Le banc utilise des connexions TLS 1.3 neuves, sans PSK ni 0-RTT. L'échange
de clé et la signature du certificat sont deux choix distincts. ML-KEM
établit un secret ; ML-DSA signe. Ce sont respectivement les objets des
[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) et
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), publiés en août 2024.

Références vérifiées le 2 décembre 2026 :

| Référence | Utilisation dans ce TP |
|---|---|
| [RFC 8446, §7](https://www.rfc-editor.org/rfc/rfc8446.html#section-7) | Définition historique du key schedule, utilisée par les traces de référence |
| [RFC 9846, §7](https://www.rfc-editor.org/rfc/rfc9846.html#section-7) | Spécification TLS 1.3 publiée en juillet 2026, qui remplace RFC 8446 |
| [RFC 9954, §3.3 et §6](https://www.rfc-editor.org/rfc/rfc9954.html) | Construction hybride et hypothèses de sécurité ; document informatif |
| [RFC 10024, §4.3](https://www.rfc-editor.org/rfc/rfc10024.html#section-4.3) | Définition des groupes ECDHE–ML-KEM, publiée en août 2026 |
| [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html) | HKDF et vecteurs de test |
| [RFC 8448, §3](https://www.rfc-editor.org/rfc/rfc8448.html#section-3) | Valeurs intermédiaires indépendantes pour vérifier les calculs |

Les anciens noms `draft-ietf-tls-hybrid-design` et
`draft-ietf-tls-ecdhe-mlkem` restent utiles pour retrouver l'historique,
mais les références publiées ci-dessus sont utilisées ici. La RFC 9846
nomme **Main Secret** le secret appelé **Master Secret** dans la RFC 8446.

## 1. Quel secret entre dans HKDF ?

Le groupe hybride est négocié comme **un seul NamedGroup**. Les deux
composantes sont calculées puis combinées, sans négocier deux connexions.
Les tailles de sortie sont fixes : aucune séparation par caractères,
conversion hexadécimale ou préfixe de longueur n'est ajouté à l'IKM.

| Groupe | IKM binaire pour le Handshake Secret | Taille |
|---|---|---:|
| X25519 | `ss_x25519` | 32 octets |
| X25519MLKEM768 | `ss_mlkem768 || ss_x25519` | 64 octets |
| SecP256r1MLKEM768 | `ss_p256 || ss_mlkem768` | 64 octets |
| MLKEM768 | `ss_mlkem768` | 32 octets, sans composante classique |

L'ordre dépend donc du groupe : **`ss_classic || ss_pq` n'est pas une
formule universelle**. Pour X25519MLKEM768, la clé publique ML-KEM du client
fait 1184 octets et le chiffré du serveur 1088 octets ; aucun de ces objets
publics n'est le secret partagé ML-KEM de 32 octets. [RFC 10024, §4]

```mermaid
flowchart TD
    M[Secret ML-KEM : 32 octets] --> I[IKM = ML-KEM puis X25519 : 64 octets]
    X[Secret X25519 : 32 octets] --> I
    E[Early Secret] --> D[Derive-Secret : derived, transcript vide]
    D -->|salt| H[HKDF-Extract]
    I -->|IKM| H
    H --> S[Handshake Secret : Hash.length octets]
    S --> C[Secret de trafic handshake client]
    S --> V[Secret de trafic handshake serveur]
    S --> A[Derive-Secret puis HKDF-Extract avec zéro]
    A --> P[Main Secret puis secrets applicatifs]
```

## 2. Calcul, étape par étape

On note `H` le hachage de la **suite de chiffrement**, `h = Hash.length`,
`Z = 00` répété `h` fois et `TH(messages) = H(messages)`. Le groupe
hybride ne choisit pas ce hachage : `TLS_AES_256_GCM_SHA384`, observé dans
les sorties du banc 7.3, utilise SHA-384 et donc `h = 48`.

HKDF sépare extraction et expansion :

```text
Extract(salt, IKM) = HMAC_H(salt, IKM)
Expand(PRK, info, L) = T1 || T2 || ... tronqué à L octets
Ti = HMAC_H(PRK, T(i-1) || info || octet(i)), T0 = vide
```

`info` distingue les usages ; l'expansion ne crée pas d'entropie nouvelle.
La borne est `L <= 255*h`. [RFC 5869, §2–3]

TLS encode `info` par `HKDF-Expand-Label(secret, label, context, L)` :
longueur de sortie sur 2 octets, longueur et octets de `"tls13 " + label`,
puis longueur et octets du contexte. `Derive-Secret(S, label, messages)`
emploie ce mécanisme avec `TH(messages)` et une sortie de `h` octets.

Sans PSK, le début de la dérivation est :

```text
Early Secret     = Extract(Z, Z)
derived_early    = Derive-Secret(Early Secret, "derived", vide)
Handshake Secret = Extract(derived_early, IKM_du_groupe)
c_hs = Derive-Secret(Handshake Secret, "c hs traffic", CH...SH)
s_hs = Derive-Secret(Handshake Secret, "s hs traffic", CH...SH)
```

**Le salt n'est pas le transcript, et l'IKM n'est pas le certificat.**
Le Handshake Secret contient `h` octets, même si l'IKM hybride en contient
64. Les libellés différents séparent les secrets client et serveur.
[RFC 8446, §7.1]

La dérivation se poursuit ainsi :

```text
derived_hs = Derive-Secret(Handshake Secret, "derived", vide)
Main Secret = Extract(derived_hs, Z)
c_ap = Derive-Secret(Main Secret, "c ap traffic", CH...Finished_serveur)
s_ap = Derive-Secret(Main Secret, "s ap traffic", CH...Finished_serveur)
key = HKDF-Expand-Label(secret_de_trafic, "key", vide, taille_clé_AEAD)
iv  = HKDF-Expand-Label(secret_de_trafic, "iv", vide, taille_IV_AEAD)
```

`Finished` est un HMAC sur le transcript avec une clé dérivée du secret de
trafic handshake et du libellé `finished`. Ce n'est pas une signature de
certificat. `CertificateVerify` lie, lui, la signature à la conversation.
Avec HRR, le transcript utilise un message synthétique `message_hash`
contenant le haché de CH1, suivi du HRR puis de CH2 ; il ne suffit pas de
supprimer CH1. [RFC 9846, §4.4, §4.5 et §7]

## 3. Ce que garantit l'hybridation

La construction vise à conserver la confidentialité si l'une des deux
composantes reste sûre dans le modèle de sécurité considéré, avec un
combineur et une implémentation corrects. Cela ne signifie ni addition
automatique des niveaux de sécurité, ni sécurité prouvée par la seule
longueur de 64 octets. Les sorties fixes évitent une concaténation ambiguë.
[RFC 9954, §3.3 et §6]

Les contrôles des points ECDH, des longueurs et des entrées ML-KEM restent
obligatoires. Un générateur aléatoire défaillant commun aux deux mécanismes
peut compromettre les deux ; l'hybridation n'efface pas cette dépendance.
[RFC 10024, §4 et §6]

Voir [l'analyse des menaces](securite_7_4.md) pour les limites concernant
l'authentification, les CA et la collecte de trafic à long terme.

## 4. Vérification des calculs

`tests/test_key_schedule.py` contrôle l'extraction/expansion sur un vecteur
RFC 5869 et les secrets Early, derived, Handshake et de trafic sur la trace
publique RFC 8448. Ces valeurs attendues ne sont pas calculées par la
fonction testée. Les tests vérifient également l'ordre des composantes et
les limites de l'encodage TLS. Les données sont des exemples publics ou
synthétiques, jamais des secrets de sessions du banc.

Ces tests valident les calculs illustrés ; ils ne prouvent ni la sécurité
quantique, ni la conformité complète d'OpenSSL ou de ML-KEM.

```powershell
python -m unittest discover -s tests -v
```
