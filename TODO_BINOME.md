# Guide des Tâches : Partie Binôme (Sections 7.3 & 7.4)

Bienvenue sur ta branche de travail : `feature/degradation-et-theorie`.
Cette branche hérite déjà de l'infrastructure Docker OpenSSL 3.5+, des certificats générés dans `certs/` et des outils de capture réseau (`tcpdump`, `tshark`).

---

## 🎯 Tes Objectifs selon le Sujet 7

Tu as en charge deux volets majeurs :
1. **Section 7.3 : Dégradation, interopérabilité et repli** (Tests pratiques & captures réseau)
2. **Section 7.4 : Hybridation, key schedule et sécurité** (Analyse théorique & état de l'art)

---

## 🛠️ Volet 1 : Les 3 Scénarios Pratiques de la Section 7.3

Pour chaque scénario ci-dessous, tu dois produire **une capture `.pcap` dans `captures/`** et noter tes observations pour le rapport.

### Scénario 1 : Le HelloRetryRequest (HRR)
- **Principe :** Le client envoie un `ClientHello` en proposant un groupe que le serveur supporte mais dont il n'a pas inclus la clé dans le premier `key_share` (ou le serveur impose un autre groupe prioritaire).
- **Conséquence :** Le serveur renvoie un `HelloRetryRequest` demandant au client de renvoyer un `ClientHello` avec la bonne clé. Cela coûte **1 RTT supplémentaire** !
- **Comment le tester :**
  1. Lance le serveur avec le groupe hybride imposé :
     ```bash
     openssl s_server -accept 4433 -tls1_3 -cert certs/server.crt -key certs/server.key -groups X25519MLKEM768
     ```
  2. Lance le client en proposant d'abord un autre groupe dans son premier key_share, mais en acceptant aussi le groupe du serveur :
     ```bash
     openssl s_client -connect localhost:4433 -tls1_3 -groups P-256:X25519MLKEM768 -msg
     ```
  3. Lance `tcpdump -i any -w captures/scenario_hrr.pcap tcp port 4433` pendant le test pour capturer le message `HelloRetryRequest`.

---

### Scénario 2 : Le Repli (Fallback) vers un groupe classique
- **Principe :** Que se passe-t-il si un client moderne (post-quantique / hybride) se connecte à un serveur plus ancien qui ne connaît pas encore ML-KEM ?
- **Conséquence :** La connexion ne doit pas planter : le serveur sélectionne simplement le groupe classique commun (ex: `X25519`).
- **Comment le tester :**
  1. Lance le serveur avec uniquement le groupe classique :
     ```bash
     openssl s_server -accept 4433 -tls1_3 -cert certs/server.crt -key certs/server.key -groups X25519
     ```
  2. Lance le client hybride par défaut (qui propose `X25519MLKEM768:X25519`) :
     ```bash
     openssl s_client -connect localhost:4433 -tls1_3 -groups X25519MLKEM768:X25519 -brief
     ```
  3. Vérifie dans la sortie et dans la capture que le groupe négocié est bien `X25519` sans erreur.

---

### Scénario 3 : Le comportement face à un équipement réseau strict (Middlebox)
- **Principe :** Certains pare-feux, proxys ou routeurs n'acceptent pas les messages `ClientHello` volumineux qui sont fragmentés en 2 segments TCP (> 1460 octets).
- **Comment le simuler :**
  - Dans le conteneur client ou sur l'hôte, tu peux simuler un rejet des paquets TCP dépassant la MTU ou clamp la MTU à 1200 :
    ```bash
    ip link set dev eth0 mtu 1200
    # ou via iptables pour rejeter les segments fragmentés
    ```
  - Observe le comportement : la connexion tombe-t-elle en timeout ? Reçoit-on un `TCP RST` ?
  - Rédige la conclusion : ce qu'un administrateur réseau doit surveiller lors du déploiement en production.

---

## 📚 Volet 2 : L'Analyse Théorique de la Section 7.4 (Sans code)

À préparer pour le rapport final en t'appuyant sur les **sources primaires** (RFC IETF, NIST FIPS 203/204, avis ANSSI) :

1. **Combinaison des secrets dans le Key Schedule de TLS 1.3 :**
   - Expliquer comment les deux secrets ($ss_{x25519}$ et $ss_{mlkem}$) sont concaténés pour former l'entrée IKM de `HKDF-Extract`.
   - Expliquer pourquoi la sécurité est préservée même si l'une des deux primitives mathématiques venait à être cassée (propriété de l'extracteur pseudo-aléatoire).
2. **Ce que l'hybridation ne protège pas :**
   - L'authentification (si les certificats restent classiques).
   - La compromission d'une autorité de certification (CA).
   - Les attaques actives par l'homme du milieu (MitM) si la signature du serveur est forgée.
3. **Pourquoi la migration de l'échange de clé (KEM) est prioritaire sur les signatures :**
   - Menace **"Harvest Now, Decrypt Later"** : un attaquant peut enregistrer le trafic aujourd'hui et le déchiffrer dans 10 ans quand l'ordinateur quantique existera.
   - En revanche, une signature n'a besoin d'être valide qu'au moment du handshake. L'ordinateur quantique futur ne permettra pas de falsifier rétroactivement une signature passée.
4. **Références à citer :**
   - Draft IETF : `draft-ietf-tls-hybrid-design`
   - Avis ANSSI : *Position de l'ANSSI sur la transition vers la cryptographie post-quantique*
   - NIST FIPS 203 (ML-KEM) et FIPS 204 (ML-DSA).
