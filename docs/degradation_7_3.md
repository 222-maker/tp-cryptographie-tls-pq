# Section 7.3 — Dégradation, interopérabilité et repli TLS 1.3

Cette campagne complète les mesures 7.1/7.2 intégrées dans `dev`. Elle ne
modifie pas leurs scripts ni leurs résultats. La section 7.4 reste distincte.

## Reproduction

Depuis la racine du dépôt, avec Docker Desktop démarré et Python 3.9+ :

```powershell
python scripts/run_degradation.py
python analysis/summarize_degradation.py
python -m unittest discover -s tests
```

`--skip-build` réutilise l'image du projet ; `--quick` effectue trois essais
au lieu de dix par condition. `--only hrr_baseline hrr_forced` sélectionne
des cas. Une exécution partielle ne constitue pas une campagne complète ;
relancer sans `--only` pour régénérer l'ensemble cohérent des preuves.
Chaque exécution remplace les résultats des cas sélectionnés.

Le fichier `docker-compose.degradation.yml` crée un projet Docker séparé,
sans port publié sur l'hôte, avec certificats dans un volume dédié. Les
services sont arrêtés dans un bloc `finally`, y compris après un échec.
Les mesures 7.1/7.2 et leurs certificats ne sont pas remplacés.

## Méthode et preuves

- Image OpenSSL du projet, fixée par digest ; versions et état des offloads
  consignés dans `results/degradation/environment.json`.
- Deux conditions : aucun délai ajouté, puis 25 ms de netem en sortie de
  **chaque** conteneur, soit 50 ms de RTT ajouté. Aucune perte injectée.
- Dix connexions neuves par cas et condition. Pas de reprise de session.
  Vérification de la chaîne ECDSA et du nom `tls-server` obligatoire.
- Capture sur `eth0` côté client, MTU 1500, TSO/GSO/GRO désactivés.
  Les horodatages du SYN et du Finished client donnent le temps TCP+TLS.
- Le HRR est reconnu par son Random réservé, pas seulement par le type 2,
  qu'il partage avec ServerHello. On exige le ServerHello final, le groupe
  attendu et le Finished client pour valider une connexion réussie.
- Un fichier de secrets TLS temporaire permet à tshark d'identifier le
  Finished chiffré pendant l'analyse ; il est détruit ensuite. Les JSON
  gardent les numéros de trame, les sorties OpenSSL et les mesures. Les
  secrets et les clés privées ne sont pas versionnés. Un pcap seul permet
  de revoir CH/HRR/SH/RST/alertes en clair ; il ne suffit pas à redéchiffrer
  le Finished après destruction des secrets. Relancer la campagne reproduit
  cette extraction.

Les 26 captures sont dans `captures/degradation/`, les mesures individuelles
dans `results/degradation/`. `summary.csv` contient les médianes et quartiles,
`summary.json` les compteurs, écarts HRR et SHA-256 des captures. Les échecs
attendus sont comptés comme comportements validés, jamais comme connexions
TLS réussies. Les délais de lancement Python/OpenSSL ne sont pas inclus dans
la métrique SYN→Finished ; les temps muraux des tentatives restent disponibles.

## 1. HelloRetryRequest

Le serveur sur 4443 n'accepte que `X25519MLKEM768`. Le témoin envoie sa
key_share hybride immédiatement. Le cas forcé propose
`*P-256:X25519MLKEM768` : seul P-256 possède une key_share dans le premier
ClientHello. Le serveur demande alors celle du groupe hybride. Les captures
doivent montrer CH1 → HRR → CH2 → SH, puis un Finished client valide.

La syntaxe `*` d'OpenSSL 3.5 rend le choix des key_shares explicite. Une
simple liste de groupes n'est pas une preuve suffisante d'un HRR : le Random
réservé est vérifié dans chaque capture. Le témoin et le cas forcé utilisent
le même certificat et aboutissent au même groupe hybride.

## 2. Repli vers un groupe classique

Les serveurs 4444 et 4445 sont limités à X25519 et P-256, respectivement.
Le client propose le groupe hybride et le groupe classique, avec deux
key_shares explicitement demandées. Le groupe classique est sélectionné
sans HRR ; TLS 1.3, la validation de certificat et la connexion restent actifs.

Deux contrôles précisent les limites :

- `fallback_hrr` : X25519 est proposé mais seule la key_share hybride est
  envoyée initialement. Le serveur classique demande X25519 par HRR.
- `fallback_no_common` : un client limité à l'hybride rencontre le serveur
  X25519. Une alerte fatale `handshake_failure` (40) est attendue ; aucune
  connexion ne doit être comptée comme réussie.

Il s'agit d'une **émulation de capacités restreintes** avec OpenSSL 3.5,
pas d'un essai sur une ancienne bibliothèque réelle. Le repli est la
négociation d'un groupe commun au sein de TLS 1.3, pas une rétrogradation
vers TLS 1.2 ni une nouvelle tentative automatique après un échec.

## 3. Intolérance d'une middlebox

Un proxy TCP transmet les octets TLS sans terminer TLS ni changer le
certificat. Son serveur de destination, sur 4449, accepte les groupes
hybride et classiques. Trois points d'entrée :

| Port | Politique |
|---|---|
| 4446 | Transmission permissive, témoin |
| 4447 | RST si le premier enregistrement ClientHello dépasse 1460 octets |
| 4448 | Aucun octet TLS transmis en cas de dépassement ; le client expire à 4 s |

Le seuil inclut l'en-tête TLS de 5 octets. Le proxy reconstitue correctement
l'enregistrement avant sa décision : un appel `recv()` ne représente pas
un segment TCP. Ce modèle à seuil reproduit une intolérance aux grands
ClientHello ; **ce n'est ni un filtre de fragments IP, ni un pare-feu
inspectant chaque segment TCP, ni un équipement commercial réel**. Le mode
`drop` est un trou noir applicatif : la pile TCP du proxy peut acquitter les
données, mais aucune réponse TLS ne revient. Il ne modélise pas la perte
de paquets ni leurs retransmissions.

Le cas volumineux demande explicitement trois key_shares :
`*X25519MLKEM768:*X25519:*P-256`. Chaque capture doit confirmer au moins
deux segments avant la fin du premier ClientHello. Le même client doit
réussir sur le proxy permissif, recevoir un RST serveur sur le proxy strict,
et atteindre le délai de 4 s sans ServerHello sur le proxy silencieux.
Un client classique traverse les trois politiques ; un hybride à une seule
key_share traverse aussi la politique RST. Le journal
`middlebox_events.jsonl` relie taille, port client et décision aux mesures.

Réduire la MTU sans ajouter cette règle ne suffit pas à simuler une
middlebox intolérante : TCP sait normalement réassembler ses segments.

## Résultats mesurés le 1er décembre 2026

Campagne complète : 13 cas × 2 RTT × 10 tentatives = **260 tentatives**.
Le comportement attendu est observé 260 fois : 200 connexions TLS vérifiées,
20 refus faute de groupe commun, 20 rejets RST et 20 expirations attendues.
Il ne faut donc pas présenter ce résultat comme « 260 connexions réussies ».

| Cas | Médiane TCP+TLS, RTT ajouté 0 ms | Médiane TCP+TLS, RTT ajouté 50 ms | Observation par condition |
|---|---:|---:|---|
| Hybride direct, témoin HRR | 6,105 ms | 107,728 ms | 10 connexions, aucun HRR |
| Hybride avec HRR forcé | 6,546 ms | 157,843 ms | 10 connexions, 10 HRR |
| Repli X25519, deux key_shares | 6,309 ms | 105,121 ms | 10 connexions X25519, aucun HRR |
| Repli P-256, deux key_shares | 5,350 ms | 106,591 ms | 10 connexions P-256, aucun HRR |
| Repli X25519, key_share absente | 6,290 ms | 158,172 ms | 10 connexions X25519, 10 HRR |
| Aucun groupe commun | — | — | 10 alertes handshake_failure |
| Grand CH, proxy permissif | 13,182 ms | 115,391 ms | 10 connexions hybrides |
| Grand CH, proxy RST | — | — | 10 RST serveur, aucun Finished |
| Grand CH, proxy silencieux | — | — | 10 expirations à 4 s, aucun Finished |

Le surcoût HRR est **50,115 ms** à RTT ajouté 50 ms, contre 0,441 ms sans
délai ajouté. Cette comparaison appariée par configuration confirme un
aller-retour supplémentaire, sans supposer que le RTT réel soit nul dans
la condition « 0 ms ajouté ».

Le grand ClientHello mesure **1524 octets** (1529 avec l'en-tête TLS) et
occupe **deux segments TCP** dans chaque essai. Les témoins classiques
traversent les trois politiques, et l'hybride à une seule key_share traverse
la politique RST. Le blocage simulé porte donc sur la taille autorisée,
pas sur le seul fait de proposer un groupe post-quantique.

Les mesures et quartiles de tous les témoins, notamment les petits
ClientHello, figurent dans `results/degradation/summary.csv`. Les valeurs
du tableau sont arrondies à trois décimales ; les JSON conservent les temps
individuels. Les RST/expirations n'ont pas de latence de handshake achevé.

## Recommandations opérationnelles

1. Suivre le groupe réellement négocié, le taux de HRR, les alertes, les RST
   et les expirations ; une simple réussite HTTPS ne prouve pas l'usage PQ.
2. Choisir les key_shares initiales en fonction des pairs : trop peu peut
   ajouter un RTT, trop peut grossir le ClientHello et exposer une
   intolérance réseau. Tester les chemins avec leurs MTU/MSS réels.
3. Garder des groupes classiques dans la politique si l'interopérabilité
   est souhaitée, et journaliser ce choix. Ne pas désactiver la validation
   de certificat pour rétablir une connexion.
4. Ne pas transformer automatiquement un RST/timeout en nouvelle tentative
   classique silencieuse. Distinguer une négociation classique autorisée
   d'une politique imposant PQ, qui doit échouer sans groupe admissible.
5. Pour les chaînes ML-DSA volumineuses, réutiliser les mesures 7.2 de
   `results/summary_certs.csv` : elles concernent le vol **serveur** et la
   fenêtre initiale TCP. Elles ne démontrent pas un rejet du ClientHello
   par une middlebox. Vérifier séparément ces deux causes de latence.

## Références primaires

- [RFC 8446, §4.1.3–4.1.4 et §4.2.8](https://www.rfc-editor.org/rfc/rfc8446.html) :
  identification du HRR, nouvelle key_share et sélection du groupe.
- [OpenSSL 3.5, SSL_CTX_set1_groups_list](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/) :
  groupes supportés, préfixe `*` et key_shares prédites.

Les dix répétitions décrivent ce laboratoire ; elles ne permettent pas
d'estimer la fréquence d'intolérance des middleboxes sur Internet. La
comparaison HRR est faite avec son témoin direct ; les latences du proxy
incluent son traitement et ne doivent pas être attribuées au seul KEM.
