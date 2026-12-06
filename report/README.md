# Dossier de préparation du rapport — sujet 7

Le contenu technique des sections **7.1 à 7.4 est intégré sur `dev`**.
Ce document est un plan de rédaction et un index de preuves, pas un rapport
PDF déjà mis en page. Le binôme peut rédiger le rapport à partir des
éléments ci-dessous, sans devoir reconstituer le travail depuis les commits.

## Plan proposé et pièces à utiliser

| Partie du rapport | Contenu | Sources du dépôt |
|---|---|---|
| Introduction | Coût et interopérabilité de la migration TLS 1.3 ; menace HNDL | [Analyse 7.4](../docs/securite_7_4.md) |
| Méthodologie | Image figée, deux conteneurs, MTU, répétitions, netem dans les deux sens, limites | [README](../README.md), [environnement 7.1/7.2](../results/environment.json), [reproduction complète](../docs/reproduction_complete.md) |
| 7.1 — Coût sur le fil | CH/SH, vol serveur, segmentation et groupe réellement négocié | [Synthèse tailles](../results/summary_sizes.csv), [captures](../captures/sizes/), [diagrammes](../docs/tls_handshake_sequence.md) |
| 7.2 — Performance | RTT, pertes, débit séquentiel, calcul, taille des chaînes | [Latence](../results/summary_latency.csv), [certificats](../results/summary_certs.csv), [débit](../results/summary_throughput.csv), [calcul](../results/summary_speed.csv) |
| 7.3 — Dégradation | HRR avec témoin, repli X25519/P-256, absence de groupe commun, RST/timeout simulés | [Rapport 7.3](../docs/degradation_7_3.md), [synthèse](../results/degradation/summary.csv), [captures](../captures/degradation/) |
| 7.4 — Construction | Ordre des secrets selon le groupe, extraction, expansion, transcript et Finished | [Key schedule](../docs/key_schedule_7_4.md) |
| 7.4 — Sécurité | Hypothèses, authentification, CA, endpoints, priorité au KEM | [Analyse des menaces](../docs/securite_7_4.md) |
| Validation et limites | Régressions, test réseau rapide, correction de l'analyseur, portée locale | [Validation du 2 décembre](../docs/validation_2026_12_02.md), [preuves machine](../results/validation/2026-12-02/summary.json) |
| Conclusion | Arbitrage coût/compatibilité, recommandations et limites | Synthèse des sections précédentes ; ne pas conclure à une certification de sécurité |

## Ne pas mélanger les campagnes

| Campagne | Utilisation | Effectifs |
|---|---|---|
| 27 novembre 2026 | Mesures principales 7.1/7.2 | 70 tailles ; 1750 tentatives de latence dont 1746 reconnues par l'analyseur historique ; 300 certificats ; 72 mesures de débit |
| 1er décembre 2026 | Mesures principales 7.3 | 260 comportements attendus, dont 200 connexions vérifiées et 60 échecs provoqués |
| 2 décembre 2026 | Validation rapide après finalisation | 12 tests ; 156 handshakes 7.1/7.2 ; 78 comportements 7.3 ; 24 mesures de débit ; neuf SVG |

Les **quatre mesures de latence historiques manquantes ne doivent pas être
présentées comme quatre échecs OpenSSL**. Les JSON `rtt50_loss5_*` indiquent
`client_failures = 0`, mais `failures = 1`, `1` et `2` pour les trois groupes
PQ. La validation du 2 décembre a reproduit et corrigé un défaut de
réassemblage pouvant produire cette divergence. Les anciennes captures
brutes de latence ne sont pas versionnées : on ne peut pas attribuer
rétroactivement chaque mesure manquante à cette cause avec certitude.
Conserver les statistiques historiques comme telles et expliquer ce biais.

## Figures prêtes à intégrer

Toutes les figures suivantes sont des SVG vectoriels dans
[`results/plots/`](../results/plots/) :

- 7.1 : `plot_message_sizes.svg`, `plot_handshake_volume.svg`, `plot_tcp_segments.svg`.
- 7.2 : `plot_latency_vs_rtt.svg`, `plot_latency_loss.svg`,
  `plot_cert_chain_impact.svg`, `plot_cert_latency.svg`,
  `plot_throughput.svg`, `plot_crypto_cost.svg`.
- Séquences et key schedule : les blocs Mermaid des
  [diagrammes TLS](../docs/tls_handshake_sequence.md) et de
  [la section 7.4](../docs/key_schedule_7_4.md).

Pour chaque figure, préciser la campagne, le groupe, le certificat, les
conditions réseau et l'effectif. Pour les certificats, distinguer la somme
DER feuille+intermédiaire du volume total du vol serveur.

## Résultats à discuter, avec leur portée

1. Le ClientHello hybride à une key_share reste petit dans ce banc ; proposer
   plusieurs key_shares peut le faire passer sur plusieurs segments.
2. À RTT ajouté 50 ms, le HRR coûte environ 50,1 ms dans la campagne 7.3.
   Un HRR est un coût de négociation, pas une cassure cryptographique.
3. En 7.2, les vols ML-DSA-65/87 dépassent dix segments et la latence augmente
   d'environ un RTT. C'est compatible avec l'effet de la fenêtre initiale
   TCP dans ce laboratoire ; ce n'est pas une loi universelle de tous les réseaux.
4. Les essais de repli émulent des capacités classiques avec OpenSSL 3.5 ;
   ils ne testent pas une véritable ancienne bibliothèque. La middlebox est
   un modèle à seuil de taille avec proxy TCP, pas un pare-feu commercial.
5. Un KEM hybride ne transforme pas automatiquement un certificat ECDSA en
   authentification PQ. Séparer confidentialité et authentification.

## Bibliographie et finalisation éditoriale

Les références primaires et leurs liens sont regroupés dans
[key_schedule_7_4.md](../docs/key_schedule_7_4.md) et
[securite_7_4.md](../docs/securite_7_4.md) : RFC 8446/9846, 9954, 10024,
5869/8448, FIPS 203/204, avis ANSSI. Reprendre ces références et leurs dates,
en distinguant normes, RFC informatives et recommandations.

Pour la remise, le binôme doit encore choisir le format demandé, ajouter
les noms, la page de garde et les légendes, puis relire et exporter le
rapport. Le sujet officiel intégral et ses contraintes de mise en page ne
sont pas présents dans le dépôt : ce guide couvre la répartition 7.1–7.4
documentée dans le README, sans inventer des exigences de notation.
