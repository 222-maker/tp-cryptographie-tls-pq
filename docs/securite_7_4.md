# Section 7.4 — Menaces, limites et priorité de migration

Cette analyse complète le [key schedule](key_schedule_7_4.md) et les
[observations 7.3](degradation_7_3.md). Elle distingue ce que le laboratoire
mesure de ce qui relève d'hypothèses cryptographiques.

## 1. Confidentialité et authentification ne sont pas interchangeables

ML-KEM fournit un mécanisme d'encapsulation pour établir une clé partagée.
Il ne certifie pas, à lui seul, l'identité de son interlocuteur.
ML-DSA est un mécanisme de signature : il répond à un besoin différent.
[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final),
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).

Dans notre configuration hybride avec certificat ECDSA, une capture montre
un échange X25519MLKEM768 mais une authentification classique. La présence
du groupe hybride ne permet donc pas d'écrire « TLS entièrement
post-quantique ». Les chaînes ML-DSA testées en 7.2 constituent un second
axe de migration, avec des coûts et des contraintes de déploiement propres.

| Situation | Effet attendu d'un échange hybride correctement réalisé |
|---|---|
| Attaquant passif ; X25519 cassé, ML-KEM et le combineur restent sûrs | Le secret hybride n'est pas récupéré par la seule cassure de X25519 |
| ML-KEM cassé classiquement ; X25519 reste sûr | La composante classique conserve son rôle de protection |
| Les deux échanges sont cassés | Aucune garantie issue de l'hybridation |
| Clé ECDSA du serveur volée ou signature forgeable lors de la connexion | L'attaquant peut usurper le serveur malgré le KEM hybride |
| CA de confiance compromise | Une fausse identité peut être certifiée ; le KEM ne répare pas la chaîne de confiance |
| Endpoint compromis ou secrets TLS divulgués | Les données peuvent être lues avant chiffrement ou après déchiffrement |
| Middlebox bloquante | Disponibilité dégradée ; l'hybridation n'empêche ni RST ni timeout |

Les deux premières lignes supposent la construction et le modèle décrits
par la [RFC 9954, §6](https://www.rfc-editor.org/rfc/rfc9954.html#section-6).
Le reste est une analyse de risques appliquée à notre configuration, pas
une attaque exécutée dans le TP. Une signature forgeable permet à
l'adversaire actif de mener deux échanges, avec ses propres secrets ; il
n'a alors pas besoin de casser le KEM de la connexion légitime.

## 2. Pourquoi traiter le KEM en priorité ?

Le risque **Harvest Now, Decrypt Later** concerne des communications
enregistrées aujourd'hui et encore sensibles lorsque des capacités futures
permettront de résoudre les problèmes classiques. Attendre cette capacité
pour migrer l'échange de clé laisse déjà exposées les archives collectées.
L'effacement des clés éphémères protège contre certaines compromissions
ultérieures, mais ne rend pas les parts publiques enregistrées résistantes
à une future cassure mathématique de l'échange.

L'[avis ANSSI de 2022](https://messervices.cyber.gouv.fr/guides/avis-de-lanssi-sur-la-migration-vers-la-cryptographie-post-quantique)
invite à anticiper cette menace sans régression de sécurité classique.
Son [suivi de 2023](https://messervices.cyber.gouv.fr/documents-guides/Avis%20de%20l%27ANSSI%20sur%20la%20migration%20vers%20la%20cryptographie.pdf)
préconise une transition progressive et l'hybridation, notamment pour
les produits et les informations exigeant une protection durable.

Pour ce TP, cela conduit au raisonnement suivant :

1. Une session passée, correctement authentifiée lors de son établissement,
   ne voit pas son secret de trafic révélé par la seule possibilité future
   de forger sa signature ECDSA. La signature n'est pas l'IKM du KEM.
2. À l'inverse, casser ultérieurement l'échange de clé classique enregistré
   menace directement la confidentialité de cette session.
3. Migrer le KEM tôt limite donc l'accumulation de trafic vulnérable à cette
   menace passive ; migrer les signatures reste nécessaire avant qu'un
   attaquant puisse les forger **pendant** de nouvelles connexions.

Ce n'est pas une affirmation selon laquelle les signatures n'auraient
aucune valeur à long terme. Les documents signés, les logiciels, les
preuves et les systèmes d'archivage ont d'autres exigences de conservation.
De même, ce TP ne prévoit aucune date d'arrivée d'un ordinateur quantique
capable de casser les paramètres déployés.

## 3. Ce que montrent réellement les expériences

- **7.1/7.2 :** l'hybride accroît les octets transmis et le coût local ; les
  gros certificats augmentent le vol serveur. Ce sont des mesures de coût,
  pas des preuves de résistance cryptographique.
- **7.3, repli :** X25519 ou P-256 peuvent être négociés avec succès. Une
  politique qui exige PQ doit donc contrôler le groupe négocié et refuser
  un résultat classique, même si OpenSSL vérifie le certificat.
- **7.3, HRR :** un RTT supplémentaire ne signifie pas une cassure de
  sécurité ; il s'agit ici d'obtenir une key_share manquante.
- **7.3, middlebox :** un RST/timeout ne justifie pas de désactiver la
  validation du certificat ou de relancer silencieusement en classique.
  Les témoins montrent un problème de taille dans le modèle choisi.

Le groupe `MLKEM768` seul, également mesuré, n'offre pas le filet classique
d'un groupe hybride. Les trois propriétés « hybride », « signature PQ »
et « connexion réussie » doivent rester séparées dans le compte rendu.

## 4. Stratégie proposée pour le périmètre du TP

Inventorier la durée de confidentialité requise et les contraintes des
pairs, puis déployer un échange hybride avec une politique explicite de
repli. Observer groupes, HRR, erreurs et latences avant généralisation.
Préparer ensuite l'authentification PQ sur toute la chaîne de confiance,
en testant les tailles et les équipements réseau. Conserver les mises à
jour, contrôles d'entrées, générateurs aléatoires sûrs et protections des
clés : deux algorithmes n'annulent pas un défaut partagé d'implémentation.

La normalisation FIPS décrit des algorithmes ; elle ne certifie pas
automatiquement notre image Docker, notre PKI ou un déploiement complet.
La revue bibliographique et les tests RFC sont reproductibles, mais ce
travail n'est ni une preuve formelle du protocole ni un audit de sécurité.
