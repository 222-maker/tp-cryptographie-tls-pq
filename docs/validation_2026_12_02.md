# Validation locale du 2 décembre 2026

La section 7.4 est rédigée dans [key_schedule_7_4.md](key_schedule_7_4.md)
et [securite_7_4.md](securite_7_4.md). Cette vérification couvre les calculs
pédagogiques et le fonctionnement du banc existant, pas la résistance
cryptographique des algorithmes.

## Organisation des vérifications

Une copie de validation a été créée depuis `dev`, puis le correctif de
réassemblage ci-dessous lui a été appliqué. Les captures et résultats
canoniques des campagnes du 27 novembre et du 1er décembre sont conservés.
Toutes les commandes réseau ci-dessous ont été exécutées dans cette copie.
Les conteneurs ont été arrêtés en fin de campagne.

```powershell
python scripts/run_all_benchmarks.py --quick --skip-build
# Après diagnostic du premier arrêt, vérification des étapes restantes :
python scripts/run_all_benchmarks.py --quick --skip-build --only certs throughput speed plots
# Après correction, nouvelle validation de TOUTES les conditions de latence :
python scripts/run_all_benchmarks.py --quick --skip-build --only latency plots
python scripts/run_degradation.py --quick --skip-build
python analysis/summarize_degradation.py
```

Les tests unitaires ont été exécutés dans l'image `tls-pq-bench:latest`,
avec le dépôt monté dans `/repo` et ce répertoire comme dossier de travail :

```text
python3 -m unittest discover -s tests -v
```

L'image est issue du Dockerfile figé du projet ; les versions et l'empreinte
effective sont archivées avec les résultats de validation.

## Résultats finaux

| Vérification | Résultat |
|---|---|
| Tests unitaires et fixture pcap dans Docker | 12/12, aucun test ignoré |
| Coût sur le fil : 7 configurations × 3 connexions | 21/21 |
| Latence : 5 groupes × 7 conditions × 3 connexions, après correction | 105/105 |
| Certificats : 5 profils × 2 RTT × 3 connexions | 30/30 |
| Débit | 24 configurations `s_time` exécutées |
| Coût cryptographique | Étape `openssl speed` terminée pour les 10 algorithmes configurés |
| Graphiques | 9 SVG générés |
| Section 7.3 : 13 cas × 2 RTT × 3 répétitions | 78/78 comportements attendus |

Les 78 essais 7.3 comprennent 60 connexions vérifiées et 18 échecs
volontaires (absence de groupe commun, RST ou timeout). Une validation
rapide à trois répétitions n'est pas une nouvelle estimation statistique
des performances et ne remplace pas les campagnes précédentes.

## Défaut découvert et corrigé

Le premier essai s'est arrêté sur `SecP256r1MLKEM768`, à RTT ajouté 50 ms
et perte 5 %. OpenSSL indiquait trois connexions réussies, mais le parseur
n'en reconnaissait que deux. Dans le flux 0, un segment serveur ultérieur
arrivait avant celui contenant le début du ServerHello, reçu ensuite par
retransmission. Avec le réglage initial de tshark, aucun ServerHello
n'était décodé pour ce flux.

L'ajout de `tcp.reassemble_out_of_order:TRUE` à l'analyse tshark rétablit
les trois ServerHello sur **la même capture**, sans changer le critère de
succès ni effacer l'échec initial. La fixture
`tests/fixtures/serverhello_out_of_order.pcap` et son test reproduisent
ce cas. Les anciennes statistiques n'ont pas été recalculées : elles
restent les résultats historiques de leur version de l'analyseur.

Ce correctif concerne le décodage TLS. Il ne refond pas les métriques du
banc 7.1/7.2, notamment l'exclusion des retransmissions dans certains
compteurs de volume ; pour les volumes sous pertes, cette convention doit
être prise en compte. Les scénarios de taille sans perte sont distincts.

## Traçabilité et limites

[Synthèse machine](../results/validation/2026-12-02/summary.json),
[premier essai et diagnostic](../results/validation/2026-12-02/benchmark-validation.txt),
[certificats, débit, calcul, graphiques](../results/validation/2026-12-02/remaining-validation.txt),
[latence après correction](../results/validation/2026-12-02/latency-fixed-validation.txt),
[scénarios 7.3](../results/validation/2026-12-02/degradation-validation.txt).
Les SHA-256 des journaux sont conservés dans la synthèse.

Le job `unit-tests-job` ajouté à GitLab CI utilise l'image avec tshark afin
de ne pas ignorer le test pcap. Sur un hôte sans tshark, ce test est
explicitement ignoré ; c'est pourquoi la validation a aussi été faite dans
Docker. **La pipeline GitLab distante n'est pas déclarée réussie ici** :
ce document rapporte des exécutions locales.

Les essais utilisent Docker/WSL2, un réseau émulé et des clients OpenSSL.
Ils ne certifient pas un déploiement Internet, un navigateur ou une
middlebox réelle. Les tests RFC vérifient les opérations et encodages
présentés en 7.4, pas une preuve formelle de sécurité.
