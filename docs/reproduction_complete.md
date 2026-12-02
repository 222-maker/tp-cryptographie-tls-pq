# Reproduire le projet de bout en bout

La branche intégrée est **dev**. Les branches `feature/*` conservent
l'historique du développement ; elles ne sont pas le point de départ de
la version complète. Les sections 7.1 à 7.4 et leurs sources sont sur dev.

## 1. Préparer une copie de travail

Prérequis : Git, Python 3.9+ et Docker Desktop avec le moteur Linux démarré.
Aucun paquet Python supplémentaire n'est requis par le projet.

Ouvrir PowerShell dans un dossier où créer une **nouvelle** copie :

```powershell
git clone --branch dev --single-branch https://gitlab.esiea.fr/isabri/tp-cryptographie-tls-pq.git tp-tls-validation
cd tp-tls-validation
git status --short --branch
python --version
docker info
docker compose build
```

Si GitLab demande une authentification, saisir l'identifiant puis le token
dans l'invite Git, jamais dans l'URL. Ne pas continuer si une commande
échoue. Les commandes suivantes remplacent les données de **cette copie** :
ne pas les lancer dans la copie utilisée pour préserver les campagnes du
rapport. Ne pas lancer deux campagnes simultanément : le premier banc
emploie les noms de conteneurs fixes `tls-client` et `tls-server`.

## 2. Vérifier les calculs et les analyseurs

```powershell
$repo = (Get-Location).Path
docker run --rm --entrypoint python3 -v "${repo}:/repo:ro" -w /repo tls-pq-bench:latest -m unittest discover -s tests -v
$LASTEXITCODE
```

Attendu : **12 tests**, `OK`, code `0`, aucun test ignoré dans Docker.
Cela couvre les vecteurs RFC HKDF/TLS, l'ordre des secrets hybrides, le
HRR, le proxy et la capture TCP hors ordre. Un `OK` des tests unitaires
ne remplace pas les connexions réelles des étapes suivantes.

## 3. Exécuter de vraies connexions : sections 7.1 et 7.2

```powershell
python scripts/run_all_benchmarks.py --quick --skip-build
$LASTEXITCODE
```

Attendu : code `0` et `[OK] Campagne terminée`. Le mode rapide exécute :

- 7 configurations de tailles, 35 de latence et 10 de certificats,
  avec trois connexions par configuration ;
- 24 configurations de débit, les 10 algorithmes `openssl speed` ;
- la génération des synthèses CSV, statistiques JSON et neuf courbes SVG.

Les pertes réseau sont aléatoires : un nouvel essai peut échouer. Lire la
première erreur, les compteurs `client_failures`/`failures` et la capture
du cas concerné ; ne pas remplacer un résultat manquant par une valeur
théorique. Les 156/156 connexions de la validation du 2 décembre sont une
observation de cette exécution, pas une promesse pour tout tirage netem.

Pour une campagne statistique complète, retirer `--quick` : 10 répétitions
de tailles, 50 de latence, 30 de certificats, trois mesures de débit par
configuration. Les paramètres sont dans `scripts/bench_config.py`.

## 4. Exécuter les scénarios : section 7.3

```powershell
python scripts/run_degradation.py --quick --skip-build
$LASTEXITCODE
python analysis/summarize_degradation.py
```

Attendu : 26 lignes `PASS`, puis **78 tentatives et 78 comportements
attendus**. Cela représente 60 connexions vérifiées et 18 échecs attendus.
Le RST ou timeout volontaire d'un scénario négatif est donc un succès du
test, pas une connexion réussie. En campagne complète, retirer `--quick`
pour 260 tentatives. Le rapport du 1er décembre utilise cette version complète.

Le projet Docker 7.3 est séparé du premier banc. Ses conteneurs sont
arrêtés automatiquement à la fin ; les certificats de laboratoire restent
dans un volume dédié et ne sont pas publiés dans Git.

## 5. Lire et préparer le rapport

La section 7.4 est une étude : lire [le key schedule](key_schedule_7_4.md)
et [l'analyse de sécurité](securite_7_4.md). Il n'existe pas de test qui
« démontre la résistance quantique » ; les vecteurs vérifient les calculs.

Le [guide du rapport](../report/README.md) indique quelle campagne, quel
tableau et quelle figure utiliser pour chaque section. Les résultats
rapides de cette copie servent à valider le fonctionnement, pas à remplacer
les campagnes historiques dans le rapport sans actualiser leur date,
environnement et nombre de répétitions.

## Dépannage

| Message/symptôme | Action |
|---|---|
| `dockerDesktopLinuxEngine` introuvable | Démarrer Docker Desktop, attendre `docker info`, utiliser le moteur Linux |
| Image `tls-pq-bench:latest` absente | Exécuter `docker compose build` à la racine du dépôt |
| Groupe ML-KEM inconnu | Utiliser l'OpenSSL de l'image figée, pas un ancien OpenSSL Windows |
| `tshark requis`, test ignoré | Exécuter les tests avec la commande Docker de l'étape 2 |
| `tc netem` indisponible | Le test avec RTT/perte est bloqué ; `--no-netem` ne valide que le sous-ensemble sans perturbation du premier banc |
| Bash signale `\r` ou `bad interpreter` | Vérifier les fins de ligne LF imposées par `.gitattributes` |
| Arrêt d'une campagne | Conserver la première erreur et le JSON/pcap du cas ; vérifier `$LASTEXITCODE` immédiatement |

Un résultat local ne confirme pas la CI distante. Dans GitLab, sélectionner
la pipeline de la branche `dev` correspondant au SHA du commit testé et
consulter les jobs. L'accès au dépôt et aux runners dépend du compte ESIEA.
