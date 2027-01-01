---
title: Semgrep, Opengrep et jeux de règles tiers
date: 2026-12-28
---

# Contexte de ce document

**Pourquoi** : préparer la commande `copper sast` (lot 3 de la réécriture), qui lance Semgrep ou Opengrep avec des jeux de règles optionnels.

**Comment** : recherche documentaire menée par un agent d'IA (`researcher`), à partir d'une question anonymisée. Le rapport est reproduit tel que rendu. Aucune commande n'a été exécutée et les sources n'ont pas été relues : vérifier à la source avant toute décision juridique ou de chaîne d'approvisionnement.

**Vérification ultérieure** : sur des rapports du projet, `engine_requested` est présent dans le JSON de Semgrep et absent de celui d'Opengrep, ce qui concorde avec l'heuristique du § 2.3.

**Contexte d'usage retenu** : scripts à usage personnel. Le porteur du projet considère cet usage comme toléré par Semgrep et par les éditeurs des jeux de règles, quel que soit le moteur. C'est son appréciation, pas une conclusion de la recherche.

Ce document reflète l'état à sa date : versions, commits et licences évoluent.

---

# Rapport : wrapper SAST Semgrep CE / Opengrep et rule sets tiers (état au 2026-12-28)

**Versions de référence** : Opengrep v2.2.0, publié le 2026-12-16 [S5]. Semgrep v1.190.0, publié le 2026-12-17 [S14].

**Avertissement sur la méthode** : presque toutes les pages ont été lues via WebFetch, qui renvoie la réponse d'un autre modèle sur la page (`extracted answer`). Ce rapport ne contient donc aucune citation textuelle. Avant une décision juridique ou de supply chain, relire les passages à la source.

## 1. Réponse courte

Confiance globale : **moyenne**, à cause du mode de lecture.

1. **CLI** : `scan`, `--config`, `--json`, `-o`, `--sarif` et `-q` existent des deux côtés [S6][S8][S12]. La différence bloquante est `--metrics` : Opengrep ne le définit pas [S6][S8] et des utilisateurs rapportent son rejet [S27][S28]. Le wrapper ne doit le passer qu'à Semgrep.
2. **Registry** : Opengrep sait télécharger les packs depuis `semgrep.dev`. Chez lui, `auto` est un simple alias de `p/default` [S9].
3. **Origine d'un rapport JSON** : je n'ai trouvé aucun champ documenté qui nomme le moteur. Le wrapper doit l'enregistrer lui-même.
4. **Licence Registry** : Semgrep Rules License v1.0, usage interne uniquement, ni redistribution ni mise à disposition comme service [S17]. Ne pas embarquer ces règles dans une image distribuée. L'usage via Opengrep dans un wrapper open source n'est pas tranché explicitement.
5. **GitLab sast-rules** : licences **mixtes**, dont certaines restrictives (Commons Clause, GitLab EE) [S20][S22]. Ne pas supposer que tout est MIT.
6. **patched-codes** : MIT, aucune release, dernier commit le 2024-07-05 [S24][S25].
7. **`check_id`** : préfixe dérivé du chemin du fichier de règles, relatif au cwd [S11][S13].

## 2. Analyse

### 2.1 Compatibilité CLI

| Élément | Semgrep CE | Opengrep 2.2.0 |
|---|---|---|
| `--config` fichier, dossier | oui [S12] | oui [S6] |
| `p/…`, `r/…`, URL | oui [S12] | oui (`p/`, `r/`, `s/`, http) [S9][S10] |
| `auto` | `c/auto`, refusé si metrics off [S11][S15] | équivaut à `p/default` [S9] |
| Sans `--config` ni pattern | non vérifié | `auto` par défaut [S6] |
| `--metrics auto/on/off` | oui [S12] | non défini [S6][S8] |
| `--json`, `--sarif` | oui [S12] | oui [S6] |
| `-o` | fichier ou URL [S12] | fichier (aide) [S6] |
| `-q` | oui [S12] | oui, exclusif avec `--verbose` et `--debug` [S8] |
| `--rewrite-rule-ids` / `--no-…` | défaut activé [S15] | défaut activé [S6] |

Points à gérer :

- **Toujours passer `--config` explicitement.** Sinon Opengrep télécharge `p/default` [S6][S9], donc des règles sous licence Semgrep, sans que l'utilisateur l'ait demandé (la conséquence sur la licence est mon inférence).
- **`--disable-version-check` et `--enable-version-check`** sont acceptés par Opengrep 2.2.0 mais sans effet, avec un warning que `-q` masque [S6][S8].
- **Changements 2.x** pouvant produire des résultats différents [S4] : analyse interfile seulement avec `--enable-interfile` (2.0.0), `.gitignore` plus lu (2.1.0), liens symboliques plus lus (2.2.0). Python et `install-ci` ont été retirés en 2.0.0 [S3][S4].
- **Proxy authentifié** : un bug signale que, depuis 2.0.0, les identifiants de `HTTPS_PROXY` ne sont pas transmis (erreur 407) [S26]. L'issue est marquée terminée avec une PR liée. Je n'ai pas vérifié que le correctif est dans 2.2.0.

### 2.2 Exit codes

| Code | Sens | Semgrep [S12] | Opengrep [S7] |
|---|---|---|---|
| 0 | OK | oui | oui |
| 1 | findings | oui | oui |
| 2 | erreur fatale | oui | oui |
| 3 / 4 / 5 | code cible invalide / pattern invalide / YAML illisible | oui | oui |
| 7 / 8 | configuration absente / langage invalide | oui | oui |
| 13 | clé API invalide | oui | oui |
| 14 | échec du scan | indiqué déprécié | défini |
| 99 | non implémenté dans osemgrep | oui | non relevé |
| 141 | pipe de sortie fermé | non relevé | défini |

- Le code 1 lié aux findings suppose `--error` [S12]. Le code d'Opengrep le confirme pour Opengrep [S16].
- Sans `--strict`, Opengrep ne tient compte que des erreurs de sévérité `Error` ; avec, aussi des warnings [S18].
- Le wrapper doit traiter tout code différent de 0 et 1 comme un échec, et ne jamais lire un rapport vide comme un scan propre (inférence).

### 2.3 Identifier le moteur à partir d'un JSON

| Indice | Semgrep 1.190.0 | Opengrep 2.2.0 |
|---|---|---|
| `version` | version du paquet [S30] | version d'Opengrep [S18] |
| `engine_requested` | renseigné [S30][S31] | mis à `None` [S18] |

- Le champ est optionnel dans le schéma, sans nom d'outil [S32].
- **Heuristique (inférence, non testée)** : `engine_requested` présent (`OSS` ou `PRO`) suggère Semgrep, son absence suggère Opengrep. Elle repose sur l'hypothèse qu'un `None` est omis à la sérialisation. Elle peut casser à tout moment.
- Le numéro de version (1.x contre 2.x) est trop fragile : Opengrep a aussi eu des versions 1.x [S4].
- **SARIF identifie l'outil** : `Opengrep` [S19] contre `Semgrep OSS` / `Semgrep PRO` [S33]. Réserve : [S33] est le code OCaml de Semgrep ; je n'ai pas vérifié que c'est lui qui produit le SARIF du CLI CE par défaut.
- **Recommandation** : ajouter dans la sortie du wrapper le moteur, sa version et le SHA de chaque pack.

### 2.4 Installer et épingler Opengrep

Méthode officielle : `install.sh` (Linux, macOS), `install.ps1` (Windows) ou binaires des releases [S1].

Comportement de `install.sh` sur `main` [S2] :
- `-v vX.Y.Z` épingle une version ; sans lui, la dernière est prise.
- Avec `cosign` présent et une signature disponible, un échec de vérification bloque.
- **Sans `cosign` et sans `--verify-signatures`, le binaire est installé avec un simple warning.** Toujours passer `--verify-signatures`.

Assets v2.2.0 : binaires Linux (x86, aarch64), macOS (x86, arm64), zip Windows, chacun avec `.cert` et `.sig`. La release est marquée `immutable` [S5].

Commande reconstruite à partir des options du script. **Je ne l'ai pas exécutée.**

```sh
cosign verify-blob \
  --cert opengrep_linux_x86.cert \
  --signature opengrep_linux_x86.sig \
  --certificate-identity-regexp 'https://github.com/opengrep/opengrep.+' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  opengrep_linux_x86
```

- **Regex large (inférence)** : sans ancre et avec `.+`, elle accepterait aussi un autre dépôt dont le nom commence par `opengrep/opengrep`. Préférer une identité ancrée sur le workflow exact, à lire dans le `.cert`.
- Digest annoncé par l'API pour `opengrep_linux_x86` v2.2.0 [S5], à revérifier directement avant de l'inscrire dans le code : `sha256:c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74`.
- En CI, télécharger l'asset épinglé et vérifier signature et SHA-256 est préférable à l'exécution d'un script pris sur `main` (inférence).

### 2.5 Licence des règles du Semgrep Registry

Ce que disent les sources :
- Licence non transférable, non sous-licenciable, pour des besoins internes ; interdiction de distribuer les règles ou de les offrir à des tiers comme service ; conservation des notices [S17].
- La documentation ajoute que les vendors ne peuvent pas les utiliser dans des produits concurrents ou des offres SaaS [S34]. L'annonce date du 2024-12-13 et renvoie les vendors vers `partners@semgrep.com` [S35].
- Les règles tierces du Registry gardent la licence de leur dépôt d'origine [S34].
- Le texte de licence ne mentionne pas la CI, ni les produits concurrents, ni l'obligation d'un moteur précis [S17]. L'extraction indique toutefois que sa définition des règles les rattache à l'outil d'analyse Semgrep : **à relire mot à mot**, c'est le point clé pour Opengrep.

Mon interprétation (inférence, pas un avis juridique) :

| Scénario | Risque |
|---|---|
| L'utilisateur lance le wrapper, qui télécharge `p/default` chez lui, avec Semgrep, pour son propre code | faible |
| Idem avec Opengrep | incertain |
| Image publique ou dépôt contenant les règles | contraire à l'interdiction de distribuer |
| Image privée interne avec les règles | non traité explicitement |
| Wrapper proposé comme service à des tiers | contraire à la licence |

Conseils (inférence) : ne pas embarquer ni mettre en cache de façon partagée hors de l'organisation ; rendre le Registry opt-in ; afficher la licence ; ne pas faire de `p/default` le défaut avec Opengrep sans avoir tranché.

### 2.6 `--metrics` et `auto`

- `--metrics=off` n'envoie rien [S36]. La documentation n'indique aucune restriction sur les packs explicites comme `p/default`. Je n'ai pas exécuté la commande.
- Par défaut (`auto`), les metrics partent quand des règles sont tirées du Registry ou que l'utilisateur est connecté [S12][S36].
- `--config auto` avec `--metrics=off` fait **abandonner** Semgrep v1.190.0 [S15]. Il lui faut donc `auto` ou `on`.
- Opengrep télécharge `{semgrep_url}/c/p/default` sans en-têtes personnalisés [S9][S10]. L'URL vaut `https://semgrep.dev` par défaut, surchargeable par `SEMGREP_URL` puis `SEMGREP_APP_URL`, avec des alias `OPENGREP_*` prioritaires [S37].
- Les packs ne sont pas épinglables dans ce que j'ai lu : les résultats peuvent changer sans commit de votre côté (inférence, signalée aussi par des utilisateurs).

### 2.7 GitLab sast-rules

**Version** : dernier tag relevé `v2.10.3`, commit `0b2d308160562fa28e2c6326f44bf03d3995c6e7`, 2026-12-15 [S21]. Le README décrit du semantic versioning lié au schéma YAML : patch pour les règles ajoutées ou modifiées, minor et major pour le schéma [S23]. Un patch peut donc changer vos findings (inférence).

**Layout** [S23][S38] :

```text
sast-rules/
  rules/gitlab/    licence GitLab EE          [S22]
  rules/lgpl/      LGPL (v3.0 sur un fichier) [S39]
  rules/lgpl-cc/   Commons Clause + LGPL-2.1  [S20]
  c/ csharp/ go/ java/ javascript/ python/ scala/   ancien layout, sans niveau licence [S23][S38]
  mappings/        correspondances d'IDs et rule packs, pas des règles (inférence) [S23]
  qa/ spec/ ci/ scripts/   outillage (inférence) [S38]
```

**Licences observées** (échantillon, pas un audit) :

| Fichier lu | En-tête |
|---|---|
| `python/exec/rule-exec-used.yml` | MIT, GitLab Inc. [S40] |
| `rules/lgpl-cc/python/jwt/security/rule-jwt-none-alg.yml` | LGPL v2.1, source semgrep-rules [S41] |
| `rules/lgpl-cc/ruby/eval/rule-NoEval.yml` | Commons Clause v1.0 [LGPL-2.1-only] [S20] |
| `rules/lgpl/javascript/eval/rule-eval_require.yml` | LGPL v3.0 [S39] |
| `rules/gitlab/LICENSE` | GitLab EE : production réservée aux abonnés, redistribution interdite [S22] |

- **Ne pas se fier au `LICENSE` racine** : il place le reste du contenu sous MIT [S42], mais les en-têtes et `rules/gitlab/LICENSE` disent autre chose. Le README renvoie aux en-têtes [S23].
- **Ne pas se fier au nom du dossier** : dans `lgpl-cc`, j'ai lu un en-tête Commons Clause et un en-tête LGPL simple.
- Commons Clause restreint la vente d'un produit ou service tirant sa valeur du logiciel (connaissance du modèle, non vérifiée).
- **Pour le wrapper (inférence)** : téléchargement à la demande, pas de vendoring ; exclure `rules/gitlab/` par défaut ; filtrer par en-tête de licence.

**Récupération épinglée** (connaissance du modèle, non vérifiée) : `git fetch` du SHA complet, ou archive `/-/archive/<sha>/`. Stocker le SHA, pas seulement le tag.

**Compatibilité** : le projet teste ses règles avec Semgrep (`make test`) [S23]. Je n'ai trouvé aucune déclaration sur Opengrep. Ne pas passer la racine du dépôt à `--config` : d'autres YAML (CI, mappings) seraient lus comme des règles (inférence). Valider avec `validate` sur les deux moteurs.

### 2.8 patched-codes/semgrep-rules

- Licence MIT, copyright 2024 patched [S24][S43].
- README : 278 règles (Python, Scala, Java, Go, C#, JavaScript, TypeScript), présentées comme sous licence permissive [S24]. Provenance règle par règle non auditée.
- Dernier commit : 2024-07-05 [S25], soit environ deux ans et demi sans activité. 10 commits, aucune release ni tag affiché, pas de bandeau d'archive [S24].
- **Épinglage** : par SHA, `1118d79823ae756534678378a4aac0cbfa5d3041` [S25].
- Traiter ce pack comme non maintenu et opt-in (inférence).

### 2.9 `check_id` des règles locales

**Semgrep** [S11][S13] : `check_id` = préfixe + id de la règle. Le préfixe est formé des dossiers du chemin du fichier (rendu relatif au cwd si possible), joints par des points, sans `.` ni `/` en tête, puis filtrés sur `a-zA-Z0-9._-`. La documentation décrit le même principe [S44].

**Opengrep** [S10] : même principe, seulement pour les fichiers locaux.
- `--config ../x.yaml` ne donne aucun préfixe.
- Un chemin absolu hors du cwd **garde tous ses dossiers**. Un cache sous le home mettrait donc le nom d'utilisateur dans le `check_id` (inférence).

Options pour des identifiants stables :

| Option | Avantage | Limite (inférence) |
|---|---|---|
| A. `--no-rewrite-rule-ids` [S6][S15] | simple, commun aux deux | collisions entre packs, origine perdue |
| B. Cwd fixe et chemins relatifs vers un staging à noms stables | préfixes déterministes | change la résolution de la cible et des chemins du rapport |
| C. Post-traitement : le wrapper calcule le préfixe de chaque pack et le remplace par `nom-du-pack.` | indépendant de la machine, origine conservée | à appliquer au JSON et au SARIF, et à tester sur les deux moteurs |

Je recommande C (inférence). Attention : fingerprints et exclusions par id peuvent dépendre de l'id réécrit (connaissance du modèle, non vérifiée).

## 3. Alternatives et compromis

- **Règles propres du projet** sous licence permissive : la seule option de cette liste sans ambiguïté pour l'embarquement en image, au prix de la maintenance (inférence).
- **opengrep/opengrep-rules** : fork de semgrep-rules du 2024-12-13, **archivé le 2025-11-28**, présenté comme destiné à la recherche, aux tests et aux benchmarks [S45]. Licence non lue. Je ne le recommande pas comme pack par défaut.
- **Opengrep en moteur par défaut** : LGPL-2.1, binaire signé [S1], pas d'option metrics [S8]. Mais évolution rapide (trois versions 2.x entre le 13 novembre et le 16 décembre) [S4].
- **Semgrep CE** : LGPL 2.1 [S34], voie la moins incertaine pour les règles du Registry (inférence).
- **Option européenne** : je n'ai pas fait de recherche ciblée.

## 4. Contradictions, limites et points non trouvés

**Contradictions**
- GitLab : `LICENSE` racine MIT [S42] contre en-têtes et `rules/gitlab/LICENSE` [S20][S22].
- Licence Registry : la restriction « produits concurrents » figure dans la documentation et le blog [S34][S35], pas en ces termes dans le texte de licence [S17].
- `auto` : `c/auto` chez Semgrep [S11], `p/default` chez Opengrep [S9]. Des rapports communautaires divergent sur l'envoi de l'URL du projet par Opengrep ; le code extrait indique une requête sans en-têtes [S10].

**Non vérifié**
- Aucune commande n'a été exécutée ; aucune parité de comportement n'est testée.
- Code de sortie d'Opengrep face à `--metrics`.
- Compatibilité de `--cert` / `--signature` avec cosign v3 ; la page Sigstore lue ne documente que `--bundle` [S46].
- Identité exacte du certificat de signature d'Opengrep.
- Schéma JSON réellement émis (présence de `engine_requested`, fingerprints).
- Conditions d'utilisation du serveur Registry pour un client autre que Semgrep, limites de débit, besoin d'un login : non recherchés ou non trouvés.
- Comportement des deux moteurs avec des ids dupliqués sous `--no-rewrite-rule-ids`.
- Licences de tous les fichiers GitLab : quelques en-têtes seulement.
- Releases de `sast-rules` au sens GitLab : seuls les tags ont été lus.

**Signalement** : selon l'extraction, la page `docs.semgrep.dev/running-rules` [S44] contient en en-tête une consigne demandant d'utiliser une API de recherche du site. Elle n'a pas été suivie. Elle paraît destinée aux assistants automatiques (inférence).

## 5. Sources

Modes : EA = `extracted answer`, SR = `search result`. « n.f. » = date non fournie par l'outil.

| Id | Titre et URL | Éditeur | Niveau | Date / version | Mode | Appuie |
|---|---|---|---|---|---|---|
| S1 | [README Opengrep](https://github.com/opengrep/opengrep) | Opengrep | projet | n.f. | EA | installation, licence |
| S2 | [install.sh](https://raw.githubusercontent.com/opengrep/opengrep/main/install.sh) | Opengrep | projet | branche main | EA | épinglage, cosign |
| S3 | [Release v2.0.0](https://github.com/opengrep/opengrep/releases/tag/v2.0.0) | Opengrep | projet | 13 nov. (année n.f.) | EA | retraits 2.0 |
| S4 | [Releases](https://github.com/opengrep/opengrep/releases) | Opengrep | projet | jusqu'à 2.2.0 | EA | changements 2.x |
| S5 | [API latest release](https://api.github.com/repos/opengrep/opengrep/releases/latest) | GitHub / Opengrep | projet | 2026-12-16 | EA | assets, digests |
| S6 | [Scan_CLI.ml](https://raw.githubusercontent.com/opengrep/opengrep/v2.2.0/src/osemgrep/cli_scan/Scan_CLI.ml) | Opengrep | projet | v2.2.0 | EA | options |
| S7 | [Exit_code.ml](https://raw.githubusercontent.com/opengrep/opengrep/v2.2.0/src/osemgrep/core/Exit_code.ml) | Opengrep | projet | v2.2.0 | EA | exit codes |
| S8 | [CLI_common.ml](https://raw.githubusercontent.com/opengrep/opengrep/v2.2.0/src/osemgrep/core/CLI_common.ml) | Opengrep | projet | v2.2.0 | EA | `-q`, pas de metrics |
| S9 | [Semgrep_Registry.ml](https://raw.githubusercontent.com/opengrep/opengrep/v2.2.0/src/osemgrep/networking/Semgrep_Registry.ml) | Opengrep | projet | v2.2.0 | EA | URL, `auto` |
| S10 | [Rule_fetching.ml](https://raw.githubusercontent.com/opengrep/opengrep/v2.2.0/src/osemgrep/networking/Rule_fetching.ml) | Opengrep | projet | v2.2.0 | EA | fetch, préfixes |
| S11 | [config_resolver.py](https://raw.githubusercontent.com/semgrep/semgrep/v1.190.0/cli/src/semgrep/config_resolver.py) | Semgrep | projet | v1.190.0 | EA | `c/auto`, renommage |
| S12 | [CLI reference](https://docs.semgrep.dev/cli-reference) | Semgrep | officielle | n.f. | EA | options, exit codes |
| S13 | [rule_lang.py](https://raw.githubusercontent.com/semgrep/semgrep/v1.190.0/cli/src/semgrep/rule_lang.py) | Semgrep | projet | v1.190.0 | EA | préfixe |
| S14 | [API latest release](https://api.github.com/repos/semgrep/semgrep/releases/latest) | GitHub / Semgrep | projet | 2026-12-17 | EA | version |
| S15 | [commands/scan.py](https://raw.githubusercontent.com/semgrep/semgrep/v1.190.0/cli/src/semgrep/commands/scan.py) | Semgrep | projet | v1.190.0 | EA | abandon `auto`, rewrite |
| S16 | [Scan_subcommand.ml](https://raw.githubusercontent.com/opengrep/opengrep/v2.2.0/src/osemgrep/cli_scan/Scan_subcommand.ml) | Opengrep | projet | v2.2.0 | EA | `--error` |
| S17 | [Semgrep Rules License v1.0](https://semgrep.dev/legal/rules-license/) | Semgrep | officielle | maj 2024-12-13 | EA | licence |
| S18 | [Cli_json_output.ml](https://raw.githubusercontent.com/opengrep/opengrep/v2.2.0/src/osemgrep/reporting/Cli_json_output.ml) | Opengrep | projet | v2.2.0 | EA | JSON, `--strict` |
| S19 | [Sarif_output.ml](https://raw.githubusercontent.com/opengrep/opengrep/v2.2.0/src/osemgrep/reporting/Sarif_output.ml) | Opengrep | projet | v2.2.0 | EA | driver SARIF |
| S20 | [rule-NoEval.yml](https://gitlab.com/gitlab-org/security-products/sast-rules/-/raw/v2.10.3/rules/lgpl-cc/ruby/eval/rule-NoEval.yml) | GitLab | projet | v2.10.3 | EA | Commons Clause |
| S21 | [API tags](https://gitlab.com/api/v4/projects/gitlab-org%2Fsecurity-products%2Fsast-rules/repository/tags?per_page=10) | GitLab | projet | 2026-12-15 | EA | tags |
| S22 | [rules/gitlab/LICENSE](https://gitlab.com/gitlab-org/security-products/sast-rules/-/raw/v2.10.3/rules/gitlab/LICENSE) | GitLab | projet | v2.10.3 | EA | licence EE |
| S23 | [README sast-rules](https://gitlab.com/gitlab-org/security-products/sast-rules/-/raw/v2.10.3/README.md) (et version main) | GitLab | projet | v2.10.3 | EA | layout, versioning |
| S24 | [patched-codes/semgrep-rules](https://github.com/patched-codes/semgrep-rules) | patched | projet | n.f. | EA | licence, contenu |
| S25 | [API commits](https://api.github.com/repos/patched-codes/semgrep-rules/commits?per_page=5) | GitHub / patched | projet | 2024-07-05 | EA | dernier commit, SHA |
| S26 | [Issue #954](https://github.com/opengrep/opengrep/issues/954) | utilisateur | communautaire | n.f. | EA | bug proxy |
| S27 | [PR gha-for-devops #1287](https://github.com/dceoy/gha-for-devops/pull/1287) | tiers | communautaire | n.f. | EA | rejet de `--metrics` |
| S28 | [Issue attest #14](https://github.com/bpmforge/attest/issues/14) | tiers | communautaire | n.f. | SR | rejet de `--metrics` |
| S30 | [formatter/base.py](https://raw.githubusercontent.com/semgrep/semgrep/v1.190.0/cli/src/semgrep/formatter/base.py) | Semgrep | projet | v1.190.0 | EA | `version`, `engine_requested` |
| S31 | [output.py](https://raw.githubusercontent.com/semgrep/semgrep/v1.190.0/cli/src/semgrep/output.py) | Semgrep | projet | v1.190.0 | EA | `engine_requested` |
| S32 | [semgrep_output_v1.atd](https://raw.githubusercontent.com/semgrep/semgrep-interfaces/main/semgrep_output_v1.atd) | Semgrep | projet | main | EA (tronqué) | schéma |
| S33 | [Sarif_output.ml](https://raw.githubusercontent.com/semgrep/semgrep/v1.190.0/src/osemgrep/reporting/Sarif_output.ml) | Semgrep | projet | v1.190.0 | EA | driver SARIF |
| S34 | [Licensing](https://docs.semgrep.dev/licensing) | Semgrep | officielle | n.f. | EA | vendors, CE |
| S35 | [Important updates to Semgrep OSS](https://semgrep.dev/blog/2024/important-updates-to-semgrep-oss) | Semgrep | officielle | 2024-12-13 | EA | changement de licence |
| S36 | [Metrics](https://docs.semgrep.dev/metrics) | Semgrep | officielle | n.f. | EA | metrics |
| S37 | [Semgrep_envvars.ml](https://raw.githubusercontent.com/opengrep/opengrep/v2.2.0/src/osemgrep/configuring/Semgrep_envvars.ml) | Opengrep | projet | v2.2.0 | EA | URL, env vars |
| S38 | [API arborescence](https://gitlab.com/api/v4/projects/gitlab-org%2Fsecurity-products%2Fsast-rules/repository/tree?per_page=100) | GitLab | projet | branche par défaut | EA | dossiers |
| S39 | [rule-eval_require.yml](https://gitlab.com/gitlab-org/security-products/sast-rules/-/raw/v2.10.3/rules/lgpl/javascript/eval/rule-eval_require.yml) | GitLab | projet | v2.10.3 | EA | LGPL v3 |
| S40 | [rule-exec-used.yml](https://gitlab.com/gitlab-org/security-products/sast-rules/-/raw/v2.10.3/python/exec/rule-exec-used.yml) | GitLab | projet | v2.10.3 | EA | MIT |
| S41 | [rule-jwt-none-alg.yml](https://gitlab.com/gitlab-org/security-products/sast-rules/-/raw/v2.10.3/rules/lgpl-cc/python/jwt/security/rule-jwt-none-alg.yml) | GitLab | projet | v2.10.3 | EA | LGPL v2.1 |
| S42 | [LICENSE racine](https://gitlab.com/gitlab-org/security-products/sast-rules/-/raw/main/LICENSE) | GitLab | projet | main | EA | MIT par défaut |
| S43 | [LICENSE patched-codes](https://raw.githubusercontent.com/patched-codes/semgrep-rules/main/LICENSE) | patched | projet | 2024 | EA | MIT |
| S44 | [Running rules](https://docs.semgrep.dev/running-rules) | Semgrep | officielle | n.f. | EA | préfixe des ids |
| S45 | [opengrep-rules](https://github.com/opengrep/opengrep-rules) | Opengrep | projet | archivé 2025-11-28 | EA | alternative |
| S46 | [Cosign verify](https://docs.sigstore.dev/cosign/verifying/verify/) | Sigstore | projet | n.f. | EA | `--bundle` |

Aucune donnée privée n'a été placée dans les requêtes.
