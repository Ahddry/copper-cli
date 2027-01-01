# Modèle de données des rapports SAST

Format JSON natif de `copper`, version `1.0`. Il est indépendant du scanner : les rapports Semgrep, Opengrep et SARIF sont convertis vers lui. Le code fait foi ([model.py](../src/copper/model.py)) et un exemple commenté est disponible dans [datamodel-example.jsonc](datamodel-example.jsonc), vérifié par les tests.

Un rapport est complet à lui seul : il peut être conservé, relu par `copper show` et `copper gate`, ou envoyé à une base.

## Hiérarchie

```text
Report
├─ schema_version
├─ report_id
├─ scan
│  ├─ started_at, duration_seconds
│  ├─ tool {name, version}
│  ├─ rule_sets[] {name, source, revision, sha256}
│  ├─ scanned_paths[]
│  └─ errors[] {message, level, type, path}
├─ source {repository, branch, commit}
├─ audit {title, scope, method[], limitations[]}
└─ findings[]
   ├─ fingerprint
   ├─ rule {id, name, rule_set, url}
   ├─ title
   ├─ severity, original_severity
   ├─ message
   ├─ location {path, start_line, start_column, end_line, end_column}
   ├─ snippet
   ├─ cwe[] {id, name}
   ├─ owasp[] {id, origin}
   ├─ confidence, likelihood, impact
   ├─ verification
   ├─ cvss[] {version, score, vector, source}
   ├─ vulnerability_classes[], technologies[], references[]
   ├─ recommendation {description, replacement}
   └─ suppression {kind, justification}
```

## Règles de remplissage

### Fingerprint

Il identifie une vulnérabilité d'un scan à l'autre, à partir de la règle, du chemin et du code trouvé. Les numéros de ligne, l'indentation et les lignes vides sont ignorés. Les occurrences identiques d'un même fichier sont numérotées de haut en bas. Il vaut `null` quand le code est inaccessible.

Il change quand le code trouvé est modifié, ou le fichier renommé.

### Titre

La description courte du scanner (`metadata.shortDescription` ou `title` pour Semgrep, `rule.shortDescription` pour SARIF), sinon le nom de la règle, sinon son identifiant avec des espaces à la place des points. Au-delà de 80 caractères, un identifiant à points est réduit à son dernier segment et une phrase est coupée. La première lettre est en majuscule. Le texte générique `Opengrep Finding: ...` des exports SARIF est ignoré.

### Sévérité

`severity` est la valeur normalisée, `original_severity` la valeur brute dont elle provient.

| Source | `original_severity` | `severity` |
|---|---|---|
| Semgrep, Opengrep | `CRITICAL` | critical |
| | `ERROR`, `HIGH` | high |
| | `WARNING`, `MEDIUM` | medium |
| | `LOW`, `INFO` | low |
| SARIF avec `security-severity` | score, par exemple `9.1` | 9 et plus : critical, 7 : high, 4 : medium, en dessous : low |
| SARIF de gosec | tag `HIGH`, `MEDIUM`, `LOW` | même niveau |
| Autre SARIF | `error`, `warning`, `note`, `none` | high, medium, low, info |

Sans aucune information dans un SARIF, la sévérité est `medium` et `original_severity` vaut `null`.

### OWASP

Les catégories données par le scanner sont conservées. S'il n'en donne aucune de l'édition 2025, elle est calculée depuis la CWE avec la [correspondance officielle](https://top10.owasp.org/2025) (`origin: cwe`), sinon depuis une catégorie 2021 ou 2017 (`origin: category`). La seconde conversion est approximative.

### Secrets

Une vulnérabilité est traitée comme un secret si elle porte la CWE-259, 321 ou 798, la technologie `secrets`, ou un identifiant de règle évocateur (`secret`, `gitleaks`, `hardcoded`, `api-key`, `private-key`, `jwt-token`). Son `snippet` est remplacé par `[redacted: possible secret]` et le code de remplacement proposé est retiré. Le fingerprint reste calculé sur le code réel.

Limites à connaître :

- La détection est heuristique : un secret signalé par une autre règle reste visible.
- `message` et `description` ne sont pas masqués.
- Le fingerprint est une empreinte du code : un secret faible pourrait être retrouvé par essais successifs.

### Recommandation

Elle vient de `extra.fix` pour Semgrep et Opengrep (remplacement seul) et de `fixes[]` pour SARIF. La plupart des règles n'en fournissent pas.

### Suppression

`in_source` pour un commentaire comme `nosemgrep`, `external` pour une exclusion déclarée ailleurs. Une vulnérabilité supprimée reste dans le rapport, hors des comptes et du gate.

## Rapport d'audit

Un audit manuel ou assisté (par exemple par un agent) produit le même format. Il n'y a pas de champ propre à l'audit quand un champ existant convient.

| Information d'audit | Champ |
|---|---|
| Titre du rapport, périmètre, méthode, limites | `audit` |
| Date | `scan.started_at` |
| Auditeur ou outil | `scan.tool.name` |
| Titre de la vulnérabilité | `title` |
| Description et impact rédigé | `message` |
| Niveau d'impact | `impact` |
| Preuve (lignes exactes) | `snippet`, jamais de secret |
| Fichier et ligne | `location.path`, `location.start_line` |
| Confiance | `confidence` |
| Statut : confirmé, confirmé dans le code, non confirmé | `verification` |
| Faux positif | `suppression`, `kind: external`, raison dans `justification` |
| Score CVSS | `cvss[]`, avec sa version, son vecteur et sa source. `score` vaut `null` si seul le vecteur est connu ; il faut au moins l'un des deux |
| CWE | `cwe[]` |
| Recommandation | `recommendation.description` |
| Références | `references[]` |
| Identifiant d'une constatation manuelle | `rule.id`, par exemple `manual-review/cwe-89` |

### Champs obligatoires

Pour qu'un rapport soit accepté par `copper` :

- à la racine : `schema_version` (`"1.0"`), `report_id`, `scan.tool.name`, `findings` ;
- par vulnérabilité : `rule.id`, `title`, `severity`, `message`, `location.path`, `location.start_line` (0 s'il n'y a pas de ligne) ;
- par catégorie OWASP : `id` et `origin`.

Les autres champs peuvent être omis. Une clé inconnue est refusée, pour qu'une faute de frappe ne fasse pas disparaître une donnée. `fingerprint` doit valoir `null` à la rédaction : il ne s'invente pas.

### Finaliser un rapport d'audit

```bash
uv run copper normalize rapport.json --source <code audité> -o rapport.json
```

La commande calcule les fingerprints à partir des sources, ajoute les catégories OWASP 2025 manquantes et masque les secrets. Les sources doivent être dans l'état audité. Une même faille trouvée par un scanner et par un audit a deux fingerprints, leurs identifiants de règle étant différents.

Vérification : `uv run copper show <rapport.json>` refuse un rapport mal formé en indiquant le champ fautif.

## Ce qui n'est pas dans un rapport

| Élément | Où |
|---|---|
| Statut, commentaires, première et dernière détection | [Base de suivi](suivi.md) |
| SBOM et vulnérabilités de dépendances | Modèle distinct |
| Compteurs par sévérité, OWASP, etc. | Recalculés à la lecture |

## Champs remplis par `copper sast`

`scan.duration_seconds`, `scan.rule_sets`, `source` et `rule.rule_set` ne sont remplis que par `copper sast`. `scan.started_at` l'est aussi quand le rapport d'origine porte une date. `source` reste vide hors d'un dépôt Git, et l'URL du dépôt est enregistrée sans identifiants.

## Export SARIF

`copper sast -F sarif` produit du SARIF 2.1.0 destiné à d'autres outils. Le JSON natif reste le format complet : les jeux de règles, la version du code, les chemins analysés et les recommandations ne sont pas exportés. Le fingerprint est conservé dans `partialFingerprints["copper/v1"]` et repris à la relecture quand les sources ne sont pas fournies.
