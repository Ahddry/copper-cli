# Suivi des vulnérabilités

`visu upload` enregistre un rapport dans MongoDB et suit chaque vulnérabilité d'un projet d'un scan à l'autre. Les règles sont dans [tracking.py](../src/visu/tracking.py), sans dépendance à la base, pour que la future API puisse les reprendre.

## Projet et branche

Un projet suit une seule branche d'un code. C'est celle du premier rapport envoyé qui en indique une, modifiable avec `--track-branch`.

Un scan est enregistré **sans modifier les vulnérabilités** quand :

- il vient d'une autre branche, ou n'indique pas de branche alors que le projet en suit une ;
- il est plus ancien que le dernier scan pris en compte.

Pour suivre une seconde branche, créer un second projet. Les qualifications ne sont pas partagées.

## Statut et qualification

| Champ | Valeurs | Écrit par |
|---|---|---|
| `status` | `open`, `fixed` | Les envois de scans |
| `qualification` | `to_qualify`, `to_remediate`, `false_positive`, `accepted_risk` | Les personnes, via la future API |
| `severity_override` | `null` ou une sévérité | Idem |
| `comments` | Liste | Idem |

Un envoi n'écrit jamais les trois derniers champs après la création du document. Une vulnérabilité corrigée puis réapparue repasse à `open` et garde sa qualification.

Tant que l'API n'existe pas, tout reste en `to_qualify`. La qualification n'a aucun effet sur `visu gate`, qui lit le rapport et non la base.

## Quand une vulnérabilité est-elle corrigée ?

Elle est absente du scan, **et** :

1. le scan vient du même outil (Opengrep et Semgrep comptent pour un seul) ;
2. son jeu de règles a été utilisé ;
3. son fichier a été analysé, sans erreur.

Un fichier supprimé n'est plus analysé : avec `--source`, la commande constate sa disparition et ferme ses vulnérabilités.

### Limites

- Un rapport **SARIF** ne liste pas les fichiers analysés. La condition 3 se réduit à l'absence d'erreur : le scan est supposé couvrir tout le projet. Un scan partiel envoyé en SARIF ferme à tort des vulnérabilités.
- Un SARIF ne dit pas non plus quels jeux de règles ont été utilisés : il ne ferme pas les vulnérabilités venant d'un jeu nommé. Pour le résultat de `visu scan`, envoyer le JSON.
- Un fichier renommé donne une vulnérabilité corrigée et une nouvelle.
- Une vulnérabilité sans fingerprint reste dans le scan mais n'est pas suivie.

## Collections

| Collection | Clé unique | Contenu |
|---|---|---|
| `projects` | `name` | `tracked_branch`, `last_tracked_at`, verrou |
| `scans` | `project`, `report_id` | `branch`, `received_at`, `summary`, `report` (format [natif](datamodel.md), complet) |
| `findings` | `project`, `fingerprint` | `status`, champs humains, `tool`, `rule_id`, `rule_set`, `title`, `severity`, `path`, `start_line`, `suppressed`, `first_seen`, `last_seen`, `fixed`, `history` |

`first_seen`, `last_seen` et `fixed` valent `{report_id, at}`. `history` contient `{kind, report_id, at}`, avec `kind` parmi `detected`, `fixed`, `reopened`. Les compteurs ne sont pas stockés.

Les envois d'un même projet sont sérialisés par un verrou posé sur son document, sans replica set ni transaction. Un verrou abandonné expire après 5 minutes. Un envoi interrompu se relance tel quel ; ses compteurs peuvent alors compter en « toujours ouvertes » les vulnérabilités déjà écrites.

Un rapport dépassant la limite de 16 Mo par document de MongoDB est refusé.
