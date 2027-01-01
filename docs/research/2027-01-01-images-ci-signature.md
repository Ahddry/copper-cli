# Images Opengrep et Syft/Grype, signature et durcissement CI (état au 1er janvier 2027)

**Pourquoi** : préparer le lot 6 (images Docker, publication et modèles de CI).

**Origine** : rapport de l'agent `researcher`, reproduit tel quel sous « Rapport ». « Vos » et « vous » y désignent le projet.

## Décisions prises ensuite

- Dépôt privé avec un plan GitHub Pro, qui ne durera pas forcément : les modèles ne doivent pas en dépendre.
- Images épinglées par digest, **sans signature** pour la 1.0.0.
- Les signatures d'Opengrep, Syft et Grype sont vérifiées au build des images.

## Rapport

**Limite générale.** Presque toutes les pages ont été lues via WebFetch, donc par un modèle intermédiaire (`extracted answer`). Je ne donne aucune citation textuelle. Les commandes sont reconstituées et **non testées**.

### 1. Réponse courte

Confiance : **moyenne**. Les versions, noms d'assets et contraintes de plan viennent de sources de l'éditeur, mais lues indirectement. Certains points reposent sur mes connaissances (marqués).

| Outil | Dernière version | Publication | Vérification publiée |
|---|---|---|---|
| Opengrep | v2.3.0 | 2026-12-31 (la veille) [S1] | `.sig` + `.cert` par binaire [S1][S3] |
| Syft | v1.58.0 | 2026-12-16 [S5] | checksums + bundle `.sigstore.json` [S5] |
| Grype | v0.124.0 | 2026-12-17 [S6] | checksums + bundle `.sigstore.json` [S6] |
| cosign | v3.1.7 | 2026-12-17 [S9] | bundle par binaire [S9][S10] |

Recommandations :
1. Vérifier chaque outil dans un stage de build avec cosign, avec identité et issuer ancrés, puis ne copier que les binaires.
2. Base `python:3.x-slim-trixie` épinglée par digest. Pas de distroless si l'image sert de job container.
3. **Dépôt privé hors GitHub Enterprise Cloud : les artifact attestations ne sont pas disponibles** [S17]. Il reste cosign, qui en keyless expose des métadonnées dans un log public.
4. Break-glass : ne pas le mettre dans une simple variable de dépôt GitHub (rôle `write` suffisant [S25]). Les required reviewers sont indisponibles en privé sur Free, Pro et Team [S24].

### 2. Analyse

#### 2.1 Opengrep

**Assets Linux** [S1] : `opengrep_linux_x86` et `opengrep_linux_aarch64` (binaires nus), chacun avec `.cert` et `.sig`. Il faut donc mapper `amd64` vers `x86` et `arm64` vers `aarch64`.

- Pas de fichier de checksums ni de bundle dans la liste des assets [S1].
- La release porte une mention "Immutable release" et une "Release attestation" [S1][S2]. `gh release verify-asset v2.3.0 <fichier> -R opengrep/opengrep` devrait l'exploiter (connaissance du modèle, non vérifiée).
- Le workflow `rolling-release.yml` (branche main) signe avec `cosign sign-blob`, se déclenche par `workflow_dispatch` et ne contient pas d'étape d'attestation de provenance [S4].
- L'`install.sh` officiel utilise un regexp large, `https://github.com/opengrep/opengrep.+`, et **installe sans vérifier si cosign est absent** [S3]. Ne pas l'utiliser dans le Dockerfile.

**Commande proposée** (identité resserrée, construite par moi) :

```bash
cosign verify-blob \
  --certificate opengrep_linux_x86.cert \
  --signature opengrep_linux_x86.sig \
  --certificate-identity-regexp '^https://github\.com/opengrep/opengrep/\.github/workflows/rolling-release\.yml@refs/heads/(main|release-v2\.3\.0)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  opengrep_linux_x86
```

Pièges :
- **Identité variable.** Un projet tiers indique que 1.30.1 à 1.33.1 ont été signées depuis `release-v<version>`, et 2.0.0 et 2.1.0 depuis `main` [S7]. Je n'ai pas lu le certificat de v2.3.0. Le regexp accepte les deux cas ; après un premier succès, le réduire à la valeur réelle.
- **cosign v3.** `--certificate` et `--signature` sont marqués dépréciés dans le code de v3.1.7 mais existent encore [S11]. Sans `--bundle`, le chemin legacy s'applique (lecture du code par le modèle extracteur) [S11]. Une future version peut les retirer : épingler la version de cosign.
- La version a un jour. Envisager un délai de quarantaine avant adoption (inférence).

#### 2.2 Syft et Grype

Assets Linux [S5][S6] :
- `syft_1.58.0_linux_{amd64,arm64}.tar.gz`, `syft_1.58.0_checksums.txt`, `syft_1.58.0_checksums.txt.sigstore.json`
- `grype_0.124.0_linux_{amd64,arm64}.tar.gz`, `grype_0.124.0_checksums.txt`, `grype_0.124.0_checksums.txt.sigstore.json`
- Syft publie aussi des `.sbom` par plateforme ; la liste de Grype n'en contient pas.

```bash
TOOL=grype; V=0.124.0; ARCH=amd64
cosign verify-blob "${TOOL}_${V}_checksums.txt" \
  --bundle "${TOOL}_${V}_checksums.txt.sigstore.json" \
  --certificate-identity-regexp "^https://github\.com/anchore/${TOOL}/\.github/workflows/.+" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
grep " ${TOOL}_${V}_linux_${ARCH}.tar.gz\$" "${TOOL}_${V}_checksums.txt" | sha256sum -c -
```

- La forme officielle est celle-ci, sans le `^` que j'ai ajouté ; cosign v2.5.0 minimum pour le bundle [S8].
- Resserrement possible : `.../release.yaml@refs/heads/main`. Deux projets tiers le rapportent (Grype 0.120.1 et 0.121.0, Syft 1.54.1) [S12], non vérifié sur les versions actuelles.
- Les anciens scripts attendant `.sig`/`.pem` échouent avec ces releases : les listes actuelles n'en contiennent pas [S5][S6].
- Je n'ai trouvé ni asset de provenance SLSA dans ces listes, ni documentation d'une GitHub attestation. Cela ne prouve pas qu'il n'en existe pas (`gh attestation verify` permettrait de trancher).

#### 2.3 Obtenir cosign dans le Dockerfile

Image officielle : `ghcr.io/sigstore/cosign/cosign` [S10]. Le mainteneur la vérifie une fois, hors build, puis fige le digest :

```bash
cosign verify ghcr.io/sigstore/cosign/cosign@sha256:<digest> \
  --certificate-identity keyless@projectsigstore.iam.gserviceaccount.com \
  --certificate-oidc-issuer https://accounts.google.com
```

(identité et issuer : [S10])

```dockerfile
FROM ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:<digest> AS cosign
FROM python:3.13-slim-trixie@sha256:<digest> AS fetch
COPY --from=cosign /ko-app/cosign /usr/local/bin/cosign
```

- Le tag `v3.1.7` de l'image et le chemin `/ko-app/cosign` viennent de mes connaissances : à vérifier.
- Amorçage : le premier cosign sert à vérifier l'image cosign. La documentation propose une vérification initiale par la clé d'artefact via TUF [S10].
- La vérification keyless legacy a probablement besoin d'un accès réseau à Rekor pendant le build (connaissance du modèle).

#### 2.4 Signer ou attester vos images

| | cosign keyless | GitHub artifact attestations |
|---|---|---|
| Plan pour dépôt privé | aucune exigence GitHub (inférence) | **Enterprise Cloud** [S17] |
| Instance Sigstore | publique (connaissance du modèle) | celle de GitHub, sans transparency log [S16] |
| Permissions | `id-token: write`, `packages: write` | plus `attestations: write`, `contents: read` [S18] |

**Ce qui devient public en keyless.** Le certificat Fulcio contient l'identité du workflow (URL avec `owner/repo`, chemin, ref) et des claims comme repository, ref et sha [S19]. Que ce certificat, le digest et la signature soient consultables dans Rekor public relève de mes connaissances : la page d'aperçu Rekor lue ne détaille pas le contenu. Considérer que **le nom du dépôt privé et le rythme des releases deviennent publics**, sans possibilité d'effacement.

Vérification côté consommateur :

```bash
# cosign keyless
cosign verify ghcr.io/OWNER/IMAGE@sha256:<digest> \
  --certificate-identity 'https://github.com/OWNER/REPO/.github/workflows/release.yml@refs/tags/v1.0.0' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# GitHub attestations [S18]
docker login ghcr.io
gh attestation verify oci://ghcr.io/OWNER/IMAGE:<tag> -R OWNER/REPO
```

- Attestation : action `actions/attest@v4` avec `push-to-registry: true` [S18], à épingler par SHA.
- Les artifact attestations seules correspondent à SLSA v1.0 Build L2 [S16].

#### 2.5 Dockerfile

- **Base.** Les tags `3.12.16-slim-trixie`, `3.13.18-slim-trixie` et `3.14.11-slim-trixie` existent, mis à jour le 2026-12-23 [S20]. Je suggère 3.13 ou 3.14 selon vos dépendances (inférence ; 3.12 est en support sécurité seul, connaissance du modèle).
- **Opengrep et libc.** Depuis la 2.0, un seul binaire Linux par architecture, sans variante manylinux/musllinux [S3]. Tester sur la base retenue, amd64 et arm64. Éviter Alpine tant que musl n'est pas validé (inférence).
- **Digest.** Épingler par digest et laisser Dependabot (`package-ecosystem: docker`) proposer les mises à jour [S21]. Déclarer les images en `FROM` nommés aide le suivi (inférence). Les versions d'outils téléchargées par `curl` ne sont pas suivies par cet écosystème : Renovate avec règles dédiées est une option (connaissance du modèle).
- **USER, GitHub.** La page "Dockerfile support" (pas de `USER`, pas de `WORKDIR`) vise les **Docker actions** [S22]. Pour les job containers, une issue toujours ouverte de `actions/checkout` indique que l'utilisateur non-root est un chemin non supporté et provoque des `permission denied` si son UID diffère de celui du runner (1001 sur `ubuntu-latest` au moment du message) [S23].
  - Choix simple : image non-root par défaut (UID 1001 explicite), et `container.options: --user 1001` ou `--user root` selon le runner (inférence). L'UID d'un runner self-hosted peut différer [S23].
- **USER et entrypoint, GitLab.** L'image doit fournir `sh` ou `bash` et `grep` ; le runner attend une image sans entrypoint ou avec un entrypoint capable de lancer un shell, sinon `entrypoint: [""]` [S28]. La page ne traite pas le non-root.
- **Entrypoint, GitHub job container.** L'option `--entrypoint` n'est pas supportée et le shell par défaut est `sh` [S26].
- Recommandation : pas d'`ENTRYPOINT`, un `CMD ["copper","--help"]` (adapter au nom de commande).

#### 2.6 Durcissement CI

**GitHub Actions**
- Actions épinglées par SHA complet, vérifié comme venant du dépôt d'origine [S27].
- `GITHUB_TOKEN` minimal, élargi job par job [S27].
- Éviter `pull_request_target` ; ces workflows partagent le cache de la branche principale et ne doivent pas checkout du code non fiable [S27][S29].
- Forks : par défaut, secrets non transmis et token en lecture seule [S29]. **En dépôt privé, des réglages permettent d'envoyer secrets et write token aux PR de forks** : les laisser désactivés [S30].
- GHCR privé : ajouter le dépôt consommateur dans "Manage Actions access" du package [S31].

```yaml
permissions: {}
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions: { contents: read, packages: read }
    container:
      image: ghcr.io/OWNER/IMAGE@sha256:<digest>
      credentials:
        username: ${{ github.actor }}
        password: ${{ secrets.GITHUB_TOKEN }}
      options: --user 1001
    steps:
      - uses: actions/checkout@<sha-complet>
        with: { persist-credentials: false }
```

(forme `container.credentials` : [S26] ; le reste non testé)

**Base Grype** (défauts du code v0.124.0 [S32][S33]) : auto-update activé, `validate-age` activé, âge maximal 5 jours, validation par hash au démarrage activée, contrôle de mise à jour au plus toutes les 2 h.
- Ne désactiver ni `validate-age` ni la validation par hash.
- La validation par hash détecte la corruption ; un cache empoisonné qui remplace base et empreinte ne serait pas forcément détecté (inférence). Pour le job bloquant, préférer un téléchargement frais, ou un cache écrit uniquement par la branche protégée (inférence).
- `require-update-check` : je n'ai pas lu sa valeur par défaut. L'activer si un échec de mise à jour doit faire échouer le job. Variables probables : `GRYPE_DB_CACHE_DIR`, `GRYPE_DB_REQUIRE_UPDATE_CHECK`, `GRYPE_DB_MAX_ALLOWED_BUILT_AGE` (noms non vérifiés).

**GitLab CI** : image par digest avec `entrypoint: [""]` [S28] ; secrets en variables protected et masked ; pull de ghcr.io via `DOCKER_AUTH_CONFIG` avec un token limité à `read:packages` ; ne pas exécuter les MR de forks dans le projet parent (les trois derniers points : connaissance du modèle).

**Jenkins declarative** (connaissance du modèle sauf mention) : `agent { docker { image '...@sha256:...'; registryUrl 'https://ghcr.io'; registryCredentialsId '...' } }`, pas de `-u root` ni de montage du socket Docker, secrets via `withCredentials`, pas de secrets sur les builds de PR non fiables. La page lue confirme `args`, `registryUrl` et le workspace monté [S34].

#### 2.7 Break-glass

**GitHub : qui crée ou modifie les variables** [S25]

| Niveau | Dépôt d'organisation | Dépôt personnel |
|---|---|---|
| Repository | `write` | collaborateur |
| Environment | `admin` | propriétaire |
| Organization | owner de l'organisation | sans objet |

**Protections d'environnement en dépôt privé** [S24]
- Required reviewers : indisponibles sur Free, Pro, Team (dépôts publics seulement). Enterprise requis (déduit).
- Environment variables : disponibles en privé sur Pro et Team. Environment secrets : pas sur Free.
- Les admins contournent les protections par défaut ; un réglage permet de l'interdire (là où il est disponible).
- "Prevent self-review" interdit à l'initiateur d'approuver.

Recommandations :
- **Enterprise Cloud** : job de bypass séparé ciblant un environnement `break-glass` avec required reviewers, prevent self-review, admin bypass désactivé.
- **Pro/Team privé** : environment variable dans `break-glass`, modifiable seulement par un admin, dont la valeur est le SHA du commit autorisé (inférence). Le rôle `maintain` ne suffit donc probablement pas (inférence).
- **Dans tous les cas** (inférence) : un auteur avec `write` peut modifier le workflow dans sa branche. Le bypass ne vaut rien sans gate imposé hors de la branche (ruleset, required workflow, revue CODEOWNERS de `.github/`), dont la disponibilité par plan reste à vérifier.

**GitLab**
- Variables de projet : Maintainer ; de groupe : Owner ; instance : administrateur [S35].
- **Piège principal : les pipeline variables priment sur les variables de projet** [S35]. Restreindre "minimum role to use pipeline variables" à `maintainer` ou `no_one_allowed` [S35], sinon un Developer peut injecter `BREAK_GLASS`.
- Variable protected : visible seulement sur branches ou tags protégés [S35], donc absente des pipelines de MR sur branche non protégée.
- Définir la variable de projet à `false` en permanence pour qu'un `variables:` YAML ne la remplace pas (inférence fondée sur la précédence, à tester).
- Audit : événements `ci_variable_created/updated/deleted`, **Premium ou Ultimate** [S36].
- Protected environments : **Premium ou Ultimate**, protection par un Maintainer [S37]. Tier des deployment approvals non vérifié.
- Comme sur GitHub, `.gitlab-ci.yml` est modifiable dans la branche : imposer le gate par pipeline execution policy ou équivalent (connaissance du modèle, tier à vérifier).

**Audit côté GitHub** : l'historique des approbations d'environnement et l'audit log d'organisation servent de trace (connaissance du modèle, rétention et plan non vérifiés). Dans les deux cas, faire écrire au job l'acteur, le SHA et le motif du bypass.

### 3. Alternatives et compromis

**Signature des images privées**
1. Enterprise Cloud + artifact attestations : pas de log public.
2. cosign keyless : simple, mais divulgation publique.
3. cosign avec clé (idéalement KMS/HSM), sans upload au transparency log : confidentiel et auto-hébergeable, mais gestion de clé, et le consommateur doit désactiver l'exigence de tlog. La syntaxe v3 a changé (connaissance du modèle, à vérifier avant de choisir).
4. Épinglage par digest seul : intégrité sans preuve d'origine.

Pour un dépôt privé hors Enterprise, je recommande 3 si la confidentialité compte, sinon 2 (inférence). Un Sigstore auto-hébergé existe mais son exploitation semble disproportionnée ici (inférence).

**Image de base**
- `gcr.io/distroless/python3-debian13` : amd64/arm64, pas de shell hors tag `debug` [S38], donc incompatible avec l'exigence `sh`+`grep` de GitLab [S28] pour le tag standard. La version Python n'est pas indiquée sur la page lue.
- Wolfi/Chainguard et `registry` d'images durcies européennes : non étudiés.

### 4. Contradictions, limites, points non trouvés

- Un résultat de recherche rapporte que cosign v3 a supprimé `--signature`/`--certificate` ; un autre que l'ancienne commande passe en v3.1.7. Le code de v3.1.7 les montre dépréciés mais présents [S11]. La page de référence CLI ne les liste pas. Un test de build tranchera.
- Identité de signature de v2.3.0 d'Opengrep : non lue. `openssl x509` sur le `.cert` (décodé de base64) permettrait de la confirmer.
- Non vérifiés : digests des images et assets, provenance SLSA ou attestations d'Anchore, advisories Syft/Grype (une seule recherche, rien trouvé sur une compromission), signature de la base Grype.
- Les contraintes non-root reposent sur une issue ancienne mais encore ouverte : tester sur vos runners.
- Aucune donnée privée n'a été envoyée dans les requêtes. Je n'ai repéré aucune page tentant de donner des instructions à l'agent.

### 5. Sources

Modes : EA = `extracted answer`, SR = `search result`. "nf" = date non fournie par l'outil.

| Id | Titre et URL | Éditeur | Niveau | Date/version | Mode | Appuie |
|---|---|---|---|---|---|---|
| S1 | [Assets Opengrep v2.3.0](https://github.com/opengrep/opengrep/releases/expanded_assets/v2.3.0) | Opengrep | projet | 2026-12-31 | EA | assets |
| S2 | [Release Opengrep](https://github.com/opengrep/opengrep/releases/latest) | Opengrep | projet | v2.3.0 | EA | immutable release |
| S3 | [install.sh](https://github.com/opengrep/opengrep/blob/main/install.sh) | Opengrep | projet | main, nf | EA | identité, nommage |
| S4 | [rolling-release.yml](https://raw.githubusercontent.com/opengrep/opengrep/main/.github/workflows/rolling-release.yml) | Opengrep | projet | main, nf | EA | signature |
| S5 | [API release Syft](https://api.github.com/repos/anchore/syft/releases/latest) | Anchore | projet | 2026-12-16 | EA | assets |
| S6 | [API release Grype](https://api.github.com/repos/anchore/grype/releases/latest) | Anchore | projet | 2026-12-17 | EA | assets |
| S7 | [opengrep-action PR 26](https://github.com/platform-sec/opengrep-action/pull/26) | tiers | communautaire | nf | EA | identité par version |
| S8 | [Anchore verification](https://oss.anchore.com/docs/installation/verification/) | Anchore | officielle | nf | EA | commandes |
| S9 | [API release cosign](https://api.github.com/repos/sigstore/cosign/releases/latest) | Sigstore | projet | v3.1.7, 2026-12-17 | EA (partiel) | version, assets |
| S10 | [Cosign installation](https://docs.sigstore.dev/cosign/system_config/installation/) | Sigstore | officielle | nf | EA | image, identité |
| S11 | [options/verify.go](https://raw.githubusercontent.com/sigstore/cosign/v3.1.7/cmd/cosign/cli/options/verify.go), [certificate.go](https://raw.githubusercontent.com/sigstore/cosign/v3.1.7/cmd/cosign/cli/options/certificate.go), [verify_blob.go](https://raw.githubusercontent.com/sigstore/cosign/v3.1.7/cmd/cosign/cli/verify/verify_blob.go) | Sigstore | projet | v3.1.7 | EA | flags dépréciés |
| S12 | [PR linux-compliance-runner](https://github.com/FreeSecDev/linux-compliance-runner/pull/6), [PR p2pwatch](https://github.com/mission-titar/p2pwatch/pull/506) | tiers | communautaire | nf | SR | release.yaml@main |
| S16 | [Artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations) | GitHub | officielle | nf | EA | instance, log, SLSA |
| S17 | [actions/attest README](https://raw.githubusercontent.com/actions/attest/main/README.md) | GitHub | officielle | main, nf | EA | Enterprise Cloud |
| S18 | [Use artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) | GitHub | officielle | nf | EA | permissions, verify |
| S19 | [OIDC in Fulcio](https://docs.sigstore.dev/certificate_authority/oidc-in-fulcio/) | Sigstore | officielle | nf | EA | claims du certificat |
| S20 | [Tags Docker Hub python](https://hub.docker.com/v2/repositories/library/python/tags?page_size=50&name=slim-trixie) | Docker Hub | officielle | 2026-12-23 | EA (partiel) | tags |
| S21 | [Docker best practices](https://docs.docker.com/build/building/best-practices/) | Docker | officielle | nf | EA | digest, Dependabot |
| S22 | [Dockerfile support](https://docs.github.com/en/actions/reference/workflows-and-actions/dockerfile-support) | GitHub | officielle | nf | EA | Docker actions |
| S23 | [actions/checkout #956](https://github.com/actions/checkout/issues/956) | GitHub (issue) | communautaire | ouverte, nf | EA | UID non-root |
| S24 | [Deployments and environments](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments) | GitHub | officielle | nf | EA | plans |
| S25 | [Use variables](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-variables) | GitHub | officielle | nf | EA | rôles |
| S26 | [Jobs in a container](https://docs.github.com/en/actions/how-tos/write-workflows/choose-where-workflows-run/run-jobs-in-a-container) | GitHub | officielle | nf | EA | credentials, entrypoint |
| S27 | [Secure use](https://docs.github.com/en/actions/reference/security/secure-use) | GitHub | officielle | nf | EA | SHA, permissions |
| S28 | [GitLab Docker images](https://docs.gitlab.com/ci/docker/using_docker_images/) | GitLab | officielle | nf | EA | image de job |
| S29 | [Events that trigger workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows) | GitHub | officielle | nf | EA | forks |
| S30 | [Actions settings](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-github-actions-settings-for-a-repository) | GitHub | officielle | nf | EA | forks privés |
| S31 | [Packages avec Actions](https://docs.github.com/en/packages/managing-github-packages-using-github-actions-workflows/publishing-and-installing-a-package-with-github-actions) | GitHub | officielle | nf | EA | accès GHCR |
| S32 | [database.go](https://raw.githubusercontent.com/anchore/grype/v0.124.0/cmd/grype/cli/options/database.go) | Anchore | projet | v0.124.0 | EA | clés DB |
| S33 | [curator.go](https://raw.githubusercontent.com/anchore/grype/v0.124.0/grype/db/v6/installation/curator.go) | Anchore | projet | v0.124.0 | EA | valeurs par défaut |
| S34 | [Jenkins Pipeline Docker](https://www.jenkins.io/doc/book/pipeline/docker/) | Jenkins | officielle | nf | EA | agent docker |
| S35 | [GitLab CI variables](https://docs.gitlab.com/ci/variables/) | GitLab | officielle | nf | EA | rôles, précédence |
| S36 | [Audit event types](https://docs.gitlab.com/user/compliance/audit_event_types/) | GitLab | officielle | nf | EA (partiel) | audit |
| S37 | [Protected environments](https://docs.gitlab.com/ci/environments/protected_environments/) | GitLab | officielle | nf | EA | tier |
| S38 | [distroless](https://github.com/GoogleContainerTools/distroless) | Google | projet | nf | EA | image python |
