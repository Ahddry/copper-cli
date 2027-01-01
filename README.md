# sast-visu-tools

Set of custom SAST output reports visualisation tools

## Development

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run pytest
uv run ruff check src tests
uv run mypy
```

### Report format

The native JSON report is described in [docs/datamodel.md](docs/datamodel.md) (in French), with a commented example. Detected secrets are masked in it.

### Finding fingerprints

A fingerprint identifies a finding from one scan to the next. It is built from the rule identifier, the file path and the matched lines, ignoring indentation, repeated spaces and blank lines. Line numbers are not used. Identical matches in one file are numbered from top to bottom.

A finding is considered new when the matched lines are edited, or when the file is renamed or moved. Removing one of several identical matches shifts the numbering of those below it.

Semgrep OSS does not include the matched code in its reports, so it has to be read from the scanned sources. Without them, findings get no fingerprint.

## 1. visu show

Summarises a code (SAST) report (Semgrep JSON, SARIF 2.1.0 or native `visu`) or a dependency (SCA) report (Grype JSON or `depscan.findings.json` from dep-scan 7). The format is detected from the content. It replaces the former `visu-semgrep` and `visu-semgrep-ci` scripts.

```bash
uv run visu show report.json                 # Severity summary
uv run visu show -a results.sarif            # Every section
uv run visu show -a -F markdown report.json >> "$GITHUB_STEP_SUMMARY"
uv run visu show report.json -a -F text -o summary.txt
```

| Option | Effect |
|---|---|
| `-a`, `--all` | Every section, with the latest OWASP edition only |
| `-l`, `--languages` | Impacted languages and technologies |
| `-O`, `--owasp`, `--owasp-2025` | OWASP Top 10:2025 (latest edition) |
| `--owasp-2021`, `--owasp-2017` | An older edition, as reported by the scanner |
| `--owasp-all` | Every edition in one table |
| `-c`, `--cwe` | CWE weaknesses, and how many findings are in the CWE Top 25 (2026) |
| `-f`, `--files` | Files with vulnerabilities |
| `-C`, `--vuln-class` | Vulnerability classes (Semgrep) |
| `-d`, `--direct` | Vulnerable direct dependencies (SCA) |
| `--source` | Project directory, for the direct dependencies of a raw report |
| `-p`, `--packages` | Vulnerable packages, and how many vulnerabilities have a fixed version (SCA) |
| `-k`, `--kev` | Known exploited vulnerabilities (CISA KEV), with their EPSS probability (SCA) |
| `-V`, `--verbose` | Also show empty sections and notes without information, hidden by default |
| `-F`, `--format` | `console` (default), `text` or `markdown` |
| `-o`, `--output` | Write to a file instead of the console |

When a scanner gives no 2025 category, it is computed from the CWE, using the [OWASP mapping](https://top10.owasp.org/2025). Without a usable CWE, the closest 2025 category of an older one is used. Older categories are kept. A note under the 2025 table tells when other editions are reported.

Suppressed findings (`nosemgrep`, SARIF suppressions) are not counted; their number is shown apart. The command exits with 0 on success and 2 when the report cannot be read.

### 1.1. Dependency reports

Reports written by [`visu sca`](#5-visu-sca) and raw Grype or dep-scan reports are accepted. Only the sections that apply are shown: languages (ecosystems), CWE, direct dependencies, packages and exploited vulnerabilities. A dep-scan report carries no EPSS or KEV data. Vulnerabilities ignored by Grype rules or VEX are counted as suppressed. An unknown severity counts as Medium, and Negligible as Info.

A raw report does not say which packages are direct dependencies: add `--source <project>`. A `visu sca` report already knows.

## 2. visu gate

Checks a code or dependency report (same formats as `visu show`) against limits on High and Critical findings. Suppressed findings are not counted.

```bash
uv run visu gate report.json --max-high 5                                    # Warns only
uv run visu gate report.json --max-high 5 --enforce                          # Blocks
uv run visu gate report.json --max-high-percent 20 --min-high 3 --enforce
```

| Option | Effect |
|---|---|
| `--max-high` | Exceeded when there are more findings than this number |
| `--max-high-percent` | Exceeded when their share of all findings is above this percentage |
| `--min-high` | Applies the percentage only from this number of findings |
| `--max-kev` | Exceeded when there are more known exploited vulnerabilities (CISA KEV) than this number. Grype reports only |
| `--enforce` | Makes an exceeded limit block the pipeline |

At least one of `--max-high`, `--max-high-percent` or `--max-kev` is required. When several are given, exceeding any one fails the gate. `--max-kev` on a report without exploitation data is an error, so that missing data never passes.

| Exit code | Meaning |
|---|---|
| 0 | Within the limits, or exceeded without `--enforce` |
| 1 | Blocked: a limit is exceeded and `--enforce` is set |
| 2 | Unreadable report or invalid options |

A report with scan errors may be incomplete: they are listed as a warning and do not change the result.



## 3. visu normalize

Completes a report and writes it in the native format. It is meant for reports written by hand or by an agent, and also converts Semgrep and SARIF reports.

```bash
uv run visu normalize audit.json --source path/to/code -o audit.json
```

It computes fingerprints from the sources, adds missing OWASP 2025 categories and masks secrets. The sources must be in the state that was audited. Without `--source`, no fingerprint is computed.

## 4. visu sast

Scans a project with [Opengrep](https://github.com/opengrep/opengrep) (default) or [Semgrep](https://semgrep.dev/docs/getting-started/) and writes the report. It replaces the former `semgrep-custom` script. The engine must be installed and on `PATH`; `visu` does not install it and does not fall back to the other one.

```bash
uv run visu sast                                             # Current directory, Opengrep, p/default
uv run visu sast path/to/project -e semgrep
uv run visu sast -r default -r patched-codes -r gitlab
uv run visu sast -F sarif -o results.sarif -q
```

| Option | Effect |
|---|---|
| `target` | Directory or file to scan, the current directory by default |
| `-e`, `--engine` | `opengrep` (default) or `semgrep` |
| `-r`, `--rules` | Rule set, repeatable. `default` is used when none is given, and is not added once one is |
| `-F`, `--format` | `json` (default, the [native format](docs/datamodel.md)) or `sarif` |
| `-o`, `--output` | Report file, `visu-sast-report.json` or `visu-sast-report.sarif` by default |
| `-q`, `--quiet` | Print nothing on success |

The command exits with 0 when the scan ran, whatever it found, and 2 when it failed, in which case no report is written. Use `visu gate` to block a pipeline. Scan errors (a rule or a file that cannot be parsed, a timeout) are kept in the report.

Fingerprints depend on file paths relative to the target: always scan from the same project root.

SARIF output is meant for other tools and does not carry everything: rule sets, source version, scanned paths and recommendations are only in the JSON report.

### 4.1. Rule sets

| Name | Content | Licence |
|---|---|---|
| `default` | The `p/default` pack of the Semgrep Registry, fetched by the engine, not versioned | [Semgrep Rules License](https://semgrep.dev/legal/rules-license) |
| `patched-codes` | [patched-codes/semgrep-rules](https://github.com/patched-codes/semgrep-rules), not maintained since July 2024 | MIT |
| `gitlab` | [GitLab sast-rules](https://gitlab.com/gitlab-org/security-products/sast-rules) v2.10.3, without `rules/gitlab` (Enterprise licence) | Depends on the rule: MIT, LGPL, Commons Clause |

Third-party rules are not part of this repository. They are downloaded on first use from a pinned commit, checked against a pinned SHA-256 digest and cached in `$XDG_CACHE_HOME/visu-rules` (`~/.cache/visu-rules` by default). Their identifiers start with the name of the set, for instance `gitlab.<id>`.

A broken rule makes Opengrep fail the whole scan, so it is removed by name (`removed` in the pins). Today: `csharp_crypto_rule-CertificateValidationDisabled` of `patched-codes`.

Semgrep is run with its metrics and version check turned off.

### 4.2. Updating the rule sets

The pins are in [src/visu/rulesets.py](src/visu/rulesets.py). `default` needs no update.

1. Find the new commit:

   ```bash
   git ls-remote https://github.com/patched-codes/semgrep-rules.git HEAD
   git ls-remote --tags https://gitlab.com/gitlab-org/security-products/sast-rules.git
   ```

   For an annotated GitLab tag, take the line ending in `^{}`.
2. Review the changes between the two commits (`/compare/OLD...NEW` on GitHub, `/-/compare/OLD...NEW` on GitLab), including licences: a new folder with restrictive terms must be added to `excluded`.
3. Replace `_PATCHED_COMMIT` or `_GITLAB_COMMIT`. The download address follows. Empty `removed` if the broken rules were fixed upstream.
4. Run `uv run visu sast -r <set>`. It stops and prints the digest it got. Put that value in `digest`. The digest only guarantees that later downloads match what you reviewed.
5. Run the scan again, then `uv run pytest`.

If Opengrep fails on a new invalid rule, its message names it: add it to `removed`. Rule changes can add, remove or rename findings. A renamed rule gives new fingerprints.

## 5. visu sca

Lists the dependencies of a project (CycloneDX SBOM) and looks for their vulnerabilities. The tools must be installed and on `PATH`.

```bash
uv run visu sca path/to/project                              # Syft, then Grype
uv run visu sca path/to/project --sbom cdxgen -e depscan
uv run visu sca path/to/project -F sarif -o sca.sarif -q
uv run visu show -a visu-sca-report.json
```

| Option | Effect |
|---|---|
| `target` | Project directory, the current one by default |
| `--sbom` | `syft` (default) or `cdxgen` |
| `-e`, `--engine` | `grype` (default) or `depscan` (7.x) |
| `-F`, `--format` | `json` (default, native format) or `sarif` |
| `-o`, `--output` | Report, `visu-sca-report.<format>` by default |
| `--sbom-output` | SBOM, `visu-sbom.cdx.json` by default |
| `--install-deps` | Lets cdxgen run the package managers and build tools of the project |
| `-q`, `--quiet` | Print nothing on success |

Exit codes are those of `visu sast`. Use `visu gate` to block a pipeline.

- **Nothing of the project is executed** unless `--install-deps` is given. Only use it on code you trust.
- Syft is asked for npm development dependencies too (`SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES` to change it).
- Syft does not resolve builds: from a `pom.xml` or an unlocked `requirements.txt` it only lists direct dependencies. Scan built artefacts, or lock the dependencies. It also misses libraries copied into the code, which cdxgen can detect.
- The tools run outside the project, so their configuration files in it are ignored, except `.grype.yaml`: what it ignores stays in the report as suppressed.
- dep-scan analyses the SBOM, not the sources: no reachability analysis.

**Direct dependencies** are read from `package.json` (with `package-lock.json` for the exact version), `requirements*.txt` and `pyproject.toml`. For other ecosystems the answer is unknown. A library copied into the code is not declared, so it is not counted as direct.

SARIF output does not carry everything, and only direct dependencies point at a file.

## 6. visu upload

Records a report through a tracking API or directly in MongoDB, and follows each finding of a project from one scan to the next: new, still open, fixed, reopened. It accepts the same formats as `visu show` and replaces the former `sast-parser` script. The rules are described in [docs/suivi.md](docs/suivi.md) (in French).

Direct MongoDB access is an optional extra: `uv sync --extra mongodb` in this repository, or `visu[mongodb]` when installing the package.

```bash
export VISU_MONGODB_URI="mongodb://localhost:27017"
uv run visu sast path/to/project -o report.json
uv run visu upload report.json --project my-app --source path/to/project
```

| Option | Effect |
|---|---|
| `--project` | Project name, or `VISU_PROJECT`: letters (French accents allowed), digits, `.`, `_`, `-` |
| `--source` | Project root: closes the findings of deleted files (code), or marks direct dependencies (raw SCA report) |
| `--sbom` | CycloneDX SBOM of a dependency report: records the list of dependencies |
| `--branch` | Branch of the scan, when the report does not name it or names it wrongly |
| `--track-branch` | Makes this branch the tracked one |
| `--require` | Fails when no destination is configured |

The destination comes from the environment only, so that credentials never show in process lists or pipeline logs. Set one of the two:

| Destination | Variables |
|---|---|
| Tracking API, preferred | `VISU_API_URL`, `VISU_API_TOKEN` (project API key) |
| MongoDB, for local or cluster use | `VISU_MONGODB_URI`, optionally `VISU_MONGODB_DATABASE` (`visu` by default) |

Without any, nothing is uploaded and the command exits with 0. It exits with 2 when the upload fails or when both are set. Uploading the same report twice changes nothing.

The API is not written yet: [docs/api/openapi.json](docs/api/openapi.json) is its contract. The client requires HTTPS (HTTP on `localhost` only) and does not follow redirects. With the API, a project must exist before the first upload and `--track-branch` is refused: both are managed in the web application. With MongoDB, the project is created on first upload.

A project follows **one branch**, the first one uploaded. Scans of other branches are stored and compared, without changing the findings. Use a second project to follow a second branch.

The database holds whole reports, including the matched code. Restrict its access accordingly.

Dependency reports (`visu sca`, Grype or dep-scan) go to the same project, through either destination:

```bash
uv run visu sca path/to/project -o sca.json --sbom-output sbom.cdx.json
uv run visu upload sca.json --project my-app --sbom sbom.cdx.json
```

Send the JSON reports, not SARIF. Only native `visu` reports are recognised when uploaded twice.

### 6.1. Try it locally

```bash
docker run -d --name visu-mongo -p 127.0.0.1:27017:27017 mongo:8
VISU_TEST_MONGODB_URI="mongodb://localhost:27017" uv run pytest tests/test_upload.py tests/test_upload_sca.py
```

This test writes in a temporary database and drops it. The container has no authentication: keep it on `127.0.0.1`.
