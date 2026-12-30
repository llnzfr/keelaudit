<p align="center">
  <img src="assets/banner.svg" alt="keelaudit banner" width="100%">
</p>

<div align="center">

[![CI](https://github.com/llnzfr/keelaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/llnzfr/keelaudit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-38bdf8.svg)](LICENSE)
[![Go 1.24+](https://img.shields.io/badge/Go-1.24%2B-00add8.svg)](go.mod)
[![Rules](https://img.shields.io/badge/rules-22-0ea5e9.svg)](CHANGELOG.md)
[![Version](https://img.shields.io/badge/version-1.0.0-0284c7.svg)](CHANGELOG.md)

</div>

# keelaudit

`keelaudit` is an offline, single-binary auditor for Dockerfiles, Docker Compose
files and `.dockerignore` files. It uses a small Dockerfile parser, a practical
Compose YAML subset parser and 22 rules to find risky defaults before an image
reaches a registry or a host: root users, unpinned bases, piped remote scripts,
literal secrets, privileged containers, mounted Docker sockets and more.

It has **no runtime dependencies** and writes text, JSON or SARIF 2.1.0 reports.
It is a fast hygiene gate, not a CVE scanner or a certification tool.

```text
Dockerfile ──┐
compose.yml ─┼──▶ parsers ──▶ 22 rules ──▶ redacted findings + fingerprints
.dockerignore┘                              ├── text
                                            ├── JSON
                                            └── SARIF 2.1.0
```

## Why this exists

Containers are cheap to start and easy to misconfigure. Primary documentation
and benchmarks agree on the main footguns:

- **Docker build best practices** recommend multi-stage builds, excluding
  unneeded files with `.dockerignore`, using non-root users, and pinning base
  image versions. The page also covers `--pull`, build secrets and image
  metadata hygiene (accessed 2026-12-30).
- **Docker Build secrets** documents BuildKit secret mounts
  (`RUN --mount=type=secret`) and secret files instead of baking credentials
  into `ENV` or `ARG`, which persist in image configuration and build history
  (accessed 2026-12-30).
- **CIS Docker Benchmark** (the CIS page listed version **1.9.1** at access
  time) catalogs host, daemon and container hardening controls. `keelaudit`
  implements a small static subset of image and Compose hygiene. It does not
  run the benchmark, check the Docker daemon or certify compliance.
- **OWASP Docker Top 10** is an OWASP incubator project that organizes
  container security risks into ten ordered controls. `keelaudit` focuses on
  the static, file-level parts of that problem: privileges, host namespaces,
  socket mounts, capabilities, secrets and image reproducibility.
- **hadolint** popularized Dockerfile lint rule IDs such as DL3007 (latest
  tag), DL3008 (pin apt package versions), DL3009 (delete apt lists), DL3010
  (use ADD for archives), DL3020 (use COPY instead of ADD) and DL4006 (set
  pipefail). `keelaudit` references some of those IDs in rule messages where
  the check aligns, but it is not a wrapper or a drop-in replacement for
  hadolint. It has no Haskell runtime, no hadolint config format and no
  ShellCheck integration.
- **Checkov**, **Trivy** and **tfsec** are established IaC/container scanners.
  `keelaudit` is deliberately smaller and offline: one Go binary, three file
  types, no vulnerability database, no cloud API calls and no telemetry.

The design goal is a low-friction first check in a pre-commit hook or pull
request, with redacted output that is safe to attach to a CI log.

## What it checks

### Dockerfile rules (12)

| Rule | Severity | Triggers | Notes |
| --- | --- | --- | --- |
| `from-latest` | high | Base image tag is `latest` | Digests and stage aliases are exempt |
| `from-untagged` | medium | Base image has no tag and no digest | `scratch` and stage aliases are exempt |
| `root-user` | critical | Final stage has no `USER`, or the last `USER` is `root` or `0` | Only the final stage is used; `USER app` after `USER root` passes |
| `add-usage` | medium | `ADD` with a local source that is not a tar archive or URL | JSON form and flags handled; aligns with DL3020 |
| `apt-not-clean` | medium | `apt-get install` without removing `/var/lib/apt/lists` in the same `RUN` | Supports `rm -rf`, `rm -fr` and similar flags (DL3009) |
| `apt-upgrade` | medium | `apt-get upgrade` or `apt-get dist-upgrade` in `RUN` | Rebuild from an updated base instead |
| `curl-pipe-shell` | critical | `curl`/`wget` output piped to `sh`, `bash`, `zsh`, `ash` or `dash` | Also catches `sudo bash` |
| `secret-in-env` | high | `ENV` or `ARG` with a secret-like name and a literal value | Evidence is `<redacted>`; `$VAR` references, empty values and `*_FILE`/`*_PATH` names skip |
| `sudo-usage` | medium | `RUN` contains `sudo` | Word-boundary match |
| `ssh-port` | medium | `EXPOSE` includes port 22 | `22/tcp`, `EXPOSE 8080 22` |
| `pipefail-missing` | low | `RUN` has a single `\|` pipeline without pipefail | Heuristic: `SHELL` containing `pipefail` enables it; a later `SHELL` resets it; `\|\|` is ignored |
| `cmd-missing` | medium | Final stage has no `CMD` and no `ENTRYPOINT` | Builder-stage `CMD` does not count |

### Compose rules (7)

| Rule | Severity | Triggers | Notes |
| --- | --- | --- | --- |
| `compose-privileged` | critical | `privileged: true` (also `yes`, `on`, `1`) | `false`/quoted false pass |
| `compose-host-network` | high | `network_mode: host` | Bridge/custom networks pass |
| `compose-docker-sock` | critical | Volume mounts `/var/run/docker.sock` or `/run/docker.sock` | Short and long volume syntax |
| `compose-root-user` | medium | `user` missing/empty or `root`/`0`/`root:root` | Heuristic: absence is reported even if the image defines `USER` |
| `compose-latest-image` | medium | `image` has no tag/digest or uses `:latest` | Registry ports are not confused with tags |
| `compose-secret-env` | high | `environment` literal value with secret-like key | List and mapping forms; `${VAR}`, empty values, `*_FILE`/`*_PATH` skip; evidence redacted |
| `compose-capabilities` | high | `cap_add` includes `ALL`, `SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `DAC_OVERRIDE`, `SYS_RAWIO` or `MKNOD` | One finding per service |

### `.dockerignore` rules (3)

| Rule | Severity | Triggers | Notes |
| --- | --- | --- | --- |
| `dockerignore-missing` | medium | A directory with a scanned Dockerfile has no `.dockerignore` | One finding per context directory; explicit Dockerfile scans also check the sibling file |
| `dockerignore-git` | medium | `.dockerignore` has no pattern for `.git` | Accepts `.git`, `.git/`, `.git/**`, `**/.git`, `/.git` and close variants |
| `dockerignore-env` | low | `.dockerignore` has no pattern for `.env` files | Accepts `.env`, `.env*`, `.env.*`, `*.env`, `**/.env*` |

All rules are static heuristics with documented limits. Read
[Design and limits](#design-and-limits) before relying on a clean report.

## Install

Requires Go 1.24 or newer. There are no third-party Go dependencies.

```bash
git clone https://github.com/llnzfr/keelaudit.git
cd keelaudit
go build -o keelaudit .
./keelaudit --version
# keelaudit 1.0.0 (llnzfr)
```

Or install with the Go toolchain after the repository is public:

```bash
go install github.com/llnzfr/keelaudit@latest
```

Run without building:

```bash
go run . --version
```

## Quick start

```bash
# Scan the bundled example (19 intentional findings)
keelaudit scan examples/sample_project

# Machine-readable reports
keelaudit scan examples/sample_project --format json --out keelaudit.json --fail-on none
keelaudit scan examples/sample_project --format sarif --out keelaudit.sarif --fail-on none

# Scan specific files and skip a path
keelaudit scan Dockerfile docker-compose.yml --exclude "examples/**"

# Rules and starter config
keelaudit rules
keelaudit rules --json
keelaudit init --repo .
```

`examples/sample_project` has 3 relevant files (`Dockerfile`,
`docker-compose.yml`, `.dockerignore`) and 19 findings: 4 critical, 6 high,
6 medium and 3 low. With the default `fail_on: high`, the command exits 1:

```text
keelaudit 1.0.0 (llnzfr)
mode: files · files scanned: 3 (dockerfiles 1, compose 1, dockerignore 1) · findings: 19 (4 critical, 6 high, 6 medium, 3 low)

FINDINGS (19)
  [CRITICAL] root-user — Dockerfile:11:1 — final stage has no USER
           Final stage does not switch to a non-root user; add a non-root USER instruction.
  [CRITICAL] curl-pipe-shell — Dockerfile:6:1 — RUN pipes curl/wget output to a shell
           Download and verify remote scripts before executing them; do not pipe them directly to a shell.
  ...
NOTE: Static checks only. Confirm image defaults, Compose overrides and runtime policy before relying on a clean report.
```

## Configuration

Create `.keelaudit.json` in the scanned directory (or pass `--config FILE`):

```json
{
  "ignore": ["examples/**", "vendor/**"],
  "disable_rules": ["compose-root-user"],
  "fail_on": "high"
}
```

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `ignore` | list of glob strings | `[]` | Paths skipped during scans. `*` matches any characters, `?` matches one character; a pattern without wildcards matches an exact file/path or directory prefix. |
| `disable_rules` | list of rule ids | `[]` | Rules removed from findings; unknown ids are rejected. |
| `fail_on` | `critical`, `high`, `medium`, `low`, `none` | `high` | Lowest severity that exits 1. |

Lookup and precedence:

- `--config FILE` loads an explicit file and exits 2 if it is missing or invalid.
- Otherwise `.keelaudit.json` is looked up in the base directory: the first
  scanned directory, the parent directory of an explicit file, or the current
  directory when no path is given.
- `--fail-on` overrides `fail_on`; `--exclude GLOB` adds ignore patterns
  (repeatable).

## Inputs and scanning

Recognized file names (case-insensitive):

- **Dockerfile:** `Dockerfile`, `Containerfile`, `*.dockerfile`,
  `Dockerfile.*`, `Containerfile.*`
- **Compose:** `compose.yml`, `compose.yaml`, `docker-compose.yml`,
  `docker-compose.yaml`, `compose.*.yml|yaml`, `docker-compose.*.yml|yaml`
- **Ignore:** `.dockerignore`

Directory scans walk recursively, skip `.git`, `.hg`, `.svn`, `node_modules`,
`vendor`, `.venv`, `venv`, `dist`, `build`, `__pycache__` and `.terraform`,
and silently ignore unrelated files. Explicit files must be a recognized type
or the command exits 2.

Files larger than 2 MiB (`too large`) or with a NUL byte in the first 8 KiB
(`binary`) are skipped and listed in the report. Parse errors are also listed
under `skipped` with a `parse error:` reason; a malformed Compose file does not
abort the rest of the scan.

## Reports and exit codes

| Format | Contents |
| --- | --- |
| `text` (default) | Summary, findings as `[SEVERITY] rule — path:line:column — evidence`, message lines, skipped files and a review note |
| `json` | `tool`, `version`, `watermark`, `mode`, `fail_on`, `disabled_rules`, `findings[]`, `summary` (`total`, `by_severity`, `files_scanned`, `dockerfiles`, `compose_files`, `ignore_files`, `skipped`), `disclaimer` |
| `sarif` | SARIF 2.1.0 with all 22 rule definitions, locations, `partialFingerprints.keelauditFingerprint`, levels (`error` for critical/high, `warning` for medium, `note` for low) and properties |

Finding fields: `rule`, `title`, `severity`, `category`, `path`, `line`,
`column`, `evidence`, `message`, `fingerprint` (16 hex chars of SHA-256 over
rule, path, line and evidence key). Secret values are never placed in evidence,
messages, fingerprints or reports; secret names are shown as `<redacted>`.

| Exit code | Meaning |
| ---: | --- |
| 0 | Scan finished and no finding is at or above `fail_on` (or `fail_on` is `none`) |
| 1 | At least one finding is at or above `fail_on` |
| 2 | Usage, config, parse/setup or file-type error |

Findings are sorted by severity, then path, line, column, rule and evidence.
`--out FILE` creates parent directories and writes the report there instead of
stdout.

## GitHub Actions

```yaml
name: Container hygiene
on: [pull_request]
permissions:
  contents: read
jobs:
  keelaudit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: llnzfr/keelaudit@v1
        with:
          path: .
          format: sarif
          output: keelaudit.sarif
          fail-on: high
```

The composite action installs Go with `actions/setup-go`, builds `keelaudit`
from the action checkout and runs it against the workspace. The repository's
[CI workflow](.github/workflows/ci.yml) runs `go vet`, `go test ./...`, a build
and a CLI smoke test on Linux (Go 1.24.x and stable) and Windows (stable).

## Design and limits

- **Dockerfile parser:** joins backslash continuations, skips blank lines and
  comments, parses instruction flags (`--from`, `--chown`, `--platform`,
  `--mount`, ...), stages and aliases. It is not a BuildKit frontend; heredocs,
  variable expansion and complex shell syntax are treated as text.
- **Final stage:** rules that concern the runtime image (`root-user`,
  `cmd-missing`, CMD/ENTRYPOINT presence) inspect the last `FROM` stage. The
  build target is not configurable in v1.0.0.
- **Compose parser is a YAML subset:** block mappings and lists, `- key: value`
  items, quoted scalars, inline comments and simple flow lists are supported.
  Tabs in indentation, anchors/aliases, merge keys, block scalars, multi-line
  strings and non-empty flow mappings are not supported and yield a parse error
  for that file.
- **Compose keys are case-sensitive.** Use standard lowercase Compose keys.
- **`compose-root-user` is a heuristic.** Compose omitting `user` does not prove
  the image runs as root; many images define `USER`. The rule flags the absence
  so you confirm or set it explicitly.
- **Secret detection uses key-name patterns and literal-value checks.** Names
  matching words such as password, secret, token, credential, API key, private
  key or access key are inspected. Values containing `$` are skipped, and names
  ending in `_FILE` or `_PATH` are skipped. This is not entropy analysis and can
  miss unusual names or flag placeholders.
- **`curl-pipe-shell`, `apt-*`, `pipefail-missing` and `add-usage` are text
  heuristics** over the instruction arguments. They do not execute or fully
  parse shell or Dockerfile syntax.
- **No image, daemon or runtime checks.** `keelaudit` does not inspect Docker
  images, layers, running containers, the Docker daemon, Kubernetes manifests,
  CVE feeds or cloud state. It does not implement the CIS Docker Benchmark or
  replace hadolint, Checkov, Trivy or tfsec.
- **Not legal or security certification.** Use it with code review, image
  scanning, dependency scanning and runtime hardening.

## Development

Requirements: Go 1.24+ (tested locally with Go 1.27.5).

```bash
gofmt -l .                 # should print nothing
go vet ./...
go test ./...              # unit, parser, scanner, report and CLI tests
go build -o keelaudit .
go run . scan examples/sample_project --fail-on none
```

Project layout:

```text
keelaudit/
├── action.yml                     composite GitHub Action
├── examples/sample_project/       intentional 19-finding demo project
├── internal/
│   ├── cli/                       commands, flags and exit codes
│   ├── compose/                   YAML subset parser for Compose
│   ├── config/                    .keelaudit.json validation and globs
│   ├── dockerfile/                Dockerfile parser and shell word splitter
│   ├── dockerignore/              .dockerignore parser and pattern helpers
│   ├── model/                     shared Finding/ScanResult types
│   ├── report/                    text, JSON and SARIF 2.1.0 rendering
│   ├── rules/                     22-rule catalog
│   └── scanner/                   file collection and rule evaluation
├── go.mod                         module github.com/llnzfr/keelaudit
└── main.go                        CLI entry point
```

## Research notes

Research collected on **2026-12-30** from these sources:

1. **Docker Docs — Building best practices**,
   <https://docs.docker.com/build/building/best-practices/> (accessed
   2026-12-30). Covers multi-stage builds, `.dockerignore`, pinning base images,
   `--pull`, non-root `USER` and image hygiene. *Design use:* Dockerfile rules
   for base tags, multi-stage final-stage checks, `USER`, `.dockerignore` and
   `ADD` vs `COPY`.
2. **Docker Docs — Build secrets**,
   <https://docs.docker.com/build/building/secrets/> (accessed 2026-12-30).
   Documents BuildKit secret mounts and secret files, and warns against baking
   secrets into `ENV`/`ARG`. *Design use:* `secret-in-env` and
   `compose-secret-env`, both with redacted evidence.
3. **CIS — Docker Benchmarks**, <https://www.cisecurity.org/benchmark/docker>
   (accessed 2026-12-30). The page listed Docker benchmark version 1.9.1 and
   covers host, daemon and container controls. *Design use:* context for
   non-root users, capabilities, privileged mode and host namespaces; the
   project does not claim CIS compliance.
4. **OWASP — OWASP Docker Top 10**, <https://owasp.org/projects/docker-top-10>
   (accessed 2026-12-30). A project of ten ordered controls for container
   security. *Design use:* selection of Compose rules (privileged mode, host
   network, Docker socket, capabilities, secrets).
5. **hadolint**, <https://github.com/hadolint/hadolint> (accessed 2026-12-30).
   Rule catalog including DL3007 (latest tag), DL3008 (pin apt versions),
   DL3009 (delete apt lists), DL3010 (ADD archives), DL3020 (COPY instead of
   ADD), DL3024/DL3025 (base image/JSON args) and DL4006 (pipefail). *Design
   use:* aligned rule semantics and ID references in descriptions. `keelaudit`
   is an independent implementation and does not bundle hadolint or ShellCheck.
6. **Checkov**, <https://github.com/bridgecrewio/checkov> (accessed 2026-12-30),
   plus Trivy and tfsec documentation. *Design use:* related-tool context:
   those tools scan broad IaC and image surfaces, while `keelaudit` stays a
   dependency-free static reviewer for Dockerfile, Compose and `.dockerignore`.

No third-party code, rule files or datasets were copied. Rules and messages
are original implementations based on the public guidance above.

## Roadmap

- [ ] Multi-target final stage selection (build target / `--target`)
- [ ] Baseline fingerprint suppression and inline allow comments
- [ ] Optional JSON schema for Compose fields beyond the YAML subset
- [ ] Optional `HEALTHCHECK` and image metadata checks
- [ ] Pre-commit hook helper and release binaries for Linux/macOS/Windows
- [ ] More `.dockerignore` default patterns (secrets, caches, build outputs)

## Support

If `keelaudit` saves you time, you can support development at
[7owy.fun](https://7owy.fun) or send crypto to:

- **BTC:** `bc1qnj5js9852vjmumhcdaha4mnhc7xts35s72cgwj`
- **ETH:** `0x4d294f2d6Aa0561c57BaBF7Bb232F51cC478Ccbe`
- **SOL:** `2td52UovFixDkG745QpEkVZaACpBnH1EdDWKej9oihLy`

## Links

- Repository: <https://github.com/llnzfr/keelaudit>
- Issues: <https://github.com/llnzfr/keelaudit/issues>
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- License: [MIT](LICENSE)

Built by **llnzfr** · watermark `llnzfr` · v1.0.0
