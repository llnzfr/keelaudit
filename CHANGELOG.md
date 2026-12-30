# Changelog

All notable changes to `keelaudit` are documented here. This project follows semantic versioning.

## [1.0.0] - 2026-12-30

### Added

- Offline single-binary auditor written in Go (standard library only) for Dockerfiles, Docker Compose files and `.dockerignore` files.
- 22 rules in three categories:
  - 12 Dockerfile rules: `from-latest`, `from-untagged`, `root-user`, `add-usage`, `apt-not-clean`, `apt-upgrade`, `curl-pipe-shell`, `secret-in-env`, `sudo-usage`, `ssh-port`, `pipefail-missing`, `cmd-missing`.
  - 7 Compose rules: `compose-privileged`, `compose-host-network`, `compose-docker-sock`, `compose-root-user`, `compose-latest-image`, `compose-secret-env`, `compose-capabilities`.
  - 3 `.dockerignore` rules: `dockerignore-missing`, `dockerignore-git`, `dockerignore-env`.
- Custom Dockerfile parser (continuations, comments, flags, multi-stage aliases) and a documented Compose YAML subset parser (block maps/lists, quoted scalars, inline comments, flow lists).
- Redacted evidence for secrets (`<redacted>`) and stable 16-hex SHA-256 fingerprints; no secret values are written to text, JSON or SARIF reports.
- Severity levels (`critical`, `high`, `medium`, `low`), deterministic sorting, `.keelaudit.json` config (`ignore`, `disable_rules`, `fail_on`), ignore globs and `--exclude`.
- `scan`, `rules` and `init` commands; text, JSON and SARIF 2.1.0 output; `--out`; exit codes 0 clean, 1 threshold reached, 2 usage/config/setup error.
- Composite GitHub Action, CI workflow (Linux Go 1.24.x/stable, Windows stable), 19-finding synthetic example project and README research notes with sources.

### Quality

- Go test suite covering Dockerfile/Compose/dockerignore parsers, every rule (positive and negative cases), helpers, config validation and globs, file scanning, redaction, deterministic ordering, reports/SARIF and CLI exit codes.
- Runtime dependencies: none (Go 1.24+ standard library only).
- MIT license.
