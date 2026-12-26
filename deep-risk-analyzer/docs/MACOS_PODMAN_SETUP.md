# macOS / Podman Setup

This repository is developed and tested with:

- macOS on Apple silicon
- Java 25
- Maven Wrapper 3.9.9
- Node.js 22
- Podman 6.2.1
- PostgreSQL 19
- Gitleaks 8.30.1
- Semgrep 1.190.0
- Trivy 0.77.0
- Grype 0.124.0
- OSV-Scanner 2.8.1
- Syft 1.58.0

Tool versions should be pinned or recorded for final evaluation because scanner output and rule behavior change over time.

## 1. Make Homebrew tools available

The current macOS shell may not include `/opt/homebrew/bin`. Add Homebrew to `~/.zshrc`:

```zsh
eval "$(/opt/homebrew/bin/brew shellenv)"
```

Then reload:

```zsh
source ~/.zshrc
brew --version
```

## 2. Verify Java and Maven

```zsh
java -version
cd /path/to/deep-risk-analyzer
./mvnw --version
./mvnw test
```

The repository currently declares Java 25 in `pom.xml`. If the team chooses JDK 21, set the Maven Java property consistently and document the change.

## 3. Verify Podman

```zsh
podman --version
podman machine list
podman machine start
podman info
podman run --rm docker.io/library/alpine:3.20 cat /etc/alpine-release
```

The Podman machine must be running before Compose or container-based scanner execution.

## 4. Verify scanner CLIs

```zsh
gitleaks version
semgrep --version
trivy --version
grype version
osv-scanner --version
syft version
```

If a command is not found, confirm Homebrew's path and run:

```zsh
ls /opt/homebrew/bin/{gitleaks,semgrep,trivy,grype,osv-scanner,syft}
```

## 5. PostgreSQL 19

The student team can use either PostgreSQL 19 installed through Homebrew or PostgreSQL 19 in Podman. Do not run both on port 5432 simultaneously.

### Option A: PostgreSQL in Podman

Copy the example environment file:

```zsh
cp .env.example .env
```

Edit `.env`, then:

```zsh
podman machine start
podman compose -f compose.postgres.yml up -d
podman compose -f compose.postgres.yml ps
```

Check readiness:

```zsh
podman compose -f compose.postgres.yml exec postgres \
  pg_isready -U deprisk -d deprisk
```

Stop it without deleting data:

```zsh
podman compose -f compose.postgres.yml down
```

Delete the named volume only if all local database data is intentionally disposable:

```zsh
podman compose -f compose.postgres.yml down -v
```

The external Compose provider used by `podman compose` must be configured correctly on macOS. If `podman compose` is not connected to the Podman machine:

```zsh
podman compose version
podman info
```

Use Podman Compose/podman-compose or configure the external Compose provider according to the installed Podman version.

### Option B: PostgreSQL 19 installed with Homebrew

Use the local PostgreSQL service and verify:

```zsh
postgres --version
psql --version
brew services list | grep postgresql
```

PostgreSQL keg-only binaries may require the Homebrew keg path:

```zsh
export PATH="/opt/homebrew/opt/postgresql@19/bin:$PATH"
```

Prefer one local database source for development and document whether the team uses the container or Homebrew service.

## 6. Phase 0 acceptance

- `/opt/homebrew/bin` is in `PATH`.
- Java 25 and Maven Wrapper report expected versions.
- `./mvnw test` passes.
- Podman machine is running.
- PostgreSQL 19 is reachable from the selected Option A or Option B.
- Gitleaks, Semgrep, Trivy, Grype, OSV-Scanner, and Syft execute.

Do not commit `.env`; `.env.example` contains only non-production development defaults.
