# DepRisk-X Implementation Plan

**Project:** DepRisk-X - Explainable Software Dependency Risk Analyzer for Java Projects  
**Repository:** `deep-risk-analyzer`  
**Primary target:** Java projects built with Maven and Gradle  
**Constraint:** No paid tools or services in the required implementation path  
**Document purpose:** A self-contained implementation, continuation, and evaluation plan. A different AI/code assistant or student should be able to resume implementation from this file.

---

## 1. Project goal

Build a local-first application that:

1. Ingests an authorized Java repository or project archive.
2. Resolves Maven/Gradle dependencies and their dependency paths.
3. Generates a CycloneDX and/or SPDX SBOM.
4. Correlates components to public vulnerability advisories.
5. Runs selected source, secrets, and optional IaC/container checks.
6. Performs bounded Java call/API reachability analysis.
7. Uses patch-derived evidence and optional local LLM assistance for candidate semantic constraints.
8. Produces confidence-aware risk assessments and explanations.
9. Presents findings in a web dashboard and exports machine-readable reports.

The system must not claim universal exploitability or zero false positives. “Entire project” means all relevant supported static/build inputs, not all languages, native binaries, and runtime behavior.

---

## 2. Scope and non-goals

### In scope

- Java source repositories
- Maven `pom.xml` and Maven multi-module projects
- Gradle Groovy/Kotlin build files where feasible
- Direct and resolved transitive dependencies
- JAR/Jdeps/SBOM inputs as stretch goals
- Public vulnerability feeds: OSV; optionally GHSA/NVD
- CycloneDX and SPDX SBOM export
- Semgrep, Gitleaks, Trivy/Grype, and optional Checkov/CodeQL
- A bounded call graph and vulnerable API mapping
- Patch commit mining
- ANTLR-based semantic constraint intermediate language
- Local Ollama for optional candidate extraction
- PostgreSQL persistence
- React dashboard
- JSON, SARIF, HTML/PDF, and SBOM exports

### Explicit non-goals for the MVP

- Exploiting or actively attacking applications
- RASP or runtime payload execution
- Guaranteed exploitability proof
- Complete npm/Python/Cargo/native JNI support
- Whole-program analysis for every Java framework
- Fully accurate DAST
- Production-scale commercial ASPM
- Directly enabling an unvalidated LLM-generated rule

### Unsupported findings

Use these states rather than overstating:

- `REACHED`: call/dependency and required evidence found
- `LIKELY_REACHED`: path exists but evidence/framework behavior remains unresolved
- `NOT_REACHED`: no supported path found under the implemented model
- `UNKNOWN`: analysis cannot safely conclude

Do not convert `UNKNOWN` into `SAFE`.

---

## 3. Current repository state

The repository already contains an early Spring Boot prototype:

- `pom.xml`: Spring Boot 3.5.0, Java property `25`
- `README.md`: documents POM intake and a Log4Shell demo
- `src/`: inspect before editing
- `demo-vulnerable-pom.xml`
- `demo-safe-pom.xml`
- `mvnw`, `mvnw.cmd`
- `target/`
- `docs/`

Before implementation:

1. Run `./mvnw test`.
2. Run `./mvnw spring-boot:run`.
3. Test `POST /api/analyze` with both demo POMs.
4. Read all relevant source/test files.
5. Confirm whether Java 25 is installed; if not, use a supported JDK agreed for the team or update the project/toolchain consistently.
6. Preserve prototype behavior unless a migration task explicitly replaces it.

Do not delete `target/` or unrelated `.vscode`, `.idea`, or git changes unless they are in scope and reviewed.

---

## 4. Final architecture

```text
Repository URL / archive / POM / build artifact
                         |
                         v
               React Web Dashboard
                         |
                         v
                 Spring API gateway
                         |
                         v
                 Scan orchestrator
                         |
            Redis/job queue (optional MVP)
                         |
        --------------------------------
        | ingestion | scanner | analysis |
        --------------------------------
                         |
             normalized finding model
                         |
              PostgreSQL + artifacts
                         |
 Dashboard / JSON / SARIF / SBOM / report
```

Recommended MVP can use synchronous Spring service calls. Redis and Docker workers should be introduced when multi-repository concurrency or heavy scanner isolation is required.

### Logical modules

1. Project ingestion
2. Build/dependency resolution
3. SBOM generation
4. Advisory matching
5. SAST/secrets/IaC/container integration
6. Finding normalization and correlation
7. Patch/API analysis
8. Semantic constraint language
9. Call reachability and summaries
10. Risk attribution
11. Reporting/dashboard
12. Evaluation and benchmark

---

## 5. Recommended technology and budget

| Purpose | Free/open source choice | Required in MVP? |
|---|---|---|
| Backend | Existing Spring Boot or Python FastAPI | Yes |
| Frontend | React | Yes |
| Database | PostgreSQL | Yes |
| Queue | Redis; initially optional | No |
| Dependency/advisory | OSV, OSV-Scanner | Yes |
| Advisory baseline | NVD/GHSA, subject to usage terms and availability | Optional |
| SBOM | CycloneDX Maven/Gradle plugins, Syft | Yes, CycloneDX at least |
| SAST | Semgrep Community | Yes |
| Java bytecode SAST | SpotBugs + FindSecBugs | Optional |
| Advanced SAST | CodeQL CLI | Optional stretch/benchmark |
| Secrets | Gitleaks | Yes |
| IaC/container | Trivy, Checkov | Optional |
| Call graph | JDeps plus Soot/SootUp | JDeps baseline; Soot stretch |
| Patch mining | Git CLI/JGit/PyDriller | Yes for patch module |
| IL grammar | ANTLR | Stretch/required for constraint module |
| Local LLM | Ollama + permitted open-weight model | Optional stretch |
| Deployment | Docker/Docker Compose | Yes for reproducible demo |
| CI | GitHub Actions free allowance or GitLab CI | Optional |

Licenses and tool/hosted-service terms must be verified at implementation time. Do not represent a tool as free if only a hosted/commercial tier is required.

### Deployment baseline

- PostgreSQL
- Spring/FastAPI backend
- React frontend
- local artifact volume
- optional Redis
- Docker workers/tools mounted in one Compose environment
- public advisory network access or a controlled feed copy

The required final demo must continue to work for a preloaded offline fixture where possible.

---

## 6. Repository and module plan

Suggested target layout:

```text
deep-risk-analyzer/
├── src/
│   ├── main/
│   │   ├── java/edu/mits/deep...
│   │   └── resources/
│   └── test/
├── frontend/
├── workers/
│   ├── sbom_sca/
│   ├── sast/
│   ├── secrets/
│   ├── patch_analysis/
│   └── reachability/
├── rules/
├── datasets/
├── test-projects/
│   ├── maven/
│   ├── gradle/
│   └── vulnerable-patched/
├── il/
│   ├── grammar/
│   └── tests/
├── docs/
├── docker-compose.yml
└── README.md
```

If Spring remains the backend, domain services and DTOs should remain inside `src/main/java`, rather than creating a duplicate backend implementation. Keep scanner executors isolated enough to replace/integrate tools.

---

## 7. Core domain model

Implement the following entities or equivalent normalized tables.

### Project

- `id`
- `name`
- `repository_url`
- `source_type`: repository/archive/local fixture
- `credential_reference` or absence/no secrets stored
- timestamps

### Scan

- `id`
- `project_id`
- `commit_sha`
- `status`: PENDING/RUNNING/SUCCEEDED/PARTIAL_FAILED/FAILED
- `scanner_versions`
- `started_at`
- `finished_at`
- `error_summary`

### Component

- `ecosystem`
- `name`
- `version`
- `purl`
- `bom_ref`
- `source`: resolved manifest/JAR/SBOM
- `resolution_confidence`

### DependencyEdge

- `source_component_id`
- `target_component_id`
- `scope`
- `depth`
- `evidence`

Root project to dependency edges should be represented too.

### Finding

- `id`
- `scan_id`
- `finding_type`: SCA/SAST/SECRET/IAC/CONTAINER/PATCH_REACHABILITY
- `scanner`
- `rule_id`
- `advisory_id`
- `severity`
- `confidence`
- `reachability_state`
- `title`
- `description`
- `status`: OPEN/SUPPRESSED/RESOLVED

### Evidence

- `finding_id`
- `evidence_type`
- `content`
- `source_uri`
- `line/start/end`
- `class_name`
- `method_signature`
- `commit_sha`
- `timestamp`

### VulnerableApi

- `advisory_id`
- `component coordinates`
- `class_name`
- `method_signature`
- `affected_version_range`
- `fixed_version`
- `source commit/patch evidence`

### ApiOccurrence

- `component_id`
- `vulnerable_api_id`
- `resolved_signature`
- `occurrence_evidence`

### RiskAssessment

- component severity
- reachability score
- constraint match
- dependency exposure
- source/runtime exposure
- fix availability
- confidence
- explainable text

### Artifact

- scan id
- artifact type
- storage URI
- hash
- MIME type

Never store repository credentials in finding/evidence text or logs.

---

## 8. API contract

Initial REST endpoints:

```text
POST   /api/projects
POST   /api/projects/{id}/scans
POST   /api/scans
GET    /api/scans/{id}
GET    /api/scans/{id}/findings
GET    /api/scans/{id}/components
GET    /api/scans/{id}/dependency-graph
GET    /api/scans/{id}/sbom
GET    /api/findings/{id}
GET    /api/findings/{id}/evidence
GET    /api/findings/{id}/call-path
POST   /api/findings/{id}/suppress
POST   /api/findings/{id}/reopen
GET    /api/scans/{id}/report?format=json|sarif|html
```

Prototype compatibility:

- Preserve `POST /api/analyze` if it remains a useful demo endpoint.
- Mark POM-only version matches as `VERSION_MATCH_ONLY`, not confirmed exploitability.
- Continue to support direct POM demo fixtures.

### Example scan creation

```json
{
  "projectId": "uuid",
  "source": {
    "type": "repository",
    "url": "https://...",
    "commit": "main"
  },
  "options": {
    "maven": true,
    "gradle": false,
    "sast": true,
    "secrets": true,
    "sca": true,
    "reachability": false,
    "patchAnalysis": false
  }
}
```

Do not accept arbitrary shell command strings or arbitrary scanner arguments from untrusted users.

---

## 9. End-to-end pipeline

```text
Submit project
  -> validate authorization/source
  -> clone/extract into isolated workspace
  -> detect Maven/Gradle/modules
  -> resolve dependencies
  -> generate SBOM
  -> query advisories
  -> run selected scanners
  -> normalize findings
  -> correlate components/files/APIs
  -> patch/API analysis
  -> reachability/constraint analysis
  -> risk calculation
  -> persist artifacts/findings
  -> dashboard/report
```

Pipeline failure rule:

- continue independent stages
- mark the scan `PARTIAL_FAILED` if one stage fails
- preserve successful artifacts
- never report success-shaped output if required stages did not run
- log actionable error codes and user-safe messages

---

## 10. Implementation phases

## Phase 0: Baseline and reproducibility

Tasks:

- [ ] Run existing prototype tests and demo.
- [ ] Record JDK, Maven, OS, Docker, Node, and database versions.
- [ ] Decide Java version and update Maven/toolchain consistently.
- [ ] Create baseline test fixtures.
- [ ] Define threat model and authorization statement.
- [ ] Document free-tool licenses/terms checked.
- [ ] Add/verify CI test command.

Acceptance:

- `./mvnw test` passes.
- demo POM requests work.
- setup from a clean machine is documented.
- no paid dependency is required for MVP.

## Phase 1: Project and dependency ingestion

Tasks:

- [ ] Add project/archive/repository ingest.
- [ ] Restrict repository URLs and clone destinations.
- [ ] Detect Maven/Gradle.
- [ ] Parse Maven effective/resolved dependencies.
- [ ] Represent direct, transitive, scope, and unresolved dependencies.
- [ ] Add Gradle resolution baseline.
- [ ] Generate dependency graph.
- [ ] Preserve resolution evidence and warnings.
- [ ] Extend POM-only prototype behavior.

Maven baseline:

- Maven wrapper or installed Maven
- effective POM/dependency plugin/build output
- properties/profiles/parent/module handling

Do not claim transitive resolution from POM text alone.

Gradle baseline:

- use Gradle dependencies/task output
- or wrapper; avoid shell injection
- identify modules and resolved configurations

Acceptance:

- Maven direct and transitive fixture resolves.
- Gradle resolved fixture resolves where supported.
- unresolved dependencies are explicit.
- no scanner executes from a user-controlled shell string.

## Phase 2: SBOM and advisory matching

Tasks:

- [ ] Generate CycloneDX 1.5+ JSON.
- [ ] Add SPDX where feasible.
- [ ] Normalize component coordinates/PURL.
- [ ] Query OSV.
- [ ] Optional OSV-Scanner integration.
- [ ] Match affected/fixed ranges carefully.
- [ ] Preserve advisory provenance and source versions.
- [ ] Implement cache/rate-limit/error handling.
- [ ] Include offline fixture/advisory fallback.

Acceptance:

- SBOM includes components and dependency relationships.
- known vulnerable fixture produces correct advisory match.
- “unknown feed error” differs from “no advisory found.”
- export can be opened and validated.

## Phase 3: Secrets and SAST

Tasks:

- [ ] Gitleaks repository/history or working-tree scan.
- [ ] Redact and deduplicate secrets findings.
- [ ] Run Semgrep on supported Java source.
- [ ] Normalize SARIF/findings.
- [ ] Optional SpotBugs/FindSecBugs for build artifacts.
- [ ] Optional CodeQL behind a documented feature flag.
- [ ] Optional Trivy/Checkov for IaC/container.
- [ ] Map findings to files/lines/committees.

Acceptance:

- planted secret detected and redacted.
- known Semgrep pattern fixture detected.
- unsupported or failed tools are visible.
- SARIF/JSON import is stable.

## Phase 4: Normalization, graph, and persistence

Tasks:

- [ ] Add PostgreSQL schema/migrations.
- [ ] Create normalized finding model.
- [ ] Implement component and dependency graph.
- [ ] Correlate scans, advisories, components, evidence.
- [ ] Deduplicate findings by stable key.
- [ ] Add suppression/reopen workflow.
- [ ] Store hashes and artifact references.
- [ ] Add paginated/filterable APIs.

Acceptance:

- repeated scanner output deduplicates.
- no duplicate advisory/component correlation.
- evidence remains traceable.
- dashboard can page/filter findings.

## Phase 5: Dashboard MVP

Tasks:

- [ ] Project/scan submission.
- [ ] Scan status and stage progress.
- [ ] overview counts/severity/reachability.
- [ ] dependency/SBOM view.
- [ ] finding detail/evidence.
- [ ] dependency graph/call path visualization.
- [ ] suppression/reopen.
- [ ] export buttons.
- [ ] clear unsupported/partial/error states.

Acceptance:

- user can submit demo project.
- findings and evidence are visible.
- SBOM/report downloads work.
- no false success state for partial scans.

## Phase 6: Patch/API and constraint stretch module

Tasks:

- [ ] Fetch/ingest security patch commit/diff.
- [ ] Slice relevant changed methods.
- [ ] Trace method signatures backward across versions.
- [ ] Extract API candidates.
- [ ] Define constrained ANTLR IL.
- [ ] Define local LLM candidate JSON schema.
- [ ] Validate LLM output.
- [ ] Require human or deterministic validation.
- [ ] Run vulnerable/patched regressions.
- [ ] Map APIs to advisories/components.

Do not allow the LLM to directly create executable rules.

Acceptance:

- at least one selected CVE has patch/API evidence.
- refactored or renamed API case is demonstrated where feasible.
- generated rule passes vulnerable/patched tests.
- unsupported cases remain unknown.

## Phase 7: Reachability and summaries

Tasks:

- [ ] Build baseline JDeps/application call inventory.
- [ ] Optional Soot/SootUp call graph.
- [ ] Implement app-entry to API path search.
- [ ] Identify boundary breakpoints.
- [ ] Implement method summaries for selected cases.
- [ ] Compose taint/call summaries.
- [ ] Evaluate constraints.
- [ ] Generate call-path provenance.

Acceptance:

- one reachable, one guarded/non-applicable, and one unknown fixture.
- no unsupported framework is called exploitable.
- call paths include evidence.

## Phase 8: Evaluation and final delivery

Tasks:

- [ ] Create labeled dataset.
- [ ] Run evaluation.
- [ ] Report precision/recall/F1 for dependency and finding stages.
- [ ] Calculate reachability accuracy/confusion.
- [ ] Record runtime/memory.
- [ ] Run developer comprehension survey.
- [ ] Create report and demo script.
- [ ] Export sample CycloneDX/SPDX/SARIF.
- [ ] Document limitations and future work.

Acceptance:

- final numbers are reproducible.
- claims match collected evidence.
- no unsupported 40–69% or 86.1% claims.
- setup and demo instructions work.

---

## 11. Scanner integration standard

Every scanner adapter should:

- receive a fixed, validated workspace path
- have allowlisted arguments
- execute with timeout and resource limits
- write raw output to an artifact
- normalize output to the internal model
- emit stage status and sanitized error
- record scanner and rule/package versions

Example adapter interface:

```java
public interface ScannerAdapter {
    ScannerId id();
    ScannerStatus run(ScanContext context);
    List<NormalizedFinding> normalize(Artifact raw, ScanContext context);
}
```

Python/FastAPI adapters may use an equivalent protocol.

No endpoint should concatenate user input into:

- shell commands
- repository clone URLs passed unsafely
- scanner arguments
- SQL

Use parameterized SQL and explicit allowlists.

---

## 12. Semantic constraint IL

Recommended MVP grammar:

```text
LOCATE qualified_api
WHERE [source/receiver/component conditions]
CHECK:
  data_flow <state>
  control_guard <state>
  configuration <state>
STATUS:
  satisfied -> LIKELY_REACHED
  missing evidence -> UNKNOWN
  contradicted -> NOT_REACHED
```

Do not enable an IL rule until:

- schema/grammar validation passes
- required fields exist
- vulnerable and patched fixtures pass
- at least one reviewer or deterministic test signs off
- rule provenance is stored

LLM candidates should include:

- candidate
- confidence
- evidence text
- patch lines/commit
- unsupported assumptions

The final report should identify LLM-assisted content and whether it was validated.

---

## 13. Risk model

Use transparent scores rather than an unexplained 0–100:

```text
raw_risk =
  0.30 * advisory_severity
+ 0.25 * reachability_confidence
+ 0.15 * semantic_constraint_match
+ 0.10 * dependency_exposure
+ 0.10 * source/runtime_exposure
+ 0.10 * fix_availability

final_risk = raw_risk * evidence_confidence
```

Document and calibrate weights. Suggested ranges:

- 0.0–0.39: low
- 0.40–0.69: medium
- 0.70–0.89: high
- 0.90–1.00: critical

Thresholds are project-defined and require evaluation; do not imply a standard.

Each finding must include:

- why it received the risk
- missing evidence
- reachability state
- confidence
- fixed version/advisory when available
- recommended next action

---

## 14. Security and privacy requirements

- authorized/private repositories only
- isolate clones/workspaces
- remove or rotate exposed credentials
- no credentials in git or database
- secrets scanner output redacted
- restrict report download to authorized project users
- preserve audit log
- scan public archives/fixtures for test secrets
- validate uploaded archive size/type
- avoid ZIP traversal
- set timeouts and resource limits
- pin/scoping for Docker images where feasible
- document network access

---

## 15. Test plan

### Unit tests

- POM property resolution
- Maven dependency scope/filtering
- advisory range matching
- SARIF normalization
- IL grammar
- graph path search
- risk formula
- XML security

### Integration tests

- POM-only demo
- Maven multi-module
- Gradle resolved dependencies
- OSV fixture/offline advisory
- CycloneDX import/export
- Semgrep/Gitleaks adapter
- partial failure handling

### Security tests

- XML external entity/DTD
- ZIP traversal
- command injection
- SSRF repository URL
- oversized archive
- secret leakage
- authorization

### Regression fixtures

- vulnerable and patched versions
- direct/transitive dependency
- refactored/renamed API
- guarded call
- unguarded call
- sanitized taint
- unsanitized taint
- missing framework evidence
- clean project

---

## 16. Evaluation dataset

Create or document a small, legally reusable benchmark:

- selected public Java Maven/Gradle projects
- vulnerable and patched versions
- direct/transitive dependencies
- Maven/Gradle variants
- SAST fixtures
- known secret fixtures
- patch/constraint fixtures
- clean projects

Record provenance for every project/CVE. Avoid copying proprietary/commercial tool data.

Metrics:

- dependency precision/recall/F1
- advisory precision/recall/F1
- reachability accuracy
- false-positive/false-negative rate
- SBOM component accuracy
- unknown rate
- scan time
- peak memory
- developer comprehension

Do not claim improvement against commercial tools unless tooling/licensing and configurations support a reproducible comparison.

---

## 17. Dashboard and report acceptance

At final demo, the user should be able to:

1. Submit or upload a supported project.
2. Watch stages and status.
3. View resolved dependencies and SBOM.
4. View findings and evidence.
5. Distinguish version-match-only from reachability.
6. View call paths or unknown evidence.
7. Filter/suppress/reopen findings.
8. Download CycloneDX JSON.
9. Download JSON/SARIF/report.
10. Understand one finding from evidence, no oral rescue.

---

## 18. Resume instructions for an implementation assistant

When starting a new session:

1. Read this file and `README.md`.
2. Inspect `pom.xml`, `src/`, `test-projects/`, and `docs/`.
3. Run `git status --short`.
4. Run `./mvnw test`.
5. Identify the lowest unfinished phase/checkbox.
6. Read relevant existing code and tests.
7. Make one coherent, surgical change.
8. Add focused tests.
9. Run the smallest relevant test command.
10. Update this plan’s checkboxes and known limitations.
11. Do not remove or overwrite user changes.

Suggested first prompt for a new assistant:

> Read `docs/DEPRISK_X_IMPLEMENTATION_PLAN.md`, `README.md`, and the current repository. Run the baseline tests, report current implementation status against the plan, then implement the first unchecked task in Phase 1 while preserving existing behavior. Do not modify unrelated files.

---

## 19. Suggested implementation order for the team

### MVP minimum for a defensible demo

1. Maven/Gradle dependency resolution
2. CycloneDX SBOM
3. OSV matching
4. Gitleaks
5. Semgrep
6. normalized PostgreSQL findings
7. React dashboard
8. dependency graph
9. JSON/SARIF/HTML export
10. benchmark and report

### High-impact stretch

1. patch/API extraction
2. ANTLR IL
3. local Ollama candidate extraction
4. JDeps/Soot bounded reachability
5. cross-library summaries
6. SPDX
7. CodeQL optional
8. Docker/IaC integration

### Defer

1. DAST runtime exploitation
2. RASP
3. fully automatic LLM rule generation
4. support for many ecosystems
5. Neo4j unless PostgreSQL graph queries prove insufficient
6. multi-cloud Kubernetes-scale deployment

---

## 20. Final project claims

Use:

> DepRisk-X is a local-first, open-source-oriented Java dependency-risk analysis platform that integrates SBOM/SCA, SAST, secrets, and repository evidence with patch-derived API and bounded reachability analysis to provide explainable, confidence-aware assessments.

Avoid unsupported claims such as:

- “automatically detects all exploits”
- “100% accurate”
- “zero false positives”
- “commercial-grade ASPM”
- “guaranteed exploitable”

Numerical claims (including 86.1%, 53.8%, or 40–69%) must be cited and reproduced or removed.

---

## 21. Open decisions for the team

Before coding, confirm:

- [ ] Spring Boot or FastAPI remains the backend
- [ ] React or another frontend
- [ ] PostgreSQL local/container setup
- [ ] Maven as initial build system
- [ ] Gradle MVP depth
- [ ] Java version
- [ ] CodeQL permitted/useful in the environment
- [ ] local LLM model/hardware
- [ ] number of benchmark CVEs/projects
- [ ] who reviews LLM/patch constraints
- [ ] whether Docker worker stage is MVP or stretch
- [ ] report formats required by guide/evaluator

---

## 22. Useful references

- OSV: https://osv.dev/
- CycloneDX: https://cyclonedx.org/capabilities/sbom/
- SPDX: https://spdx.dev/
- OWASP Dependency-Check: https://owasp.org/projects/dependency-check/
- Trivy: https://trivy.dev/docs/latest/
- Semgrep: https://docs.semgrep.dev/
- Gitleaks: https://github.com/gitleaks/gitleaks
- Checkov: https://www.checkov.io/
- CodeQL: https://docs.github.com/en/code-security/concepts/code-scanning/codeql/codeql-code-scanning
- OpenSSF Scorecard: https://openssf.org/projects/scorecard/
- ANTLR: https://www.antlr.org/
- NVD: https://nvd.nist.gov/
- GitHub Advisory Database: https://github.com/advisories

Tool versions, licenses, and service terms must be rechecked before implementation and final submission.
