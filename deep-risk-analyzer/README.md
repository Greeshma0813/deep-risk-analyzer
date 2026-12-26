# deep-risk-analyzer Prototype

An early Java/Spring Boot backend for explainable dependency risk analysis. This checkpoint demonstrates Maven POM intake, dependency extraction, and an offline Log4Shell version rule.

## Current Demo

- `POST /api/analyze` accepts a Maven `pom.xml` as `application/xml` or `text/xml`.
- The analyzer reads directly declared dependencies and resolves simple project properties such as `${log4j.version}`.
- The offline vulnerability catalog flags `org.apache.logging.log4j:log4j-core` versions in the Log4Shell affected range (2.0-beta9 through 2.14.1).
- The response includes the dependency, CVE, explanation, remediation, analysis status, and current limitations.
- The XML parser disables DTD and external entity processing.

## Run

Requires JDK 17+. The Maven wrapper downloads Maven 3.9.9 on first use; the first build also needs internet access to download Java dependencies. Analysis itself uses only the local demo rule and makes no vulnerability-feed or LLM calls.

```powershell
.\mvnw.cmd spring-boot:run
```

In another PowerShell window, submit the included demo POM:

```powershell
Invoke-RestMethod -Method Post `
  -Uri http://localhost:8080/api/analyze `
  -ContentType 'application/xml' `
  -InFile .\demo-vulnerable-pom.xml
```

To demo a POM with no dependencies:

```powershell
Invoke-RestMethod -Method Post `
  -Uri http://localhost:8080/api/analyze `
  -ContentType 'application/xml' `
  -InFile .\demo-safe-pom.xml
```

Run the unit tests with:

```powershell
.\mvnw.cmd test
```

The demo POM uses Log4j 2.14.1 and should produce a `CVE-2021-44228` finding with `VERSION_MATCH_ONLY` status.

## Deliberate Prototype Limitations

This is not yet a full SCA or exploitability analyzer. It only inspects dependencies declared directly in one POM, uses a single seeded offline CVE rule, and does not resolve transitive dependencies, inspect Java call paths, prove exploit preconditions, or provide a dashboard. Those are follow-on project phases; version matches must not be presented as confirmed exploitable vulnerabilities.