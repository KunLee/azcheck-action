# Changelog

## 1.1.0 - 2026-12-13

### Added

- SARIF alerts land on the line where the resource is declared, for ARM JSON and Bicep, instead of line 1. The action reads `properties.templatePointer` from the API result (azcheck-api PR #10) and resolves it against the template file. Ambiguous Bicep matches, resources inside nested deployments (shown on the deployment or module line), and older API responses fall back as described in the README. If mapping fails the scan still succeeds and logs a warning.

## 1.0.0 - 2026-12-12

### Added

- GitHub Action that compiles Bicep, posts each template once to the azcheck API (`format=sarif`, contract 1.1), and writes a merged SARIF 2.1.0 report for GitHub code scanning. Template and parameter files with a UTF-8, UTF-16 LE, or UTF-16 BE BOM are decoded and sent as UTF-8 without the BOM.
- Compliance and governance scores are read from SARIF run properties. Governance is `n/a` when `governanceScore` is absent. When a result has `properties.outcome` (`Fail`, `Unknown`, `Error`, or `Note`, compared case-insensitively), only `Fail` counts toward `fail-on`. `Unknown` and `Error` are separate job-summary columns. Otherwise severity counts come from `severityCounts.bySeverity`, then `result.properties.severity` (Title case, compared case-insensitively), then a conservative SARIF level map. The job summary warns when counts came from the level. Status comes from `severityCounts.status` (`pass`, `incomplete`, or `fail`) or result outcome, and a score of 100 is not treated as pass. Run `notices` are kept and shown. `oversize` applies to every size limit (a source file or compiled body over 2 MB, an API HTTP 413, and a resource cap) and defaults to `fail`. The API key is redacted from logs, SARIF, and the job summary.
- Inputs are read the way GitHub sets them (`INPUT_RAPIDAPI-KEY`, hyphens kept).
- Inputs for the RapidAPI key, template globs, parameter files, `fail-on`, `min-score`, SARIF path, and API host.
- Outputs `sarif-file`, `findings`, and `min-compliance-score`.
- Job summary table with compliance score, governance score, and severity counts.
- Retry with `Retry-After` on HTTP 429, 502, 503, and 504, and on network errors. A monthly-quota 429 fails immediately.
- Bicep CLI 0.49.2 downloads are checked against a SHA256 pin. Bicep-generated JSON beside a same-stem `.bicep` file is not scanned again.
- CI self-test (`node test/mocked-api.js`) and a `uses: ./` job against the same stub, plus sample ARM and Bicep fixtures. The action runs on Node 24.

### Docs

- README note on `AZR-BUNDLE-001`: a template that disables public network access without a private endpoint in the same template fails the default `fail-on: high`, and how to clear it.
- Note that the hosted API returns per-result severity and outcome (since 7 December 2026), so `fail-on: critical` and `fail-on: low` are exact against the hosted API. The conservative SARIF-level fallback remains documented for mocked or pre-#7 payloads.
