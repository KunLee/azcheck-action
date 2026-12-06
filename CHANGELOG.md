# Changelog

## 1.0.0 - Unreleased

### Added

- GitHub Action that compiles Bicep, posts each template once to the azcheck API (`format=sarif`, contract 1.1), and writes a merged SARIF 2.1.0 report for GitHub code scanning.
- Compliance score, governance score, and severity counts are read from SARIF run properties. Governance is `n/a` when `governanceScore` is absent. Counts fall back to result severity or SARIF level when `severityCounts` is absent.
- Inputs for the RapidAPI key, template globs, parameter files, `fail-on`, `min-score`, SARIF path, and API host.
- Outputs `sarif-file`, `findings`, and `min-compliance-score`.
- Job summary table with compliance score, governance score, and severity counts.
- Retry with `Retry-After` on HTTP 429 and 503.
- CI self-test (`node test/mocked-api.js`) that uses a local HTTP stub, plus sample ARM and Bicep fixtures.
