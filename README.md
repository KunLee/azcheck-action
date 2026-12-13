# azcheck-action

GitHub Action that scans Azure ARM and Bicep templates with the hosted [azcheck](https://rapidapi.com/KK-FrF6vHHgD/api/azcheck) API (contract 1.1) and writes one SARIF 2.1.0 file for GitHub code scanning.

`.bicep` files are compiled with the Bicep CLI (installed into the job if `bicep` and `az bicep` are both missing). Each template is posted to `POST /v1/check`. SARIF `artifactUri` is the repository-relative source path, so code scanning opens the file you edit.

## Quick start

```yaml
name: azcheck
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
  security-events: write
jobs:
  azcheck:
    # Fork pull requests receive no secrets and a read-only GITHUB_TOKEN.
    # github.event.pull_request.head.repo.fork == false keeps same-repo PRs;
    # the event_name clause keeps push runs, where pull_request is absent.
    if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.fork == false
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: KunLee/azcheck-action@v1
        id: azcheck
        with:
          rapidapi-key: ${{ secrets.RAPIDAPI_KEY }}
      - uses: github/codeql-action/upload-sarif@v4
        if: always() && steps.azcheck.outputs.sarif-file != ''
        with:
          sarif_file: ${{ steps.azcheck.outputs.sarif-file }}
          category: azcheck
```

The upload step runs when the compliance gate fails, as long as the action wrote a SARIF file and set `sarif-file`. The action step itself exits non-zero when `fail-on` or `min-score` trips. An empty workspace still writes a SARIF file with no results.

Create a repository secret named `RAPIDAPI_KEY`. Code scanning on a private repository needs GitHub Code Security. A public repository can upload SARIF without that license. Pull requests from forks cannot read that secret, so the job above does not run for them.

## RapidAPI key

1. Open https://rapidapi.com/KK-FrF6vHHgD/api/azcheck.
2. Subscribe to the **BASIC** plan (100 checks per month). BASIC includes SARIF. HTML and Markdown reports are paid plans and are not requested by this action.
3. Copy the `X-RapidAPI-Key` value into the `RAPIDAPI_KEY` secret.

Each scanned template uses **one** check (`format=sarif`). A 100-check BASIC month covers 100 templates. A per-minute `429` is retried. A monthly-quota `429` (the body says the monthly quota was exceeded, or `X-RateLimit-Requests-Remaining` is `0`) stops immediately and tells you to upgrade the plan.

## What it sends

`POST https://<api-host>/v1/check?format=sarif&artifactUri=<repo-relative-path>`

Headers: `X-RapidAPI-Key`, `X-RapidAPI-Host`, `Content-Type: application/json`.

The body is the ARM template or compiled Bicep JSON. When a parameters file is paired, the body is `{ "template", "parameters" }` and `parameters` is the ARM parameters-file object (`$schema`, `contentVersion`, and `parameters` values). The API reads that shape. A template or parameters file may start with a UTF-8, UTF-16 LE, or UTF-16 BE BOM. The action decodes that encoding, strips the BOM, and sends UTF-8. `artifactUri` is a query parameter (for example `infra/main.bicep`). The action also rewrites `artifactLocation.uri` in the returned SARIF to that same relative path.

A template that exceeds a size limit is not scored. That covers a source file over 2 MB (2,097,152 bytes), compiled Bicep or a request body over that same limit, an API HTTP 413, and an API resource cap such as "at most 2000 resources". `oversize` defaults to `fail`, so the step exits non-zero. Set `oversize` to `warn` to skip that file and continue. An invalid template is still an error when `oversize` is `warn`. HTTP `429` (except a monthly quota limit), `502`, `503`, and `504`, and network errors, are retried up to 5 times. The wait is the `Retry-After` value when the response has one (delta seconds or an HTTP date), capped at 60 seconds; otherwise the wait doubles from 1 second. Other errors are not retried. `401`, `402`, `403`, `415`, and a monthly-quota `429` stop the job immediately.

Each finding is placed on the line where its resource is declared. The API tags every SARIF result with `properties.templatePointer` (an RFC 6901 JSON Pointer into the body the action posted). For ARM JSON the action reads the line where that resource object starts. For Bicep it finds the resource in the compiled JSON and matches it to its `resource` or `module` declaration by type and by the literal parts of the name, because Bicep reorders resources when it compiles. Resources inside a nested deployment or a module are shown on the deployment or `module` line. When the match is ambiguous (for example two same-type resources whose names are both built from parameters), or the API predates `templatePointer`, the alert stays on line 1 rather than point at the wrong resource. Copy-loop instances share the line of the loop resource. GitHub code scanning dedupes alerts by rule and location, so findings for one rule on one line collapse into a single alert.

Discovery reads `.bicep`, `.json`, and `.bicepparam` files (plus an exact path you name). A compiled JSON file whose `metadata._generator.name` is `bicep` is skipped when a same-stem `.bicep` file sits beside it, so the template is not checked twice. Pass that JSON path explicitly if you want it scanned on its own. When no template is found, the action writes `::warning::No templates were found.` and still exits 0.

The key is masked with `::add-mask::`. It is removed from the log, the SARIF file, and the job summary, including API error bodies that echo it back.

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `rapidapi-key` | yes | | RapidAPI key. Pass `${{ secrets.RAPIDAPI_KEY }}`. |
| `path` | no | `**/*.bicep,**/azuredeploy.json` | Comma- or newline-separated globs. Matching `.bicep` files are compiled. JSON is checked when `$schema` contains `deploymentTemplate` or the file is named `azuredeploy.json`. With the default globs, every other JSON file in the workspace whose `$schema` contains `deploymentTemplate` is included too. Bicep-generated JSON beside a same-stem `.bicep` file is skipped. An exact path may be a resource array. `*.parameters.json` and `*.bicepparam` are never treated as templates. `node_modules` and `.git` are skipped. Only `.bicep`, `.json`, `.bicepparam`, and exact paths are opened. |
| `parameters-file` | no | empty | Empty pairs each template with a sibling `*.bicepparam` (preferred for Bicep) or `*.parameters.json`. One path applies that file to every template. Lines of `template=parameters` map specific files; unmapped templates still use a sibling. A glob pairs parameter files that share the template's directory and basename. |
| `fail-on` | no | `high` | `none`, `low`, `medium`, `high`, or `critical`. The step fails when an outcome `Fail` finding is at or above that severity. `Unknown`, `Error`, and `Note` do not trip the gate. See the severity limit below. |
| `min-score` | no | empty | Integer 0–100. The step fails when any scanned template has a security `complianceScore` below it. Empty disables the score gate. |
| `oversize` | no | `fail` | `fail` or `warn`. Applies to every size limit: a source file or compiled body over 2 MB, an API HTTP 413, and a resource cap. `fail` exits non-zero. `warn` records a warning and continues. |
| `sarif-file` | no | `azcheck.sarif` | Repository-relative output path of the merged SARIF file. |
| `api-host` | no | `azcheck.p.rapidapi.com` | Host sent as `X-RapidAPI-Host`. The request URL is `https://<api-host>/v1/check`. |

`parameters-file` examples:

```yaml
parameters-file: infra/prod.parameters.json
```

```yaml
parameters-file: |
  infra/main.bicep=infra/main.bicepparam
  infra/azuredeploy.json=infra/azuredeploy.parameters.json
```

## Outputs

| Output | Description |
| --- | --- |
| `sarif-file` | Repository-relative path of the merged SARIF file. |
| `findings` | Total findings across templates that were scanned. |
| `min-compliance-score` | Lowest security `complianceScore` (0–100). Empty when nothing was scanned. |

`complianceScore` counts security rules. `governanceScore` counts naming, tags, and diagnostics. Both are numbers on the SARIF run properties (`runs[0].properties`). When `governanceScore` is absent the table shows `n/a`. The score is not taken from inside `severityCounts`.

The hosted API includes `runs[0].properties.severityCounts` (available from the hosted API since 7 December 2026). That object is the full JSON `summary` (without `notices`; those sit beside it on run properties when present). `severityCounts.status` is `pass`, `incomplete`, or `fail`. The job summary shows that value. A compliance score of 100 is not treated as pass: unknown checks are excluded from the score, so the status can still be `incomplete`. When `status` is absent, result outcomes are used: any `Fail` is `fail`, otherwise any `Unknown` is `incomplete`, and `Error` is not treated as pass. With neither field, the status is `n/a`.

Each result has `properties.severity` in Title case (`Critical`, `High`, `Medium`, `Low`, `Info`) and `properties.outcome` in Title case (`Fail`, `Unknown`, `Error`, `Note`). Both are compared case-insensitively. Only `Fail` counts toward `fail-on`. `Unknown` and `Error` are their own columns in the job summary and are left out of the five severity counts. `Note` is shown in its severity column and does not trip `fail-on`.

When any result has `properties.outcome`, those per-result values decide the counts. Otherwise counts come from, in order:

1. `runs[0].properties.severityCounts.bySeverity`. A flat `severityCounts` or `runs[0].properties.bySeverity` that already holds the five count keys is still accepted. With no per-result outcome, `fail-on` uses these counts.
2. Each result's `properties.severity`. Title case and any other capitalization count the same.
3. The SARIF level, mapped **conservatively**. The job summary says the counts are approximate, because the API collapses Critical and High to `error`, and Low and Info to `note`:

| SARIF level | Counted as | Why |
| --- | --- | --- |
| `error` | critical | The finding may be critical. `fail-on: critical` also fails on High findings. |
| `warning` | medium | Medium is the only severity the API emits as `warning`. |
| `note` | low | The finding may be low. `fail-on: low` also fails on Info findings, including unevaluable-expression notices that the API keeps out of the score. |
| `none` | info | Info does not fail the step. |

`fail-on: high`, `fail-on: medium`, and `fail-on: none` still match those collapsed levels: an `error` is at least high, and a `warning` is medium. When `properties.severity` is present, Info and Low stay separate, and `fail-on: critical` fires only for a `Fail` whose severity is critical. The job summary is a markdown table of file, compliance score, governance score, status, the five severity counts, and separate Unknown and Error counts.

Against the hosted API, each result includes `properties.severity` and `properties.outcome`, so `fail-on: critical` and `fail-on: low` are exact: only a `Fail` at that severity trips the gate. If a response omits those properties (a mocked or pre-#7 payload), the conservative SARIF-level map above still applies: a SARIF `error` is counted as critical, so `fail-on: critical` also fails on High findings, and a SARIF `note` is counted as low, so `fail-on: low` also fails on Info findings. The default `fail-on: high` stays exact in that fallback too: an `error` is at least high, and a `warning` is medium.

`runs[0].properties.notices` is kept on the merged SARIF as `{ uri, message }` and listed in the job summary.

## Private-only templates and `AZR-BUNDLE-001`

With the default `fail-on: high`, a template that sets `publicNetworkAccess` to `Disabled` on a covered service (Key Vault, Storage, and so on) fails the step with `AZR-BUNDLE-001` (High) unless a `Microsoft.Network/privateEndpoints` resource in the same template targets that service. The check cannot see a private endpoint that lives in another template, because the action sends each template on its own. Bicep modules are compiled into the template that references them, so an endpoint inside a module counts.

To clear it, add a private endpoint for the service to the same template. `AZR-BUNDLE-002` then expects a private DNS zone group for the matching `privatelink.*` zone. If the endpoint is deliberately managed elsewhere, lower `fail-on` to `critical`, or to `none` to report without failing the step. That applies to every finding, because there is no per-rule ignore. The finding is still written to the SARIF file either way.

## Privacy

Templates are processed in memory and are not stored by azcheck. The API reads the body, evaluates it, and discards it. RapidAPI gateway terms apply to traffic that passes through RapidAPI, which may log requests under those terms. This action does not print template bodies or parameter values. Do not point `api-host` at a server you do not trust.

## How the action is built

This is a JavaScript action (`runs.using: node24`) with no npm dependencies. The source in `src/` is what runs; `@vercel/ncc` is not used because there is nothing to bundle. GitHub-hosted runners provide Node 24 for JavaScript actions.

CI runs on `ubuntu-latest` only. Windows and macOS are not part of that workflow. On Windows, `az` is `az.cmd`, so the action looks for `az.cmd` before it downloads `bicep.exe`.

Bicep compilation shells out to `bicep` or `az bicep`. The action downloads Bicep CLI `0.49.2` only when neither is on `PATH`, and checks the file against a SHA256 pin for that asset (`bicep-linux-x64`, `bicep-linux-arm64`, `bicep-linux-musl-x64`, `bicep-osx-arm64`, `bicep-osx-x64`, `bicep-win-x64.exe`, `bicep-win-arm64.exe`).

`AZCHECK_API_BASE` (an `http://` or `https://` origin) overrides the request origin. CI sets it to a local stub so tests never call RapidAPI. It is not an action input.

## Development

Sample templates live in `test/fixtures`. CI (`.github/workflows/ci.yml`) lints the action on Node 24, runs the unit tests, shellchecks `scripts/ci-install-bicep.sh`, and runs `node test/mocked-api.js` against a local HTTP stub that returns SARIF. A second job runs the real action with `uses: ./` against that stub on `test/fixtures/infra/main.bicep` and checks that the step passes. No RapidAPI key is required.

The RapidAPI listing at https://rapidapi.com/KK-FrF6vHHgD/api/azcheck was checked on 6 December 2026: the page title is `azcheck` and the description is AzCheck scanning Azure ARM JSON and compiled Bicep. A Marketplace search for `azcheck` on the same day returned no actions, so the name `azcheck - Azure ARM & Bicep compliance` was free then. Publishing still confirms the name on the release page.

```bash
npm run lint
npm test
# optional: put bicep 0.49.2 on PATH, or let the self-test use the action's downloader
node test/mocked-api.js
```

## Releasing

Publishing to GitHub Marketplace is a manual step. See [RELEASING.md](RELEASING.md).
