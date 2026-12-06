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
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: KunLee/azcheck-action@v1
        id: azcheck
        with:
          rapidapi-key: ${{ secrets.RAPIDAPI_KEY }}
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.azcheck.outputs.sarif-file }}
          category: azcheck
```

`if: always()` uploads the SARIF report when the compliance gate fails, so the alerts still appear under code scanning. The action step itself exits non-zero when `fail-on` or `min-score` trips.

Create a repository secret named `RAPIDAPI_KEY`. Code scanning on a private repository needs GitHub Code Security. A public repository can upload SARIF without that license.

## RapidAPI key

1. Open https://rapidapi.com/KK-FrF6vHHgD/api/azcheck.
2. Subscribe to the **BASIC** plan (100 checks per month). BASIC includes SARIF. HTML and Markdown reports are paid plans and are not requested by this action.
3. Copy the `X-RapidAPI-Key` value into the `RAPIDAPI_KEY` secret.

Each scanned template uses **one** check (`format=sarif`). A 100-check BASIC month covers 100 templates. `429` means the plan quota or the per-minute limit; the action retries and honors `Retry-After`.

## What it sends

`POST https://<api-host>/v1/check?format=sarif&artifactUri=<repo-relative-path>`

Headers: `X-RapidAPI-Key`, `X-RapidAPI-Host`, `Content-Type: application/json`.

The body is the ARM template or compiled Bicep JSON. When a parameters file is paired, the body is `{ "template", "parameters" }` and `parameters` is the ARM parameters-file object (`$schema`, `contentVersion`, and `parameters` values). The API reads that shape. `artifactUri` is a query parameter (for example `infra/main.bicep`). The action also rewrites `artifactLocation.uri` in the returned SARIF to that same relative path.

Files larger than 2 MB (2,097,152 bytes) are skipped with a warning. `429` and `503` are retried up to 5 times. The wait is the `Retry-After` value (delta seconds or an HTTP date), capped at 60 seconds. Other errors are not retried. `401`, `402`, `403`, and `415` stop the job immediately.

The key is masked with `::add-mask::` and is not written to the log, the SARIF file, or the job summary.

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `rapidapi-key` | yes | | RapidAPI key. Pass `${{ secrets.RAPIDAPI_KEY }}`. |
| `path` | no | `**/*.bicep,**/azuredeploy.json` | Comma- or newline-separated globs. Matching `.bicep` files are compiled. JSON is checked when `$schema` contains `deploymentTemplate` or the file is named `azuredeploy.json`. With the default globs, every other JSON file in the workspace whose `$schema` contains `deploymentTemplate` is included too. An exact path may be a resource array. `*.parameters.json` and `*.bicepparam` are never treated as templates. `node_modules` and `.git` are skipped. |
| `parameters-file` | no | empty | Empty pairs each template with a sibling `*.bicepparam` (preferred for Bicep) or `*.parameters.json`. One path applies that file to every template. Lines of `template=parameters` map specific files; unmapped templates still use a sibling. A glob pairs parameter files that share the template's directory and basename. |
| `fail-on` | no | `high` | `none`, `low`, `medium`, `high`, or `critical`. The step fails when any finding is at or above that severity. `info` does not fail the step. |
| `min-score` | no | empty | Integer 0–100. The step fails when any scanned template has a security `complianceScore` below it. Empty disables the score gate. |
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

`complianceScore` counts security rules. `governanceScore` counts naming, tags, and diagnostics. Both are read from the SARIF run properties (`runs[0].properties`), along with `severityCounts` (the same critical/high/medium/low/info shape as the JSON summary). When `governanceScore` is absent the table shows `n/a`. When `severityCounts` is absent, each result counts toward `properties.severity` if that field is set, otherwise the SARIF level is mapped: `error` to high, `warning` to medium, `note` to low, and `none` to info. The job summary is a markdown table of file, compliance score, governance score, and those severity counts.

## Privacy

Templates are processed in memory and are not stored by azcheck. The API reads the body, evaluates it, and discards it. RapidAPI gateway terms apply to traffic that passes through RapidAPI, which may log requests under those terms. This action does not print template bodies or parameter values. Do not point `api-host` at a server you do not trust.

## How the action is built

This is a JavaScript action (`runs.using: node20`) with no npm dependencies. The source in `src/` is what runs; `@vercel/ncc` is not used because there is nothing to bundle. GitHub-hosted runners already provide Node 20. Bicep compilation shells out to `bicep` or `az bicep`, and the action downloads Bicep CLI `0.49.2` only when neither is on `PATH`.

`AZCHECK_API_BASE` (an `http://` or `https://` origin) overrides the request origin. CI sets it to a local stub so tests never call RapidAPI. It is not an action input.

## Development

Sample templates live in `test/fixtures`. CI (`.github/workflows/ci.yml`) lints the action, runs the unit tests, shellchecks `scripts/ci-install-bicep.sh`, and runs `node test/mocked-api.js` against a local HTTP stub that returns fixture JSON and SARIF. No RapidAPI key is required.

```bash
npm run lint
npm test
# optional: put bicep 0.49.2 on PATH, or let the self-test use the action's downloader
node test/mocked-api.js
```

## Releasing

Publishing to GitHub Marketplace is a manual step. See [RELEASING.md](RELEASING.md).
