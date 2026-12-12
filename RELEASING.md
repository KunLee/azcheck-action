# Releasing azcheck-action

Do this only when you want the action to be usable as `KunLee/azcheck-action@v1` and listed on GitHub Marketplace. The action repository can stay private until then. Do not publish from a pull request branch, and do not force-push `main`.

## Marketplace and workflow files

Current GitHub docs (Publishing actions in GitHub Marketplace, checked December 2026) require:

- a public repository
- one action metadata file (`action.yml`) at the repository root
- an action `name` that is unique on the Marketplace

They do **not** forbid `.github/workflows`. The older "each repository must not contain any workflow files" line is gone from the prerequisites. This repo keeps `.github/workflows/ci.yml` so the mocked-API self-test runs on every push and pull request. That is allowed.

Docs: https://docs.github.com/en/actions/how-tos/create-and-publish-actions/publish-in-github-marketplace

## Before the first tag

[azcheck-api PR 7](https://github.com/KunLee/azcheck-api/pull/7) was deployed to production on 7 December 2026. The hosted API now returns `governanceScore`, `severityCounts`, and per-result `severity` and `outcome`, so `fail-on: critical` and `fail-on: low` are exact against production. Merge any open docs pull request that removes the pre-#7 caveat before you tag `v1`.

1. Merge the action pull request to `main`. Review the diff first.
2. Make the repository public: **Settings → General → Danger zone → Change repository visibility → Public**. Marketplace listings only come from public repositories. Leave it private if you are not ready for that.
3. Accept the GitHub Marketplace Developer Agreement. The publish checkbox on a release stays disabled until the repository owner accepts it.
4. Confirm the root `action.yml` name is exactly `azcheck - Azure ARM & Bicep compliance`, with `branding.icon: shield` and `branding.color: blue`. A Marketplace search for `azcheck` on 6 December 2026 returned no actions. The release page is still the check that matters: if the name is taken, it says so before the listing is created. The RapidAPI URL in the README (`https://rapidapi.com/KK-FrF6vHHgD/api/azcheck`) returned HTTP 200 on that date, with the title `azcheck` and a description of scanning Azure ARM JSON and compiled Bicep.
5. Turn on two-factor authentication. Publishing a release requires it.

Code scanning on a **private** repository also needs GitHub Code Security. A public repository can show uploaded SARIF alerts without that license. The sample workflow's upload step needs `security-events: write`.

## Tag v1.0.0 and the moving v1 tag

From a clean `main` after the merge:

```bash
git checkout main
git pull origin main
git tag v1.0.0
git tag v1
git push origin v1.0.0
git push origin v1
```

`v1.0.0` stays on this release. `v1` is the major tag workflows should use (`KunLee/azcheck-action@v1`). Later releases move only `v1`:

```bash
git tag -f v1
git push origin v1 --force
```

Force-update the major tag only. Never force-push `main`.

On the GitHub release page for `v1.0.0`:

1. Open `action.yml` on `main`. Use the **Draft a release** banner, or open **Releases → Draft a new release** and choose the `v1.0.0` tag.
2. Check **Publish this Action to the GitHub Marketplace**.
3. Primary category: **Security**. Secondary category: **Code quality**, if you want one.
4. Publish the release.

If the name is already taken on the Marketplace, the release page reports it. Change `name` in `action.yml`, retag, and publish again. The name cannot match a GitHub user other than the owner, or a Marketplace category.

## After it is listed

- Put a real key in the `RAPIDAPI_KEY` secret only in repositories that run the scan. The CI workflow in this repo does not need a key.
- BASIC is 100 checks per month, and each template costs one SARIF check.
- To take the listing down, edit every published release and clear **Publish this action to the GitHub Marketplace**.
