# Zagware Scanner

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Docker](https://img.shields.io/badge/Docker-ghcr.io%2Fzagware%2Fzagware--scanner-2496ED?logo=docker&logoColor=white)](https://github.com/orgs/zagware/packages/container/package/zagware-scanner)
[![Platforms](https://img.shields.io/badge/CI-GitHub%20%7C%20GitLab%20%7C%20Bitbucket%20%7C%20Azure%20DevOps-555)](https://github.com/zagware/zagware-scanner)

**Catch security issues before they reach your main branch.**

Zagware Scanner runs on every pull request and posts a focused comment showing only the security
findings *introduced by that PR* — not the hundreds that may already exist in the codebase.
Your team sees exactly what they need to act on, nothing more.

Six scan engines, one container:

| Engine | What it scans | Detects |
|---|---|---|
| **[KICS](https://github.com/Checkmarx/kics)** (Checkmarx, Apache 2.0) | Infrastructure-as-code files (Terraform, Kubernetes, Dockerfile, CloudFormation…) | Misconfigurations, insecure defaults, open ports, missing encryption |
| **[Syft](https://github.com/anchore/syft)** (Anchore, Apache 2.0) | Package manifests and lockfiles — generates the SBOM Grype scans | Software Bill of Materials (SPDX) |
| **[Grype](https://github.com/anchore/grype)** (Anchore, Apache 2.0) | Package manifests and lockfiles (npm, pip, Go, Maven, Gem…) | CVEs, GHSA advisories — with CVSS, EPSS, and KEV catalog status |
| **[betterleaks](https://github.com/betterleaks/betterleaks)** (betterleaks, MIT) | Filesystem contents (working-tree state) | Leaked credentials — API keys, tokens, private keys, and other secret patterns |
| **[CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia)** (PQCA, Apache 2.0) — *opt-in beta* | X.509 certificates and `openssl.cnf` files | Cryptography inventory (CycloneDX CBOM) — classically broken and quantum-vulnerable crypto |
| **Zagware CBOM detectors** (Zagware, Apache 2.0) — *opt-in beta* | Python, Go, Java/Kotlin, JavaScript/TypeScript, C#, Rust, C/C++, PHP and Ruby source; Terraform, CloudFormation and ARM templates; `java.security` policy files; standalone key files; crypto libraries in the SBOM | The same inventory, from crypto API calls (`hashlib.md5`, `rsa.GenerateKey(…, 1024)`, `Cipher.getInstance("AES/ECB/…")`, `EVP_des_ede3_cbc()`), IaC settings (KMS key specs, TLS policies) and PEM/OpenSSH keys |

---

**Contents**

- [How it works](#how-it-works)
- [Image tags and release channels](#image-tags-and-release-channels)
- [Quick start](#quick-start)
- [PR comment](#pr-comment)
- [Supported IaC formats](#supported-iac-formats-kics)
- [Supported dependency ecosystems](#supported-dependency-ecosystems-syft--grype)
- [Secrets detection](#secrets-detection-betterleaks)
- [Cryptography inventory (CBOM)](#cryptography-inventory-cbom)
- [Configuration](#configuration)
- [Scan artifacts](#scan-artifacts)
- [How findings are fingerprinted](#how-findings-are-fingerprinted)
- [Pinning to a specific version](#pinning-to-a-specific-version)
- [Supply chain security](#supply-chain-security)
- [Self-hosting](#self-hosting)
- [Frequently asked questions](#frequently-asked-questions)
- [Suppressions](#suppressions)
- [Severity filtering](#severity-filtering)
- [Telemetry](#telemetry)
- [Contributing](#contributing)
- [License](#license)

---

## How it works

1. **Clone** your base branch and the PR branch (using your CI token — no extra credentials needed).
2. **Scan both** — KICS on IaC files, Syft+Grype on package manifests, betterleaks on the working
   tree, and (when `ZAGWARE_CBOM_ENABLED` is on) CBOMkit-theia on certificates and TLS config.
3. **Diff by fingerprint**, not line number. A finding that existed in the base branch is never
   reported as new, even after refactoring or line shifts.
4. **Post the delta** directly as a PR comment, updated in place on every push.

Scan results are optionally uploaded to the [Zagware platform](https://app.zagware.io) for
historical tracking, trend charts, and suppression management.

---

## Image tags and release channels

| Tag | What it is | Moves |
|---|---|---|
| `:<version>` | **Immutable.** The exact image built from that release. Pick one from the [releases](https://github.com/zagware/zagware-scanner/releases) page. | Never |
| `:<version>-<date>` | **Immutable.** The same release rebuilt on a newer base: same commit, same tool versions, refreshed OS packages. | Never |
| `:latest` | Newest published image. **No** cooling period, **no** CVE gate. | On every release and every weekly base refresh |
| `:stable` | **Gated.** Never carries a known-exploited or long-fixed vulnerability that we could have cleared. The default choice for CI. | When a candidate passes the `:stable` conditions below |
| `:secure` | **Strictest gate.** Carries no vulnerability that we could have cleared. May lag `:stable` by days. | When a candidate passes the `:secure` conditions below |
| `:reachability` (and `:<version>-reachability`) | The same core plus the Go/Node toolchains needed for **advisory SCA reachability enrichment** (govulncheck, npm audit, osv-scanner call analysis). Larger image, larger trusted surface; opt in only if you want reachability verdicts. Equally cosign-signed and SLSA-attested. | On every release |

### Promotion conditions

A candidate is whatever `:latest` points at. Both channels require all of:

- **Cooling period:** the release it was built from is at least **3 days** old, counted from its
  GitHub Release. A weekly rebuild of an already-cooled release qualifies the day it lands.
- **Signature:** the digest carries a cosign signature from this repository's publish workflow.
- **A real scan:** Grype scans that exact digest. A scan that fails or returns garbage blocks; it
  is never read as "no findings".

Then each HIGH/CRITICAL finding is classified:

| HIGH/CRITICAL finding | `:stable` | `:secure` |
|---|---|---|
| Actionable, and on CISA's [known-exploited list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | blocks | blocks |
| Actionable, and [EPSS](https://www.first.org/epss/) ≥ 0.1 | blocks | blocks |
| Actionable, and its fix has been available for more than **14 days** (or Grype has no fix date) | blocks | blocks |
| Actionable, and fixed within the last 14 days, not exploited, EPSS < 0.1 | reported | blocks |
| Not actionable | reported | reported |

**Actionable** means a change in this repository would clear it: re-pinning the base image,
bumping a pinned tool, or fixing something we compile ourselves (`kics`, `cbomkit-theia`).
Findings that only someone else can clear are **not actionable**: Go `stdlib` advisories inside a
binary a vendor built (only their next build applies the patched Go), a vendored module when we
are already on that tool's newest release, and anything with no published fix.

In practice:

- **`:stable`** lets an advisory fixed in the last two weeks through while the pin bump is in
  flight, provided nobody is exploiting it.
- **`:secure`** waits until that bump has shipped.
- **Both** block anything known exploited or left unpatched past the grace period.

Every promoted digest carries a signed promotion attestation with all its counts (total, fixable,
actionable, urgent) and the digest it replaced. Nothing is hidden by the classification.

**Which one to pin.**

| If you want | Pin |
|---|---|
| Production CI, current within days of each release | `:stable`, or better its digest (see [Pinning to a specific version](#pinning-to-a-specific-version)) |
| A policy of zero vulnerabilities we could have cleared | `:secure` |
| A reproducible build | an exact `:<version>` or `:<version>-<date>` |
| New features the day they ship | `:latest`. It has no gate. |

A channel is first promoted a few days after the release it carries. Until then, the newest
`:<version>-<date>` is the closest equivalent.

**Two images, one source of truth.** The default image (`:latest`, `:<version>`, `:stable` and
`:secure`) is the **minimal core**: the four scan engines plus the SHA256-pinned `osv-scanner`
static binary, with no compiler or Node runtime. The **`:reachability`** variant adds
`go`/`nodejs`/`npm` and `govulncheck` for call-graph reachability and dependency-scope enrichment.
Both are built from the same commit and carry identical cosign signatures and SLSA provenance, so
pick the surface you're willing to trust. Enrichment is advisory and can also be turned off at
runtime with `ZAGWARE_SCA_REACHABILITY=false`.

### Promotion workflow

1. Tagging a version builds the image as `:<version>` and `:latest`.
2. Every Sunday, the current release is rebuilt on a current base and republished as
   `:<version>-<date>` and `:latest`: same commit, same tool pins, fresher OS packages.
3. Every day, [`promote.yml`](.github/workflows/promote.yml) checks the `:latest` candidate against
   the conditions above and moves each channel that passes. A channel that does not pass stays
   where it was.
4. If `:stable` is blocked, an issue is opened. A `:secure` that is only waiting on a fresh
   advisory is noted in the run summary instead.
5. Every Monday, [`audit.yml`](.github/workflows/audit.yml) re-scans both promoted digests against
   their own conditions, and opens an issue when one no longer meets them.

Nothing rolls back automatically. The run summary and the attestation record the replaced digest,
so a revert is one `docker buildx imagetools create` away. The reasoning and the numbers behind
these rules are under
[Why promotion works the way it does](#why-promotion-works-the-way-it-does).

---

## Quick start

### On your machine (command line)

Scan any directory with Docker: no CI, no token, no pull request. Every engine runs against the
directory as it is, and the result is every finding (not only what a PR would add), as one JSON
document on stdout. Logs go to stderr.

From the root of the repository you want to scan:

```bash
docker run --rm \
  -v "$PWD:/scan:ro" \
  -v zagware-cache:/tmp/.cache \
  -e ZAGWARE_LOCAL_SCAN=true \
  ghcr.io/zagware/zagware-scanner:latest > zagware-results.json
```

- `/scan` is mounted read-only: the scanner never changes your files.
- The `zagware-cache` volume keeps the Grype vulnerability database between runs, so only the
  first run downloads it.

**To test the current `main` branch** (unreleased work, such as the
[CBOM engine](#cryptography-inventory-cbom)), build the image yourself and run that:

```bash
git clone https://github.com/zagware/zagware-scanner.git
docker build -t zagware-scanner:main zagware-scanner

cd /path/to/the/repo/to/scan
docker run --rm \
  -v "$PWD:/scan:ro" \
  -v zagware-cache:/tmp/.cache \
  -e ZAGWARE_LOCAL_SCAN=true \
  -e ZAGWARE_CBOM_ENABLED=true \
  zagware-scanner:main > zagware-results.json
```

Read the results with `jq`:

```bash
jq '{engines, counts}' zagware-results.json     # did every engine run, and how much did each find
jq -r '.findings.cbom[] | "\(.severity)\t\(.asset_name)\t\(.file_path):\(.line // "-")"' zagware-results.json
```

`engines` reports each engine as `ok`, `disabled`, or `error: …`. One engine failing does not
stop the others, so check it before trusting a zero count.

Options:

| Add to `docker run` | Effect |
|---|---|
| `-e ZAGWARE_SCA_ENABLED=false` (or `IAC`, `SECRETS`) | Skip an engine. |
| `-e ZAGWARE_CBOM_ENABLED=true` | Add the cryptography inventory (beta). |
| `-v "$PWD/zagware-out:/out" -e ZAGWARE_LOCAL_OUTPUT=/out` | Also write one file per engine (`iac.json`, `sca.json`, `secrets.json`, `cbom.json`, `cbom.cdx.json`, `local-summary.json`). The image runs as uid 1000: on Linux, create the directory first with `mkdir -m 777 zagware-out`. |
| `-e ZAGWARE_DEBUG=true` | Debug-level logs on stderr. |

A local scan exits `0` once the scan has run, whatever it found: the gates (`ZAGWARE_FAIL_ON_NEW`,
`ZAGWARE_CBOM_FAIL_ON`) apply only to pull requests. All settings are under
[Local scanning](#local-scanning).

### GitHub Actions

Create `.github/workflows/zagware-scanner.yml`:

```yaml
name: Zagware Security Scanner

on:
  pull_request:
    types: [opened, synchronize, reopened]
  issue_comment:
    types: [created]      # enables /zagware suppress comments

concurrency:
  group: zagware-scanner-${{ github.event.pull_request.number || github.event.issue.number }}
  cancel-in-progress: true

permissions:
  pull-requests: write
  contents: write   # required for /zagware suppress to commit suppressions.yaml

jobs:
  security-scan:
    name: IaC + SCA security scan
    runs-on: ubuntu-latest
    if: >
      github.event_name == 'pull_request' ||
      (github.event_name == 'issue_comment' &&
       github.event.issue.pull_request != null &&
       contains(github.event.comment.body, '/zagware suppress') &&
       contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'), github.event.comment.author_association))
    steps:
      - name: Resolve PR refs (comment-triggered runs only)
        if: github.event_name == 'issue_comment'
        id: pr
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          PR_JSON=$(gh api "repos/${{ github.repository }}/pulls/${{ github.event.issue.number }}")
          echo "base_ref=$(echo "$PR_JSON" | jq -r .base.ref)" >> "$GITHUB_OUTPUT"
          echo "head_ref=$(echo "$PR_JSON" | jq -r .head.ref)" >> "$GITHUB_OUTPUT"

      - name: Zagware Security Scanner
        uses: docker://ghcr.io/zagware/zagware-scanner:latest
        env:
          GITHUB_TOKEN:           ${{ github.token }}
          PR_NUMBER:              ${{ github.event.pull_request.number || github.event.issue.number }}
          ZAGWARE_BASE_REF:       ${{ steps.pr.outputs.base_ref }}
          ZAGWARE_HEAD_REF:       ${{ steps.pr.outputs.head_ref }}
          ZAGWARE_PLATFORM_URL:   ${{ secrets.ZAGWARE_PLATFORM_URL }}
          ZAGWARE_PLATFORM_TOKEN: ${{ secrets.ZAGWARE_PLATFORM_TOKEN }}

      - name: Upload scan artifacts
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: zagware-scan-results-pr${{ github.event.pull_request.number || github.event.issue.number }}
          path: zagware-scan-results/
          retention-days: 30
          if-no-files-found: warn
```

> **Security-conscious consumers:** the `:latest` shown above has no cooling period and no CVE
> gate. For production, pin `:stable` (or `:secure` for the strictest gate), or a digest:
> `ghcr.io/zagware/zagware-scanner@sha256:<digest>`. See
> [Image tags and release channels](#image-tags-and-release-channels).

`GITHUB_TOKEN` is provided automatically by GitHub — no secrets to configure for the scanner itself.
`ZAGWARE_PLATFORM_URL` and `ZAGWARE_PLATFORM_TOKEN` are optional; omit them to run the scanner
standalone (PR comment only, no platform upload).

> **A new secret fails the job by default on public repositories.**
> `ZAGWARE_SECRETS_FAIL_ON_PUBLIC` defaults to `true`, so on a public repo the scanner exits 1 —
> blocking the merge — the first time a PR introduces a new secret, even with `ZAGWARE_FAIL_ON_NEW`
> left at its `false` default. Set `ZAGWARE_SECRETS_FAIL_ON_PUBLIC: "false"` to opt out, or
> `ZAGWARE_SECRETS_ENABLED: "false"` to turn secrets scanning off entirely.

The `issue_comment` trigger and `contents: write` permission are required for the
[interactive suppression](#suppressions) feature (`/zagware suppress <id> <reason>` PR comments).
If you don't need that, you can omit them and keep just the `pull_request` trigger with
`permissions: pull-requests: write`.

#### Organization-wide enforcement via GitHub rulesets (GitHub Team+)

GitHub's closest equivalent to GitLab's Pipeline Execution Policy is an **organization ruleset with
a `workflows` rule** ("require workflows to pass before merging"). A single ruleset in one source
repo requires a workflow file to run and pass against every targeted repo's pull requests — targeted
repos carry **no `.github/workflows/*.yml` of their own** for this to work, so enforcement can't be
silently defeated by deleting or renaming a caller file the way branch-protection-plus-reusable-workflow
setups can.

**vs. GitLab Pipeline Execution Policy** (see the [GitLab CI](#gitlab-ci) section below) — same
shape, different edges:

| | GitHub org ruleset (`workflows` rule) | GitLab Pipeline Execution Policy |
|---|---|---|
| Minimum plan | Team | Ultimate |
| Caller file in target repo | None | None |
| Trigger events supported | `pull_request`, `pull_request_target`, `merge_group` only | Any pipeline trigger the policy's CI file declares |
| Targeting | Repo name/pattern or custom properties, org- or enterprise-scoped | Project/group selectors, group-scoped |
| Evaluate-before-enforce mode | Yes (`enforcement: "evaluate"`) | Yes (shadow mode) |
| Bypass list | Yes, per-actor/role | Yes |
| Cross-org / cross-group source | No — source workflow must be in the same org | No — policy CI file must be in the same group hierarchy |

```bash
# One-time: define a custom property and create the org-level ruleset.
# The helper script lives in the separate zagware/security-workflows repository.
# Download it at a pinned commit, read it, then run it -- never pipe a mutable
# branch ref straight into a shell. Resolve the current commit SHA with:
#   gh api repos/zagware/security-workflows/commits/main --jq .sha
curl -fsSLO https://raw.githubusercontent.com/zagware/security-workflows/<commit-sha>/rulesets/setup-org-level.sh

# Review it before running: it PATCHes your organization's custom-property
# schema and POSTs an organization ruleset using your gh credentials.
less setup-org-level.sh

bash setup-org-level.sh <your-org>

# Opt a repo in (or out) without touching the ruleset itself
gh api orgs/<org>/properties/values -X PATCH \
  -f 'repository_names[]=<repo>' \
  -f 'properties[][property_name]=zagware-scan-scope' \
  -f 'properties[][value]=enabled'
```

> **The setup script is not part of this repository.** It is maintained in
> [`zagware/security-workflows`](https://github.com/zagware/security-workflows) and is therefore
> outside this project's release, signing, and checksum guarantees. That is precisely why the
> snippet above pins a commit SHA and reads the script before executing it, rather than piping
> `main` into `bash`.
>
> **Known defect, verified 2026-07-30 at commit `d4189ff`:** the script sets
> `SRC_REPO="zagware-security-workflows"`, but the repository is named `security-workflows`. Its
> step 2 (`gh api repos/<org>/<SRC_REPO>`) consequently 404s *after* step 1 has already defined the
> `zagware-scan-scope` property, leaving a stray property with no ruleset. Set `SRC_REPO` to your
> own org's source-workflow repository while reviewing the script. The fix belongs in
> `zagware/security-workflows`, not in this repo.

See [`zagware/security-workflows`](https://github.com/zagware/security-workflows) for the reference
source workflow, ready-to-fire ruleset JSON, and setup script — verified live end-to-end against a
repo with zero workflow files of its own (the required check appeared, ran, and passed; confirmed as
an active organization-ruleset-sourced rule via `GET /repos/{owner}/{repo}/rules/branches/{branch}`).

**Constraints, confirmed by testing rather than assumed:**

| | |
|---|---|
| **Plan** | Organization rulesets need **GitHub Team or higher** — a Free/Pro org gets `403 Upgrade to GitHub Team` on `POST /orgs/{org}/rulesets`, full stop. There's no repository-level substitute for the `workflows` rule specifically: `repos/{owner}/{repo}/rulesets` structurally rejects that rule type on **any** plan (GitHub's own docs confirm it's org/enterprise-only), so this isn't a matter of upgrading a single repo. |
| **Trigger events** | Only `pull_request`, `pull_request_target`, and `merge_group` are recognized as required-check-producing events for a ruleset workflow — no `push`, no `schedule`. Merge-gating works; periodic/default-branch drift scans need a separate mechanism (e.g. a `schedule`-triggered workflow committed directly in each repo, or the App-based out-of-band scanning described below). |
| **Source repo scope** | The ruleset's referenced workflow must live in a repo in the **same organization** — an org can't point at a workflow in a different org. Multi-org customers need one source repo + one ruleset per org. |
| **Fails closed on disabled Actions** | If GitHub Actions is disabled on a targeted repo, the required check never produces a result and the PR is **permanently unmergeable** until Actions is re-enabled or the repo is dropped from the ruleset's scope. Expect this to surface as a support ticket the first time it happens. |
| **Forks** | A forked repo does not inherit the parent's ruleset. Only relevant if a customer runs an internal-fork contribution model. |
| **Allowed-actions policy** | Orgs running "allow select actions only" need `zagware/*` explicitly allowlisted, since the workflow resolves `uses: docker://ghcr.io/zagware/zagware-scanner:latest` as an action reference. If that's not viable, self-host the equivalent step as a pinned, checksum-verified binary download instead of a Marketplace/registry action reference. |
| **`/zagware suppress` + required workflows** | The suppress flow pushes a commit back to the PR branch using `GITHUB_TOKEN`. GitHub's anti-recursion protection means a `GITHUB_TOKEN`-authored push never re-triggers `pull_request: synchronize`, so under this enforcement path the new commit's required check never gets created and the PR stays blocked. Fixable with a non-`GITHUB_TOKEN` push identity (e.g. a GitHub App installation token) — a platform-side automation concern, not something this standalone scanner solves on its own. |

No org-level ruleset access, or don't want the plan requirement? A `workflow_call` reusable workflow
plus a thin per-repo caller file gets you centralized scan *logic* (bump the image tag or an env var
once, every caller picks it up) on any plan — see `zagware/security-workflows`'s README for the exact
caller snippet. The tradeoff versus the ruleset route: every target repo needs that caller file, and
enforcement silently stops if it's deleted, renamed, or its job name drifts from what's marked
"required" in branch protection.

---

### GitLab CI

**One-time setup:** GitLab's built-in `CI_JOB_TOKEN` cannot post merge request notes — you need a
dedicated access token. Create a project or group access token with `api` scope and add it as a
masked CI/CD variable named `GITLAB_TOKEN`.

Add to `.gitlab-ci.yml`:

```yaml
zagware-scanner:
  stage: test
  image: ghcr.io/zagware/zagware-scanner:latest
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  variables:
    ZAGWARE_PLATFORM_URL:   $ZAGWARE_PLATFORM_URL
    ZAGWARE_PLATFORM_TOKEN: $ZAGWARE_PLATFORM_TOKEN
  script:
    - zagware-scan
  artifacts:
    name: zagware-scan-results-mr$CI_MERGE_REQUEST_IID
    paths:
      - zagware-scan-results/
    expire_in: 30 days
    when: always
  allow_failure: true
```

> **Security-conscious consumers:** the `:latest` shown above has no cooling period and no CVE
> gate. For production, pin `:stable` (or `:secure` for the strictest gate), or a digest:
> `ghcr.io/zagware/zagware-scanner@sha256:<digest>`. See
> [Image tags and release channels](#image-tags-and-release-channels).

> **To block merges on new findings:** remove `allow_failure: true` or set `ZAGWARE_FAIL_ON_NEW: "true"`.

#### Group-wide enforcement via Pipeline Execution Policy (GitLab Ultimate)

Two files are involved: (1) a **CI template project** in the group, holding a `zagware-scanner.yml`
file with the same `zagware-scanner:` job body shown above; (2) a **policy** committed to your
group's security policy project (`.gitlab/security-policies/policy.yml`) that references it via
`content.include`, so every project in the group gets the scanner injected without touching
individual `.gitlab-ci.yml` files. Set `GITLAB_TOKEN` once at the group level.

See [`examples/gitlab-pipeline-execution-policy.yml`](examples/gitlab-pipeline-execution-policy.yml)
for the complete policy YAML (file (2) above); it references `examples/gitlab-ci.yml`'s job as
file (1).

---

### Bitbucket Pipelines

Required repository variables: `BITBUCKET_API_TOKEN` (Atlassian API token with Bitbucket read/write
scopes) and `ATLASSIAN_EMAIL`.

Optional: `BITBUCKET_GIT_USER` — the git username paired with your Atlassian API token in the clone
URL. It defaults to `<workspace>-admin`, which is a workspace convention rather than a guarantee.
Set it explicitly if the very first clone fails with a git authentication error.

```yaml
pipelines:
  pull-requests:
    '**':
      - step:
          name: Zagware Security Scanner (IaC + SCA)
          image: ghcr.io/zagware/zagware-scanner:latest
          script:
            - zagware-scan
          artifacts:
            - zagware-scan-results/**
```

> **Security-conscious consumers:** the `:latest` shown above has no cooling period and no CVE
> gate. For production, pin `:stable` (or `:secure` for the strictest gate), or a digest:
> `ghcr.io/zagware/zagware-scanner@sha256:<digest>`. See
> [Image tags and release channels](#image-tags-and-release-channels).

---

### Azure DevOps

**Setup:** usually none beyond the YAML below. `$(System.AccessToken)` is available to any step that
explicitly maps it via `env:` (as shown), and on most organizations the default **Project Collection
Build Service** identity can already read and post pull request comments — no manual permission grant
needed. If the scan step fails posting the comment (`401`/`403` in the log), grant the Build Service
identity **Contribute to pull requests** on the repository (Project settings → Repositories → your repo
→ Security). If `$(System.AccessToken)` itself comes through empty, enable **Allow scripts to access the
OAuth token** (Pipeline → Edit → Triggers → YAML → Additional options) — only seen on pipelines migrated
from the classic editor.

```yaml
trigger: none
pr:
  branches:
    include: ['*']

pool:
  vmImage: ubuntu-latest

steps:
  - script: |
      docker run --rm \
        -e SYSTEM_ACCESSTOKEN \
        -e SYSTEM_TEAMFOUNDATIONCOLLECTIONURI \
        -e SYSTEM_TEAMPROJECT \
        -e BUILD_REPOSITORY_ID \
        -e BUILD_REPOSITORY_URI \
        -e BUILD_REPOSITORY_NAME \
        -e BUILD_SOURCEVERSION \
        -e SYSTEM_PULLREQUEST_TARGETBRANCH \
        -e SYSTEM_PULLREQUEST_SOURCEBRANCH \
        -e SYSTEM_PULLREQUEST_PULLREQUESTID \
        -e TF_BUILD \
        -v "$(Build.SourcesDirectory)/zagware-scan-results:/zagware-scan-results" \
        -e ZAGWARE_OUTPUT_DIR=/zagware-scan-results \
        ghcr.io/zagware/zagware-scanner:latest
    displayName: Zagware Security Scanner (IaC + SCA)
    env:
      SYSTEM_ACCESSTOKEN: $(System.AccessToken)
    continueOnError: true   # remove to gate PRs on the scan result

  - task: PublishBuildArtifacts@1
    displayName: Publish scan artifacts
    condition: always()
    inputs:
      pathToPublish: zagware-scan-results
      artifactName: zagware-scan-results-pr$(System.PullRequest.PullRequestId)
```

> **With the Zagware platform:** add these two `-e` flags to the `docker run` command above
> (before the image reference) to enable dashboard upload:
> ```
> -e ZAGWARE_PLATFORM_URL=$(ZAGWARE_PLATFORM_URL) \
> -e ZAGWARE_PLATFORM_TOKEN=$(ZAGWARE_PLATFORM_TOKEN) \
> ```
> Azure DevOps leaves an undefined `$(VAR)` macro **unexpanded as the literal string** rather
> than empty — define both pipeline variables when you add these flags, or the scanner receives
> a garbage URL/token and attempts (and fails) a platform upload on every run.

> **Security-conscious consumers:** the `:latest` shown above has no cooling period and no CVE
> gate. For production, pin `:stable` (or `:secure` for the strictest gate), or a digest:
> `ghcr.io/zagware/zagware-scanner@sha256:<digest>`. See
> [Image tags and release channels](#image-tags-and-release-channels).

`BUILD_REPOSITORY_NAME` is required for the `repo_base_url` link in platform uploads — without it the
scanner still works, but that link is omitted. `SYSTEM_TEAMPROJECT` and repository names containing
spaces (the Azure DevOps default) are handled automatically; no extra encoding needed.

If the scanner's existing PR comment was authored by a different identity than the current run (e.g. a
manual test, or the pipeline's Build Service account changed), Azure DevOps blocks editing it — only the
original author or a project admin may update a comment. The scanner detects this (`403` on update) and
starts a fresh comment thread instead of failing the build.

---

## PR comment

The scanner posts a single in-place comment per PR. On push, the comment is updated — never duplicated.

```
## 🏗️ Zagware IaC — Infrastructure Misconfigurations

Comparing `main` → `feat/add-storage`

||Base branch|This PR|New|
|---|:---:|:---:|:---:|
|Findings|342|359|17|

⚠️ 17 new IaC finding(s)
🔴 1 CRITICAL  🟠 5 HIGH  🟡 6 MEDIUM  🔵 3 LOW  ⚪ 2 INFO

---

## 📦 Zagware SCA — Dependency Vulnerabilities

||Base|This PR|New|
|---|:---:|:---:|:---:|
|Vulnerabilities|12|18|6|

⚠️ 6 new vulnerability(ies)
🔴 1 CRITICAL  🟠 3 HIGH  🟡 2 MEDIUM

|CVE|Package|Installed|Fix|CVSS|KEV|
|---|---|:---:|:---:|:---:|:---:|
|CVE-2023-1234|lodash (npm)|4.17.20|4.17.21|9.8|No|

---

## 🔑 Zagware Secrets — Leaked Credentials

| | Base | This PR | New |
|---|:---:|:---:|:---:|
| Findings | 2 | 3 | 1 |

> 🌐 **PUBLIC REPOSITORY** — any leaked secret here is immediately exposed to the world. Rotate affected credentials before merging.

> 🔴 **1 new secret(s) introduced by this PR**

| Rule | File | Line | Validation |
|---|---|:---:|:---:|
|`stripe-access-token`|`config/payments.rb`|5|🔴 Valid|

---

## 🔐 Zagware CBOM — Cryptography Inventory

| | Base | This PR | New |
|---|:---:|:---:|:---:|
| Broken (classical) | 0 | 1 | 1 |
| Deprecated (classical) | 0 | 0 | 0 |
| Quantum-vulnerable | 4 | 5 | 1 |
| Quantum-weakened | 0 | 0 | 0 |
| Quantum-resistant | 0 | 0 | 0 |

> ⚠️ **1 new risky crypto asset(s) introduced by this PR**

| Severity | Asset | Type | File | Line | Status |
|---|---|---|---|:---:|---|
| 🟠 HIGH | `RSA-1024 (legacy.example.com)` | certificate | `deploy/legacy.crt` | — | broken · quantum vulnerable |

---
<sub>Zagware Scanner &nbsp;·&nbsp; [zagware/zagware-scanner](https://github.com/zagware/zagware-scanner)</sub>
```

Real CBOM comments, one per scenario, are on the open pull requests of
[zagware/cbom-demo](https://github.com/zagware/cbom-demo/pulls).

If the PR is clean: **✅ No new security findings introduced by this PR.**

---

## Supported IaC formats ([KICS][])

| Platform | File types |
|---|---|
| Terraform | `.tf`, `.tfvars` |
| Kubernetes | YAML manifests |
| Helm | Chart templates |
| Dockerfile | `Dockerfile*` |
| AWS CloudFormation | JSON, YAML templates |
| Azure Resource Manager | ARM JSON templates |
| Ansible | Playbooks and task files |
| OpenAPI / Swagger | API specification files |
| Docker Compose | `docker-compose.yml` |
| GitHub Actions | Workflow files |
| Serverless Framework | `serverless.yml` |
| Pulumi | Infrastructure programs |

KICS auto-detects file types — no configuration needed.

---

## Supported dependency ecosystems ([Syft][] + [Grype][])

| Ecosystem | Detected via |
|---|---|
| Node.js / npm | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` |
| Python | `requirements.txt`, `Pipfile.lock`, `poetry.lock` |
| Go | `go.sum` |
| Ruby | `Gemfile.lock` |
| Java / Maven | `pom.xml`, `build.gradle` |
| Rust | `Cargo.lock` |
| PHP | `composer.lock` |
| .NET | `packages.lock.json` |

SCA scanning is enabled by default when manifest files are detected. Set `ZAGWARE_SCA_ENABLED=false` to disable it.

> **OS packages inside container images are not scanned.** Syft runs in filesystem (`dir:`) mode
> against the repository working tree, so it catalogues manifests and lockfiles committed to the
> repo. It does not build or pull the images your Dockerfiles reference, and a source checkout has
> no installed `apk`/`dpkg`/`rpm` database to catalogue. Scan built images separately — for example
> `grype <image>` in your image-build pipeline.

---

## Secrets detection (betterleaks)

[betterleaks](https://github.com/betterleaks/betterleaks) scans the working-tree contents of both
branches for leaked credentials — API keys, tokens, private keys, and other secret patterns. Unlike
IaC/SCA, betterleaks has no severity taxonomy; instead, findings are prioritized by **repository
visibility** — a secret leaked in a public repo is immediately exposed to the world, so public repos
are always treated as urgent regardless of `ZAGWARE_FAIL_ON_NEW`. See
[`ZAGWARE_SECRETS_FAIL_ON_PUBLIC`](#configuration) below.

Secrets scanning runs against the current filesystem state only (`betterleaks fs` mode), matching
the same shallow-clone/working-tree-diff architecture already used for IaC and SCA — not full git
history. If your secret was introduced and later removed within the PR's history, it won't be
re-flagged once removed from the working tree; use `betterleaks git` locally for full history scans.

Findings never include the raw secret value in the PR comment, platform upload, or scan artifacts —
only the rule id, file path, line number, tags, and validation status. The scanner never sends a
detected credential to its provider to check whether it is live, so the status is always `unknown`.
Set `ZAGWARE_SECRETS_ENABLED=false` to disable it.

---

## Cryptography inventory (CBOM)

> **Beta, opt-in.** Set `ZAGWARE_CBOM_ENABLED=true`. With it unset, the comment, artifacts and exit
> code are exactly what they were before.

Post-quantum migration guidance (NIST IR 8547, CNSA 2.0, NCSC) starts with the same control: an
inventory of the cryptography you use. When enabled, the scanner builds that inventory for both
branches as a [CycloneDX 1.6 CBOM](https://cyclonedx.org/capabilities/cbom/), classifies every
asset, and comments only on **risky cryptography the PR adds**, with the same diffing,
suppressions, artifacts and platform upload as the other engines.

**See it on real pull requests.** [zagware/cbom-demo](https://github.com/zagware/cbom-demo) is a
public repository with over 50 open pull requests, one per scenario:

- weak certificates and TLS floors;
- broken hashes, ciphers and JWT `none` in every supported language;
- Terraform, CloudFormation, Azure and GCP settings;
- post-quantum code;
- suppressions, repository policies and evasion attempts.

Each PR carries the scanner's actual comment and check result. The demo's README states what each
PR should report, and a script there checks every comment against that.

**What is detected today.** These detectors feed one inventory:

| Source | Detector | Becomes |
|---|---|---|
| X.509 certificates (PEM, DER, PKCS#7; `.pem` `.crt` `.cer` `.der` `.p7b`… and PEM blocks in any file) | [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia), built from source | One `certificate` asset per certificate: public-key algorithm and size (RSA bits, EC curve), signature algorithm, subject, expiry |
| `openssl.cnf` | CBOMkit-theia | `MinProtocol`/`MaxProtocol` as a TLS `protocol` asset, and `default_md` as a hash |
| Python source (`*.py`) | `zagware:python`: stdlib `ast`, in-process, import aliases resolved | `hashlib`, `hmac`, `ssl`, `secrets`, pyca `cryptography` (RSA/EC/EdDSA/X25519/DSA/DH keys, `Cipher(algorithm, mode)`, AEADs, hashes, KDFs, Fernet), PyCryptodome (`Crypto.*` / `Cryptodome.*`), PyNaCl, PyJWT and python-jose (`algorithm=` / `algorithms=[…]`, including `none`), paramiko keys, pyOpenSSL, `bcrypt`, python-rsa |
| Go source (`*.go`) | `zagware:go`: `zagware-cryptoscan-go`, a stdlib-only Go program built in the image | `crypto/*` (md5, sha1/2/3, des, rc4, aes and cipher modes, rsa, ecdsa, ecdh, ed25519, dsa, hmac, mlkem, mldsa, pbkdf2, hkdf, hpke, rand), `golang.org/x/crypto/*` (md4, ripemd160, blowfish, cast5, chacha20(poly1305), salsa20, curve25519, bcrypt, scrypt, argon2, blake2, nacl), and `tls.Config` `MinVersion`/`MaxVersion`, RC4/3DES `CipherSuites` and `CurvePreferences` |
| Key files (PEM `PRIVATE KEY`/`PUBLIC KEY` blocks of any kind, `openssh-key-v1`, `ssh-rsa`/`ssh-ed25519`/`ecdsa-sha2-*` lines, in any file) | `zagware:keys`: same Go program | One `related-crypto-material` asset per key: algorithm and size or curve, private or public. Never key bytes. Encrypted PKCS#8 keys are skipped. Certificates are left to theia |
| Java and Kotlin source (`*.java`, `*.kt`, `*.kts`) | `zagware:jvm`: in-process tokenizer, imports resolved | JCA `getInstance` names for `Cipher` (transformations such as `AES/ECB/PKCS5Padding`; a bare `"AES"` is the provider's ECB default), `MessageDigest`, `Mac`, `Signature` (`SHA1withRSA` → RSA and SHA-1), `KeyPairGenerator`/`KeyGenerator` with the size from `initialize(n)`/`init(n)`, `KeyAgreement`, `SecretKeyFactory` (`PBKDF2WithHmac…`, `PBEWith…`), `KEM`, `SSLContext`, `SecureRandom`; enabled-protocol lists and `jdk.tls.*` system properties; BouncyCastle lightweight classes (digests, engines and modes, signers, PQC, KDFs) in files importing `org.bouncycastle` |
| `java.security` policy files (and `*.security`) | `zagware:jvm` | What the JDK still **permits**: SSLv3, TLS 1.0/1.1, DTLS 1.0, RC4, DES, 3DES and MD5 not listed in `jdk.tls.disabledAlgorithms`, MD2/MD5/SHA-1 not in `jdk.certpath.disabledAlgorithms`, and weak `jdk.tls.legacyAlgorithms`. A property absent from the file reports nothing (it may be a partial override) |
| JavaScript and TypeScript (`*.js` `*.mjs` `*.cjs` `*.jsx` `*.ts` `*.tsx` `*.mts` `*.cts`; not `*.d.ts` or `*.min.js`) | `zagware:js`: in-process tokenizer, `require`/`import` bindings resolved | Node `crypto` (hashes, HMAC, `createCipheriv` OpenSSL names such as `aes-128-ecb`, `generateKeyPair(Sync)` with `modulusLength`/`namedCurve`, sign/verify, PBKDF2, scrypt, HKDF, ECDH, DH, random), TLS `minVersion`/`maxVersion`/`secureProtocol`, WebCrypto `subtle.*` algorithm objects, `jsonwebtoken` and `jose` algorithms (including `none`), `node-forge`, `crypto-js`, `bcrypt`/`bcryptjs` |
| C# (`*.cs`) | `zagware:csharp`: in-process tokenizer, `using`/`global using`/`<Using>` resolved | `System.Security.Cryptography` (`MD5.Create()`, `Aes.Create()` with `.Mode`/`.KeySize` set later, `RSA.Create(1024)`, `ECDsa.Create(curve)`, HMACs, AEADs, `Rfc2898DeriveBytes`, HKDF, `MLKem`/`MLDsa`), `SslProtocols`/`SecurityProtocolType`, JWT `SecurityAlgorithms`, BouncyCastle .NET |
| Rust (`*.rs`) | `zagware:rust`: in-process tokenizer, `use` trees resolved | `ring`, `rustls` versions and groups, RustCrypto crates (`md5`, `sha1`, `aes` with `ecb`/`cbc` wrappers, `rsa` sizes, `p256`, `ed25519-dalek`, `ml-kem`…), `openssl` crate, `jsonwebtoken` |
| C, C++, Objective-C | `zagware:c`: in-process tokenizer, gated on the library's `#include` | OpenSSL EVP and legacy APIs (`EVP_md5()`, `EVP_des_ede3_cbc()`, `RSA_generate_key_ex(…, 1024, …)`, `SSL_CTX_set_min_proto_version`, groups), libsodium, Mbed TLS, Windows CNG/CryptoAPI, Apple CommonCrypto |
| PHP (`*.php` `*.phtml` `*.inc`) | `zagware:php`: in-process tokenizer | `md5()`, `hash('sha1')`, `openssl_*` (cipher names, `openssl_pkey_new` sizes), `password_hash`, `mcrypt_*`, `sodium_*`, cURL/stream TLS versions, php-jwt, lcobucci/jwt, phpseclib |
| Ruby (`*.rb` `*.rake` `*.gemspec`) | `zagware:ruby`: in-process tokenizer | `Digest::MD5`, `OpenSSL::Cipher.new('des-ede3')`, `OpenSSL::PKey::RSA.new(1024)`, `OpenSSL::HMAC`, PBKDF2/HKDF/scrypt, `ssl_version`/`min_version`, JWT gem, bcrypt, RbNaCl, Rails encryptors and digest settings |
| Terraform, CloudFormation, ARM | `zagware:iac`: HCL/JSON/YAML-subset reader | KMS key specs, ACM/Private CA key algorithms, ELB/ALB/CloudFront/API Gateway/OpenSearch TLS policies (by their minimum version), Azure Key Vault keys and minimum TLS settings, GCP KMS algorithms and SSL policies |
| Dependencies (the SCA engine's SBOM) | `zagware:deps`: curated map of 183 crypto libraries | One inventory-only `library` asset per crypto library you depend on (e.g. PyCrypto, crypto-js, Bouncy Castle), never a finding. Needs SCA on |

Key sizes, curves, digests and modes are read from **literal** arguments (`key_size=1024`,
`ec.SECP256R1()`, `AES.MODE_ECB`, `make([]byte, 16)`, `initialize(1024)`, `{ modulusLength: 1024 }`).
When a value comes from a variable, the asset is still reported at family level (e.g. `RSA` with no
size); an algorithm *name* held in a variable or built with string interpolation is not reported.
The rules are data (JSON: `src/zagware_cbom/rules/*.json`, `tools/cryptoscan-go/rules.json`), and
every rule has a test.

**Detailed documentation** is in [`docs/cbom/`](docs/cbom/README.md): how a scan works,
[per-language support](docs/cbom/language-support.md) (name resolution, values read, assumed
defaults, known gaps), the full [classification table](docs/cbom/classification.md), the
[rule catalogue](docs/cbom/rules.md), and the [real-world validation](docs/cbom/validation.md):
99.9% precision across 1,465 hand-labelled assets in 27 open-source repositories.

Not yet: Swift, Bicep, Helm/Kubernetes manifests, Terraform modules (a `module` block's inputs are
not followed into the module), and crypto chosen by framework configuration rather than code
(Spring Security password encoders, ASP.NET Core Data Protection, Laravel's `Hash` driver, Rails
credentials; Laravel's encrypter `cipher` in `config/app.php` is read). Generated bundles you commit
(for example a `dist/` directory) are scanned like any other source; exclude them with
`ZAGWARE_EXCLUDE_PATHS`.

> ⚠️ **This is an inventory, not proof of absence.** Static detection cannot see cryptography chosen
> at runtime, loaded from configuration, behind reflection, or inside native libraries. A clean
> CBOM section means "nothing risky in what the scanner can see", not "no risky crypto".

**Classification.** Every asset gets a classical and a quantum status:

| Family / condition | Classical | Quantum |
|---|---|---|
| RSA, DH (≥2048 bits), ECDSA/ECDH (P-224 and up), EdDSA, X25519/X448, ElGamal | acceptable | **vulnerable** |
| DSA (≥2048 bits): FIPS 186-5 no longer approves it for new signatures | deprecated | **vulnerable** |
| RSA/DSA/DH below 2048 bits, curves below 224 bits (P-192, `sect163k1`…) | **broken** | **vulnerable** |
| ML-KEM, ML-DSA, SLH-DSA, LMS, XMSS, FN-DSA, hybrid KEMs (e.g. `X25519MLKEM768`) | acceptable | resistant |
| AES-256, ChaCha20(-Poly1305), XSalsa20-Poly1305, SHA-384/512, SHA3-384/512, Keccak-384/512, BLAKE2b, HMAC-SHA-256+ | acceptable | resistant |
| PBKDF2, HKDF, scrypt, Argon2, bcrypt, an OS CSPRNG (`secrets`, `crypto/rand`, `SecureRandom`, `crypto.randomBytes`) | acceptable | resistant |
| AES-128/192, SHA-256, SHA3-256, Keccak-256 (Ethereum's `keccak256`), BLAKE2s | acceptable | weakened (CNSA 2.0 wants 256-bit) |
| MD5, MD4, SHA-1, DES, 3DES, RC2, RC4, ECB mode, an unsigned JWT (`alg: none`) | **broken** | — |
| Blowfish, CAST5, RIPEMD-160, HMAC-MD5, HMAC-SHA-1, PBKDF2/HKDF over MD5 | deprecated | — |
| TLS ≤1.1, SSLv2/v3 | **broken** | — |
| TLS 1.2/1.3 | acceptable | unknown: the pinned CBOMkit-theia (v1.1.2) does not report a config's key-exchange `Groups`, so the negotiated key exchange is not known |
| Anything unrecognised | unknown | unknown |

A certificate takes its quantum status from its public key, and is classically as bad as the
worse of its key and its signature digest, so an RSA-2048 certificate signed with SHA-1 is
**broken**.

**Severity** depends on `ZAGWARE_CBOM_POLICY`:

| Condition | `default` | `pqc-strict` | `cnsa2` |
|---|---|---|---|
| classical **broken** | HIGH | HIGH | HIGH |
| classical **deprecated** | MEDIUM | MEDIUM | MEDIUM |
| quantum **vulnerable** (RSA, ECDSA, ECDH…) | LOW | MEDIUM | HIGH |
| quantum **weakened** (AES-128, SHA-256…) | INFO | LOW | MEDIUM |
| anything unknown | INFO | INFO | INFO |
| acceptable and quantum-resistant | not a finding — counted in the comment, listed in `cbom-head.cdx.json` | same | same |

`ZAGWARE_MIN_SEVERITY` applies to CBOM findings exactly as it does to IaC, and a finding below it is
never gated either.

**Per-repository overrides.** A `.zagware/cbom-policy.yaml` in the PR branch sets the severity of
whole algorithm families. It applies to both branches, and the comment states it:

```yaml
overrides:
  MD5: INFO     # HIGH, MEDIUM, LOW, INFO, or none (inventory only, never a finding)
  RSA: MEDIUM
```

Family names are those in the [classification table](docs/cbom/classification.md#family-vocabulary).
An unknown family or severity, a family listed twice, or a file that cannot be read (a symlink,
over 1 MiB, not UTF-8) is a configuration error, never ignored. The file is read with the same
symlink and size guards as `suppressions.yaml`.

Overrides change severity, not status, and `ZAGWARE_CBOM_FAIL_ON` gates on status. So
`ZAGWARE_CBOM_FAIL_ON=broken` still gates an MD5 overridden to `LOW`, with three exceptions: an
override to `none` makes it inventory only, a severity below `ZAGWARE_MIN_SEVERITY` makes it no
finding at all, and a suppression removes it. Because the file comes from the PR branch, a pull
request can change it: review it like `suppressions.yaml`.

**Non-security hashing (heuristic).** In Python, Go, PHP, JavaScript/TypeScript, Java/Kotlin and
C#, an MD5 or SHA-1 digest whose result only feeds ETags, cache keys, checksums or dedupe keys, or
a Python `hashlib` call with `usedforsecurity=False`, is reported at INFO and marked "likely
non-security use (heuristic)". It never gates. One security-relevant use of the same digest in the
file keeps the asset HIGH, and so does a credential-like name in the digest's input or the
enclosing function (`password`, `token`, `secret`, `session`, `salt`…). It reads names, so the
author of the code decides its outcome: `usedforsecurity=False` on a password hash hides it from
the gate, and only review catches that.

**Files that were not inspected.** A file over 1 MiB, one that does not parse, and one whose
analysis runs past `ZAGWARE_CBOM_FILE_TIMEOUT` (10 s) is skipped, so any cryptography in it is
missing from the inventory. The comment lists the files a PR adds to that set, with the reason,
and `cbom-not-inspected.json` has the full lists for both branches. A detector that runs past
`ZAGWARE_CBOM_TIMEOUT` in total fails the scan rather than report a partial inventory.

**Gating.** While CBOM is in beta its findings **never** count toward `ZAGWARE_FAIL_ON_NEW`. Opt in
to blocking with `ZAGWARE_CBOM_FAIL_ON`: `broken` fails the build on net-new classically broken
crypto, and `vulnerable` also fails it on net-new quantum-vulnerable crypto (any RSA or ECDSA
certificate, for example).

**Scope and exclusions.** `ZAGWARE_EXCLUDE_PATHS` applies. Vendored CA bundles (`node_modules/`,
`vendor/`, `.venv/`) and test fixtures dominate an inventory quickly, so exclude them if they are
not yours. A `.cbomkitignore` in the repository is **ignored** in CI runs: the scanner deletes it from
its own clone before scanning, so a pull request cannot hide its own cryptography. Symlinks that
point outside the repository are never followed. In a [local scan](#local-scanning), a
`.cbomkitignore` is honoured (it is your tree) and reported in `engines.cbom`.

**What never leaves the engine.** No key bytes, PEM, or base64 key material — not in the comment,
artifacts, platform upload, or telemetry. The CycloneDX artifacts are rebuilt from normalised
findings rather than passed through from the tool, which embeds public-key bytes. Certificates are
identified by a SHA-256 of their public key.

---

## Configuration

### Scan behaviour

Boolean-shaped variables below share one vocabulary: `true`/`1`/`yes`/`on` for on,
`false`/`0`/`no`/`off`/`disabled` for off (case-insensitive, whitespace-trimmed).
Any other value is rejected with a warning in the scan log and the default is used —
it is never silently misread as the opposite of what you intended.

| Variable | Default | Description |
|---|---|---|
| `ZAGWARE_PLATFORM_URL` | — | Base URL of the Zagware platform, e.g. `https://app.zagware.io`. No trailing slash. Required for dashboard upload. |
| `ZAGWARE_PLATFORM_TOKEN` | — | API token (`gtp_…`) from **Settings → API Tokens**. Required for dashboard upload. |
| `ZAGWARE_MIN_SEVERITY` | all | Minimum severity to report: `CRITICAL` `HIGH` `MEDIUM` `LOW` `INFO` `TRACE`. Findings below this level are excluded from both scan and PR comment. |
| `ZAGWARE_FAIL_ON_NEW` | `false` | Exit 1 when the PR introduces new findings, blocking the merge. Counts IaC, SCA **and Secrets** findings in one total: IaC/SCA findings count only at or above `ZAGWARE_MIN_SEVERITY`, while new secrets always count — betterleaks has no severity, so `ZAGWARE_MIN_SEVERITY` never filters them. CBOM findings never count here; see `ZAGWARE_CBOM_FAIL_ON`. |
| `ZAGWARE_EXCLUDE_PATHS` | `.git` | Comma-separated paths or globs to exclude from IaC and CBOM scanning. |
| `ZAGWARE_SCA_ENABLED` | `true` | Set `false` to skip Grype dependency scanning entirely. |
| `ZAGWARE_SECRETS_ENABLED` | `true` | Set `false` to skip betterleaks secrets scanning entirely. |
| `ZAGWARE_CBOM_ENABLED` | `false` | Set `true` to run the [cryptography inventory (CBOM)](#cryptography-inventory-cbom) engine (beta). Off, it adds nothing to the comment, artifacts or exit code. |
| `ZAGWARE_CBOM_FAIL_ON` | `none` | CBOM's own gate: `none`, `broken` (exit 1 on net-new classically broken crypto) or `vulnerable` (also on net-new quantum-vulnerable crypto). Independent of `ZAGWARE_FAIL_ON_NEW`. Any other value stops a CI run with a configuration error; in a [local scan](#local-scanning) it is reported as the CBOM engine's error. |
| `ZAGWARE_CBOM_POLICY` | `default` | Severity policy for CBOM findings: `default`, `pqc-strict` (quantum-vulnerable → MEDIUM, weakened → LOW) or `cnsa2` (quantum-vulnerable → HIGH, weakened → MEDIUM). See [severity](#cryptography-inventory-cbom). Any other value stops a CI run with a configuration error; in a local scan it is reported as the CBOM engine's error. Per-repo family overrides go in `.zagware/cbom-policy.yaml`. |
| `ZAGWARE_SCA_REACHABILITY` | `true` | Set `false` to skip advisory reachability enrichment (govulncheck / npm audit / osv-scanner) and upload plain Grype findings only. Disabling it removes the extra scan time and image runtimes those tools need. |
| `ZAGWARE_ENRICH_TIMEOUT` | `150` | Per-tool wall-clock budget (seconds) for each reachability enricher. A tool that exceeds it is abandoned and its findings stay plain Grype matches — enrichment never blocks or fails the scan. |
| `ZAGWARE_SECRETS_FAIL_ON_PUBLIC` | `true` | Exit 1 when a new secret is found in a **public** repository, regardless of `ZAGWARE_FAIL_ON_NEW`. Betterleaks has no severity to gate on, so repo visibility is the priority signal instead. |
| `ZAGWARE_OUTPUT_DIR` | `zagware-scan-results` | Directory scan artifacts are written to — see [Scan artifacts](#scan-artifacts). |
| `ZAGWARE_SUPPRESSIONS_FILE` | `.zagware/suppressions.yaml` | Path (relative to the repo root) to the suppressions file. Change this for monorepos that can't use the default location. |
| `ZAGWARE_QUERIES_PATH` | `/opt/iac-rules/assets/queries` | Path to the KICS query rules tree inside the image. Only relevant for [self-hosted](#self-hosting) builds shipping a custom or additional rules bundle. |
| `ZAGWARE_TELEMETRY` | _(on)_ | Set `off` to disable anonymous usage telemetry. See [Telemetry](#telemetry). |
| `ZAGWARE_TELEMETRY_INCLUDE_REPO_NAME` | `false` | Set `true` to send your org/repo name in clear instead of a one-way hash. |
| `ZAGWARE_ASSUME_PRIVATE` | `false` | Set `true` to treat a repository whose visibility cannot be determined as **private**. By default an undeterminable visibility is treated as public, so `ZAGWARE_SECRETS_FAIL_ON_PUBLIC` still fires — a missing API permission must not silently disable that gate. Set this only where visibility can never be resolved, e.g. air-gapped installs. |
| `ZAGWARE_SUPPRESS_ALLOWED_ASSOCIATIONS` | `OWNER,MEMBER,COLLABORATOR` | Comma-separated GitHub author associations permitted to issue `/zagware suppress` commands. Comments from anyone else are ignored. Widening this lets outside contributors suppress findings on their own pull requests. |

### Platform inputs

**GitHub Actions.** The three variables below are GitHub-only — ignored, and unnecessary to set, on
GitLab CI, Bitbucket Pipelines, and Azure DevOps, which resolve base/head refs and the PR number
from their own native CI variables instead.

| Variable | Required? | Description |
|---|---|---|
| `PR_NUMBER` | **Required** | The pull request number, e.g. `${{ github.event.pull_request.number \|\| github.event.issue.number }}`. Missing this raises an uncaught error before the scan can post a comment. |
| `ZAGWARE_BASE_REF` | Only for `issue_comment`-triggered runs | Overrides `GITHUB_BASE_REF`. GitHub Actions reserves `GITHUB_*` names and silently ignores a workflow-declared override for them on `docker://` actions, so a `/zagware suppress` re-run (which is `issue_comment`-triggered, not `pull_request`-triggered) needs this to resolve the base branch. See [`examples/github-actions.yml`](examples/github-actions.yml) for how to compute it via the GitHub API. |
| `ZAGWARE_HEAD_REF` | Only for `issue_comment`-triggered runs | Same reasoning as `ZAGWARE_BASE_REF`, overriding `GITHUB_HEAD_REF` (falls back to `GITHUB_SHA` otherwise). |

**Bitbucket Pipelines.**

| Variable | Required? | Description |
|---|---|---|
| `BITBUCKET_GIT_USER` | Optional | Git username paired with `BITBUCKET_API_TOKEN` in the clone URL. Defaults to `<workspace>-admin` — a workspace convention, not a guarantee. Set it if cloning fails with a git authentication error. |

### Local scanning

A working-tree scan with no CI platform, no clone, no diff, and no PR comment —
it reports the *full* set of findings rather than only what a pull request adds.
Intended for the VS Code extension, but usable by any local consumer. Results
come from the same scan, normalisation, and redaction paths as a CI run, so they
match what a PR would report. Diffing and suppression are left to the consumer.

Unlike a CI run, one engine failing does not abort the scan; each engine's
outcome is recorded in `local-summary.json`, so a broken Grype database cannot
hide a real IaC misconfiguration.

| Variable | Default | Description |
|---|---|---|
| `ZAGWARE_LOCAL_SCAN` | `false` | Set `true` to run a local scan instead of the CI pull-request flow. |
| `ZAGWARE_LOCAL_PATH` | `/scan` | Directory to scan. |
| `ZAGWARE_LOCAL_OUTPUT` | `/out` | Directory for the local report. May be absolute — unlike `ZAGWARE_OUTPUT_DIR` this is operator-supplied, with no pull-request content able to redirect it. |
| `ZAGWARE_IAC_ENABLED` | `true` | Set `false` to skip KICS IaC scanning in a local scan. Local-mode only — the CI flow always runs IaC. Pairs with `ZAGWARE_SCA_ENABLED` and `ZAGWARE_SECRETS_ENABLED`, which apply to both modes. |

With `ZAGWARE_CBOM_ENABLED=true`, the local result also carries `engines.cbom`, `counts.cbom`,
`findings.cbom` (the risky assets) and `not_inspected.cbom` (files the detectors skipped, with the
reason), and `ZAGWARE_LOCAL_OUTPUT` gains `cbom.json` plus the full inventory as `cbom.cdx.json`.
With it off, the local output is unchanged.

### Debugging & advanced

| Variable | Default | Description |
|---|---|---|
| `ZAGWARE_DEBUG` | `false` | Set `true` for debug-level log output — the most useful first step when a scan behaves unexpectedly. |
| `ZAGWARE_SCAN_TIMEOUT` | `600` | Seconds allowed for a single KICS invocation, per branch (so a full run allows up to 2×). Raise it for large monorepos — exceeding it is reported as an explicit scanner failure, not as "no findings". |
| `ZAGWARE_CBOM_TIMEOUT` | `300` | Seconds allowed per branch for each CBOM detector run: CBOMkit-theia, `zagware-cryptoscan-go`, and each in-process detector. Exceeding it is a scanner failure, not "no findings". |
| `ZAGWARE_CBOM_FILE_TIMEOUT` | `10` | Seconds an in-process CBOM detector may spend on one file. A file over it is skipped and listed as not inspected, so a hostile file cannot hang the scan. `0` turns the per-file limit off. |
| `ZAGWARE_SCANNER_BIN` | `/usr/local/bin/kics` | Path to the KICS binary. Override only in a [self-hosted](#self-hosting) build. |
| `ZAGWARE_SYFT_BIN` | `/usr/bin/syft` | Path to the Syft binary (SBOM generation). Override only in a self-hosted build. |
| `ZAGWARE_GRYPE_BIN` | `/usr/bin/grype` | Path to the Grype binary (dependency vulnerabilities). Override only in a self-hosted build. |
| `ZAGWARE_SECRETS_BIN` | `/usr/local/bin/betterleaks` | Path to the betterleaks binary (secrets). Override only in a self-hosted build. |
| `_ZAGWARE_THEIA_BIN` | `/usr/local/bin/cbomkit-theia` | Path to the CBOMkit-theia binary (CBOM). Override only in a self-hosted build. |
| `_ZAGWARE_CRYPTOSCAN_GO_BIN` | `/usr/local/bin/zagware-cryptoscan-go` | Path to the Go-source and key-file CBOM detector. Override only in a self-hosted build. The other Zagware CBOM detectors are the in-process `zagware_cbom` package on `PYTHONPATH` (`/usr/local/lib/zagware` in the image). |

**Exit codes:** `0` = clean, `1` = a policy gate fired (`ZAGWARE_FAIL_ON_NEW`, public-repo
secrets, `ZAGWARE_CBOM_FAIL_ON`) or a scan failed, `2` = the scanner itself crashed. `2` is deliberately distinct so a
broken tool is never mistaken for a PR that legitimately has findings.

---
## Scan artifacts

Every run writes eleven files to `zagware-scan-results/` (or `ZAGWARE_OUTPUT_DIR` if set), whether
or not the platform integration is configured, and fourteen when `ZAGWARE_CBOM_ENABLED` is on:

| File | Contents |
|---|---|
| `iac-base.json` | KICS findings on the base branch |
| `iac-head.json` | KICS findings on the PR branch — `queries[].files[].similarity_id` for suppression ids |
| `iac-new.json` | Net-new IaC findings introduced by this PR — `queries[].files[].similarity_id` for suppression ids |
| `sca-base.json` | Grype findings on the base branch (normalised) |
| `sca-head.json` | Grype findings on the PR branch |
| `sca-new.json` | Net-new SCA findings introduced by this PR — `[].similarity_id` for suppression ids |
| `secrets-base.json` | betterleaks findings on the base branch (rule id, file path, line, tags, validation status — **never** the secret value) |
| `secrets-head.json` | betterleaks findings on the PR branch |
| `secrets-new.json` | Net-new Secrets findings introduced by this PR — `[].similarity_id` for suppression ids |
| `cbom-base.cdx.json` | *CBOM only.* CycloneDX 1.6 cryptography inventory of the base branch — every asset, risky or not |
| `cbom-head.cdx.json` | *CBOM only.* CycloneDX 1.6 cryptography inventory of the PR branch |
| `cbom-new.json` | *CBOM only.* Net-new risky crypto findings introduced by this PR (asset, family, parameter, classical/quantum status, severity) — `[].similarity_id` for suppression ids |
| `cbom-not-inspected.json` | *CBOM only.* Files the detectors could not inspect (over 1 MiB, unparseable, over the per-file time budget), as `base`, `head` and `new` lists with the reason |
| `pr-comment.md` | The rendered markdown comment posted to the PR |
| `summary.json` | Metadata (repo, branches, PR number, repo visibility), per-engine base/head/new finding counts (CBOM adds `cbom_base_findings`, `cbom_head_findings`, `cbom_new_findings`, `cbom_assets_head`, `cbom_quantum_vulnerable_head`, `cbom_not_inspected_head` and `cbom_not_inspected_new` when it ran), and per-phase timings in seconds. Contains no `similarity_id` — use the `*-new.json` files above for suppression ids. |

Each of the four example CI files ([GitHub Actions](examples/github-actions.yml),
[GitLab CI](examples/gitlab-ci.yml), [Bitbucket Pipelines](examples/bitbucket-pipelines.yml),
[Azure DevOps](examples/azure-pipelines.yml)) uploads this directory as a pipeline artifact.

---


## How findings are fingerprinted

Each IaC finding is identified by a content-based fingerprint (KICS *similarity ID*) derived from
the rule, the resource path, and the file content at the flagged location.

Each SCA finding is fingerprinted as `sha256(cve_id:package_name:package_version)`.

Each Secrets finding is fingerprinted as `sha256(file_path:rule_id:line)` (line `0` for rules that
match on the file name alone, such as `*.p12`) — hashed rather than shown raw so the
suppress-command id doesn't expose the file path directly, consistent with IaC/SCA. The secret
itself is never part of the input.

Each CBOM finding is fingerprinted as
`sha256("cbom:" + asset_type + ":" + algorithm_family + ":" + parameter + ":" + file_path)`, with
the certificate's public-key SHA-256 and expiry appended for certificates (so two certificates in one
file stay distinct, and a re-issued certificate is new). The unit is "this asset in this file":
the same algorithm used twice in one file is one finding.

All of these approaches mean:
- Code reformatting or line shifts do not create spurious new findings.
- Fixing a finding removes its fingerprint from the diff, even if similar issues remain elsewhere.
- Moving a vulnerable package to a new manifest file is treated as a new finding.

---

## Pinning to a specific version

Pin by tag for reproducibility. Pin by digest for the strongest guarantee:

```yaml
# GitHub Actions — track the gated channel
uses: docker://ghcr.io/zagware/zagware-scanner:stable

# GitHub Actions — pin by version tag
uses: docker://ghcr.io/zagware/zagware-scanner:<version>

# GitLab CI / Bitbucket — pin by tag
image: ghcr.io/zagware/zagware-scanner:<version>

# Pin by digest (strongest — immune to tag mutation)
uses: docker://ghcr.io/zagware/zagware-scanner@sha256:<digest>
```

Replace `<version>` with a published release tag from the
[releases](https://github.com/zagware/zagware-scanner/releases) page. The placeholder is
deliberate — a hardcoded version number in this README goes stale on the next release, and a stale
pin in a copy-paste example is worse than no example at all.

Digests are in the [releases](https://github.com/zagware/zagware-scanner/releases) notes
and in the build summary of each [publish workflow run](https://github.com/zagware/zagware-scanner/actions).

---

## Supply chain security

Every release of `ghcr.io/zagware/zagware-scanner` is built with a verifiable supply chain:

### What we do

| Layer | How |
|---|---|
| **KICS binary** | **Built from source** in the image build, from a pinned Checkmarx/kics commit — not downloaded. Checkmarx don't always publish release binaries, and a source build removes any dependence on their release pipeline, which is exactly what TeamPCP compromised. CI verifies the pinned commit is the one `refs/tags/v${KICS_VERSION}` resolves to before building |
| **CBOMkit-theia binary** | **Built from source** from a pinned cbomkit/cbomkit-theia commit (upstream publishes no binaries), with vulnerable vendored modules raised at build time. CI verifies the pinned commit is the one `refs/tags/${THEIA_VERSION}` resolves to before building |
| **Syft binary** | SHA256 checksum verified at build time; cosign signature on checksums verified in CI before build |
| **Grype binary** | SHA256 checksum verified at build time; cosign signature on checksums verified in CI before build |
| **betterleaks binary** | SHA256 checksum hardcoded in the Dockerfile and verified at build time; cosign sigstore-bundle signature verified in CI before build |
| **Our image** | Signed with cosign (keyless, GitHub OIDC → sigstore Rekor transparency log) |
| **SBOM** | SPDX SBOM generated at build time and attached as an OCI attestation |
| **Provenance** | SLSA v1.0 Build **Level 2** provenance attestation (`actions/attest`) — links the image digest to this source commit and workflow run; verifiable with `gh attestation verify` |

### Why this matters (TeamPCP context)

In March–April 2026, the TeamPCP campaign compromised KICS GitHub Actions (March 23),
KICS Docker Hub images (April 22), and downstream packages using stolen tokens.

Our mitigations:
- KICS is **built from a pinned commit**, so its release pipeline — the part TeamPCP
  actually compromised — is not in our trust path at all. The same commit supplies
  both the binary and the Rego query rules, so the two cannot drift apart
- The other three binaries come from **source-controlled release tarballs on GitHub**,
  not Docker Hub, and are **content-addressed by SHA256 checksum** pinned in the
  Dockerfile. A tag being moved or a release artifact being swapped will break the
  build with a clear checksum mismatch error — not a silent supply chain compromise
- The cosign signatures for Syft and Grype are verified in CI **before the Docker
  build starts**, ensuring the checksums file itself was produced by a legitimate
  GitHub Actions run in the anchore org

### Verify the image you're running

```bash
# Verify the image signature (anchored identity to prevent substring matches).
# Substitute :stable/:secure or your pinned :<version> once you're using one --
# :latest is shown here since it's the only channel published so far.
cosign verify ghcr.io/zagware/zagware-scanner:latest \
  --certificate-identity-regexp "^https://github.com/zagware/zagware-scanner/.+$" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# Verify the SLSA provenance
gh attestation verify oci://ghcr.io/zagware/zagware-scanner:latest \
  --repo zagware/zagware-scanner

# Inspect the SBOM (SPDX format). BuildKit attaches it as an OCI referrer
# attestation inside the image index -- not as the cosign sha256-<digest>.att
# sidecar tag -- so retrieve it with imagetools, not `cosign download attestation`.
docker buildx imagetools inspect ghcr.io/zagware/zagware-scanner:latest \
  --format '{{ json .SBOM.SPDX }}' | jq -r '.packages[].name'
```

### Keeping the tools current

This image bundles six third-party scanners — KICS, Syft, Grype, betterleaks, osv-scanner and
CBOMkit-theia — plus govulncheck in the reachability variant, and three base images. Every one is
pinned, and a pin that nobody watches is just a slow-motion vulnerability. A
[weekly workflow](.github/workflows/tool-currency.yml) checks all ten and maintains a single,
continuously-updated issue. It **never edits a pin**; it reports, and a human decides. GitHub
Actions pins are kept current separately, by Dependabot pull requests with a 7-day cooldown.

osv-scanner was missing from that list until 2026-08-25, and the cost was exactly what the
workflow exists to prevent: the pin sat at v2.4.0 (released 2026-06-18) for 68 days, two releases
behind, carrying 11 CRITICAL/HIGH — the worst of any bundled tool — with nothing reporting it. A
watcher that omits a tool is worse than no watcher, because the silence reads as health.
govulncheck was missing the same way until 2026-11-04, by which time it was eight minor releases
behind.

It distinguishes five situations, because they call for different responses:

| Signal | Meaning | Response |
|---|---|---|
| **Behind** | Upstream published a newer release than we pin | Routine: bump, re-checksum, release |
| **Escalate** | A vendor binary carries **fixable** CRITICAL/HIGH CVEs **and** upstream has gone quiet (no release in 90 days) or has stopped shipping `linux/amd64` binaries | Consider building that tool from source — see below |
| **Ours** | A tool we already build from source (KICS, CBOMkit-theia, govulncheck) carries **fixable** CRITICAL/HIGH CVEs | Override the module with `go get` in its Dockerfile build stage, or bump `GO_VERSION`. For KICS and CBOMkit-theia the promotion gate blocks until we do |
| **Unpullable pin** | The registry answered, and the pinned digest is gone | Re-pin before the next build fails |
| **Unchecked pin** | The registry did not answer the manifest `HEAD`, so nothing is known either way | Transient (rate limit, auth, DNS); re-run the workflow |

The last two used to be one signal, and it lied. On 2026-08-24 the report declared both Docker Hub
pins `UNPULLABLE` and told a human "the next build will fail", when an authenticated registry HEAD
showed both digests present and serving. Reporting a failed lookup as a dead pin is the same
fabricated-answer class the CVE gates had removed; a lookup that did not happen now says so. The
lookup itself was the next problem: `docker manifest inspect` failed on both Docker Hub pins every
week with "manifest verification failed for digest", so they were never actually checked. The
check is now a registry `HEAD`, which Docker Hub does not count against its pull limit, and its
status code is the registry's own answer.

### When we build a tool from source

Building from source is an **escalation, not a default**, because it is a genuine trade rather than
a free win.

What it buys: the Go toolchain becomes ours, so `stdlib` CVEs inherited from whatever compiler the
vendor happened to use disappear, and they disappear *when we decide*, not when the vendor next
cuts a release. Measured on KICS — 5 `stdlib` critical/high when compiled with Go 1.26.5, 0 with
Go 1.26.7, one `ARG GO_VERSION` edit apart. Every other bundled binary still carries its vendor's
toolchain, which is why the promotion gate treats those two cases differently.

What it costs: Anchore and betterleaks sign their releases with keyless cosign, and
[`publish.yml`](.github/workflows/publish.yml) verifies those signatures *before* the image is
built. A source build replaces that cryptographic attribution with a bare commit SHA — content-
addressed, but not provably from the vendor. It also means our binary matches no published
artifact, so you can no longer check it against upstream's own checksums.

So we require a specific justification, and only KICS and CBOMkit-theia currently meet it:

| | KICS | CBOMkit-theia | Syft / Grype / betterleaks |
|---|---|---|---|
| Upstream publishes a usable binary | **No** | **No** — source releases only | Yes, current |
| Release pipeline known-compromised | **Yes** — TeamPCP, Mar–Apr 2026 | No | No |
| Signed releases we can verify | No | No | Yes (keyless cosign) |
| **Built from source?** | **Yes** | **Yes** | No |

For KICS and CBOMkit-theia there was no signature to give up and no binary to consume, so the
trade was free. For the others it would swap a working control for `stdlib` findings we cannot apply the fix to ourselves
anyway.

**How long that wait actually is, measured rather than assumed.** Go 1.26.6 closed six of the
advisories in question on 2026-08-13. Syft v1.51.0 and Grype v0.117.0 were built three days
earlier, so they could not have carried it. But Syft **v1.51.1**, released 2026-08-27 — fourteen
days *after* the patch — is still built with `go1.26.3` and still carries all seven. Anchore pins
its build toolchain and had not moved it. An earlier draft of this section said these findings
"clear on the vendor's next release anyway"; that was optimistic and the next release disproved
it.

This does not change the decision, and it is worth being precise about why. Source-building would
trade four verified vendor cosign signatures for a count of findings in binaries that run over
untrusted input either way. What it changes is the expectation: these numbers will sit for
*months*, not weeks. That is exactly why they must not gate a release — and why the currency
workflow reports them every week instead, so a wait that becomes a genuine stall is visible rather
than assumed away. If one of these projects goes quiet the way Checkmarx did, that report is what
says so, and the KICS build stage in the [`Dockerfile`](Dockerfile) is already the template.

### Why promotion works the way it does

The rules are in [Promotion conditions](#promotion-conditions). This is the evidence behind them,
because each one looks wrong until you see the numbers.

**Why the gate counts only actionable findings.** The image bundles five third-party Go binaries.
Most of their CRITICAL/HIGH findings are Go `stdlib` advisories baked in by whichever toolchain the
vendor compiled with. Grype reports those as *fixed*, because Go published the patch, but only the
vendor rebuilding applies it. On 2026-08-25 the published image carried 50 CRITICAL/HIGH, and
**32 were exactly that**. Upgrading every bundled tool to its newest release still left 25. A gate
demanding zero could only pass on a condition no action of ours produces, so it never passed.

How each kind of finding is classified:

| Finding | Remedy | Actionable? |
|---|---|---|
| OS package (Wolfi base) | re-pin `WOLFI_DIGEST` (or the weekly rebuild picks up the fixed package) | yes |
| Anything in `kics` or `cbomkit-theia` | ours: we build them from source | yes |
| Vendored *module* in a vendor binary, **newer release exists** | bump that tool's pin | yes |
| Vendored *module* in a vendor binary, **already on latest** | no released fix yet | no |
| Go `stdlib` in a vendor binary | only that vendor's next release | no |
| No fix published anywhere | nobody can clear it | no |

The classification lives in one place,
[`.github/scripts/grype-gate.sh`](.github/scripts/grype-gate.sh), which both `promote.yml` and
`audit.yml` run. The vendor list is pinned by a test, and `kics` and `cbomkit-theia` are
deliberately not on it. Non-actionable findings are tracked per owning binary by the weekly
[tool-currency workflow](.github/workflows/tool-currency.yml), which escalates when a vendor goes
quiet while carrying them.

**Why `:stable` has a grace period and `:secure` does not.** Until 3.9.1 both tags shared one
rule: zero actionable findings. That rule never promoted anything. Between 2026-08-14 and
2026-11-29 the daily run filed 15 "Promotion blocked" issues, because a newly fixable advisory in
some bundled module landed most weeks, and each one closed the gate until the next pin bump
shipped. Meanwhile users pinned `:latest`, which has no gate at all.

A fresh, unexploited advisory is not what a release channel needs to protect against. An
exploited one is, and so is a fix we sat on. So `:stable` blocks on the second kind:

- known exploited (CISA KEV);
- EPSS ≥ 0.1, meaning at least a 10% estimated chance of exploitation in the next 30 days;
- fix available for more than 14 days.

It reports the rest. `:secure` keeps the old zero-actionable rule for anyone whose policy
requires it, and simply lags while a bump is in flight.

The last blocked run shows why the urgent rules stay hard. Its 10 findings included GO-2026-6888
in `brotli`, compiled into `syft`, `grype` and `betterleaks`. It was Critical, CISA-listed as
exploited four days after its fix shipped, with an EPSS of 0.9999. No grace period should cover
that, and none does. 3.9.1 clears it by bumping all three tools.

**Why the clock runs on the release, not the image.** The remedy for a blocking CVE is a rebuild,
and a rebuild mints a new digest. When the cooling period was measured from the digest's
creation, fixing a CVE reset the soak to zero, and the next advisory could land before it ended.
Between 2026-05-22 and 2026-08-13, blocking findings arrived on 8 days out of 83, so a clean 7-day
window happened about half the time ($e^{-0.096 \times 7} \approx 0.51$), with every miss
restarting the clock.

The cooling period exists to catch functional regressions. Those live in the commit (our code
and our tool pins), and an OS package refresh changes neither. So `promote.yml` reads the
`org.opencontainers.image.version` label off the candidate digest and measures the age of *that
release*. The label is baked in at build time and cannot be re-pointed afterwards. The weekly
rebuild of an already-cooled release is promotable the moment it lands, so OS fixes reach both
channels within a week.

The cost: a channel can point at a digest that was never itself `:latest` in anyone's pipeline.
The difference from the cooled digest is Wolfi package versions only: same commit, same tool pins,
same scanner code. CI's full smoke test runs against the rebuild before it is published.
`:<version>` is never republished; a rebuild takes a dated tag of its own.

**Why 3 days.** The period was 14 days, then 7. Neither was ever the blocker: on 2026-08-25 the
candidate was 18 days old, and every run cleared the age check and then failed the CVE gate. A
longer wait mostly delays security fixes reaching the recommended channel, and every regression
we have shipped surfaced within hours to a day or two. The value is set once, as `COOLING_DAYS` in
[`promote.yml`](.github/workflows/promote.yml).

### Our vulnerability posture

We publish the numbers rather than claiming zero, and we say who can act on each one.

Measured 2026-12-22 with Grype's database of the same date: the published `:stable` (3.10.0,
`sha256:10d25f90…`) against a build of 3.11.0:

| | 3.10.0 `:stable` | 3.11.0 |
|---|---|---|
| CRITICAL/HIGH | 38 | **8** |
| — Critical | 0 | **0** |
| — Known exploited (CISA KEV) | 0 | **0** |
| With an upstream fix | 35 | **7** |
| Actionable by us | 19 | **0** |

The bumps: Go 1.26.12, Syft v1.58.0, Grype v0.124.0, betterleaks 2.0.3, osv-scanner v2.8.0, module
overrides in our KICS and CBOMkit-theia source builds, and re-pinned base images. `publish.yml`'s
self-scan re-measures the built image's total on each release.

Where the remaining 8 sit:

| Owner | Count | Nature |
|---|---|---|
| `osv-scanner` v2.8.0 | 4 | Go `stdlib` from Google's go1.27.3 build, fixed in go1.27.5 |
| `syft` v1.58.0, `grype` v0.124.0, `betterleaks` 2.0.3 | 1 each | GO-2026-7051 in `golang.org/x/net`. Fixed in v0.64.0, which no release of the three carries yet |
| OS packages | 1 | CVE-2026-146837 in Wolfi's `glibc`, no fixed package yet |

The opt-in `:reachability` image adds 22 to these, all inside the npm it bundles: 21 in `tar` and
one in `promzard`. npm's newest release still ships that `tar`. The promotion gate scans the core
image only.

**Fixable is not the same as ours to fix.** All 7 fixable findings sit inside binaries somebody else
built and signed, and the fix is in no release we could move to. We could take them to zero by
compiling those tools from source. We deliberately do not, because that would trade verified vendor
signatures for a number (see
[When we build a tool from source](#when-we-build-a-tool-from-source)). Instead, the weekly
currency workflow tracks them until the vendors pick up the fixes.

**The gate asks for an action, and the action passes it.** The 19 actionable findings went to 0 by
bumping pins and overriding modules in builds we own. A gate on the raw count would have demanded
38 → 0, which no change available to this repository can produce.

**Keeping OS findings near zero is why the runtime base is Wolfi.** On `debian:bookworm-slim` the
OS contributed 105 critical/high, and *not one was fixable*: 70 were marked "won't fix" by Debian
and 35 had no fix at all. 44 came from `perl`, in the image purely because Debian's `git` depends
on it. On Wolfi, an OS finding closes as soon as a fixed package lands. The runtime stage runs
`apk upgrade`, so the weekly refresh picks the fix up without a re-pin, including for packages that
ship inside the pinned base.

To reproduce any of this yourself:

```bash
# Everything, including findings nobody can currently act on
grype ghcr.io/zagware/zagware-scanner:latest

# Only findings with a published upstream fix
grype ghcr.io/zagware/zagware-scanner:latest --only-fixed

# Attribute each finding to the binary that owns it -- this is the split
# between "ours" and "the vendor's" that the promotion gate acts on
grype ghcr.io/zagware/zagware-scanner:latest -o json \
  | jq -r '.matches[]
           | select(.vulnerability.severity | test("Critical|High"))
           | "\((.artifact.locations[0].path // "os") | split("/") | last)\t\(.artifact.name)\t\(.vulnerability.id)"' \
  | sort | uniq -c
```

---

## Self-hosting

```bash
git clone https://github.com/zagware/zagware-scanner.git
cd zagware-scanner
docker build -t your-registry/zagware-scanner:latest .
docker push your-registry/zagware-scanner:latest
```

Then substitute `your-registry/zagware-scanner:latest` wherever this documentation references
`ghcr.io/zagware/zagware-scanner:latest`.

The image requires internet access at build time to download KICS, Syft, Grype, and betterleaks
from their public GitHub releases. At scan time, it only needs access to clone your repository
and post the PR comment.

**Note:** Self-hosted builds verify binary SHA256 checksums but do NOT verify the upstream
cosign signatures on Syft/Grype `checksums.txt` (that step runs in our publish CI only).
If you need that guarantee, run the `cosign verify-blob` steps from
`.github/workflows/publish.yml` manually before building.

---

## Frequently asked questions

**Does the scanner send my code anywhere?**
No. It runs entirely within your CI environment. It clones your repo with your CI token, scans
locally, and posts results via your CI platform's API. No code, file contents, or file paths
ever leave your infrastructure. The scanner does send anonymous usage telemetry (which CI
platform, scan durations, bucketed finding counts) — see [Telemetry](#telemetry) for the exact
field list and how to disable it.

**What if I already have thousands of existing findings?**
That's exactly the scenario this tool is built for. Existing findings are ignored. You only see
what the PR under review introduces.

**Can I disable SCA without disabling IaC?**
Yes — set `ZAGWARE_SCA_ENABLED=false` in the environment.

**Can I disable secrets scanning without disabling IaC/SCA?**
Yes — set `ZAGWARE_SECRETS_ENABLED=false` in the environment.

**Will the CBOM engine fail my build?**
Not unless you ask it to. It is off by default (`ZAGWARE_CBOM_ENABLED`), its findings never count
toward `ZAGWARE_FAIL_ON_NEW`, and only `ZAGWARE_CBOM_FAIL_ON=broken|vulnerable` makes it block. A
CBOM *scan failure* does fail the run once you have enabled it, the same as every other engine.

**Can I use it without the Zagware platform?**
Yes. The scanner posts PR comments standalone. `ZAGWARE_PLATFORM_URL` and `ZAGWARE_PLATFORM_TOKEN`
are optional — omit them and the scanner works without any platform account.

**What permissions does it need?**

| Platform | What's needed |
|---|---|
| GitHub Actions | `permissions: pull-requests: write`; add `contents: write` and the `issue_comment: [created]` trigger for [`/zagware suppress`](#suppressions). `PR_NUMBER` must be passed to the step. `GITHUB_TOKEN` is automatic. |
| GitLab CI | `GITLAB_TOKEN` with `api` scope |
| Bitbucket | `BITBUCKET_API_TOKEN` (Atlassian API token) + `ATLASSIAN_EMAIL`; optionally `BITBUCKET_GIT_USER` (defaults to `<workspace>-admin`) if cloning fails to authenticate |
| Azure DevOps | Build Service: Contribute to pull requests + OAuth token access |

---
## Suppressions

Suppress false positives or accepted-risk findings so they don't reappear as "new" on every PR.

### The easy way — comment on the PR

Every scan comment includes a **📋 Suppress findings** section listing each new finding with a
short id. To suppress one, copy the command shown and post it as a PR comment:

```
/zagware suppress 96e6e0d1 false positive — test resource, not production
```

You only need the first 6+ characters of the id — the scanner resolves it against the current
scan's findings. On GitHub, this requires the `issue_comment` trigger and `contents: write`
permission shown in the [Quick start](#github-actions) snippet above, and only PR
authors/collaborators (not external contributors) can trigger a suppression.

> **Currently GitHub-only.** GitLab, Bitbucket, and Azure DevOps don't yet support reading PR
> comments back into the scanner — use the manual file method below on those platforms.

What happens: the scanner re-runs (same PR, comment-triggered), resolves the id, writes it to
`.zagware/suppressions.yaml` on the PR branch, commits and pushes, then **continues the same run**
with the suppression applied — the updated comment shows the finding suppressed and a
confirmation banner (`✅ 1 finding(s) suppressed …`) immediately, no need to wait for a second run.

### The manual way — edit the file directly

Create or edit `.zagware/suppressions.yaml` in your repository:

```yaml
# .zagware/suppressions.yaml
- id: abc123def456...      # similarity_id from the scan results (full or 6+ char prefix)
  reason: "False positive — test resource, not production"

- id: def789abc012...
  reason: "Accepted risk — mitigated by network policy"
```

The easiest source is the **📋 Suppress findings** section of the scan comment itself — it lists a
copy-pasteable id for every current finding on every platform, not just GitHub (only the
`/zagware suppress` PR-comment shortcut is GitHub-only; the ids themselves are always there).
Failing that, find the full `similarity_id` in the scan artifacts (see [Scan artifacts](#scan-artifacts)):

1. **IaC** — `iac-head.json` → `queries[].files[].similarity_id`
2. **SCA** — `sca-new.json` → `[].similarity_id`
3. **Secrets** — `secrets-new.json` → `[].similarity_id`
4. **CBOM** — `cbom-new.json` → `[].similarity_id`
5. **Platform** — the findings detail view on `app.zagware.io`

For SCA findings, the `similarity_id` is `sha256(cve_id:package_name:package_version)`. For Secrets
findings, it is `sha256(file_path:rule_id:line)`.

### How suppressions work

- The scanner reads `.zagware/suppressions.yaml` from the **PR branch** (not main)
- Suppressed findings are excluded from the "new findings" diff — they won't appear in the PR comment
- Suppressed IaC/SCA/Secrets/CBOM findings are still uploaded to the platform's scan history (for audit trail) but marked as suppressed
- The suppression count is logged in the scan output

### Suppression audit trail

When `ZAGWARE_PLATFORM_URL`/`ZAGWARE_PLATFORM_TOKEN` are configured, every scan uploads the
**full current set of active suppressions** for the repo to the platform — a durable, queryable
record of who suppressed what, when, and why, independent of the git history in
`.zagware/suppressions.yaml`. This is for compliance auditing and to spot which IaC/SCA/Secrets rules get
suppressed so often across repos that the underlying policy may need tightening.

Each record captures: repo, PR number, category (`iac`/`sca`/`secrets`), the finding (name + file), the
reason, and **who added it**:

- Suppressed via a `/zagware suppress` PR comment → exact attribution: the commenter's git
  platform username and the comment timestamp.
- Suppressed by hand-editing `.zagware/suppressions.yaml` directly (no PR comment) → best-effort
  attribution via `git blame` on the file. Less precise (the scanner clones shallow, so blame is
  bounded to the checked-out commit), and marked as such (`added_via: file` vs `pr_comment`) so
  the lower confidence is visible.

Removing an entry from `.zagware/suppressions.yaml` is picked up on the next scan — the platform
marks that record as no longer active rather than deleting its history.

Like scan result uploads, this is non-fatal and best-effort: a failed upload never affects the PR
comment, the exit code, or the scan result.

---

## Severity filtering

Control which severity levels the scanner reports and acts on:

```yaml
env:
  ZAGWARE_MIN_SEVERITY: HIGH    # Only report HIGH and above (IaC + SCA)
  ZAGWARE_FAIL_ON_NEW: "true"   # Break CI if new findings at or above the threshold
```

| `ZAGWARE_MIN_SEVERITY` | IaC findings shown | SCA findings shown |
|---|---|---|
| _(unset)_ | All (CRITICAL, HIGH, MEDIUM, LOW, INFO, TRACE) | All (CRITICAL, HIGH, MEDIUM, LOW, NEGLIGIBLE, UNKNOWN) |
| `CRITICAL` | CRITICAL only | CRITICAL, UNKNOWN |
| `HIGH` | CRITICAL, HIGH | CRITICAL, HIGH, UNKNOWN |
| `MEDIUM` | CRITICAL, HIGH, MEDIUM | CRITICAL, HIGH, MEDIUM, UNKNOWN |
| `LOW` | CRITICAL, HIGH, MEDIUM, LOW | CRITICAL, HIGH, MEDIUM, LOW, NEGLIGIBLE, UNKNOWN |
| `INFO` | CRITICAL, HIGH, MEDIUM, LOW, INFO | All (Grype has no INFO/TRACE tier — same as `LOW`) |
| `TRACE` | All (CRITICAL, HIGH, MEDIUM, LOW, INFO, TRACE) | All (same as `LOW`/`INFO`) |

`UNKNOWN` (a real Grype severity value, not just a missing-key default) is never excluded by
any threshold — a CVE Grype couldn't classify is always shown, since hiding it could hide
something critical.

When `ZAGWARE_FAIL_ON_NEW=true`, the scanner exits 1 (breaking CI) if the PR introduces any **new**
finding. This applies to IaC, SCA **and Secrets** findings — all three share one new-findings total.
IaC and SCA findings count only at or above the configured threshold; secrets are counted regardless
of `ZAGWARE_MIN_SEVERITY`, since betterleaks findings have no severity to compare against.
Existing findings on the base branch are ignored — only net-new findings gate the merge.

Secrets findings are unaffected by `ZAGWARE_MIN_SEVERITY` (betterleaks has no severity taxonomy) —
see [`ZAGWARE_SECRETS_FAIL_ON_PUBLIC`](#configuration) for the equivalent gate on secrets.

---

## Telemetry

The scanner sends anonymous usage telemetry to Zagware (via PostHog) so we can see which CI
platforms are actually used, how IaC vs SCA scanning are exercised, and general usage volume.
**No code, file paths, finding descriptions, CVE/package details, branch names, commit SHAs, or
credentials are ever sent.** Full transparency below — this is exactly what leaves your CI runner.

### What is sent

| Field | Example | Notes |
|---|---|---|
| `platform` | `"github"` | Which CI provider (github / gitlab / bitbucket / azure_devops) |
| `repo_id`, `org_id` | `"cea56b328a1226dd"` | SHA-256 hash (16 chars) of your repo/org — **not** the plaintext name (see opt-in below) |
| `is_pr` | `true` | Whether this run scanned a PR/MR |
| `sca_enabled`, `secrets_enabled`, `iac_scanned`, `sca_scanned`, `secrets_scanned`, `cbom_scanned` | `true` | Which scan types ran |
| `has_platform_integration` | `false` | Whether `ZAGWARE_PLATFORM_URL`/`TOKEN` are configured (not their values) |
| `min_severity_filter`, `fail_on_new` | `"HIGH"`, `false` | Your configured thresholds |
| `duration_seconds` | `93.9` | Total scan time |
| `iac_new_findings_bucket`, `sca_new_findings_bucket`, `secrets_new_findings_bucket`, `cbom_new_findings_bucket` | `"1-5"` | **Bucketed**, not exact — `0`, `1-5`, `6-20`, `21+`. We deliberately never transmit a precise vulnerability count tied to your org, only a coarse usage signal. No algorithm names or certificate details are ever sent |
| `suppressions_used` | `true` | Whether `.zagware/suppressions.yaml` had any entries |
| `exit_code` | `0` | 0 or 1 |
| `scanner_version` | `"2.8.2"` | For understanding rollout/adoption of new releases |

### What is never sent

File contents · file paths · finding descriptions · CVE IDs · package names/versions ·
branch names · commit SHAs · CI tokens/secrets.

IP-based geolocation is disabled by sending PostHog's documented
`$geoip_disable: true` property, and no `$ip` value is sent. (Earlier releases sent `$ip: 0`,
which does **not** work — PostHog's GeoIP plugin treats `0` as falsy, discards it, and falls back
to the connecting IP. If you ran a version before this fix, assume the runner's public IP was
captured and geolocated.)

### Identity: pseudonymous by default

`repo_id`/`org_id` are an unsalted SHA-256 hash of your platform + repo/org name, stable across
runs so PostHog can group "same repo scanned N times".

> **This is a pseudonym, not anonymity.** The input space (`owner/repo` strings) is small, public
> and fully enumerable, so for a **public** repository anyone holding the hash — including
> Zagware — can recover the original name from a precomputed table. It reduces casual exposure;
> it does not prevent identification. Salting per-install would break the cross-run grouping the
> field exists for, and a CI container has nowhere durable to keep a salt, so we describe the
> property accurately instead of overclaiming it.

If that is not acceptable for your repo, set `ZAGWARE_TELEMETRY: "off"` — nothing is sent at all.
If you're comfortable with Zagware seeing the plaintext name (e.g. for support purposes, or if
you already share it via the platform integration), set
`ZAGWARE_TELEMETRY_INCLUDE_REPO_NAME=true`.

### Disabling

```yaml
env:
  ZAGWARE_TELEMETRY: "off"
```

Telemetry is best-effort and fail-silent: it runs on a background thread with a 3-second network
timeout, never raises, never retries, and never blocks or slows down your pipeline — even if the
PostHog endpoint is completely unreachable, the scan result and exit code are unaffected.

---


## Contributing

Issues and pull requests are welcome. The scanner logic lives in
[`src/scanner.py`](src/scanner.py) — a single-file Python script with no external dependencies.
KICS, Syft, Grype, and betterleaks are bundled in the Docker image.

Please open an issue before starting significant work so we can discuss approach.

---

## License

Apache License 2.0 — see [LICENSE](LICENSE) for the full text. Third-party components bundled in
the Docker image (KICS, Syft, Grype, betterleaks, and the Debian base image) are listed with their
own vendors, licenses, and pinned versions in [NOTICE](NOTICE).

Copyright 2026 Zagware Ltd.

<!-- Collapsed reference links, used in the two headings above. An inline
     link written directly inside a heading corrupts its anchor slug for
     every tool that does not strip link markup; the collapsed `[Name][]`
     form renders identically and keeps `#supported-iac-formats-kics` and
     `#supported-dependency-ecosystems-syft--grype` resolvable. -->
[KICS]: https://kics.io
[Syft]: https://github.com/anchore/syft
[Grype]: https://github.com/anchore/grype
