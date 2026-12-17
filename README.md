<p align="center">
  <img src="assets/header.png" alt="Project Logo"/>
</p>

GitHub Action for [Exein Analyzer](https://www.exein.io/platform/exein-analyzer). It scans firmware and container images for vulnerabilities on every build, and can gate a release on their CVEs.

The action wraps the [Analyzer CLI](https://github.com/exein-io/homebrew-tools). It downloads the CLI, checks its sha256, runs it, and turns its JSON output into step outputs and a job summary.

- Supported images: Linux firmware (`linux`) and Docker images (`docker`).
- Supported runners: Linux and macOS, x86_64 and arm64. Windows runners are not supported.
- The action does not build the image. Run it after your own build step.

## Setup

1. Create an API key in Exein Analyzer.
2. Add it to the repository as an Actions secret named `ANALYZER_API_KEY` (Settings → Secrets and variables → Actions).
3. Pick the object the scans belong to. Use `object-key` with a name such as `gateway-firmware`, and the CLI creates the object on the first scan. Or use the UUID of an existing object with `object-id`.
4. For an on-prem Analyzer, set `api-url` to its API root, such as `https://analyzer.example.com/api/`.

Permissions the job needs, by feature:

| Feature | Permission |
|---|---|
| Upload and gate | none beyond `contents: read` |
| [Pull request comment](#pull-request-comment) (on by default) | `pull-requests: write` |
| [Issue on failure](#issue-on-failure) | `issues: write` |
| [Reports branch](#reports-branch) | `contents: write` |

## Quick start

Upload an image and start a scan. The step returns without waiting and sets `scan-id`, `scan-url` and `object-id`.

```yaml
- uses: exein-io/analyzer-scan@v3
  with:
    api-key: ${{ secrets.ANALYZER_API_KEY }}
    object-key: gateway-firmware
    scan-type: linux
    file-path: build/firmware.tar.gz
```

For a Docker image, export it to a tarball first:

```yaml
- uses: docker/build-push-action@v5
  with:
    context: .
    outputs: type=docker,dest=/tmp/image.tar

- uses: exein-io/analyzer-scan@v3
  with:
    api-key: ${{ secrets.ANALYZER_API_KEY }}
    object-key: api-server
    scan-type: docker
    file-path: /tmp/image.tar
```

## Release gate

With `gate: 'true'`, the step uploads the image, waits for the scan to finish, downloads the SBOM, VEX and PDF report, and fails if the scan has blocking CVEs.

```yaml
- uses: exein-io/analyzer-scan@v3
  id: gate
  with:
    api-key: ${{ secrets.ANALYZER_API_KEY }}
    gate: 'true'
    object-key: gateway-firmware
    scan-type: linux
    file-path: build/firmware.tar.gz
    fail-on: high
```

`fail-on` sets what blocks:

| `fail-on` | Blocks on |
|---|---|
| `fix-now` (default) | any fix-now CVE: reachable, and in CISA KEV or above the EPSS threshold, at any severity |
| `critical`, `high`, `medium`, `low` | a CVE at that severity or above that is reachable or inconclusive (the Analyzer UI's word; `unresolved` in `cve-counts`) |
| `none` | nothing. The step waits and downloads the evidence only |

A CVE that the VEX marks `not_affected`, `resolved`, `resolved_with_pedigree` or `false_positive` never blocks.

Outcomes:

| Result | Step |
|---|---|
| Passed | succeeds |
| Failed: blocking CVEs, a scan that ended `error` or `canceled`, or a missing SBOM or VEX | fails. Outputs and summary are set |
| No decision: bad API key, refused upload, timeout, or no fix-now count from the server | fails with the CLI's error. `scan-id` is set once the scan exists |

The job summary and the pull request comment open with the decision and a headline of what blocks the release, such as **9 Fix Now CVEs block this release**, then a table of the blocking CVEs (CVE, severity, component, and why each blocks: at `fail-on: fix-now` its CISA KEV listing or EPSS score, under a severity rule its reachability), what to do next with a link to the scan, and a folded section with the CVE counts per severity, which of them block (no Blocks column at `fail-on: none`, or at `fix-now` when the server sends no split by severity or one that doesn't add up to the total), and the scan's details. The build log also lists the blocking CVEs. The CVE list needs CLI v1.2.0 or later; with a config file and neither `issue-on-fail` nor `commit-reports`, only when the file sets `[report] markdown`. Public repositories get no CVE list, blocking or ignored, unless `public-cve-list: 'true'`, because the summary, the comment and the build log are open to anyone: a line says so and links the scan, which lists them. Each list is cut to its first 25 CVEs with a line that says how many more there are and links the scan, and gets shorter still when the comment would pass GitHub's 65,536 characters. The issue lists fewer CVEs the same way when it would pass that limit.

A large image can take hours to analyze. `timeout` (default `1h`) counts from the start of the step. Set the job's `timeout-minutes` above it. A gate that times out prints the scan id so a later run can gate that scan.

The files land in the working directory as `<scan-id>-sbom.json`, `<scan-id>-vex.json` and `<scan-id>-report.pdf`. Their paths are in `sbom-path`, `vex-path` and `report-path`.

### Gate modes

| Inputs | What the step does |
|---|---|
| `gate: false` (default) | uploads and returns |
| `gate: 'true'` with `file-path` and `scan-type` | uploads, waits, decides |
| `gate: 'true'` with `scan-id` | gates a scan made earlier, uploads nothing |
| `gate: 'true'` with `object-key` only | gates the latest scan of that object for the current commit, uploaded by another job |
| `gate: status` with `scan-id` | reads the scan's status once and sets `scan-status` and `finished`. It never waits or decides |

Gate in a second job without passing the scan id:

```yaml
jobs:
  upload:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - run: ./build.sh
      - uses: exein-io/analyzer-scan@v3
        with:
          api-key: ${{ secrets.ANALYZER_API_KEY }}
          object-key: gateway-firmware
          scan-type: linux
          file-path: build/firmware.tar.gz

  gate:
    needs: upload
    runs-on: ubuntu-latest
    steps:
      - uses: exein-io/analyzer-scan@v3
        with:
          api-key: ${{ secrets.ANALYZER_API_KEY }}
          gate: 'true'
          object-key: gateway-firmware
```

Both jobs must see the same commit. If the upload sets `commit`, set the same value on the gate. The CLI retries the lookup for `find-timeout` (default `2m`).

## Configure with exein-ci-config.toml

The gate policy can live in `exein-ci-config.toml` at the repository root. The Analyzer CLI reads it on any CI system. An input overrides the file, and the file overrides the default.

```toml
#:schema https://raw.githubusercontent.com/exein-io/analyzer-scan/v3/schema/exein-ci-config.v1.json
version = 1

[gate]
timeout = "3h"
find-timeout = "2m"

[gate.cve]
fail-on = "high"         # fix-now, critical, high, medium, low or none
fail-on-new = "high"     # needs the base-scan input

[[gate.cve.ignore]]
id = "CVE-2023-4911"
reason = "glibc tunables; no setuid binaries in the image"
expires = 2027-01-31     # the entry stops applying after this date
components = ["glibc"]   # optional

[report]
junit = "analyzer-evidence/junit.xml"
markdown = "analyzer-evidence/report.md"
out-dir = "analyzer-evidence"
```

- `version` is required. The CLI rejects unknown keys, ignore entries without `reason` or `expires`, and credentials in the file. It fails before the upload.
- Ignore entries apply only with a severity `fail-on`, not with `fix-now`. Ignored CVEs stay in the scan and are listed as ignored in the summary and reports.
- To mark a CVE as not affecting the image for every gate and report, send it in the build's VEX instead (`build-vex`).
- Set `config` (or the `ANALYZER_CI_CONFIG` env var) to read the file from another path.
- [`schema/exein-ci-config.v1.json`](schema/exein-ci-config.v1.json) gives editors completion and validation. It is the output of `analyzer config schema` of the default `cli-version`, and CI fails when they differ.

## Reports and notifications

### Pull request comment

On a `pull_request` event, the gate posts its result as a comment and updates the same comment on later runs, one per object. The job needs `pull-requests: write`. If the comment fails, the step only warns. Turn it off with `pr-comment: 'false'`. In a public repository, the comment lists no CVE unless `public-cve-list: 'true'`.

```yaml
permissions:
  contents: read
  pull-requests: write

concurrency:
  group: analyzer-gate-${{ github.event.pull_request.number }}
  cancel-in-progress: true
```

Pull requests from forks get a read-only token and get no comment. Do not run a scan on `pull_request_target`, which runs code from the pull request with your secrets.

### JUnit and Markdown

`junit: path/junit.xml` writes a test case for the gate and one per blocking CVE, for use with a test-reporter action. `markdown: path/report.md` writes the decision, blocking CVEs and counts as Markdown. Both are written whatever the outcome.

### Issue on failure

With `issue-on-fail: 'true'`, a failed gate opens an issue labelled `issue-label` (default `exein-gate`), or comments on the object's open issue. A later pass comments on it and closes it. The job needs `issues: write`.

- Only runs on a protected branch or a tag file issues. Pull requests never do.
- A gate with no decision (for example a timeout) files nothing.
- Public repositories get no issue unless `public-issues: 'true'`, because the issue lists the blocking CVEs.

### Reports branch

With `commit-reports: 'true'`, a gate that reaches a decision commits `report.md`, `scan.json`, the SBOM, VEX, PDF and JUnit report to `reports-branch` (default `exein-reports`):

- `<object-key>/tags/<label>/` for a run on a tag
- `<object-key>/<label>/` for any other run, including pull requests

`<label>` is the `label` input, else the tag or branch name (the head branch on a pull request), else the commit.

The job needs `contents: write`. Public repositories get no push unless `public-reports: 'true'`. To keep pull requests out, use `commit-reports: ${{ github.event_name != 'pull_request' }}`.

## More options

- **Build VEX.** `build-vex: build/firmware.vex.json` sends a CycloneDX VEX with the upload. CVEs it marks `not_affected` or `resolved` don't block.
- **Version info.** `label`, `commit` and `digest` record what was scanned. On pull request events, `commit` defaults to the PR head, not the merge commit.
- **New CVEs only.** `fail-on-new: high` with `base-scan: <scan id>` fails on CVEs at that severity or above that the base scan did not have. Outputs: `new`, `fixed`, `remaining`, `new-blocking`.
- **Another token.** `github-token` uses a different token, such as a GitHub App's, for the comment, issue and reports push. The action sends it over HTTPS only. For a GitHub Enterprise Server on plain http, set `EXEIN_GATE_ALLOW_HTTP: '1'` in the step's `env`.

## Examples

- Draft release in one job: build, `gh release create --draft`, gate, upload the SBOM, VEX and report to the draft, then `gh release edit --draft=false`. A failed gate leaves the draft unpublished.
- Draft release gated on a schedule, so no job waits for the analysis: [`examples/scheduled-gate/`](examples/scheduled-gate/).

## Migrating

From v2 to v3:

- `fail-on` defaults to `fix-now` instead of `critical`. Set `fail-on: critical` to keep v2 behavior, and also when you pin a CLI older than v1.2.0 or use a server without fix-now counts.
- The gate comments on pull requests. Grant `pull-requests: write` or set `pr-comment: 'false'`.
- `timeout` defaults to `1h` instead of `5h30m`.
- `cli-version` defaults to `v1.2.0`, and to `v2.0.0` since v3.0.2.

From v1 to v2:

- `scan-type` takes only `docker` or `linux`. ESP-IDF and SBOM scans stay on `@v1`.
- `download-report` and `download-sbom` are gone. Use `gate: 'true'` with `fail-on: none`.

## Inputs

| Input | Default | Description |
|---|---|---|
| `api-key` | required | Exein Analyzer API key |
| `api-url` | `https://analyzer.exein.io/api/` | API root, for on-prem deployments |
| `object-id` | | UUID of the object |
| `object-key` | | Key of the object, created if new. Lowercase words joined by hyphens, at most 63 characters |
| `object-name` | the key | Name of a new object |
| `scan-type` | | `docker` or `linux`. Required to upload |
| `file-path` | | Path to the image. Required to upload |
| `build-vex` | | CycloneDX VEX of the build, at most 64 MiB |
| `label` | branch | Version label recorded on the scan |
| `commit` | PR head or `GITHUB_SHA` | Commit recorded on the scan |
| `digest` | | Image digest recorded on the scan |
| `cli-version` | `v2.0.0` | Analyzer CLI release |
| `timeout` | `1h` | How long the step waits, such as `90m` |
| `gate` | `false` | `false`, `true` or `status` |
| `scan-id` | | Gate or check this scan instead of uploading |
| `fail-on` | `fix-now` | `fix-now`, `critical`, `high`, `medium`, `low` or `none` |
| `fail-on-new` | | Fail on new CVEs at this severity against `base-scan` |
| `base-scan` | | Scan id to compare with |
| `find-timeout` | `2m` | How long to look for the scan when gating by `object-key` |
| `config` | `exein-ci-config.toml` | Path to the config file |
| `junit` | | Path for the JUnit report |
| `markdown` | | Path for the Markdown report |
| `pr-comment` | `true` | Comment the result on pull requests |
| `public-cve-list` | `false` | List the CVEs in the summary, comment and log of a public repository |
| `github-token` | `github.token` | Token for the comment, issue and reports branch |
| `issue-on-fail` | `false` | Open an issue when the gate fails |
| `issue-label` | `exein-gate` | Label of that issue |
| `public-issues` | `false` | Allow the issue in a public repository |
| `commit-reports` | `false` | Commit reports to `reports-branch` |
| `reports-branch` | `exein-reports` | Branch for committed reports |
| `public-reports` | `false` | Allow the push in a public repository |

`label`, `commit`, `digest`, `fail-on: fix-now`, `fail-on-new`, `config`, `junit`, `markdown`, `find-timeout` and gating by `object-key` need CLI v1.2.0 or later. `action.yaml` describes every input in full.

The action verifies the CLI archive against the release's sha256 file and fails if it is missing or doesn't match. CLI v1.0.0 and v1.1.0 have no checksum. To run them, set `ANALYZER_CLI_ALLOW_UNVERIFIED: '1'` in the step's `env`.

## Outputs

| Output | Description |
|---|---|
| `scan-id`, `scan-url`, `object-id` | The scan and its object |
| `scan-status` | `pending`, `in-progress`, `success`, `error` or `canceled` |
| `finished` | `gate: status`: `'true'` once the scan has ended |
| `sbom-path`, `vex-path`, `report-path` | Downloaded evidence |
| `cve-counts` | JSON counts per severity: all, reachable, unreachable, unresolved (Inconclusive in the Analyzer UI) |
| `blocking` | Number of blocking CVEs |
| `fix-now` | Number of fix-now CVEs |
| `ignored` | CVEs cleared by the config's ignore list |
| `new`, `fixed`, `remaining`, `new-blocking` | Comparison with `base-scan` |

## License

Apache-2.0
