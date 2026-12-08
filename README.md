<p align="center">
  <img src="assets/header.png" alt="Project Logo"/>
</p>

GitHub Action for [Exein Analyzer](https://www.exein.io/platform/exein-analyzer). Scans pre-built firmware images and container images for vulnerabilities, supply chain risks, and security misconfigurations on every build, and can gate a release on its CVEs.

The action is a thin wrapper around the [Analyzer CLI](https://github.com/exein-io/homebrew-tools). It downloads the CLI, runs `analyzer scan new`, `analyzer scan gate` or `analyzer scan status`, and turns their JSON output into step outputs and a job summary. On a pull request, the gate also [comments its result](#pull-request-comment) with the workflow's own token. Apart from that comment, it makes no API calls of its own.

## Supported firmware

| OS / Runtime | HW Platform |
|---|---|
| Linux | All supported platforms[^1] |
| Docker | All supported platforms |

[^1]: https://docs.kernel.org/arch/index.html

## Migrating from v2

v3 changes what the gate fails on by default (RFC D6, ADR D-083):

- `fail-on` defaults to `fix-now` instead of `critical`, unless an [`exein-ci-config.toml`](#configure-with-exein-ci-configtoml) sets it. A gate without `fail-on` now fails on any [fix-now CVE](#gate-on-fix-now), reachable and in CISA KEV or above the EPSS threshold, whatever its severity, and no longer on a reachable or unresolved critical CVE that is not fix-now.
- On a `pull_request` event the gate [comments its result](#pull-request-comment) on the pull request, which v2 didn't. The comment uses the workflow's token, so the job needs `permissions: pull-requests: write`. Without it the comment only warns. Set `pr-comment: 'false'` to turn it off.
- `cli-version` defaults to `v1.2.0`, the first CLI release with the fix-now gate.
- `timeout` defaults to `1h` instead of v2's (and the v3 draft's) `5h30m`, so a stuck gate no longer holds a runner for hours. A scan that takes longer needs `[gate] timeout` in [`exein-ci-config.toml`](#configure-with-exein-ci-configtoml) or the `timeout` input, and a job `timeout-minutes` above it plus the upload. Out of time, the gate fails with no decision.

To keep the v2 behavior, set `fail-on: critical`. It works as before:

```yaml
- uses: exein-io/analyzer-scan@v3
  with:
    api-key: ${{ secrets.ANALYZER_API_KEY }}
    gate: 'true'
    object-key: gateway-firmware
    scan-type: linux
    file-path: build/firmware.tar.gz
    fail-on: critical # the default of v2
```

Set it too when the step pins `cli-version` to a release older than v1.2.0, or runs against an Analyzer server that does not send the fix-now count yet, such as an older on-prem deployment. There the default `fix-now` comes to no decision, and the step fails with the CLI's error. A step that pins v1.0.0 or v1.1.0 also needs `ANALYZER_CLI_ALLOW_UNVERIFIED: '1'` in its `env`, as those releases have no [checksum](#cli-versions) on the platform. Steps that already set `fail-on` gate as they did in v2. Steps with `gate: false` or `gate: status` don't read `fail-on`, so nothing changes for them.

## Upgrading from v1

v2 runs the Analyzer CLI v1, which talks to the Analyzer v2 API only. That brings these breaking changes:

- `scan-type` takes `docker` or `linux`. ESP-IDF (`idf`) and SBOM (`sbom`) scans stay on `analyzer-scan@v1`.
- `cli-version` defaults to a CLI v1 release instead of `latest`: `v1.0.0` in v2.0.0, `v1.1.0` in v2.0.1. A 0.x CLI does not work with v2.
- The API picks the analyses of a scan by its type. v1 passed a fixed list per type.
- `download-report` and `download-sbom` removed: use `gate: 'true'` with `fail-on: none`, which waits for the scan and [downloads the SBOM, VEX and report](#download-the-report-sbom-and-vex) without failing on CVEs. A step that still sets either one to `true` fails at once with that hint.

New in v2: `object-key` to name the object by a key instead of its UUID, `build-vex`, and the [release gate](#release-gate).

## Prerequisites

- An Exein Analyzer account with an API key
- An object to scan into. Give its UUID with `object-id`, or give `object-key` and the CLI reuses the object with that key or makes it.

## Usage

The action expects a pre-built firmware image. Build toolchains vary widely across projects (Docker, Yocto, Buildroot, etc.), so the action is designed to complement your existing build pipeline rather than replace or incorporate it.

By default (`gate: false`), the action uploads the image with `analyzer scan new`, which starts a scan, and returns without waiting for it. It sets `scan-id`, `scan-url` and `object-id`, logs the scan's link, and writes the upload to the job summary. A later step can [gate the scan](#gate-a-scan-made-earlier) by its `scan-id`.

### Scan a firmware image

```yaml
- uses: exein-io/analyzer-scan@v3
  with:
    api-key: ${{ secrets.ANALYZER_API_KEY }}
    object-id: '14e383ce-947f-11f0-8a00-0b80b65337cb'
    scan-type: linux
    file-path: ./image.tar.gz
```

### Scan after a Docker build

```yaml
- uses: docker/build-push-action@v5
  with:
    context: .
    outputs: type=docker,dest=/tmp/image.tar

- uses: exein-io/analyzer-scan@v3
  with:
    api-key: ${{ secrets.ANALYZER_API_KEY }}
    object-id: '14e383ce-947f-11f0-8a00-0b80b65337cb'
    scan-type: docker
    file-path: /tmp/image.tar
```

### Download the report, SBOM and VEX

To wait for the scan and keep its evidence without gating on its CVEs, run the [release gate](#release-gate) with `fail-on: none`. The step waits for the scan, saves the SBOM, VEX and PDF report in the working directory, and sets their paths. The CVEs don't fail the step. A scan that ended in `error` or `canceled`, or a missing SBOM or VEX, still does.

```yaml
- uses: exein-io/analyzer-scan@v3
  id: scan
  with:
    api-key: ${{ secrets.ANALYZER_API_KEY }}
    gate: 'true'
    fail-on: none
    object-id: '14e383ce-947f-11f0-8a00-0b80b65337cb'
    scan-type: linux
    file-path: ./build/firmware.tar.gz

- run: 'echo "Scan results: ${{ steps.scan.outputs.scan-url }}"'

- uses: actions/upload-artifact@v4
  with:
    name: scan-artifacts
    path: |
      ${{ steps.scan.outputs.report-path }}
      ${{ steps.scan.outputs.sbom-path }}
      ${{ steps.scan.outputs.vex-path }}
```

### Scan multiple images in parallel

```yaml
jobs:
  scan:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        include:
          - name: gateway
            object-id: 'a1b2c3d4-5678-9abc-def0-1234567890ab'
            scan-type: linux
            file-path: ./build/gateway.bin
          - name: sensor
            object-key: sensor-firmware
            scan-type: linux
            file-path: ./build/sensor.tar.gz
          - name: api-server
            object-id: 'a9b0c1d2-3456-7890-abcd-ef1234567890'
            scan-type: docker
            file-path: ./build/api-server.tar
    steps:
      - uses: actions/checkout@v7

      - uses: exein-io/analyzer-scan@v3
        with:
          api-key: ${{ secrets.ANALYZER_API_KEY }}
          object-id: ${{ matrix.object-id }}
          object-key: ${{ matrix.object-key }}
          scan-type: ${{ matrix.scan-type }}
          file-path: ${{ matrix.file-path }}
```

## Release gate

With `gate: 'true'`, the action gates the release on its CVEs. It runs two CLI commands:

1. `analyzer scan new` uploads the image to the object, with the build's VEX when `build-vex` is set, and starts a scan. The action sets `scan-id`, `scan-url` and `object-id` as soon as it returns.
2. `analyzer scan gate` waits until the scan finishes and its CVE classification settles, downloads the SBOM, VEX and PDF report, and decides. The step fails on what `fail-on` blocks on, when the scan failed, or when the SBOM or VEX is missing. By default that is any [fix-now CVE](#gate-on-fix-now). With a severity, such as `fail-on: high`, it is a CVE at that severity or above that is reachable or unresolved.

The CLI makes the decision, and its exit code sets the step's outcome. The action maps the inputs to flags, and the CLI's JSON to the outputs and the job summary. The CLI prints its progress while it waits, and the step shows it in the job log as it comes.

```yaml
- uses: exein-io/analyzer-scan@v3
  id: gate
  with:
    api-key: ${{ secrets.ANALYZER_API_KEY }}
    gate: 'true'
    object-key: gateway-firmware
    scan-type: linux
    file-path: ./build/firmware.tar.gz
    fail-on: high
```

The job summary has a table per severity of all, reachable, unreachable and unresolved CVEs. It marks the counts that block, lists why the gate failed, and links the scan.

With the default `gate: false`, the action runs step 1 only, sets `scan-id`, `scan-url` and `object-id`, and succeeds without waiting. A later step gates the scan with `gate: 'true'` and `scan-id`.

With `gate: status` and `scan-id`, the action [checks the scan](#check-a-scan) without waiting, so a later step gates it only once it has finished.

### Configure with exein-ci-config.toml

The gate's policy can live in the repository, in `exein-ci-config.toml` at its root. Analyzer CLI v1.2.0 or later reads it, so the same file sets the gate on GitHub, GitLab, Jenkins and a laptop. A minimal file:

```toml
version = 1

[gate.cve]
fail-on = "high"
```

With that file in the workspace, a gate step with no `fail-on` fails on high and critical CVEs that are reachable or unresolved. The full set of keys:

```toml
#:schema https://raw.githubusercontent.com/exein-io/analyzer-scan/v3/schema/exein-ci-config.v1.json
version = 1

[gate]
timeout = "3h"           # input timeout; 1h by default
find-timeout = "2m"      # input find-timeout

[gate.cve]
fail-on = "critical"     # input fail-on: fix-now (the default), critical, high, medium, low or none. The ignore list applies only with a severity
fail-on-new = "high"     # input fail-on-new; needs base-scan, without one it is skipped with a warning
new-against = "flag"     # only "flag" in v1: the base scan comes from base-scan

[[gate.cve.ignore]]
id = "CVE-2023-4911"     # required
reason = "glibc tunables; no setuid binaries in the image. SEC-981"   # required
expires = 2027-01-31     # required, a TOML date; after it the entry stops applying, with a warning
components = ["glibc"]   # optional; the CVE clears only when every blocking component is listed

[report]
junit = "analyzer-evidence/junit.xml"   # input junit
markdown = "analyzer-evidence/report.md" # input markdown
out-dir = "analyzer-evidence"           # where the SBOM, VEX and report go
```

How a value is chosen, for each one: **input > file > default**. Each input maps to the CLI flag of the same name, and the action passes it only when it is set, so an unset input leaves the value to the file. With neither an input nor a file, the action keeps its own defaults: `fail-on: fix-now` (the bare CLI's default is `critical`) and `timeout: 1h`. Without a `timeout` input, the file's timeout counts from the start of `analyzer scan gate`, and the step still stops an upload after 1h.

A gate that runs out of time fails the step with no decision (the CLI's exit 2) and says how to gate the scan later. A scan that takes longer than an hour needs `[gate] timeout` in the file, or the `timeout` input, and a job `timeout-minutes` above it plus the upload.

The CLI finds `exein-ci-config.toml` in the workspace. To use another path, set the `config` input, which the action passes as `--config`; the step fails when that file does not exist. The CLI also reads the path in `ANALYZER_CI_CONFIG`. The file is strict: `version` is required, an unknown key, a missing `reason` or `expires`, or an API key or URL in the file stops the gate before the upload with no result, naming the file, line and column. `[gate.malware]`, `[gate.crypto]`, `[gate.hardening]`, `[gate.password-hash]`, `[gate.capabilities]`, `[gate.licenses]` and `[gate.secrets]` are reserved and refused by CLI 1.x. Credentials stay in `api-key` and the `ANALYZER_API_KEY` secret.

An ignore entry is an accepted risk until a date, for the gate only: the CVE stays in the scan, the SBOM and the VEX, and the job summary, the pull request comment and the JSON report list it as ignored, with its reason and expiry. The `blocking` output counts after the ignore list, and the `ignored` output gives how many CVEs it cleared. The counts table stays raw. For a CVE that does not affect the image, send it as `not_affected` in the [build's VEX](#send-the-builds-vex) (`build-vex`) instead: that changes the scan, and so every gate and report of it.

The ignore list is not applied under `fail-on: fix-now`, the action's default: the server counts fix-now with today's KEV and EPSS and names no CVE, so an entry could clear one the server no longer counts. The gate warns instead. Set a severity `fail-on` (input or file) to use the ignore list; entries also apply to `fail-on-new`.

The CLI reads no organisation policy from Exein yet, so this file is the whole policy: `fail-on = "none"` and the ignore list loosen the gate as well. Once the CLI reads an organisation policy, that policy will be the floor, and this file will only make the gate stricter.

The job summary says where `fail-on` came from: the input, the file, or the default.

The JSON schema of the file is [`schema/exein-ci-config.v1.json`](schema/exein-ci-config.v1.json) in this repository, so editors that read the `#:schema` line complete and check the keys. It is the output of `analyzer config schema` of the CLI release this major of the action defaults to; `analyzer config schema` prints the schema of the CLI you run.

### Send the build's VEX

A build that already knows some CVEs don't apply sends its CycloneDX VEX with `build-vex`. The CLI sends it in the same upload, before the image. Its statements set the states of the scan's CVEs: a CVE it marks `not_affected` or `resolved` counts as unreachable, so it does not block, and the downloaded VEX carries the statement.

```yaml
- uses: exein-io/analyzer-scan@v3
  with:
    api-key: ${{ secrets.ANALYZER_API_KEY }}
    gate: 'true'
    object-key: gateway-firmware
    scan-type: linux
    file-path: ./build/firmware.tar.gz
    build-vex: ./build/firmware.vex.json
    fail-on: high
```

The file must be one JSON object of at most 64 MiB. The CLI checks that before it uploads anything, so a file that is missing, too large or not a JSON object fails the step at once, not after the image uploads. Every mode that uploads sends it. With `scan-id` nothing is uploaded, so `build-vex`, `file-path` and `scan-type` are refused there.

### Draft release flow

Build the image, publish it as a draft release, gate it, and promote the release only when the gate passes. No one gets a release that has not passed the gate.

#### In one job

The gate step waits for the scan, so the job runs as long as the CVE analysis takes.

```yaml
name: Release

on:
  push:
    tags: ['v*']

permissions:
  contents: write

jobs:
  release:
    runs-on: ubuntu-latest
    # The gate's 1h and the upload. A longer scan raises [gate] timeout in
    # exein-ci-config.toml, and this above it plus the upload.
    timeout-minutes: 120
    steps:
      - uses: actions/checkout@v7

      # 1. Build
      - run: ./build.sh # writes build/firmware.tar.gz

      # 2. A draft release, which no one gets yet
      - name: Draft the release
        env:
          GH_TOKEN: ${{ github.token }}
        run: gh release create "$GITHUB_REF_NAME" --draft --verify-tag build/firmware.tar.gz

      # 3. Scan and gate
      - uses: exein-io/analyzer-scan@v3
        id: gate
        with:
          api-key: ${{ secrets.ANALYZER_API_KEY }}
          gate: 'true'
          object-key: gateway-firmware
          scan-type: linux
          file-path: build/firmware.tar.gz
          fail-on: high

      # The evidence goes on the draft whether the gate passed or not.
      - name: Attach the SBOM, VEX and report
        if: always() && steps.gate.outputs.scan-id != ''
        env:
          GH_TOKEN: ${{ github.token }}
          SBOM: ${{ steps.gate.outputs.sbom-path }}
          VEX: ${{ steps.gate.outputs.vex-path }}
          REPORT: ${{ steps.gate.outputs.report-path }}
        run: |
          for file in "$SBOM" "$VEX" "$REPORT"; do
            if [ -n "$file" ]; then gh release upload "$GITHUB_REF_NAME" "$file" --clobber; fi
          done

      # 4. Promote: runs only when the gate passed
      - name: Publish the release
        env:
          GH_TOKEN: ${{ github.token }}
        run: gh release edit "$GITHUB_REF_NAME" --draft=false
```

A failed gate leaves the release a draft, with the evidence attached for review.

#### Upload in the build, gate on a schedule

No job waits for the CVE analysis. The build job uploads the image with the default `gate: false`, and keeps the scan id from `steps.upload.outputs.scan-id` in the draft's notes. A scheduled workflow checks the scan of the oldest draft with `gate: status`, gates the draft once its scan has finished, and promotes it when it passes.

`.github/workflows/release.yml`:

```yaml
name: Release

on:
  push:
    tags: ['v*']

permissions:
  contents: write

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - run: ./build.sh # writes build/firmware.tar.gz

      - uses: exein-io/analyzer-scan@v3
        id: upload
        with:
          api-key: ${{ secrets.ANALYZER_API_KEY }}
          object-key: gateway-firmware
          scan-type: linux
          file-path: build/firmware.tar.gz

      - name: Draft the release, with its scan id
        env:
          GH_TOKEN: ${{ github.token }}
          SCAN_ID: ${{ steps.upload.outputs.scan-id }}
        run: |
          gh release create "$GITHUB_REF_NAME" --draft --verify-tag \
            --notes "Analyzer scan: $SCAN_ID" build/firmware.tar.gz
```

`.github/workflows/gate.yml`:

```yaml
name: Gate draft releases

on:
  schedule:
    - cron: '7,37 * * * *'
  workflow_dispatch:

permissions:
  contents: write

concurrency:
  group: analyzer-gate

jobs:
  gate:
    runs-on: ubuntu-latest
    env:
      GH_TOKEN: ${{ github.token }}
      GH_REPO: ${{ github.repository }}
    steps:
      # The oldest draft not gated yet. Releases go out in build order, so later drafts wait for it.
      - name: Find the next draft
        id: draft
        run: |
          drafts=$(gh release list --json tagName,isDraft,createdAt \
            --jq '[.[] | select(.isDraft)] | sort_by(.createdAt) | .[].tagName')
          for tag in $drafts; do
            notes=$(gh release view "$tag" --json body --jq .body)
            scan=$(sed -n 's/^Analyzer scan: //p' <<<"$notes")
            if [ -z "$scan" ] || grep -q '^Analyzer gate: failed' <<<"$notes"; then continue; fi
            { echo "tag=$tag"; echo "scan-id=$scan"; } >>"$GITHUB_OUTPUT"
            break
          done

      # Reads the scan's status, and does not wait for it.
      - uses: exein-io/analyzer-scan@v3
        id: status
        if: steps.draft.outputs.scan-id != ''
        with:
          api-key: ${{ secrets.ANALYZER_API_KEY }}
          gate: status
          scan-id: ${{ steps.draft.outputs.scan-id }}

      # Until the scan has finished, later runs check it again.
      - uses: exein-io/analyzer-scan@v3
        id: gate
        if: steps.status.outputs.finished == 'true'
        with:
          api-key: ${{ secrets.ANALYZER_API_KEY }}
          gate: 'true'
          scan-id: ${{ steps.draft.outputs.scan-id }}
          fail-on: high
          timeout: 30m

      - name: Attach the SBOM, VEX and report
        if: always() && steps.gate.outputs.scan-id != ''
        env:
          TAG: ${{ steps.draft.outputs.tag }}
          SBOM: ${{ steps.gate.outputs.sbom-path }}
          VEX: ${{ steps.gate.outputs.vex-path }}
          REPORT: ${{ steps.gate.outputs.report-path }}
        run: |
          for file in "$SBOM" "$VEX" "$REPORT"; do
            if [ -n "$file" ]; then gh release upload "$TAG" "$file" --clobber; fi
          done

      - name: Publish the release
        if: steps.gate.outcome == 'success'
        env:
          TAG: ${{ steps.draft.outputs.tag }}
        run: gh release edit "$TAG" --draft=false

      # Later runs skip this draft. To gate it again, drop the line from its notes.
      # A gate with no result, such as an outage or the timeout, sets no scan-status, so the next run tries again.
      - name: Mark the draft as failed
        if: failure() && steps.gate.outcome == 'failure' && steps.gate.outputs.scan-status != ''
        env:
          TAG: ${{ steps.draft.outputs.tag }}
        run: |
          notes=$(gh release view "$TAG" --json body --jq .body)
          gh release edit "$TAG" --notes "$notes"$'\n'"Analyzer gate: failed"
```

### Gate a scan made earlier

With `scan-id` instead of `object-id` or `object-key`, the gate uploads nothing and gates that scan. That is the second half of the flow above. A gate that timed out also names the scan id in its error, so a second run can pick it up.

```yaml
- uses: exein-io/analyzer-scan@v3
  with:
    api-key: ${{ secrets.ANALYZER_API_KEY }}
    gate: 'true'
    scan-id: ${{ inputs.scan-id }}
```

### A JUnit report

With `junit`, the gate also writes its decision as a JUnit XML report to that path, passed to `analyzer scan gate` as `--junit`. The report has a test case for the gate, with the scan's link, and a failing test case per blocking CVE, such as `CVE-2024-0001 (openssl)`. The CLI writes it whether the gate passed, failed or gave no result, and makes its directory. It needs Analyzer CLI v1.2.0 or later.

GitHub doesn't read JUnit on its own. A test-reporter action can show it as a check, if you want one:

```yaml
- uses: exein-io/analyzer-scan@v3
  with:
    api-key: ${{ secrets.ANALYZER_API_KEY }}
    gate: 'true'
    object-key: gateway-firmware
    scan-type: linux
    file-path: build/firmware.tar.gz
    junit: evidence/junit.xml

- uses: dorny/test-reporter@v2
  if: always()
  with:
    name: Exein Analyzer gate
    path: evidence/junit.xml
    reporter: java-junit
```

A test reporter that writes a check needs `checks: write`.

### A Markdown report

With `markdown`, the gate also writes its decision as Markdown to that path, passed to `analyzer scan gate` as `--markdown`: a summary table (result, rule, the scan's link, object, commit, label, fix-now and blocking counts, the config file), why the gate failed, the blocking CVEs, the counts and the evidence files. The CLI writes it whether the gate passed, failed or gave no result, and makes its directory. It is the `report.md` the GitLab template and the Jenkinsfile keep, so a step can post it to an issue, attach it to a release or commit it. Text from the scan or the config file is escaped, and an `@name` or `#45` in it notifies no one. It needs Analyzer CLI v1.2.0 or later.

```yaml
- uses: exein-io/analyzer-scan@v3
  with:
    api-key: ${{ secrets.ANALYZER_API_KEY }}
    gate: 'true'
    object-key: gateway-firmware
    scan-type: linux
    file-path: build/firmware.tar.gz
    junit: evidence/junit.xml
    markdown: evidence/report.md
```

### Gate in another job, by object key

A workflow can upload in one job and gate in another without passing the scan id between them. With `gate: 'true'`, `object-key`, and neither `file-path` nor `scan-type`, the gate uploads nothing: it runs `analyzer scan gate --object-key`, which gates the latest scan of the object whose upload recorded the commit, the one the upload job built. It needs Analyzer CLI v1.2.0 or later.

```yaml
jobs:
  upload:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - run: ./build.sh # writes build/firmware.tar.gz
      - uses: exein-io/analyzer-scan@v3
        with:
          api-key: ${{ secrets.ANALYZER_API_KEY }}
          object-key: gateway-firmware
          scan-type: linux
          file-path: build/firmware.tar.gz

  gate:
    needs: upload
    runs-on: ubuntu-latest
    timeout-minutes: 120
    steps:
      - uses: exein-io/analyzer-scan@v3
        with:
          api-key: ${{ secrets.ANALYZER_API_KEY }}
          gate: 'true'
          object-key: gateway-firmware
```

Both jobs must record and look up the same commit. By default both read it the same way: the pull request's head on a pull request event, else `GITHUB_SHA`. When the upload sets `commit`, set the same `commit` on the gate. `label` on the gate also requires that label. Without it, any label matches. The gate job can start a moment before the API lists the new scan, so the CLI looks again for up to `find-timeout`, 2m by default. `find-timeout: 0` looks once. The latest scan is the one created last, in any status, so a scan of the commit that failed or was canceled fails the gate. `object-id`, `object-name`, `build-vex` and `digest` go with an upload and are refused here.

The step sets `scan-id` from the scan the CLI found. A gate that finds no scan of the commit fails with the CLI's error, as a gate with no result.

With an older CLI, pass the scan id instead: give the upload step an `id`, set a job output from its `scan-id`, and gate with `scan-id: ${{ needs.upload.outputs.scan-id }}`.

### Check a scan

With `gate: status` and `scan-id`, the action runs `analyzer scan status` once. It sets `scan-status` and `finished`, and writes one line to the job summary. It uploads nothing and decides nothing. A scan that ended in `error` or was `canceled` does not fail the step. The gate decides on that. A refused API key or an unknown scan fails the step with the CLI's error. The CLI retries through outages, and the step stops it after `timeout` or 20m, whichever is shorter.

```yaml
- uses: exein-io/analyzer-scan@v3
  id: status
  with:
    api-key: ${{ secrets.ANALYZER_API_KEY }}
    gate: status
    scan-id: ${{ inputs.scan-id }}

- uses: exein-io/analyzer-scan@v3
  if: steps.status.outputs.finished == 'true'
  with:
    api-key: ${{ secrets.ANALYZER_API_KEY }}
    gate: 'true'
    scan-id: ${{ inputs.scan-id }}
```

### Pull request comment

When the gate runs on a `pull_request` event, it posts its result as a comment on the pull request: the decision, the reasons the gate failed, the table of counts from the job summary, the fix-now count when the server sends one, the [new CVEs against a base scan](#fail-on-new-cves-against-a-base-scan) when `fail-on-new` is set, the CVEs the [config file](#configure-with-exein-ci-configtoml) ignored, and the link to the scan. Each run updates the same comment instead of adding one. A hidden marker with the object key (or the object id) finds it again, so a workflow that gates several objects keeps one comment per object.

The comment uses the workflow's own token, so the job needs `pull-requests: write`:

```yaml
on:
  pull_request:

permissions:
  contents: read
  pull-requests: write

# A new push cancels the gate of the commit before it.
concurrency:
  group: analyzer-gate-${{ github.event.pull_request.number }}
  cancel-in-progress: true

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - run: ./build.sh # writes build/firmware.tar.gz

      - uses: exein-io/analyzer-scan@v3
        with:
          api-key: ${{ secrets.ANALYZER_API_KEY }}
          gate: 'true'
          object-key: gateway-firmware
          scan-type: linux
          file-path: build/firmware.tar.gz
          fail-on: high
```

A gate with no result, such as a timeout, comments its error, so the comment doesn't keep showing the decision of an earlier run. Before it comments, the gate checks that the pull request is still at the commit it gated, and leaves the comment to the newer run when it has moved on. With `scan-id` and no result, the gate doesn't know the scan's object yet and doesn't comment. The `concurrency` group above keeps two runs of one pull request from racing for the comment.

The gate only updates a comment with its marker that a bot or someone with write access wrote, so a contributor who pastes the marker can't take the comment over.

A comment that fails only warns, and never fails the step: a token without `pull-requests: write`, or the read-only token of a pull request from a fork. Only the gate comments. `gate: false`, `gate: status`, and events other than a pull request don't. Set `pr-comment: 'false'` to turn the comment off, and `github-token` to comment with another token. The action also reads `pull_request_target`, but don't run a scan on it: that event runs with the base repository's secrets on code from the pull request.

### An issue when the gate fails

With `issue-on-fail: 'true'`, a gate that fails (the CLI's exit 1) opens an issue titled `Exein Analyzer gate failed: <object-key>` in the repository the workflow runs in, with the gate's [Markdown report](#a-markdown-report) and the run's link as its body, and `issue-label` (`exein-gate` by default) as its label. While that issue is open, the next failure comments on it instead of opening another, and a pass comments with its report and closes it, so each object has at most one open issue; a failure after that opens a new one. The gate finds the issue by the label and a hidden first line, `<!-- exein-analyzer-gate:<object-key> -->`, and reuses only one it can trust: one the token's own user opened. The workflow's `GITHUB_TOKEN` cannot ask GitHub whose it is (GitHub answers 403), so with it the gate reuses an issue a bot, an owner, a member or a collaborator opened, never one an outside contributor opened with the same line. Any other failure to ask files nothing. With `scan-id` or `object-id` instead of `object-key`, the object's id stands in for the key.

The rules are the GitLab template's and the Jenkinsfile's:

- Only a decision files anything. A gate with no decision (exit 2: a timeout, an unreachable Analyzer, a refused upload) files nothing, so a timed-out rerun does not close the issue.
- Only a run on a protected branch (`GITHUB_REF_PROTECTED`) or a tag files and closes the issue, so a feature branch that passes cannot close the issue the default branch still fails. On any other branch the gate files nothing, and a failed gate logs a warning that the branch isn't protected. To file from a branch, protect it with a branch protection rule or a ruleset. A `pull_request` or `pull_request_target` event files nothing; the [pull request comment](#pull-request-comment) shows the gate there. Protected branches and tags share the object's issue, so turn `issue-on-fail` on in the workflows that gate releases.
- In a public repository the issue would show the blocking CVEs to anyone, so the gate files none there unless `public-issues` is `'true'`. GitHub has no confidential issues: in a private repository, anyone with read access sees the issue.
- GitHub takes at most 65536 characters in an issue, so a longer report is cut to 60000 bytes and says so.
- An issue that cannot be filed, such as with a token that lacks the permission, is a warning in the log, and the step's result stays the gate's.

The workflow's own token can do it, so you make no token. Grant the job `issues: write`:

```yaml
on:
  push:
    branches: [main]
    tags: ['v*']

permissions:
  contents: read
  issues: write

jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - run: ./build.sh # writes build/firmware.tar.gz

      - uses: exein-io/analyzer-scan@v3
        with:
          api-key: ${{ secrets.ANALYZER_API_KEY }}
          gate: 'true'
          object-key: gateway-firmware
          scan-type: linux
          file-path: build/firmware.tar.gz
          issue-on-fail: 'true'
```

The issue's body is the gate's `report.md`. Without the `markdown` input, the gate writes it to a file of its own in the runner's temporary directory (with `--markdown`, which wins over a `[report] markdown` in the config file); with it, the issue takes that file. A CLI older than v1.2.0 writes none, and the issue then says so. `github-token` files the issue with another token, such as a GitHub App's, which then also writes the pull request comment and pushes the reports. The token goes only over HTTPS: for a GitHub Enterprise Server served over plain http, set `EXEIN_GATE_ALLOW_HTTP: '1'` in the step's `env`, knowing the token then goes unencrypted. Exein never sees it: the calls go from your runner to GitHub.

### The reports in the repository

With `commit-reports: 'true'`, a gate that decides (exit 0 or 1) commits its reports to `reports-branch` (`exein-reports` by default) under `<object-key>/tags/<label>/` for a run on a tag, such as `gateway-firmware/tags/v2.4.0/`, and under `<object-key>/<label>/` for any other run, such as `gateway-firmware/main/`, so each release keeps its evidence in the repository, and the branch's history keeps each run: `report.md`, the JUnit report when `junit` is set, `scan.json` (the scan's id, object id and link), the SBOM, the VEX and the PDF report, each the gate wrote. The label is the `label` input, else the one the CLI took: the pull request's branch on a pull request event, else the branch or tag. A job with neither uses the commit. Characters other than letters, digits, `.`, `_` and `-` become `_`. A run is on a tag when `GITHUB_REF_TYPE` is `tag` (without it, when `GITHUB_REF` starts with `refs/tags/`), whatever its label. Tags get their own directory so that a branch named like a tag, such as `v2.4.0`, cannot overwrite a release's evidence; a branch named `tags/v2.4.0` lands in `tags_v2.4.0/`, and a branch named `tags` in `_tags/`, and one named `Tags` in `_Tags/`: any case gets the `_` and keeps its own case. A new decision for the same label replaces that directory; a run with no decision commits nothing, so a timed-out rerun does not replace a decided report. A rerun with the same files commits nothing. The commit message names the decision, the object and the label, then the scan, the commit and the run. With `scan-id`, the label and commit are the run's, which need not be the scan's.

The branch is made on the first push with no history of its own, so it holds none of your workflows. The commit message ends in `[skip ci]`; a push made with the workflow's `GITHUB_TOKEN` starts no workflow anyway, but one made with another token would, so keep `reports-branch` out of the branches your workflows build. The gate pushes from a clone of its own in the runner's temporary directory, so the job's checkout is untouched, and when another job pushed first, it fetches the branch again and retries, up to three times.

The workflow's own token can push, with `contents: write`:

```yaml
permissions:
  contents: write

jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - run: ./build.sh # writes build/firmware.tar.gz

      - uses: exein-io/analyzer-scan@v3
        with:
          api-key: ${{ secrets.ANALYZER_API_KEY }}
          gate: 'true'
          object-key: gateway-firmware
          scan-type: linux
          file-path: build/firmware.tar.gz
          junit: evidence/junit.xml
          commit-reports: 'true'
```

Unlike `issue-on-fail`, `commit-reports` also pushes on a `pull_request` run and from a branch that isn't protected. A pull request run pushes under `<object-key>/<pr-branch>/`, its head branch, such as `gateway-firmware/feat_login/`, so each pull request adds a directory and a commit to `reports-branch`. To keep that branch for release evidence, turn `commit-reports` on only in the workflows that gate releases, or leave pull requests out with an expression:

```yaml
          commit-reports: ${{ github.event_name != 'pull_request' }}
```

Add `issues: write` and `issue-on-fail: 'true'` for both. If you protect `reports-branch` with a ruleset, let the token's actor push to it. A pull request from a fork gets a read-only token, so its push fails with a warning.

A public repository's reports branch would show the blocking CVEs, the SBOM and the VEX to anyone, so the gate pushes none there unless `public-reports` is `'true'`. It pushes over HTTPS only (plain http with `EXEIN_GATE_ALLOW_HTTP: '1'`, as above). git gets the token as an `http.extraheader` from its environment, as `actions/checkout` sends it, so it is in neither the remote URL nor a command line, and the step masks it in the log. A push that fails is a warning, and the step's result stays the gate's.

### The version of a scan

A scan can record the version it scanned: a label, a commit and an image digest. The `label`, `commit` and `digest` inputs pass them to `analyzer scan new` as `--label`, `--commit` and `--digest`, each only when set. The flags need Analyzer CLI v1.2.0 or later, the default `cli-version`. An older CLI, such as v1.1.0, refuses them, and the step fails.

Without `label`, the CLI records the branch, or the pull request's branch on a pull request event. Without `commit`, it records the runner's `GITHUB_SHA`. On a `pull_request` event, `GITHUB_SHA` is the merge commit GitHub makes for the run, not a commit of the branch. So on `pull_request` and `pull_request_target` events, the action gives the CLI the pull request's head commit as `GITHUB_SHA` instead, the commit the gate and its comment are about. CLI v1.1.0 ignores it, so this also works with a `cli-version` pinned to v1.1.0.

```yaml
- uses: exein-io/analyzer-scan@v3
  with:
    api-key: ${{ secrets.ANALYZER_API_KEY }}
    gate: 'true'
    object-key: gateway-firmware
    scan-type: linux
    file-path: build/firmware.tar.gz
    label: v1.2.0
```

### How the gate decides

With the default `fail-on: fix-now`, a fix-now CVE blocks: see [Gate on fix-now](#gate-on-fix-now). With a severity, a CVE blocks when it is at `fail-on` or above and reachable or unresolved. Reachable means exploitable. Unresolved means in triage or not classified yet. A CVE whose VEX state is `not_affected`, `resolved`, `resolved_with_pedigree` or `false_positive` is unreachable and never blocks. Neither does a CVE with no critical, high, medium or low rating. The blocking count matches a jq filter over the downloaded VEX that counts the CVEs at `fail-on` or above in none of those four states.

#### Gate on fix-now

With `fail-on: fix-now`, the default since v3, the gate counts the scan's fix-now CVEs instead of a severity: the reachable ones that are also dangerous, in CISA KEV or with a high EPSS score. Any fix-now CVE fails the gate, whatever its severity. Severities are not gated, so the table shows `not gated` in each row, and the summary and the pull request comment give the fix-now count, with its split per severity when the server sends one.

```yaml
- uses: exein-io/analyzer-scan@v3
  with:
    api-key: ${{ secrets.ANALYZER_API_KEY }}
    gate: 'true'
    object-key: gateway-firmware
    scan-type: linux
    file-path: build/firmware.tar.gz
    fail-on: fix-now # the default since v3
```

`fix-now` needs Analyzer CLI v1.2.0 or later, the default `cli-version`, and a server that sends the fix-now count. An older CLI refuses `--fail-on fix-now`. On a server that sends no fix-now count, the CLI waits for the scan to finish and its classification to settle, which can take hours, and then can't decide. Either way, the gate exits 2 and the step fails with the CLI's error as a gate with no result, not as a failed gate: no `scan-status` is set. A scan that ended `error` or `canceled` is the exception: it fails the gate on its status alone, with `scan-status` set and `blocking` empty. On such a server, gate on a severity, such as `fail-on: critical`.

#### Fail on new CVEs against a base scan

With `fail-on-new` and `base-scan`, the gate also compares the scan with a base scan of the same object, such as the scan of the last release, and fails on a new CVE at `fail-on-new` or above that is reachable or unresolved (RFC D6, ADR D-083). A CVE the base scan already had doesn't fail it. The two inputs go together, and the action passes them to `analyzer scan gate` as `--fail-on-new` and `--base-scan`. `fail-on` still applies, so `fail-on: none` with `fail-on-new: high` fails only on new high and critical CVEs.

```yaml
- uses: exein-io/analyzer-scan@v3
  id: gate
  with:
    api-key: ${{ secrets.ANALYZER_API_KEY }}
    gate: 'true'
    object-key: gateway-firmware
    scan-type: linux
    file-path: build/firmware.tar.gz
    fail-on-new: high
    base-scan: ${{ vars.LAST_RELEASE_SCAN_ID }}

- run: 'echo "${{ steps.gate.outputs.new-blocking }} new critical or high CVEs"'
```

The step sets `new`, `fixed` and `remaining`, the CVEs only in the scan, only in the base scan, and in both, and `new-blocking`, the new ones that fail the gate. The job summary and the pull request comment get a line such as:

> New critical/high: **1** against base scan `3333…` (all severities: 3 new, 2 fixed, 7 remaining).

Without a comparison the outputs are empty and the line is left out. The comparison needs Analyzer CLI v1.2.0 or later, and a server with the CVE comparison. Both scans must be of the same object. The base scan is named by its id: the action doesn't look up the last release itself.

Docker images are classified for reachability as firmware is, so the default `fail-on: fix-now` gates them too. On the dev platform, an `alpine:3.12.0` image had 9 fix-now CVEs and failed the gate.

The gate decides on final counts only, after the scan finished and its classification settled.

A scan that ended in `error` or was `canceled` fails the gate, whatever its counts. The gate still reads the counts as they stand, downloads what the scan has, and sets its outputs.

A CVE analysis of a large image takes hours. A Home Assistant image took 3 to 5 hours. The CLI waits and retries: it polls less often while nothing changes, and rides out outages of up to 15 minutes in a row, such as a platform deploy. `timeout` counts from the start of the step, upload included. When it runs out, the step fails with `scan-id` set, so a later run can gate that scan.

| Outcome | The step |
|---|---|
| The gate passed | succeeds |
| The gate failed: blocking CVEs, a scan that ended `error` or `canceled`, or a missing SBOM or VEX | fails with the reasons. The outputs are set, and the job summary has the counts |
| No result: a refused API key, a refused upload, a scan that gets no CVE counts, `fail-on: fix-now` with a CLI or server that has no fix-now count, or the timeout | fails with the CLI's error. `scan-id` is set once the scan exists. After a timeout, the error says how to gate the scan later |

The SBOM, VEX and report land in the working directory, or the config file's `out-dir`, as `<scan-id>-sbom.json`, `<scan-id>-vex.json` and `<scan-id>-report.pdf`. The SBOM and VEX are the release's evidence, so the gate fails when either is missing. The PDF report can lag while it renders, or while the scan has no score yet, and the CLI waits for it until `timeout`. A missing PDF report only warns, since a scan that gets no score gets no report. The summary says which file is missing and why.

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `api-key` | yes | — | Exein Analyzer API key |
| `api-url` | no | `https://analyzer.exein.io/api/` | API root, ending in `/api`, for on-prem deployments. The `/api/v2` form works too. The CLI downloads from `<api root>/releases/` |
| `object-id` | one of the two, unless `scan-id` | — | UUID of the object to upload to |
| `object-key` | one of the two, unless `scan-id` | — | Key of the object to upload to, made when the key is new. With `gate: 'true'` and no `file-path` or `scan-type`, the object whose latest scan of the commit the gate [gates without an upload](#gate-in-another-job-by-object-key) (CLI v1.2.0 or later). Lowercase letters and digits in words joined by single hyphens, at most 63 characters, such as `gateway-firmware-arm64` |
| `object-name` | no | the key | Name of the object when `object-key` is new |
| `scan-type` | yes, to upload | — | `docker` or `linux`. Not with `scan-id`, nor to [gate by object key](#gate-in-another-job-by-object-key) |
| `file-path` | yes, to upload | — | Path to the image. Not with `scan-id`, nor to [gate by object key](#gate-in-another-job-by-object-key) |
| `build-vex` | no | — | Path to the [build's CycloneDX VEX](#send-the-builds-vex), one JSON object of at most 64 MiB, sent before the image. A CVE it marks `not_affected` or `resolved` counts as unreachable. Not with `scan-id` |
| `label` | no | — | Version label the scan records, such as `v1.2.0` or the branch. Passed to `analyzer scan new` only when set, and needs CLI v1.2.0 or later ([version support](#the-version-of-a-scan)). To [gate by object key](#gate-in-another-job-by-object-key), the label the scan must have. Not with `scan-id` |
| `commit` | no | the pull request's head on a pull request event | Commit the scan records. See [the version of a scan](#the-version-of-a-scan). To [gate by object key](#gate-in-another-job-by-object-key), the commit whose scan to gate. Not with `scan-id` |
| `digest` | no | — | Image digest the scan records, such as `sha256:…`. Passed to `analyzer scan new` only when set, and needs CLI v1.2.0 or later ([version support](#the-version-of-a-scan)). Not with `scan-id` |
| `cli-version` | no | `v1.2.0` | [Analyzer CLI](https://github.com/exein-io/homebrew-tools) release to run. v3 of this action needs CLI v1. An older CLI than v1.2.0 refuses the inputs that need it: see [CLI versions](#cli-versions) |
| `timeout` | no | unset: the [config file's](#configure-with-exein-ci-configtoml), else `1h` | How long the step waits for the scan, counted from its start, such as `5h30m`, `90m` or `45s`. Passed to the gate only when set, and then it wins over the config file. Read by the gate, and by `gate: status`, which waits 20m at most. `gate: false` doesn't wait. Keep it under the job's `timeout-minutes`, so the step can report the scan id. Out of time, the gate fails with no decision; a long scan raises it here or in the file's `[gate] timeout` |

Release gate inputs:

| Input | Required | Default | Description |
|---|---|---|---|
| `gate` | no | `false` | `false` only uploads the image, for a later gate with `scan-id`. `true` runs the [release gate](#release-gate). `status` [checks the scan](#check-a-scan) of `scan-id`, and fails only when it can't read it |
| `scan-id` | with `gate: status` | — | Gate this scan made earlier instead of uploading an image, with `gate: 'true'`. The scan to check, with `gate: status` |
| `fail-on` | no | unset: the [config file's](#configure-with-exein-ci-configtoml), else `fix-now` | What blocks. Passed to the gate only when set, and then it wins over the config file. [`fix-now`](#gate-on-fix-now), the default since v3, blocks on any fix-now CVE, whatever its severity, and needs CLI v1.2.0 or later and a server that sends the fix-now count: an older one gives no result. `critical` (the default of v2), `high`, `medium` or `low`: the lowest severity that blocks. `none` reports only, for pipelines that gate on something else: no CVE fails the step, and `blocking` is `0`. Read only by `gate: 'true'` |
| `config` | no | `exein-ci-config.toml` in the workspace, when there is one | Path to the [config file](#configure-with-exein-ci-configtoml), passed as `--config`. The step fails when it does not exist. Needs CLI v1.2.0 or later. Read only by `gate: 'true'` |
| `junit` | no | — | Path to write a [JUnit XML report](#a-junit-report) of the decision to, for a test-reporter action. Written whether the gate passes, fails or gives no result. Needs CLI v1.2.0 or later. Read only by `gate: 'true'` |
| `markdown` | no | — | Path to write a [Markdown report](#a-markdown-report) of the decision to, for an issue, a release or a commit. Written whether the gate passes, fails or gives no result. Needs CLI v1.2.0 or later. Read only by `gate: 'true'` |
| `find-timeout` | no | the CLI's, `2m` | [Gate by object key](#gate-in-another-job-by-object-key): how long the CLI looks again for the scan of the commit while it is not listed yet. `0` looks once. Needs CLI v1.2.0 or later |
| `fail-on-new` | no | — | With `base-scan`, [fail on a new CVE](#fail-on-new-cves-against-a-base-scan) at this severity or above that is reachable or unresolved: `critical`, `high`, `medium` or `low`. Empty, the default, compares nothing. Needs CLI v1.2.0 or later. Read only by `gate: 'true'` |
| `base-scan` | with `fail-on-new` | — | Id of the scan to compare with, of the same object. Needs CLI v1.2.0 or later. Read only by `gate: 'true'` |
| `pr-comment` | no | `true` | On a `pull_request` event, [comment the gate's result](#pull-request-comment) on the pull request, one comment per object, updated on each run. `false` turns it off. Read only by `gate: 'true'` |
| `github-token` | no | `${{ github.token }}` | Token for the pull request comment, which needs `pull-requests: write`, the issue, which needs `issues: write`, and the reports commit, which needs `contents: write` |
| `issue-on-fail` | no | `false` | [Open an issue when the gate fails](#an-issue-when-the-gate-fails), or comment on the object's open one; comment on it and close it when the gate passes. Only from a protected branch or a tag, and only in a private repository unless `public-issues` is `'true'`. Read only by `gate: 'true'` |
| `issue-label` | no | `exein-gate` | The issue's label; the gate finds the open issue by it |
| `public-issues` | no | `false` | Let `issue-on-fail` file its issue in a public repository too, where it shows the blocking CVEs to anyone |
| `commit-reports` | no | `false` | On a decision, [commit the gate's reports](#the-reports-in-the-repository) to `reports-branch` under `<object-key>/<label>/`, or `<object-key>/tags/<label>/` for a run on a tag, with `[skip ci]`. Also on a pull request, under `<object-key>/<pr-branch>/`. Only in a private repository unless `public-reports` is `'true'`. Read only by `gate: 'true'` |
| `reports-branch` | no | `exein-reports` | The branch `commit-reports` pushes to, made on the first push with no history of its own |
| `public-reports` | no | `false` | Let `commit-reports` push in a public repository too, where the branch shows the blocking CVEs, the SBOM and the VEX to anyone |

The gate always downloads the SBOM, VEX and report.

### CLI versions

The action runs the Analyzer CLI release of `cli-version`, `v1.2.0` by default. These inputs need that release or a later one. An older CLI refuses their flags, and the step fails with its error, as a gate with no result:

| Input | CLI flag | Needs |
|---|---|---|
| `label`, `commit`, `digest` | `scan new --label`, `--commit`, `--digest` | CLI v1.2.0 |
| `fail-on: fix-now`, the default since v3 | `scan gate --fail-on fix-now` | CLI v1.2.0, and a server that sends the fix-now count |
| `fail-on-new` and `base-scan` | `scan gate --fail-on-new --base-scan` | CLI v1.2.0, and a server with the CVE comparison |
| `config`, or an `exein-ci-config.toml` in the workspace | `scan gate --config` | CLI v1.2.0 |
| `junit` | `scan gate --junit` | CLI v1.2.0 |
| `markdown` | `scan gate --markdown` | CLI v1.2.0 |
| `object-key` without `file-path` and `scan-type`, and `find-timeout` | `scan gate --object-key --find-timeout` | CLI v1.2.0 |

Every other input works with CLI v1.0.0 and later. To pin an older CLI, set `fail-on` to a severity, such as `critical`, and leave the inputs above unset. The `commit` default on a pull request (the head commit as `GITHUB_SHA`) is the exception: an older CLI ignores it.

The action checks the CLI before it runs it. It downloads `analyzer-<target>.sha256`, which the release publishes next to the archive, or else `analyzer-<target>.tar.gz.sha256`, with the same API key, and compares the archive's sha256 with it before extracting it. On a mismatch the step fails and the CLI never runs. The step also fails when it can't download the checksum. The platform answers 500 both for a missing file and when it has trouble, so rerun the job first. The releases published before checksums, v1.0.0 and v1.1.0, have none on the platform. To run one of them unchecked, set `ANALYZER_CLI_ALLOW_UNVERIFIED: '1'` in the step's `env`; the step then warns instead of failing. A mismatch fails the step even then.

## Outputs

| Output | Description |
|---|---|
| `scan-id` | UUID of the created scan |
| `scan-url` | Direct link to scan results in the Analyzer UI |
| `report-path` | Gate: path to the downloaded PDF report |
| `sbom-path` | Gate: path to the downloaded SBOM JSON |
| `object-id` | UUID of the object |
| `vex-path` | Gate: path to the downloaded VEX JSON |
| `cve-counts` | Gate: the CVE counts, as JSON: `all`, `reachable`, `unreachable` and `unresolved` per severity, with `classification` and `settled` |
| `blocking` | Gate: number of blocking CVEs (with `fail-on: fix-now`, the fix-now CVEs), empty when the scan has no counts, or with `fail-on: fix-now` when the server sends no fix-now count. The step's outcome is the decision: a failed scan or a missing SBOM or VEX fails the gate with `blocking` at `0` |
| `fix-now` | Gate: number of [fix-now CVEs](#gate-on-fix-now), reachable and dangerous, whatever `fail-on` is. Empty when the server sends no fix-now count |
| `ignored` | Gate: number of CVEs the [ignore list](#configure-with-exein-ci-configtoml) of the config file cleared, which would have blocked otherwise. `blocking` counts after it. Empty from a CLI that sends no ignore list |
| `new` | Gate with [`fail-on-new`](#fail-on-new-cves-against-a-base-scan): number of CVEs in the scan and not in `base-scan`, at any severity. Empty when no comparison ran |
| `fixed` | Gate with `fail-on-new`: number of CVEs in `base-scan` and no longer in the scan. Empty when no comparison ran |
| `remaining` | Gate with `fail-on-new`: number of CVEs in both scans. Empty when no comparison ran |
| `new-blocking` | Gate with `fail-on-new`: number of new CVEs at `fail-on-new` or above that are reachable or unresolved, the ones that fail the gate. Empty when no comparison ran |
| `scan-status` | Gate and `gate: status`: the scan's status, `pending`, `in-progress`, `success`, `error` or `canceled` |
| `finished` | `gate: status`: `'true'` once the scan ended in `success`, `error` or `canceled`, `'false'` while it runs |

## Analyses

A scan runs the analyses the Analyzer API picks for its image type. The action and the CLI don't choose them.

## License

Apache-2.0
