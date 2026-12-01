# GitLab CI and Jenkins

Outside GitHub, run the [Analyzer CLI](https://github.com/exein-io/homebrew-tools) directly. The [GitHub Action](../README.md) runs the same two commands:

1. `analyzer scan new --object-key <key> --file <image> --type docker|linux` uploads the image and starts a scan. With `--format json` it prints `{"id", "object-id", "url", "reused"}`.
2. `analyzer scan gate --scan <id> --fail-on fix-now --out-dir <dir> --junit <dir>/junit.xml` waits for the scan, downloads `<scan-id>-sbom.json`, `<scan-id>-vex.json` and `<scan-id>-report.pdf` into `<dir>`, decides, and writes the decision as a JUnit XML report.

The snippets need Analyzer CLI v1.2.0 or later: it is the first release with `--fail-on fix-now`, `--junit` and the version of a scan (`--label`, `--commit`, `--digest`, read from the CI's own variables when not given). `fix-now` fails on a CVE that is reachable and in CISA KEV or above the EPSS threshold, whatever its severity. On a server that does not send the fix-now count yet, the gate exits 2: gate on a severity there, such as `--fail-on critical`.

The CLI reads the API key from `ANALYZER_API_KEY` and the API root from `ANALYZER_URL`. Keep the key in a masked CI secret. The platform serves each CLI release at `<api root>/releases/analyzer-cli/<version>/analyzer-<target>.tar.gz`, behind the same API key. Pin the version, as the action does with `cli-version`. The builds are `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin` and `aarch64-apple-darwin`, so a Linux runner needs glibc (Debian or Ubuntu, not Alpine).

## The `.sha256` check

Next to each archive, the release has its checksum, `analyzer-<target>.sha256`, one line `<sha256>  analyzer-<target>.tar.gz`. The snippets download both and run `sha256sum -c`, so a corrupted or swapped archive stops the job before the CLI runs. Keep the archive's own name when you download it, since the line names it. The platform answers a release file that does not exist with 500, not 404, so `curl -f` fails either way. The GitLab template asks the release listing (`<api root>/releases`) first and checks the archive only when the release lists a checksum.

## Exit codes

`scan gate` exits with the decision:

| Exit code | Meaning |
|---|---|
| 0 | The gate passed |
| 1 | The gate failed: blocking CVEs, a scan that ended `error` or `canceled`, or a missing SBOM or VEX |
| 2 | No result: a refused key or upload, an outage that outlasted the retries, a server with no fix-now count, or the timeout. The scan id is in the error, so a later job can gate that scan |

Any non-zero exit fails the job. Keep `--timeout` under the job's own timeout, so the CLI reports the scan id before the runner stops it. The CLI writes the JUnit report on each of the three exits, and the snippets keep it and the evidence as artifacts whether the gate passed or not.

## GitLab CI

The CLI has a GitLab CI template, `clients/analyzer-cli/ci/gitlab/analyzer-gate.gitlab-ci.yml` in the ombrello repository, with a README next to it. It downloads a pinned CLI, checks its `.sha256`, runs the two commands with `--fail-on fix-now` and `--junit`, and keeps the evidence. That repository is private, so GitLab can't `include: remote:` it: copy the file into your project and include it as a local file, with its inputs:

```yaml
include:
  - local: ci/analyzer-gate.gitlab-ci.yml # copied from ombrello's clients/analyzer-cli/ci/gitlab/
    inputs:
      cli-version: v1.2.0
      object-key: gateway-firmware
      file: build/firmware.tar.gz
      type: linux
      needs: [build] # the job that writes build/firmware.tar.gz as an artifact
```

Copy it again when you raise `cli-version`, so the template and the CLI match.

### Inline

Without the template, a job of a few lines does the same. Add `ANALYZER_API_KEY` as a masked CI/CD variable (Settings > CI/CD > Variables).

```yaml
analyzer-gate:
  stage: test
  image: debian:bookworm-slim
  needs: [build] # the job that writes build/firmware.tar.gz as an artifact
  timeout: 6h
  variables:
    ANALYZER_URL: https://analyzer.exein.io/api
    ANALYZER_CLI_VERSION: v1.2.0
    ANALYZER_TARGET: x86_64-unknown-linux-gnu
  before_script:
    - apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates curl jq
    - mkdir -p /opt/analyzer && cd /opt/analyzer
    - |
      release="$ANALYZER_URL/releases/analyzer-cli/$ANALYZER_CLI_VERSION"
      for file in "analyzer-$ANALYZER_TARGET.tar.gz" "analyzer-$ANALYZER_TARGET.sha256"; do
        curl -fsSL -O -H "Authorization: Bearer $ANALYZER_API_KEY" "$release/$file"
      done
    - sha256sum -c "analyzer-$ANALYZER_TARGET.sha256"
    - tar xzf "analyzer-$ANALYZER_TARGET.tar.gz" && cd "$CI_PROJECT_DIR"
    - export PATH="/opt/analyzer:$PATH"
  script:
    - >
      analyzer scan new --object-key gateway-firmware --file build/firmware.tar.gz
      --type linux --format json > scan.json
    - SCAN_ID=$(jq -r .id scan.json)
    - echo "Analyzer scan $SCAN_ID at $(jq -r .url scan.json)"
    # Exit 0: passed. 1: failed. 2: no result. Any non-zero fails the job.
    - >
      analyzer scan gate --scan "$SCAN_ID" --fail-on fix-now --timeout 5h30m
      --out-dir evidence --junit evidence/junit.xml
  artifacts:
    when: always
    paths:
      - evidence/
    reports:
      junit: evidence/junit.xml
```

### In the merge request

For M1, the merge request's test summary widget is how the gate shows in GitLab. `artifacts:reports:junit` hands GitLab the JUnit report, and the widget lists the gate's test case, `scan gate --fail-on fix-now`, with the scan's link and the counts, and a failing test case per CVE that blocks the release, such as `CVE-2024-0001 (openssl)`, with its severity and why it is fix-now. A CVE keeps its test case's name from one pipeline to the next, so the widget can tell a CVE the target branch already fails on from a new one. The job needs no GitLab token: `ANALYZER_API_KEY` is its only secret.

## Jenkins

The CLI's Jenkins pipeline, in `clients/analyzer-cli/ci/jenkins/` of the ombrello repository, is being built. Copy it from there once it lands. Until then, use the pipeline below.

Add the API key as a "Secret text" credential, here with the id `analyzer-api-key`. The agent needs `curl`, `jq`, `tar` and `sha256sum`, and the [JUnit plugin](https://plugins.jenkins.io/junit/) for `junit`.

```groovy
pipeline {
  agent any
  options {
    timeout(time: 6, unit: 'HOURS')
  }
  environment {
    ANALYZER_URL = 'https://analyzer.exein.io/api'
    ANALYZER_CLI_VERSION = 'v1.2.0'
    ANALYZER_TARGET = 'x86_64-unknown-linux-gnu'
    ANALYZER_API_KEY = credentials('analyzer-api-key')
  }
  stages {
    stage('Build') {
      steps {
        sh './build.sh' // writes build/firmware.tar.gz
      }
    }
    stage('Analyzer gate') {
      steps {
        sh '''
          mkdir -p "$WORKSPACE/.analyzer"
          cd "$WORKSPACE/.analyzer"
          release="$ANALYZER_URL/releases/analyzer-cli/$ANALYZER_CLI_VERSION"
          for file in "analyzer-$ANALYZER_TARGET.tar.gz" "analyzer-$ANALYZER_TARGET.sha256"; do
            curl -fsSL -O -H "Authorization: Bearer $ANALYZER_API_KEY" "$release/$file"
          done
          sha256sum -c "analyzer-$ANALYZER_TARGET.sha256"
          tar xzf "analyzer-$ANALYZER_TARGET.tar.gz"
          cd "$WORKSPACE"
          export PATH="$WORKSPACE/.analyzer:$PATH"

          analyzer scan new --object-key gateway-firmware --file build/firmware.tar.gz \
            --type linux --format json > scan.json
          SCAN_ID=$(jq -r .id scan.json)
          echo "Analyzer scan $SCAN_ID at $(jq -r .url scan.json)"

          # Exit 0: passed. 1: failed. 2: no result. Any non-zero fails the stage.
          analyzer scan gate --scan "$SCAN_ID" --fail-on fix-now --timeout 5h30m \
            --out-dir evidence --junit evidence/junit.xml
        '''
      }
      post {
        always {
          junit testResults: 'evidence/junit.xml', allowEmptyResults: true
          archiveArtifacts artifacts: 'evidence/*', allowEmptyArchive: true
        }
      }
    }
  }
}
```

`junit` hands the report to the JUnit plugin, which shows the gate and each blocking CVE as a test result of the build, with the scan's link. A stage that stopped before the gate, such as on a failed download, has no report. `allowEmptyResults: true` keeps the plugin from reporting that a second time.

Single quotes around the `sh` script keep Groovy from interpolating the key into the script, so the shell reads it from the environment. On an `aarch64` runner, set `ANALYZER_TARGET` to `aarch64-unknown-linux-gnu`. For an object by its UUID, pass `--object <uuid>` instead of `--object-key`. For the build's VEX, add `--vex <file>` to `scan new`.
