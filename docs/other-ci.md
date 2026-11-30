# GitLab CI and Jenkins

Outside GitHub, run the [Analyzer CLI](https://github.com/exein-io/homebrew-tools) directly. The [GitHub Action](../README.md) runs the same two commands:

1. `analyzer scan new --object-key <key> --file <image> --type docker|linux` uploads the image and starts a scan. With `--format json` it prints `{"id", "object-id", "url", "reused"}`.
2. `analyzer scan gate --scan <id> --fail-on <severity|fix-now> --out-dir <dir>` waits for the scan, downloads `<scan-id>-sbom.json`, `<scan-id>-vex.json` and `<scan-id>-report.pdf` into `<dir>`, and decides.

The CLI reads the API key from `ANALYZER_API_KEY` and the API root from `ANALYZER_URL`. Keep the key in a masked CI secret. The platform serves each CLI release at `<api root>/releases/analyzer-cli/<version>/analyzer-<target>.tar.gz`, behind the same API key. Pin the version, as the action does with `cli-version`. The builds are `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin` and `aarch64-apple-darwin`, so a Linux runner needs glibc (Debian or Ubuntu, not Alpine).

`scan gate` exits with the decision:

| Exit code | Meaning |
|---|---|
| 0 | The gate passed |
| 1 | The gate failed: blocking CVEs, a scan that ended `error` or `canceled`, or a missing SBOM or VEX |
| 2 | No result: a refused key or upload, an outage that outlasted the retries, or the timeout. The scan id is in the error, so a later job can gate that scan |

Any non-zero exit fails the job. Keep `--timeout` under the job's own timeout, so the CLI reports the scan id before the runner stops it. The snippets keep the evidence as artifacts whether the gate passed or not.

## GitLab CI

Add `ANALYZER_API_KEY` as a masked CI/CD variable (Settings > CI/CD > Variables).

```yaml
analyzer-gate:
  stage: test
  image: debian:bookworm-slim
  needs: [build] # the job that writes build/firmware.tar.gz as an artifact
  timeout: 6h
  variables:
    ANALYZER_URL: https://analyzer.exein.io/api
    ANALYZER_CLI_VERSION: v1.1.0
  before_script:
    - apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates curl jq
    - mkdir -p /opt/analyzer
    - >
      curl -fsSL -o /tmp/analyzer.tar.gz -H "Authorization: Bearer $ANALYZER_API_KEY"
      "$ANALYZER_URL/releases/analyzer-cli/$ANALYZER_CLI_VERSION/analyzer-x86_64-unknown-linux-gnu.tar.gz"
    - tar xzf /tmp/analyzer.tar.gz -C /opt/analyzer
    - export PATH="/opt/analyzer:$PATH"
  script:
    - >
      analyzer scan new --object-key gateway-firmware --file build/firmware.tar.gz
      --type linux --format json > scan.json
    - SCAN_ID=$(jq -r .id scan.json)
    - echo "Analyzer scan $SCAN_ID at $(jq -r .url scan.json)"
    # Exit 0: passed. 1: failed. 2: no result. Any non-zero fails the job.
    - analyzer scan gate --scan "$SCAN_ID" --fail-on high --timeout 5h30m --out-dir evidence
  artifacts:
    when: always
    paths:
      - evidence/
```

## Jenkins

Add the API key as a "Secret text" credential, here with the id `analyzer-api-key`. The agent needs `curl`, `jq` and `tar`.

```groovy
pipeline {
  agent any
  options {
    timeout(time: 6, unit: 'HOURS')
  }
  environment {
    ANALYZER_URL = 'https://analyzer.exein.io/api'
    ANALYZER_CLI_VERSION = 'v1.1.0'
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
          curl -fsSL -o analyzer.tar.gz -H "Authorization: Bearer $ANALYZER_API_KEY" \
            "$ANALYZER_URL/releases/analyzer-cli/$ANALYZER_CLI_VERSION/analyzer-x86_64-unknown-linux-gnu.tar.gz"
          tar xzf analyzer.tar.gz -C "$WORKSPACE/.analyzer"
          export PATH="$WORKSPACE/.analyzer:$PATH"

          analyzer scan new --object-key gateway-firmware --file build/firmware.tar.gz \
            --type linux --format json > scan.json
          SCAN_ID=$(jq -r .id scan.json)
          echo "Analyzer scan $SCAN_ID at $(jq -r .url scan.json)"

          # Exit 0: passed. 1: failed. 2: no result. Any non-zero fails the stage.
          analyzer scan gate --scan "$SCAN_ID" --fail-on high --timeout 5h30m --out-dir evidence
        '''
      }
      post {
        always {
          archiveArtifacts artifacts: 'evidence/*', allowEmptyArchive: true
        }
      }
    }
  }
}
```

Single quotes around the `sh` script keep Groovy from interpolating the key into the script, so the shell reads it from the environment. On an `aarch64` runner, download `analyzer-aarch64-unknown-linux-gnu.tar.gz`. For an object by its UUID, pass `--object <uuid>` instead of `--object-key`. For the build's VEX, add `--vex <file>` to `scan new`. A GitLab merge request comment is not built yet.
