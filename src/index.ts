import * as core from '@actions/core';
import * as fs from 'fs';
import { spawnCli } from './analyzer.js';
import { installAnalyzerCli } from './cli.js';
import { prCommenter, pullRequestHeadSha } from './comment.js';
import { runMode, type Deps } from './gate.js';
import { parseInputs, parsePrComment } from './inputs.js';

function readEventPayload(): unknown {
  const file = process.env.GITHUB_EVENT_PATH;
  if (!file) {
    return undefined;
  }
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return undefined;
  }
}

async function main() {
  try {
    const payload = readEventPayload();
    const inputs = parseInputs(core.getInput, {
      headSha: pullRequestHeadSha(process.env.GITHUB_EVENT_NAME, payload),
    });
    core.setSecret(inputs.apiKey);
    // Only the gate comments, so only the gate reads pr-comment and github-token.
    const prComment =
      inputs.mode === 'gate'
        ? prCommenter({
            enabled: parsePrComment(core.getInput),
            payload,
            env: process.env,
            getInput: core.getInput,
            log: core,
            setSecret: core.setSecret,
          })
        : undefined;

    const analyzerPath = installAnalyzerCli(inputs.cliVersion, inputs.apiKey, inputs.apiUrl, core.info);
    const deps: Deps = {
      cli: spawnCli(analyzerPath, core.info),
      log: core,
      setOutput: core.setOutput,
      writeSummary: async (markdown) => {
        if (process.env.GITHUB_STEP_SUMMARY) {
          await core.summary.addRaw(markdown).write();
        }
      },
      // The CLI runs here too, so it finds exein-ci-config.toml where the action looks for it.
      workdir: process.cwd(),
      fileExists: fs.existsSync,
      ...(process.env.ANALYZER_CI_CONFIG ? { configEnv: process.env.ANALYZER_CI_CONFIG } : {}),
      now: Date.now,
      setFailed: core.setFailed,
      ...(prComment ? { prComment } : {}),
    };

    await runMode(inputs, deps);
  } catch (error) {
    core.setFailed(error instanceof Error ? error.message : String(error));
  }
}

main();
