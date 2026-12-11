import * as core from '@actions/core';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { spawnCli } from './analyzer.js';
import { installAnalyzerCli } from './cli.js';
import { prCommenter, pullRequestHeadSha } from './comment.js';
import { configFileInPlay, runMode, type Deps } from './gate.js';
import { parseGateOutputs, parseInputs, parsePrComment } from './inputs.js';
import {
  cveListHeldBack,
  defaultMarkdownPath,
  gateOutputs,
  privateRepository,
  scanVersion,
} from './outputs.js';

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
    // Where the action and the CLI look for exein-ci-config.toml: the CLI runs here too.
    const configLookup = {
      workdir: process.cwd(),
      fileExists: fs.existsSync,
      ...(process.env.ANALYZER_CI_CONFIG ? { configEnv: process.env.ANALYZER_CI_CONFIG } : {}),
    };
    // The issue and the reports commit, also only from the gate.
    let outputs: ReturnType<typeof gateOutputs>;
    // Only the gate lists CVEs.
    let heldBack: Deps['cveListHeldBack'] = async () => undefined;
    if (inputs.mode === 'gate') {
      const wanted = parseGateOutputs(core.getInput);
      const privateRepo = privateRepository({ payload, env: process.env, getInput: core.getInput });
      heldBack = cveListHeldBack(wanted.publicCveList, process.env.GITHUB_REPOSITORY ?? '', privateRepo);
      const tempDir = path.join(process.env.RUNNER_TEMP || os.tmpdir(), `exein-analyzer-gate-${process.pid}`);
      const markdown = defaultMarkdownPath(inputs, wanted, configFileInPlay(inputs, configLookup), tempDir);
      if (markdown) {
        inputs.markdown = markdown;
      }
      outputs = gateOutputs({
        outputs: wanted,
        payload,
        env: process.env,
        getInput: core.getInput,
        log: core,
        setSecret: core.setSecret,
        ...(inputs.markdown ? { markdown: inputs.markdown } : {}),
        ...(inputs.junit ? { junit: inputs.junit } : {}),
        version: scanVersion('scanId' in inputs.target ? {} : inputs.target, process.env, payload),
        tempDir,
        privateRepo,
      });
    }

    const analyzerPath = installAnalyzerCli(inputs.cliVersion, inputs.apiKey, inputs.apiUrl, core);
    const deps: Deps = {
      cli: spawnCli(analyzerPath, core.info),
      log: core,
      setOutput: core.setOutput,
      writeSummary: async (markdown) => {
        if (process.env.GITHUB_STEP_SUMMARY) {
          await core.summary.addRaw(markdown).write();
        }
      },
      ...configLookup,
      readText: (file) => {
        try {
          return fs.readFileSync(file, 'utf8');
        } catch {
          return undefined;
        }
      },
      now: Date.now,
      setFailed: core.setFailed,
      ...(prComment ? { prComment } : {}),
      ...(outputs ? { gateOutputs: outputs } : {}),
      cveListHeldBack: heldBack,
    };

    await runMode(inputs, deps);
  } catch (error) {
    core.setFailed(error instanceof Error ? error.message : String(error));
  }
}

main();
