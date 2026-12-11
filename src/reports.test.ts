import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { after, before, beforeEach, describe, it } from 'node:test';
import type { GateReport } from './analyzer.js';
import { DEFAULT_ISSUE_LABEL, type GateOutputsInputs } from './inputs.js';
import { gateOutputs, reportFiles, scanVersion } from './outputs.js';
import { basicAuth, gitAuthEnv, pathSegment, spawnGit, type GitRunner } from './reports.js';

const TOKEN = 'ghs_not-a-real-token';
const KEY = 'gateway-firmware';
const SERVER = 'https://github.test';
const REMOTE = `${SERVER}/acme/proj.git`;

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'reports-test-'));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));
const bare = path.join(tmp, 'proj.git');
const evidence = path.join(tmp, 'evidence');

const git = (...args: string[]) =>
  execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
const log = (branch = 'exein-reports') => {
  try {
    return git('--git-dir', bare, 'log', '--format=%s%n%b', branch);
  } catch {
    return '';
  }
};
const subjects = (branch = 'exein-reports') => {
  try {
    return git('--git-dir', bare, 'log', '--format=%s', branch).split('\n');
  } catch {
    return [];
  }
};
const files = (branch = 'exein-reports') =>
  git('--git-dir', bare, 'ls-tree', '-r', '--name-only', branch).split('\n');

/** A repository with a workflow on main, and a branch whose name ends like the reports branch. */
function freshRemote() {
  fs.rmSync(bare, { recursive: true, force: true });
  git('init', '-q', '--bare', bare);
  const seed = path.join(tmp, 'seed');
  fs.rmSync(seed, { recursive: true, force: true });
  git('init', '-q', seed);
  fs.mkdirSync(path.join(seed, '.github/workflows'), { recursive: true });
  fs.writeFileSync(path.join(seed, '.github/workflows/ci.yaml'), 'on: push\n');
  git('-C', seed, 'add', '.');
  git('-C', seed, 'commit', '-qm', 'init');
  git('-C', seed, 'push', '-q', bare, 'HEAD:refs/heads/main', 'HEAD:refs/heads/ops/exein-reports');
}

/** The real git, with the GitHub URL sent to the local bare repository, and each command's argv and env kept. */
function recordingGit() {
  const calls: { args: string[]; env: Record<string, string> }[] = [];
  const run: GitRunner = (args, cwd, env) => {
    calls.push({ args, env });
    return spawnGit(
      args.map((a) => (a === REMOTE ? bare : a)),
      cwd,
      env,
    );
  };
  return { run, calls };
}

function decision(passed: boolean): GateReport {
  const file = (name: string) => path.join(evidence, name);
  return {
    'scan-id': 'scan-1',
    'object-id': 'object-1',
    url: 'https://analyzer.test/scans/scan-1',
    status: 'success',
    'fail-on': 'critical',
    passed,
    blocking: passed ? 0 : 1,
    'cve-counts': null,
    'no-counts-reason': null,
    'sbom-path': file('scan-1-sbom.json'),
    'vex-path': file('scan-1-vex.json'),
    // Missing, as when the PDF report lags: not committed.
    'report-path': null,
    failures: passed ? [] : ['1 blocking CVE'],
    warnings: [],
    'junit-path': file('junit.xml'),
    'markdown-path': file('report.md'),
  };
}

function writeEvidence(heading: string) {
  fs.mkdirSync(evidence, { recursive: true });
  fs.writeFileSync(path.join(evidence, 'report.md'), `# Exein Analyzer gate: ${heading}\n`);
  fs.writeFileSync(path.join(evidence, 'junit.xml'), '<testsuites/>\n');
  fs.writeFileSync(path.join(evidence, 'scan-1-sbom.json'), '{}\n');
  fs.writeFileSync(path.join(evidence, 'scan-1-vex.json'), '{}\n');
}

const OUTPUTS: GateOutputsInputs = {
  issueOnFail: false,
  issueLabel: DEFAULT_ISSUE_LABEL,
  publicIssues: false,
  commitReports: true,
  reportsBranch: 'exein-reports',
  publicReports: false,
  publicCveList: false,
};

const ENV: NodeJS.ProcessEnv = {
  GITHUB_EVENT_NAME: 'push',
  GITHUB_REF_NAME: 'v2.4.0',
  GITHUB_SHA: '0123abcd',
  GITHUB_REPOSITORY: 'acme/proj',
  GITHUB_SERVER_URL: SERVER,
  GITHUB_API_URL: 'https://api.github.test',
  GITHUB_RUN_ID: '42',
};

/** Runs the reports step on a decision, as the gate does. */
async function gate(
  passed: boolean | 'no decision',
  over: {
    env?: NodeJS.ProcessEnv;
    payload?: unknown;
    outputs?: Partial<GateOutputsInputs>;
    token?: string;
    /** The `label` input. */
    label?: string;
  } = {},
) {
  const out = { infos: [] as string[], warnings: [] as string[], secrets: [] as string[] };
  const recorder = recordingGit();
  const env = over.env ?? ENV;
  const payload = over.payload ?? { repository: { private: true } };
  const step = gateOutputs({
    outputs: { ...OUTPUTS, ...over.outputs },
    payload,
    env,
    getInput: (name) => (name === 'github-token' ? (over.token ?? TOKEN) : ''),
    log: { info: (m) => out.infos.push(m), warning: (m) => out.warnings.push(m) },
    setSecret: (s) => out.secrets.push(s),
    version: scanVersion({ label: over.label }, env, payload),
    tempDir: path.join(tmp, 'runner-temp'),
    git: recorder.run,
    fetch: (async () => assert.fail('asked the API')) as typeof fetch,
  });
  assert.ok(step);
  await step(KEY, passed === 'no decision' ? undefined : decision(passed));
  return { ...out, calls: recorder.calls };
}

describe('pathSegment', () => {
  it('keeps a label of letters, digits, dots, underscores and hyphens', () => {
    assert.equal(pathSegment('v2.4.0-rc_1'), 'v2.4.0-rc_1');
  });

  it('turns any other byte into _, as tr does', () => {
    assert.equal(pathSegment('release/2.4'), 'release_2.4');
    assert.equal(pathSegment('é'), '__');
  });

  it('starts no segment with a dot, and keeps 200 bytes', () => {
    assert.equal(pathSegment('..'), '_..');
    assert.equal(pathSegment('a'.repeat(300)).length, 200);
  });
});

describe('scanVersion', () => {
  it('takes the branch and GITHUB_SHA, as the CLI does', () => {
    assert.deepEqual(scanVersion({}, ENV, {}), { label: 'v2.4.0', commit: '0123abcd' });
  });

  it("takes the pull request's head on a pull request event", () => {
    const payload = { pull_request: { head: { ref: 'feat/x', sha: 'beef' } } };
    const env = { ...ENV, GITHUB_EVENT_NAME: 'pull_request', GITHUB_REF_NAME: '7/merge' };
    assert.deepEqual(scanVersion({}, env, payload), { label: 'feat/x', commit: 'beef' });
  });

  it('takes the inputs first', () => {
    assert.deepEqual(scanVersion({ label: 'v9', commit: 'c0ffee' }, ENV, {}), {
      label: 'v9',
      commit: 'c0ffee',
    });
    assert.deepEqual(scanVersion({ defaultCommit: 'head' }, ENV, {}).commit, 'head');
  });
});

describe('reportFiles', () => {
  before(() => writeEvidence('failed'));

  it('takes scan.json and each report the gate wrote', () => {
    const names = reportFiles(decision(false)).map((f) => f.name);
    assert.deepEqual(names, ['scan.json', 'scan-1-sbom.json', 'scan-1-vex.json', 'junit.xml', 'report.md']);
  });

  it("writes scan.json with the scan's id, object id and link", () => {
    const [scan] = reportFiles(decision(false));
    assert.ok('content' in scan);
    assert.deepEqual(JSON.parse(scan.content), {
      id: 'scan-1',
      'object-id': 'object-1',
      url: 'https://analyzer.test/scans/scan-1',
    });
  });

  it("takes the inputs' paths only from a CLI that names no such path, never an earlier run's file", () => {
    const md = path.join(evidence, 'report.md');
    const xml = path.join(evidence, 'junit.xml');
    const notWritten = { ...decision(false), 'junit-path': null, 'markdown-path': null };
    const older = { ...decision(false), 'junit-path': undefined, 'markdown-path': undefined };
    const names = (r: GateReport) => reportFiles(r, md, xml).map((f) => f.name);
    assert.deepEqual(names(notWritten), ['scan.json', 'scan-1-sbom.json', 'scan-1-vex.json']);
    assert.deepEqual(names(older), [
      'scan.json',
      'scan-1-sbom.json',
      'scan-1-vex.json',
      'junit.xml',
      'report.md',
    ]);
  });
});

describe('gitAuthEnv', () => {
  it('sends the token as a header for the remote host only, by environment', () => {
    assert.deepEqual(gitAuthEnv(REMOTE, TOKEN), {
      GIT_CONFIG_COUNT: '1',
      GIT_CONFIG_KEY_0: 'http.https://github.test/.extraheader',
      GIT_CONFIG_VALUE_0: `AUTHORIZATION: basic ${basicAuth(TOKEN)}`,
    });
    assert.equal(Buffer.from(basicAuth(TOKEN), 'base64').toString(), `x-access-token:${TOKEN}`);
  });

  it('sends nothing to a remote that is not http(s)', () => {
    assert.deepEqual(gitAuthEnv('/tmp/repo.git', TOKEN), {});
  });
});

describe('the reports step', () => {
  beforeEach(() => {
    freshRemote();
    writeEvidence('failed');
  });

  it('makes the branch on the first push, with no history of its own, under <object-key>/<label>/', async () => {
    const r = await gate(false);
    assert.deepEqual(r.warnings, []);
    assert.deepEqual(subjects(), ['Exein Analyzer gate failed: gateway-firmware v2.4.0 [skip ci]']);
    assert.match(
      log(),
      /Scan scan-1, commit 0123abcd, run https:\/\/github\.test\/acme\/proj\/actions\/runs\/42\./,
    );
    assert.deepEqual(files().sort(), [
      'gateway-firmware/v2.4.0/junit.xml',
      'gateway-firmware/v2.4.0/report.md',
      'gateway-firmware/v2.4.0/scan-1-sbom.json',
      'gateway-firmware/v2.4.0/scan-1-vex.json',
      'gateway-firmware/v2.4.0/scan.json',
    ]);
    assert.ok(r.infos.includes('Pushed the reports to exein-reports: gateway-firmware/v2.4.0/'));
    // ops/exein-reports, whose name ends like the branch, is not taken for it.
    assert.deepEqual(subjects('ops/exein-reports'), ['init']);
  });

  it('commits a new decision on top, and nothing on a rerun with the same files', async () => {
    await gate(false);
    writeEvidence('passed');
    await gate(true);
    assert.deepEqual(subjects(), [
      'Exein Analyzer gate passed: gateway-firmware v2.4.0 [skip ci]',
      'Exein Analyzer gate failed: gateway-firmware v2.4.0 [skip ci]',
    ]);
    const r = await gate(true);
    assert.equal(subjects().length, 2);
    assert.ok(r.infos.includes('The reports in gateway-firmware/v2.4.0 on exein-reports are unchanged.'));
  });

  it('puts a branch label in a folder of its own name', async () => {
    await gate(false, { env: { ...ENV, GITHUB_REF_NAME: 'release/2.4' } });
    assert.ok(files().includes('gateway-firmware/release_2.4/report.md'));
  });

  it('puts a tag run under <object-key>/tags/<label>/', async () => {
    const r = await gate(false, { env: { ...ENV, GITHUB_REF_TYPE: 'tag', GITHUB_REF: 'refs/tags/v2.4.0' } });
    assert.deepEqual(r.warnings, []);
    assert.deepEqual(subjects(), ['Exein Analyzer gate failed: gateway-firmware v2.4.0 [skip ci]']);
    assert.ok(files().includes('gateway-firmware/tags/v2.4.0/report.md'));
    assert.ok(r.infos.includes('Pushed the reports to exein-reports: gateway-firmware/tags/v2.4.0/'));
  });

  it('takes a run for a tag from GITHUB_REF when GITHUB_REF_TYPE is unset', async () => {
    await gate(false, { env: { ...ENV, GITHUB_REF: 'refs/tags/v2.4.0' } });
    assert.ok(files().includes('gateway-firmware/tags/v2.4.0/report.md'));
  });

  it('puts a tag run under tags/ also when the label input names the label', async () => {
    await gate(false, { env: { ...ENV, GITHUB_REF_TYPE: 'tag' }, label: 'release-2.4' });
    assert.deepEqual(subjects(), ['Exein Analyzer gate failed: gateway-firmware release-2.4 [skip ci]']);
    assert.ok(files().includes('gateway-firmware/tags/release-2.4/report.md'));
  });

  it("leaves the tag's directory alone on a branch named like the tag", async () => {
    await gate(false, { env: { ...ENV, GITHUB_REF_TYPE: 'tag', GITHUB_REF: 'refs/tags/v2.4.0' } });
    writeEvidence('passed');
    await gate(true, { env: { ...ENV, GITHUB_REF_TYPE: 'branch', GITHUB_REF: 'refs/heads/v2.4.0' } });
    const all = files();
    assert.ok(all.includes('gateway-firmware/v2.4.0/report.md'));
    const shown = (f: string) => git('--git-dir', bare, 'show', `exein-reports:${f}`);
    assert.equal(shown('gateway-firmware/tags/v2.4.0/report.md'), '# Exein Analyzer gate: failed');
    assert.equal(shown('gateway-firmware/v2.4.0/report.md'), '# Exein Analyzer gate: passed');
  });

  it('cannot reach tags/ from a branch named tags/<tag>', async () => {
    await gate(false, { env: { ...ENV, GITHUB_REF_TYPE: 'branch', GITHUB_REF_NAME: 'tags/v2.4.0' } });
    assert.deepEqual(
      files().filter((f) => f.endsWith('report.md')),
      ['gateway-firmware/tags_v2.4.0/report.md'],
    );
  });

  it('keeps every tag directory on a branch named tags, in any case', async () => {
    await gate(false, { env: { ...ENV, GITHUB_REF_TYPE: 'tag', GITHUB_REF: 'refs/tags/v2.4.0' } });
    for (const name of ['tags', 'Tags']) {
      writeEvidence('passed');
      await gate(true, { env: { ...ENV, GITHUB_REF_TYPE: 'branch', GITHUB_REF_NAME: name } });
    }
    assert.deepEqual(
      files()
        .filter((f) => f.endsWith('report.md'))
        .sort(),
      [
        'gateway-firmware/_Tags/report.md',
        'gateway-firmware/_tags/report.md',
        'gateway-firmware/tags/v2.4.0/report.md',
      ],
    );
  });

  it('commits nothing on no decision (exit 2)', async () => {
    const r = await gate('no decision');
    assert.deepEqual(r.calls, []);
    assert.deepEqual(subjects(), []);
  });

  it('warns when the push is refused, and commits nothing', async () => {
    const hooks = path.join(bare, 'refuse');
    fs.mkdirSync(hooks);
    fs.writeFileSync(path.join(hooks, 'pre-receive'), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
    git('--git-dir', bare, 'config', 'core.hooksPath', hooks);
    const r = await gate(false);
    assert.deepEqual(subjects(), []);
    assert.deepEqual(r.warnings, [
      'Could not push the reports to exein-reports: the push was refused. The token needs the contents: write permission',
    ]);
  });

  it('redoes a push another job beat on the new tip', async () => {
    const [a, b] = await Promise.all([
      gate(false, { env: { ...ENV, GITHUB_REF_NAME: 'a' } }),
      gate(false, { env: { ...ENV, GITHUB_REF_NAME: 'b' } }),
    ]);
    assert.deepEqual([...a.warnings, ...b.warnings], []);
    assert.equal(subjects().length, 2);
    assert.ok(files().includes('gateway-firmware/a/report.md'));
    assert.ok(files().includes('gateway-firmware/b/report.md'));
  });

  it('refuses a public repository unless public-reports is on', async () => {
    const payload = { repository: { private: false } };
    const r = await gate(false, { payload });
    assert.deepEqual(r.calls, []);
    assert.match(
      r.warnings[0],
      /^acme\/proj is public, .*\(public-reports: true allows it\): no reports pushed\.$/,
    );
    await gate(false, { payload, outputs: { publicReports: true } });
    assert.equal(subjects().length, 1);
  });

  it('sends the token over https only', async () => {
    const r = await gate(false, { env: { ...ENV, GITHUB_SERVER_URL: 'http://ghe.test' } });
    assert.deepEqual(r.calls, []);
    assert.match(r.warnings[0], /^http:\/\/ghe\.test\/acme\/proj\.git is not an https URL/);
  });

  it('warns without a token', async () => {
    const r = await gate(false, { token: '' });
    assert.deepEqual(r.calls, []);
    assert.deepEqual(r.warnings, ['commit-reports is on and github-token is empty: no reports pushed.']);
  });

  it('never puts the token on a command line, and masks its header', async () => {
    const r = await gate(false);
    assert.ok(r.calls.length > 0);
    for (const { args, env } of r.calls) {
      assert.ok(!args.some((a) => a.includes(TOKEN) || a.includes(basicAuth(TOKEN))), args.join(' '));
      assert.equal(env.GIT_CONFIG_VALUE_0, `AUTHORIZATION: basic ${basicAuth(TOKEN)}`);
    }
    assert.deepEqual(r.secrets, [TOKEN, basicAuth(TOKEN)]);
  });
});
