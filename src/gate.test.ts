import assert from 'node:assert/strict';
import * as path from 'path';
import { before, describe, it } from 'node:test';
import type {
  CliCall,
  CliRunner,
  CveCounts,
  CveTiers,
  FixNow,
  GateReport,
  IgnoredCve,
  NewScan,
  ScanStatus,
} from './analyzer.js';
import {
  renderComparisonLine,
  renderErrorSummary,
  renderStatusSummary,
  blockedSections,
  configFileInPlay,
  humanTime,
  reshapeBlocked,
  MAX_COMMENT_SUMMARY_BYTES,
  MAX_CVE_ROWS,
  renderSummary,
  runMode,
  type Deps,
} from './gate.js';
import { commentBody, MAX_COMMENT_LENGTH } from './comment.js';
import type { GateInputs, Inputs, ScanInputs, StatusInputs, Upload } from './inputs.js';

const OBJECT_ID = '11111111-1111-4111-8111-111111111111';
const SCAN_ID = '22222222-2222-4222-8222-222222222222';
const SCAN_URL = `https://analyzer.example.com/objects/${OBJECT_ID}/scans/${SCAN_ID}`;
const OUT_DIR = '/work';

const tiers = (t: Partial<CveTiers> = {}): CveTiers => ({
  all: 0,
  reachable: 0,
  unreachable: 0,
  unresolved: 0,
  ...t,
});

const counts = (c: Partial<CveCounts> = {}): CveCounts => ({
  classification: 'settled',
  settled: true,
  'checked-at': '2026-11-05T10:00:00Z',
  critical: tiers(),
  high: tiers(),
  medium: tiers(),
  low: tiers(),
  unknown: tiers(),
  ...c,
});

/** One high CVE that is reachable: blocks at fail-on high, not at critical. */
const ONE_HIGH = counts({ high: tiers({ all: 1, reachable: 1 }) });

const NEW_SCAN: NewScan = { id: SCAN_ID, 'object-id': OBJECT_ID, url: SCAN_URL };

/** What `scan status` prints. */
const scanStatus = (status: string, finished: boolean): ScanStatus => ({
  id: SCAN_ID,
  'object-id': OBJECT_ID,
  status,
  finished,
});

const EVIDENCE = {
  'sbom-path': `${OUT_DIR}/${SCAN_ID}-sbom.json`,
  'vex-path': `${OUT_DIR}/${SCAN_ID}-vex.json`,
  'report-path': `${OUT_DIR}/${SCAN_ID}-report.pdf`,
};

/** What `scan gate` prints for a scan that is done, with ONE_HIGH, at fail-on critical. */
const report = (r: Partial<GateReport> = {}): GateReport => ({
  'scan-id': SCAN_ID,
  'object-id': OBJECT_ID,
  url: SCAN_URL,
  status: 'success',
  'fail-on': 'critical',
  passed: true,
  blocking: 0,
  'cve-counts': ONE_HIGH,
  'no-counts-reason': null,
  ...EVIDENCE,
  failures: [],
  warnings: [],
  ...r,
});

/** What the CLI does for one command. */
interface Reply {
  code: number;
  /** Printed to stdout as JSON. */
  json?: unknown;
  /** Printed to stdout as it is, instead of `json`. */
  stdout?: string;
  /** How long the command runs, on the test's clock. */
  takesMs?: number;
}

const done = (json: unknown): Reply => ({ code: 0, json });
const gateFailed = (json: unknown): Reply => ({ code: 1, json });
const noResult = (error: string): Reply => ({ code: 2, json: { error } });

const CONNECTION = {
  apiKey: 'test-key',
  apiUrl: 'https://analyzer.example.com/api/',
  cliVersion: 'v1.2.0',
};

const BY_KEY: Upload = {
  object: { key: 'gateway-firmware', name: 'Gateway firmware' },
  scanType: 'linux',
  filePath: 'build/image.tar',
  buildVex: 'build/image.vex.json',
};

const BY_ID: Upload = { object: { id: OBJECT_ID }, scanType: 'docker', filePath: 'image.tar' };

const gate = (i: Partial<GateInputs> = {}): GateInputs => ({
  ...CONNECTION,
  mode: 'gate',
  failOn: 'critical',
  target: BY_KEY,
  timeoutSeconds: 19_800,
  ...i,
});

const scan = (i: Partial<ScanInputs> = {}): ScanInputs => ({
  ...CONNECTION,
  mode: 'scan',
  upload: BY_ID,
  ...i,
});

const status = (i: Partial<StatusInputs> = {}): StatusInputs => ({
  ...CONNECTION,
  mode: 'status',
  scanId: SCAN_ID,
  timeoutSeconds: 19_800,
  ...i,
});

interface Run {
  calls: CliCall[];
  /** The outputs as they stood when each command started. */
  outputsAtCall: Record<string, string>[];
  outputs: Map<string, string>;
  summaries: string[];
  infos: string[];
  warnings: string[];
  /** The messages the step failed with. */
  failed: string[];
  /** The comments on the pull request, by object. */
  comments: { key: string; body: string }[];
  /** The summaries and comments, in the order they were written. */
  writes: ('summary' | 'comment')[];
  /** The calls of the issue and reports steps: the key, and the decision, or none. */
  gateOutputs: { key: string | undefined; passed: boolean | undefined }[];
  /** How often the gate asked whether to hold back the CVEs. */
  heldBackAsked: number;
  result?: GateReport | NewScan | ScanStatus;
  error?: Error;
}

/** Runs the mode of `inputs` against a CLI that answers each command with its reply. */
async function run(
  inputs: Inputs,
  replies: { new?: Reply; gate?: Reply; status?: Reply } = {},
  workspace: {
    files?: string[];
    configEnv?: string;
    texts?: Record<string, string>;
    /** `Deps.cveListHeldBack`'s answer, as in a public repository; unset as in a private one. */
    heldBack?: string;
  } = {},
): Promise<Run> {
  let clock = 0;
  const r: Run = {
    calls: [],
    outputsAtCall: [],
    outputs: new Map(),
    summaries: [],
    infos: [],
    warnings: [],
    failed: [],
    comments: [],
    writes: [],
    gateOutputs: [],
    heldBackAsked: 0,
  };
  const cli: CliRunner = async (call) => {
    r.calls.push(call);
    r.outputsAtCall.push(Object.fromEntries(r.outputs));
    const reply =
      call.args[1] === 'new'
        ? (replies.new ?? done(NEW_SCAN))
        : call.args[1] === 'status'
          ? (replies.status ?? done(scanStatus('in-progress', false)))
          : (replies.gate ?? done(report()));
    clock += reply.takesMs ?? 0;
    return { code: reply.code, stdout: reply.stdout ?? JSON.stringify(reply.json) };
  };
  const deps: Deps = {
    cli,
    log: { info: (m) => r.infos.push(m), warning: (m) => r.warnings.push(m) },
    setOutput: (name, value) => r.outputs.set(name, value),
    writeSummary: async (md) => {
      r.summaries.push(md);
      r.writes.push('summary');
    },
    workdir: OUT_DIR,
    fileExists: (file) => (workspace.files ?? []).includes(file),
    readText: (file) => workspace.texts?.[file],
    ...(workspace.configEnv ? { configEnv: workspace.configEnv } : {}),
    now: () => clock,
    setFailed: (message) => r.failed.push(message),
    prComment: async (key, body) => {
      r.comments.push({ key, body });
      r.writes.push('comment');
    },
    gateOutputs: async (key, report) => {
      r.gateOutputs.push({ key, passed: report?.passed });
    },
    cveListHeldBack: async () => {
      r.heldBackAsked++;
      return workspace.heldBack;
    },
  };
  try {
    r.result = await runMode(inputs, deps);
  } catch (err) {
    r.error = err as Error;
  }
  return r;
}

const commands = (r: Run) => r.calls.map((c) => c.args.slice(0, 2).join(' '));
const gateResult = (r: Run) => r.result as GateReport | undefined;

const GATE_ARGS = ['scan', 'gate', '--scan', SCAN_ID, '--fail-on', 'critical', '--timeout', '19800s'];

describe('gate: true', () => {
  describe('an upload that passes', () => {
    let r: Run;
    before(async () => {
      r = await run(gate());
    });

    it('runs scan new, then scan gate', () => {
      assert.deepEqual(commands(r), ['scan new', 'scan gate']);
    });

    it('does not fail the step', () => {
      assert.deepEqual(r.failed, []);
    });

    it('uploads the image and the build VEX to the object with the key', () => {
      assert.deepEqual(r.calls[0].args, [
        'scan',
        'new',
        '--object-key',
        'gateway-firmware',
        '--object-name',
        'Gateway firmware',
        '--file',
        path.resolve('build/image.tar'),
        '--type',
        'linux',
        '--vex',
        path.resolve('build/image.vex.json'),
        '--format',
        'json',
      ]);
    });

    it('passes the API key and URL by environment', () => {
      assert.deepEqual(r.calls[0].env, {
        ANALYZER_API_KEY: 'test-key',
        ANALYZER_URL: 'https://analyzer.example.com/api',
      });
    });

    it('keeps the API key out of the arguments', () => {
      assert.ok(!r.calls.some((c) => c.args.includes('test-key')));
    });

    it('outputs the scan before it gates', () => {
      assert.deepEqual(r.outputsAtCall[1], {
        'scan-id': SCAN_ID,
        'object-id': OBJECT_ID,
        'scan-url': SCAN_URL,
      });
    });

    it('gates the scan at fail-on, in whole seconds, into the working directory', () => {
      assert.deepEqual(r.calls[1].args, [...GATE_ARGS, '--format', 'json']);
    });

    it('passes the same environment to the gate', () => {
      assert.deepEqual(r.calls[1].env, r.calls[0].env);
    });

    it('passes', () => {
      assert.equal(gateResult(r)?.passed, true);
    });

    it('outputs the scan status', () => {
      assert.equal(r.outputs.get('scan-status'), 'success');
    });

    it('outputs the counts as JSON', () => {
      assert.deepEqual(JSON.parse(r.outputs.get('cve-counts') ?? ''), ONE_HIGH);
    });

    it('outputs the blocking count', () => {
      assert.equal(r.outputs.get('blocking'), '0');
    });

    it('outputs the paths of the evidence', () => {
      assert.deepEqual(
        [r.outputs.get('sbom-path'), r.outputs.get('vex-path'), r.outputs.get('report-path')],
        Object.values(EVIDENCE),
      );
    });

    it('writes the summary', () => {
      assert.deepEqual(r.summaries, [renderSummary(report())]);
    });

    it('leaves the scan link in the log to the CLI', () => {
      assert.deepEqual(r.infos, []);
    });
  });

  describe('an upload to an object by its id', () => {
    let r: Run;
    before(async () => {
      r = await run(gate({ target: BY_ID }));
    });

    it('names the object by its id, with no VEX', () => {
      assert.deepEqual(r.calls[0].args, [
        'scan',
        'new',
        '--object',
        OBJECT_ID,
        '--file',
        path.resolve('image.tar'),
        '--type',
        'docker',
        '--format',
        'json',
      ]);
    });
  });

  describe('the version of the scan', () => {
    it('passes label, commit and digest to scan new as flags', async () => {
      const r = await run(
        gate({ target: { ...BY_ID, label: 'v1.2.0', commit: 'abc123', digest: 'sha256:00' } }),
      );
      assert.deepEqual(r.calls[0].args.slice(-8), [
        '--label',
        'v1.2.0',
        '--commit',
        'abc123',
        '--digest',
        'sha256:00',
        '--format',
        'json',
      ]);
      assert.equal(r.calls[0].env.GITHUB_SHA, undefined);
    });

    it("passes the pull request's head as GITHUB_SHA to scan new only, with no flag", async () => {
      const r = await run(gate({ target: { ...BY_ID, defaultCommit: 'head123' } }));
      assert.equal(r.calls[0].env.GITHUB_SHA, 'head123');
      assert.ok(!r.calls[0].args.includes('--commit'));
      assert.equal(r.calls[1].env.GITHUB_SHA, undefined);
    });

    it('does the same for gate: false', async () => {
      const r = await run(scan({ upload: { ...BY_ID, label: 'main', defaultCommit: 'head123' } }));
      assert.equal(r.calls[0].env.GITHUB_SHA, 'head123');
      assert.deepEqual(r.calls[0].args.slice(-4), ['--label', 'main', '--format', 'json']);
    });
  });

  describe('an api-url in the /api/v2 form', () => {
    let r: Run;
    before(async () => {
      r = await run(gate({ apiUrl: 'https://analyzer.example.com/api/v2' }));
    });

    it('passes it as it is', () => {
      assert.equal(r.calls[0].env.ANALYZER_URL, 'https://analyzer.example.com/api/v2');
    });
  });

  describe('exit 1: blocking CVEs', () => {
    const failure = '1 CVE is reachable or unresolved at fail-on high or above';
    let r: Run;
    before(async () => {
      r = await run(gate({ failOn: 'high' }), {
        gate: gateFailed(report({ 'fail-on': 'high', passed: false, blocking: 1, failures: [failure] })),
      });
    });

    it('asks the CLI for the fail-on of the input', () => {
      assert.equal(r.calls[1].args[r.calls[1].args.indexOf('--fail-on') + 1], 'high');
    });

    it('does not pass', () => {
      assert.equal(gateResult(r)?.passed, false);
    });

    it('returns the failures', () => {
      assert.deepEqual(gateResult(r)?.failures, [failure]);
    });

    it('fails the step with the failures', () => {
      assert.deepEqual(r.failed, [failure]);
    });

    it('outputs the blocking count', () => {
      assert.equal(r.outputs.get('blocking'), '1');
    });

    it('keeps the evidence of a failed gate', () => {
      assert.equal(r.outputs.get('vex-path'), EVIDENCE['vex-path']);
    });

    it('lists the failures in the summary', () => {
      assert.ok(r.summaries[0].includes(`\n- ${failure}\n`));
    });
  });

  describe('exit 1: a scan that ended in error', () => {
    let r: Run;
    before(async () => {
      r = await run(gate(), {
        gate: gateFailed(report({ status: 'error', passed: false, failures: ['the scan failed'] })),
      });
    });

    it('outputs the scan status', () => {
      assert.equal(r.outputs.get('scan-status'), 'error');
    });
  });

  describe('exit 1 with a report that says passed', () => {
    let r: Run;
    before(async () => {
      r = await run(gate(), { gate: gateFailed(report({ passed: true })) });
    });

    it('does not pass: the exit code decides', () => {
      assert.equal(gateResult(r)?.passed, false);
    });

    it('fails the step, naming the scan when the report lists no failure', () => {
      assert.deepEqual(r.failed, [`The gate failed for scan ${SCAN_ID}`]);
    });
  });

  describe('a failed gate with a report.md', () => {
    const failure = '1 CVE is fix-now in scan ' + SCAN_ID;
    const md = [
      '# Exein Analyzer gate: failed',
      '',
      '## Why the gate failed',
      '',
      '- 1 CVE is fix-now',
      '',
      '## Blocking CVEs at fail-on fix-now',
      '',
      '| CVE | Severity | Reachability | Fix now | Components |',
      '|---|---|---|---|---|',
      '| CVE-2021-3711 | critical | reachable | yes (EPSS 0.8858) | libssl1.1 1.1.1g-r0 |',
      '',
      '## CVE counts',
      '',
      'not copied',
    ].join('\n');
    const failing = (passed: boolean) =>
      run(
        gate({ failOn: 'fix-now' }),
        {
          gate: (passed ? done : gateFailed)(
            report({
              'fail-on': 'fix-now',
              passed,
              'markdown-path': '/tmp/report.md',
              ...(passed ? {} : { blocking: 1, failures: [failure] }),
            }),
          ),
        },
        { texts: { '/tmp/report.md': md } },
      );

    it('names the blocking CVEs in the build log, the summary and the comment', async () => {
      const r = await failing(false);
      for (const md of [r.summaries[0], r.comments[0].body]) {
        // The headline, then the CVEs, then what to do; the counts and the scan folded below them.
        const at = (text: string) => md.indexOf(text);
        assert.ok(at('**1 Fix Now CVE blocks this release**') < at('| CVE-2021-3711 |'), md);
        assert.ok(at('| CVE-2021-3711 |') < at('[View scan]'), md);
        assert.ok(at('[View scan]') < at('<details>'), md);
        assert.ok(at('<details>') < at('| Severity | All |'), md);
        assert.ok(md.includes(`**Why the gate failed**\n\n- ${failure}\n`), md);
        assert.ok(at('| Severity | All |') < at('**Why the gate failed**'), md);
        assert.ok(md.includes('| CVE-2021-3711 | Critical | libssl1.1 1.1.1g-r0 | EPSS 0.8858 |'), md);
        assert.ok(!md.includes('### Blocking CVEs'), md);
        assert.ok(!md.includes('… and'), md);
      }
      // The build log keeps the CLI's section as it is.
      const log = r.infos.join('\n');
      assert.ok(log.includes('### Blocking CVEs at fail-on fix-now'), log);
      assert.ok(log.includes('| CVE-2021-3711 | critical |'), log);
      for (const text of [log, r.summaries[0], r.comments[0].body]) {
        assert.ok(!text.includes('not copied'), text);
      }
    });

    it('keeps a comment on 2,000 blocking CVEs within what GitHub takes, the decision first', async () => {
      const rows = Array.from(
        { length: 2000 },
        (_, i) => `| CVE-2024-${i} | critical | reachable | yes | ${'libfoo 1.0, '.repeat(40)} |`,
      );
      const big = md.replace(/^\| CVE-2021-3711 .*$/m, rows.join('\n'));
      const r = await run(
        gate({ failOn: 'fix-now' }),
        {
          gate: gateFailed(
            report({
              'fail-on': 'fix-now',
              passed: false,
              blocking: 2000,
              failures: [failure],
              'markdown-path': '/tmp/report.md',
            }),
          ),
        },
        { texts: { '/tmp/report.md': big } },
      );
      const sent = commentBody(
        'gw',
        r.comments[0].body,
        '<sub>From run 1 on abcdef0. Updated on each run.</sub>',
      );
      assert.ok(sent.length <= MAX_COMMENT_LENGTH && Buffer.byteLength(sent) <= MAX_COMMENT_LENGTH);
      assert.ok(!sent.includes('cut to fit'), 'the list is cut, not the comment');
      assert.ok(sent.indexOf('**2000 Fix Now CVEs block this release**') < sent.indexOf('| CVE-2024-'));
      assert.ok(sent.indexOf('| Severity | All |') > sent.indexOf('| CVE-2024-'));
      assert.equal((sent.match(/^\| CVE-2024-/gm) ?? []).length, MAX_CVE_ROWS);
      assert.ok(sent.includes(`… and ${2000 - MAX_CVE_ROWS} more: [the scan](${SCAN_URL}) lists every CVE.`));
      // The build log keeps the CLI's whole section.
      assert.ok(r.infos.join('\n').includes('| CVE-2024-1999 |'));
    });

    it('leaves out the new CVE findings of a comparison that did not run', async () => {
      const notCompared = md.replace(
        '## CVE counts',
        '## New CVE findings against base scan b\n\nNot compared: the base scan has no CVEs yet\n\n## CVE counts',
      );
      const r = await run(
        gate({ failOn: 'fix-now' }),
        {
          gate: gateFailed(
            report({
              'fail-on': 'fix-now',
              passed: false,
              blocking: 1,
              failures: [failure],
              'markdown-path': '/tmp/report.md',
              comparison: { 'base-scan': 'b', 'not-compared-reason': 'the base scan has no CVEs yet' },
            }),
          ),
        },
        { texts: { '/tmp/report.md': notCompared } },
      );
      assert.ok(r.summaries[0].includes('| CVE-2021-3711 |'), r.summaries[0]);
      assert.ok(!r.summaries[0].includes('New CVEs that block'), r.summaries[0]);
      assert.ok(!r.summaries[0].includes('Not compared: the base scan has no CVEs yet\n\n|'), r.summaries[0]);
    });

    it('lists no CVEs when the gate passed', async () => {
      const r = await failing(true);
      assert.ok(!r.summaries[0].includes('CVE-2021-3711'));
      assert.ok(!r.comments[0].body.includes('CVE-2021-3711'));
      assert.equal(r.heldBackAsked, 0, 'nothing to list, so the repository is not asked');
    });

    describe('in a public repository', () => {
      const HELD =
        'acme/proj is public, and the job summary, the pull request comment and the build log would show the CVEs to anyone (public-cve-list: true allows it)';
      const publicRun = (ignored: IgnoredCve[] = []) =>
        run(
          gate({ failOn: 'fix-now' }),
          {
            gate: gateFailed(
              report({
                'fail-on': 'fix-now',
                passed: false,
                blocking: 1,
                failures: [failure],
                'markdown-path': '/tmp/report.md',
                'fix-now': 1,
                ignored,
              }),
            ),
          },
          { texts: { '/tmp/report.md': md }, heldBack: HELD },
        );

      it('names no CVE in the build log, the summary or the comment', async () => {
        const r = await publicRun([{ ...IGNORED, id: 'CVE-2023-4911' }]);
        for (const text of [r.infos.join('\n'), r.summaries[0], r.comments[0].body]) {
          assert.ok(!/CVE-\d/.test(text), text);
          assert.ok(!text.includes('### Blocking CVEs'), text);
          assert.ok(!text.includes('ignored by exein-ci-config.toml</summary>'), text);
        }
        assert.ok(r.infos.includes(`${HELD}: the scan lists them, ${SCAN_URL}`), r.infos.join('\n'));
      });

      it('keeps the decision, the fix-now line, the counts and the scan link', async () => {
        const r = await publicRun([IGNORED]);
        for (const text of [r.summaries[0], r.comments[0].body]) {
          assert.ok(text.includes(`**Why the gate failed**\n\n- ${failure}\n`), text);
          assert.ok(text.includes('**1 Fix Now CVE blocks this release**'), text);
          assert.ok(text.includes('| Severity |'), text);
          assert.ok(text.includes('1 CVE ignored by `exein-ci-config.toml`.'), text);
          assert.ok(text.includes(`Scan [22222222…](${SCAN_URL})`), text);
          assert.ok(text.includes(`\n${HELD}: [the scan](${SCAN_URL}) lists them.\n`), text);
          assert.ok(text.trimEnd().endsWith('</details>'), text);
        }
      });

      it('lists the CVEs when the repository may show them', async () => {
        const r = await failing(false);
        assert.equal(r.heldBackAsked, 1);
        assert.ok(r.comments[0].body.includes('| CVE-2021-3711 | Critical |'));
      });
    });
  });

  describe('fail-on fix-now', () => {
    const fixNow = { total: 2, critical: 0, high: 2, medium: 0, low: 0, unknown: 0 };
    const failure = '2 CVEs are fix-now in scan ' + SCAN_ID;

    it('passes fix-now to the CLI as it is', async () => {
      const r = await run(gate({ failOn: 'fix-now' }), {
        gate: done(report({ 'fail-on': 'fix-now', 'fix-now': 0 })),
      });
      assert.deepEqual(r.calls[1].args.slice(0, 6), [
        'scan',
        'gate',
        '--scan',
        SCAN_ID,
        '--fail-on',
        'fix-now',
      ]);
      assert.deepEqual(r.failed, []);
    });

    it('fails the step on exit 1, with the fix-now count in the summary and the comment', async () => {
      const r = await run(gate({ failOn: 'fix-now' }), {
        gate: gateFailed(
          report({
            'fail-on': 'fix-now',
            passed: false,
            blocking: 2,
            'fix-now': 2,
            'cve-counts': counts({ high: tiers({ all: 2, reachable: 2 }), 'fix-now': fixNow }),
            failures: [failure],
          }),
        ),
      });
      assert.deepEqual(r.failed, [failure]);
      assert.equal(r.outputs.get('blocking'), '2');
      assert.equal(r.outputs.get('fix-now'), '2');
      for (const md of [r.summaries[0], r.comments[0].body]) {
        assert.ok(
          md.includes(
            '**2 Fix Now CVEs block this release** — reachable and in CISA KEV or above the EPSS threshold: 2 high.',
          ),
          md,
        );
        assert.ok(md.includes('| High | 2 | 2 | 0 | 0 | **2** |'));
        assert.ok(md.includes('| Critical | 0 | 0 | 0 | 0 | 0 |'));
        assert.ok(md.includes('Blocks: the Fix Now CVEs — they fail the gate.'));
        assert.ok(md.includes(`Upgrade or patch the affected components → [View scan](${SCAN_URL})`), md);
      }
    });

    it('reports exit 2 from a CLI or server without fix-now as no result, not a failed gate', async () => {
      const error = 'the server sends no fix-now count, so --fail-on fix-now cannot decide';
      const r = await run(gate({ failOn: 'fix-now' }), { gate: noResult(error) });
      assert.equal(r.error?.message, error);
      assert.equal(r.outputs.get('scan-status'), undefined);
      assert.equal(r.outputs.get('scan-id'), SCAN_ID);
      assert.deepEqual(r.summaries, [renderErrorSummary(error, SCAN_URL)]);
    });
  });

  describe('the fix-now output', () => {
    it('is the fix-now total of the counts, at any fail-on', async () => {
      const r = await run(gate(), {
        gate: done(report({ 'cve-counts': counts({ 'fix-now': { total: 3, high: 3 } }) })),
      });
      assert.equal(r.outputs.get('fix-now'), '3');
    });

    it('reads the snake-case fix_now too', async () => {
      const r = await run(gate(), { gate: done(report({ 'cve-counts': counts({ fix_now: 0 }) })) });
      assert.equal(r.outputs.get('fix-now'), '0');
    });

    it("falls back to the gate's top-level fix-now", async () => {
      const r = await run(gate(), { gate: done(report({ 'fix-now': 4 })) });
      assert.equal(r.outputs.get('fix-now'), '4');
    });

    it('is not set when the server sends no fix-now count', async () => {
      const r = await run(gate(), {
        gate: done(report({ 'fix-now': null, 'cve-counts': counts({ 'fix-now': null }) })),
      });
      assert.equal(r.outputs.has('fix-now'), false);
    });
  });

  describe('the latest scan of an object key, without an upload', () => {
    const target = { objectKey: 'gateway-firmware', commit: 'abc', label: 'v1', findTimeoutSeconds: 300 };

    it('runs scan gate only, by object key, with commit, label and find-timeout', async () => {
      const r = await run(gate({ target }));
      assert.deepEqual(commands(r), ['scan gate']);
      assert.deepEqual(r.calls[0].args.slice(0, 10), [
        'scan',
        'gate',
        '--object-key',
        'gateway-firmware',
        '--commit',
        'abc',
        '--label',
        'v1',
        '--find-timeout',
        '300s',
      ]);
    });

    it('gives the CLI the whole timeout', async () => {
      const r = await run(gate({ target: { objectKey: 'gateway-firmware' } }));
      const args = r.calls[0].args;
      assert.equal(args[args.indexOf('--timeout') + 1], '19800s');
      assert.ok(!args.includes('--find-timeout'));
    });

    it("gives the CLI the pull request's head as GITHUB_SHA, so it finds the scan the upload job made", async () => {
      const r = await run(gate({ target: { objectKey: 'gateway-firmware', defaultCommit: 'head' } }));
      assert.equal(r.calls[0].env.GITHUB_SHA, 'head');
      assert.ok(!r.calls[0].args.includes('--commit'));
    });

    it('says in the log that it uploads nothing', async () => {
      const r = await run(gate({ target }));
      assert.ok(r.infos.some((m) => m.includes('nothing is uploaded') && m.includes('gateway-firmware')));
    });

    it('outputs the scan id the CLI found', async () => {
      const r = await run(gate({ target }));
      assert.equal(r.outputs.get('scan-id'), SCAN_ID);
      assert.equal(r.outputs.get('scan-url'), SCAN_URL);
    });

    it('comments under the object key', async () => {
      const r = await run(gate({ target }));
      assert.equal(r.comments[0].key, 'gateway-firmware');
    });

    it('comments the error of a scan not found, under the object key', async () => {
      const error = 'No scan of commit abc on gateway-firmware after 5m';
      const r = await run(gate({ target }), { gate: noResult(error) });
      assert.equal(r.error?.message, error);
      assert.deepEqual(r.comments, [
        { key: 'gateway-firmware', body: renderErrorSummary(error, undefined, 'gateway-firmware') },
      ]);
      assert.equal(r.outputs.has('scan-id'), false);
    });
  });

  describe('junit', () => {
    it('passes --junit with the absolute path to scan gate', async () => {
      const r = await run(gate({ junit: 'evidence/junit.xml' }));
      const args = r.calls[1].args;
      assert.equal(args[args.indexOf('--junit') + 1], path.resolve('evidence/junit.xml'));
    });

    it('passes no --junit when unset', async () => {
      const r = await run(gate());
      assert.ok(!r.calls[1].args.includes('--junit'));
    });
  });

  describe('the issue and reports steps', () => {
    it('get the decision and the object key on a pass and a failure', async () => {
      const passed = await run(gate());
      const failed = await run(gate(), { gate: gateFailed(report({ passed: false, failures: ['x'] })) });
      assert.deepEqual(passed.gateOutputs, [{ key: 'gateway-firmware', passed: true }]);
      assert.deepEqual(failed.gateOutputs, [{ key: 'gateway-firmware', passed: false }]);
    });

    it('get no decision on exit 2', async () => {
      const r = await run(gate(), { gate: noResult('timed out') });
      assert.deepEqual(r.gateOutputs, [{ key: 'gateway-firmware', passed: undefined }]);
    });

    it("get the scan's object id with scan-id", async () => {
      const r = await run(gate({ target: { scanId: SCAN_ID } }));
      assert.deepEqual(r.gateOutputs, [{ key: OBJECT_ID, passed: true }]);
    });
  });

  describe('markdown', () => {
    it('passes --markdown with the absolute path to scan gate', async () => {
      const r = await run(gate({ markdown: 'evidence/report.md' }));
      const args = r.calls[1].args;
      assert.equal(args[args.indexOf('--markdown') + 1], path.resolve('evidence/report.md'));
    });

    it('passes no --markdown when unset', async () => {
      const r = await run(gate());
      assert.ok(!r.calls[1].args.includes('--markdown'));
    });
  });

  describe('the comparison with a base scan', () => {
    const BASE_SCAN = '33333333-3333-4333-8333-333333333333';
    const comparison = {
      'base-scan': BASE_SCAN,
      new: 3,
      fixed: 2,
      remaining: 7,
      'blocking-new': 1,
      'fail-on-new': 'high' as const,
    };
    const withComparison = gate({ comparison: { failOnNew: 'high', baseScan: BASE_SCAN } });

    it('passes fail-on-new and base-scan to scan gate', async () => {
      const r = await run(withComparison, { gate: done(report({ comparison })) });
      assert.deepEqual(r.calls[1].args.slice(-6), [
        '--fail-on-new',
        'high',
        '--base-scan',
        BASE_SCAN,
        '--format',
        'json',
      ]);
    });

    it('passes neither when the comparison is off', async () => {
      const r = await run(gate());
      assert.ok(!r.calls[1].args.includes('--fail-on-new'));
      assert.ok(!r.calls[1].args.includes('--base-scan'));
    });

    it('outputs new, fixed, remaining and new-blocking', async () => {
      const r = await run(withComparison, { gate: done(report({ comparison })) });
      assert.equal(r.outputs.get('new'), '3');
      assert.equal(r.outputs.get('fixed'), '2');
      assert.equal(r.outputs.get('remaining'), '7');
      assert.equal(r.outputs.get('new-blocking'), '1');
    });

    it('reads a list total as an object with total', async () => {
      const r = await run(withComparison, {
        gate: done(report({ comparison: { ...comparison, new: { total: 4 } } })),
      });
      assert.equal(r.outputs.get('new'), '4');
    });

    for (const [name, body] of [
      ['absent', undefined],
      ['null', null],
      ['without a base scan', { new: 1, 'blocking-new': 1 }],
    ] as const) {
      it(`leaves the outputs empty when the comparison is ${name}`, async () => {
        const r = await run(gate(), {
          gate: done(report(body === undefined ? {} : { comparison: body as GateReport['comparison'] })),
        });
        for (const output of ['new', 'fixed', 'remaining', 'new-blocking']) {
          assert.equal(r.outputs.has(output), false, output);
        }
        assert.ok(!r.summaries[0].includes('against base scan'));
      });
    }

    it('fails the step on new blocking CVEs, with the line in the summary and the comment', async () => {
      const failure = '1 new reachable or unresolved CVE at high or above against base scan ' + BASE_SCAN;
      const r = await run(withComparison, {
        gate: gateFailed(report({ passed: false, comparison, failures: [failure] })),
      });
      assert.deepEqual(r.failed, [failure]);
      const line = `New critical/high: **1** against base scan \`${BASE_SCAN}\` (all severities: 3 new, 2 fixed, 7 remaining).`;
      assert.ok(r.summaries[0].includes(`\n${line}\n`));
      assert.ok(r.comments[0].body.includes(`\n${line}\n`));
    });

    it('says at fail-on none that only new CVEs fail the step', async () => {
      const r = await run(gate({ failOn: 'none', comparison: { failOnNew: 'high', baseScan: BASE_SCAN } }), {
        gate: done(report({ 'fail-on': 'none', comparison: { ...comparison, 'blocking-new': 0 } })),
      });
      assert.ok(r.summaries[0].includes('only new CVEs against the base scan fail the step'));
      assert.ok(r.summaries[0].includes('New critical/high: 0 against base scan'));
    });
  });

  describe('exit 0 at fail-on none, with reachable critical CVEs', () => {
    const critical = counts({ critical: tiers({ all: 3, reachable: 1, unreachable: 1, unresolved: 1 }) });
    let r: Run;
    before(async () => {
      r = await run(gate({ failOn: 'none' }), {
        gate: done(report({ 'fail-on': 'none', blocking: 0, 'cve-counts': critical })),
      });
    });

    it('asks the CLI for fail-on none', () => {
      assert.equal(r.calls[1].args[r.calls[1].args.indexOf('--fail-on') + 1], 'none');
    });

    it('passes', () => {
      assert.equal(gateResult(r)?.passed, true);
    });

    it('does not fail the step', () => {
      assert.deepEqual(r.failed, []);
    });

    it('outputs no blocking CVEs', () => {
      assert.equal(r.outputs.get('blocking'), '0');
    });

    it('outputs the counts', () => {
      assert.deepEqual(JSON.parse(r.outputs.get('cve-counts') ?? ''), critical);
    });

    it('says it only reports in the summary', () => {
      assert.ok(r.summaries[0].includes("fail-on `none`: report only, CVEs don't fail the step."));
    });

    it('shows the counts per severity, with no Blocks column', () => {
      assert.ok(r.summaries[0].includes('| Severity | All | Reachable | Unreachable | Inconclusive |\n'));
      assert.ok(r.summaries[0].includes('| Critical | 3 | 1 | 1 | 1 |\n'));
      assert.ok(!r.summaries[0].includes('Blocks'));
    });
  });

  describe('exit 2 from scan gate, at the timeout', () => {
    // The CLI's own timeout error names the scan and how to gate it later.
    const error =
      `timed out after 5h30m waiting for the CVE classification of scan ${SCAN_ID} to settle. ` +
      `To gate the scan later, run: analyzer scan gate --scan ${SCAN_ID}`;
    let r: Run;
    before(async () => {
      r = await run(gate(), { gate: { ...noResult(error), takesMs: 19_800_000 } });
    });

    it('fails with the CLI error as it is, so it says how to gate the scan later once', () => {
      assert.equal(r.error?.message, error);
    });

    it('keeps the scan outputs', () => {
      assert.equal(r.outputs.get('scan-id'), SCAN_ID);
    });

    it('outputs no counts', () => {
      assert.equal(r.outputs.has('cve-counts'), false);
    });

    it('outputs no scan status, so a workflow tells no result from a failed gate', () => {
      assert.equal(r.outputs.has('scan-status'), false);
    });

    it('writes the error summary, with the link', () => {
      assert.deepEqual(r.summaries, [renderErrorSummary(error, SCAN_URL)]);
    });
  });

  describe('exit 2 from scan gate, on a refused key', () => {
    const error = 'the API key was refused (401)';
    let r: Run;
    before(async () => {
      r = await run(gate(), { gate: noResult(error) });
    });

    it('fails with the CLI error, and no hint to gate the scan later', () => {
      assert.equal(r.error?.message, error);
    });

    it('writes the error summary, with the link and no hint', () => {
      assert.deepEqual(r.summaries, [renderErrorSummary(error, SCAN_URL)]);
    });
  });

  describe('exit 2 from scan new', () => {
    const error = 'the API key was refused (401)';
    let r: Run;
    before(async () => {
      r = await run(gate(), { new: noResult(error) });
    });

    it('fails with the CLI error', () => {
      assert.equal(r.error?.message, error);
    });

    it('does not gate', () => {
      assert.deepEqual(commands(r), ['scan new']);
    });

    it('outputs nothing', () => {
      assert.equal(r.outputs.size, 0);
    });

    it('writes the error summary', () => {
      assert.deepEqual(r.summaries, [`## Exein Analyzer: error\n\n${error}\n`]);
    });
  });

  describe('a scan made earlier, by scan-id', () => {
    let r: Run;
    before(async () => {
      r = await run(gate({ target: { scanId: SCAN_ID }, timeoutSeconds: 1_800 }));
    });

    it('uploads nothing', () => {
      assert.deepEqual(commands(r), ['scan gate']);
    });

    it('outputs the scan id before it gates', () => {
      assert.deepEqual(r.outputsAtCall[0], { 'scan-id': SCAN_ID });
    });

    it('gates that scan, within the timeout', () => {
      assert.deepEqual(r.calls[0].args.slice(0, 8), [
        'scan',
        'gate',
        '--scan',
        SCAN_ID,
        '--fail-on',
        'critical',
        '--timeout',
        '1800s',
      ]);
    });

    it('outputs the object id of the scan', () => {
      assert.equal(r.outputs.get('object-id'), OBJECT_ID);
    });

    it('outputs the link of the scan', () => {
      assert.equal(r.outputs.get('scan-url'), SCAN_URL);
    });
  });

  describe('a scan made earlier that does not exist', () => {
    const error = `scan ${SCAN_ID} not found (404)`;
    let r: Run;
    before(async () => {
      r = await run(gate({ target: { scanId: SCAN_ID } }), { gate: noResult(error) });
    });

    it('fails with the CLI error, and no hint to gate the scan later', () => {
      assert.equal(r.error?.message, error);
    });

    it('writes the error summary, with no link and no hint', () => {
      assert.deepEqual(r.summaries, [renderErrorSummary(error)]);
    });
  });

  describe('the timeout', () => {
    it('stops an upload that runs past it', async () => {
      const r = await run(gate());
      assert.equal(r.calls[0].timeoutSeconds, 19_800);
    });

    it('counts the upload', async () => {
      const r = await run(gate(), { new: { ...done(NEW_SCAN), takesMs: 30 * 60_000 } });
      assert.equal(r.calls[1].args[r.calls[1].args.indexOf('--timeout') + 1], '18000s');
    });

    it('leaves the gate whole seconds', async () => {
      const r = await run(gate(), { new: { ...done(NEW_SCAN), takesMs: 1_500 } });
      assert.equal(r.calls[1].args[r.calls[1].args.indexOf('--timeout') + 1], '19798s');
    });

    describe('run out by the upload', () => {
      let r: Run;
      before(async () => {
        r = await run(gate(), { new: { ...done(NEW_SCAN), takesMs: 19_800_000 } });
      });

      it('fails, with how to gate the scan later', () => {
        assert.equal(
          r.error?.message,
          `The timeout of 5h30m ran out before scan ${SCAN_ID} finished. ` +
            `To gate this scan later, run the gate with scan-id: ${SCAN_ID}`,
        );
      });

      it('says it once in the summary, with the link', () => {
        assert.deepEqual(r.summaries, [renderErrorSummary(r.error?.message ?? '', SCAN_URL)]);
      });

      it('does not gate', () => {
        assert.deepEqual(commands(r), ['scan new']);
      });
    });
  });

  describe('a CLI outside the contract', () => {
    it('fails on stdout that is not JSON', async () => {
      const r = await run(gate(), { new: { code: 0, stdout: 'Scan created\n' } });
      assert.equal(r.error?.message, 'analyzer scan new exited 0 without its JSON output: Scan created');
    });

    it('fails on a scan new that prints no scan id', async () => {
      const r = await run(gate(), { new: done({ url: SCAN_URL }) });
      assert.equal(r.error?.message, `analyzer scan new printed no scan id: {"url":"${SCAN_URL}"}`);
    });

    it('fails on a scan new that exits 1, which only scan gate does', async () => {
      const r = await run(gate(), { new: { code: 1, stdout: '' } });
      assert.equal(r.error?.message, 'analyzer scan new exited 1');
    });

    it('fails on exit 2 with no error', async () => {
      const r = await run(gate(), { new: { code: 2, stdout: 'thread main panicked' } });
      assert.equal(r.error?.message, 'analyzer scan new exited 2: thread main panicked');
    });

    it('fails on an exit code outside the contract', async () => {
      const r = await run(gate(), { gate: { code: 101, stdout: '' } });
      assert.equal(r.error?.message, 'analyzer scan gate exited 101');
    });

    it('fails on a gate report with no decision', async () => {
      const r = await run(gate(), { gate: done({ 'scan-id': SCAN_ID }) });
      assert.match(r.error?.message ?? '', /^analyzer scan gate printed no decision: \{"scan-id":/);
    });
  });
});

describe('the pull request comment', () => {
  it('comments the summary, headed with the object key', async () => {
    const r = await run(gate());
    assert.deepEqual(r.comments, [
      { key: 'gateway-firmware', body: renderSummary(report(), 'gateway-firmware') },
    ]);
    assert.match(r.comments[0].body, /^## Exein Analyzer release gate: passed — `gateway-firmware`\n/);
  });

  it('comments the failures of a failed gate', async () => {
    const failure = '1 reachable or unresolved CVE at high or above';
    const r = await run(gate({ failOn: 'high' }), {
      gate: gateFailed(report({ 'fail-on': 'high', passed: false, blocking: 1, failures: [failure] })),
    });
    assert.equal(r.comments.length, 1);
    assert.ok(r.comments[0].body.includes(`- ${failure}\n`));
    assert.ok(r.comments[0].body.includes('**1 CVE at `high` or above blocks this release**'));
    assert.match(r.comments[0].body, /release gate: failed — /);
  });

  it('keys an object named by its id by that id', async () => {
    const r = await run(gate({ target: BY_ID }));
    assert.equal(r.comments[0].key, OBJECT_ID);
  });

  it('keys a scan made earlier by the object of the scan', async () => {
    const r = await run(gate({ target: { scanId: SCAN_ID } }));
    assert.equal(r.comments[0].key, OBJECT_ID);
  });

  it('comments the error of a gate with no result, with the link', async () => {
    const error = 'the timeout ran out';
    const r = await run(gate(), { gate: noResult(error) });
    assert.deepEqual(r.comments, [
      { key: 'gateway-firmware', body: renderErrorSummary(error, SCAN_URL, 'gateway-firmware') },
    ]);
  });

  it('writes the error summary before it comments, so a slow comment cannot hold it back', async () => {
    const r = await run(gate(), { gate: noResult('the timeout ran out') });
    assert.deepEqual(r.writes, ['summary', 'comment']);
  });

  it('fences an object key with a backtick so the heading stays code', () => {
    assert.ok(
      renderSummary(report(), 'a`b').startsWith('## Exein Analyzer release gate: passed — `` a`b ``\n'),
    );
    assert.ok(
      renderErrorSummary('x', undefined, 'a`b').startsWith('## Exein Analyzer: error for `` a`b ``\n'),
    );
  });

  it('does not comment the error of a scan made earlier, whose object is not known', async () => {
    const r = await run(gate({ target: { scanId: SCAN_ID } }), { gate: noResult('no such scan') });
    assert.deepEqual(r.comments, []);
  });

  it('does not comment an upload without the gate', async () => {
    const r = await run(scan());
    assert.deepEqual(r.comments, []);
  });

  it('does not comment the status of a scan', async () => {
    const r = await run(status());
    assert.deepEqual(r.comments, []);
  });
});

describe('gate: false', () => {
  describe('an upload to an object by its key, with a build VEX', () => {
    let r: Run;
    before(async () => {
      r = await run(scan({ upload: BY_KEY }));
    });

    it('runs scan new only', () => {
      assert.deepEqual(commands(r), ['scan new']);
    });

    it('uploads the image with the build VEX', () => {
      assert.deepEqual(r.calls[0].args.slice(-4), [
        '--vex',
        path.resolve('build/image.vex.json'),
        '--format',
        'json',
      ]);
    });

    it('outputs the scan, its object and its link', () => {
      assert.deepEqual(Object.fromEntries(r.outputs), {
        'scan-id': SCAN_ID,
        'object-id': OBJECT_ID,
        'scan-url': SCAN_URL,
      });
    });

    it('leaves the scan link in the log to the CLI', () => {
      assert.deepEqual(r.infos, []);
    });

    it('writes the upload summary, with how to gate the scan later', () => {
      assert.deepEqual(r.summaries, [
        '## Exein Analyzer upload\n\n' +
          `Uploaded \`image.tar\` to object \`gateway-firmware\`: scan [${SCAN_ID}](${SCAN_URL}).\n\n` +
          `Gate it later with \`gate: 'true'\` and \`scan-id: ${SCAN_ID}\`.\n`,
      ]);
    });

    it('succeeds', () => {
      assert.equal(r.error, undefined);
    });
  });

  describe('an upload to an object by its id', () => {
    let r: Run;
    before(async () => {
      r = await run(scan());
    });

    it('names the object by its id', () => {
      assert.deepEqual(r.calls[0].args, [
        'scan',
        'new',
        '--object',
        OBJECT_ID,
        '--file',
        path.resolve('image.tar'),
        '--type',
        'docker',
        '--format',
        'json',
      ]);
    });

    it('names the object by its id in the summary', () => {
      assert.ok(r.summaries[0].includes(`to object \`${OBJECT_ID}\``));
    });
  });

  describe('exit 2 from scan new', () => {
    const error = 'the build VEX build/image.vex.json is not a JSON object';
    let r: Run;
    before(async () => {
      r = await run(scan({ upload: BY_KEY }), { new: noResult(error) });
    });

    it('fails with the CLI error', () => {
      assert.equal(r.error?.message, error);
    });

    it('outputs nothing', () => {
      assert.equal(r.outputs.size, 0);
    });

    it('writes the error summary', () => {
      assert.deepEqual(r.summaries, [renderErrorSummary(error)]);
    });
  });
});

describe('gate: status', () => {
  describe('a scan that is running', () => {
    let r: Run;
    before(async () => {
      r = await run(status());
    });

    it('runs scan status only, for the scan', () => {
      assert.deepEqual(
        r.calls.map((c) => c.args),
        [['scan', 'status', '--scan', SCAN_ID, '--format', 'json']],
      );
    });

    it('passes the API key and URL by environment', () => {
      assert.deepEqual(r.calls[0].env, {
        ANALYZER_API_KEY: 'test-key',
        ANALYZER_URL: 'https://analyzer.example.com/api',
      });
    });

    it('stops the CLI after 20m at most, though the timeout is longer', () => {
      assert.equal(r.calls[0].timeoutSeconds, 1_200);
    });

    it('outputs the scan id before it runs the CLI', () => {
      assert.deepEqual(r.outputsAtCall[0], { 'scan-id': SCAN_ID });
    });

    it('outputs the scan, its status, and that it has not finished', () => {
      assert.deepEqual(Object.fromEntries(r.outputs), {
        'scan-id': SCAN_ID,
        'object-id': OBJECT_ID,
        'scan-status': 'in-progress',
        finished: 'false',
      });
    });

    it('logs the status', () => {
      assert.deepEqual(r.infos, [`Scan ${SCAN_ID}: status in-progress, not finished`]);
    });

    it('writes a one-line summary', () => {
      assert.deepEqual(r.summaries, [
        `Exein Analyzer scan \`${SCAN_ID}\`: status \`in-progress\`, not finished.\n`,
      ]);
    });

    it('succeeds', () => {
      assert.equal(r.error, undefined);
    });
  });

  describe('a scan that finished', () => {
    let r: Run;
    before(async () => {
      r = await run(status(), { status: done(scanStatus('success', true)) });
    });

    it('outputs its status', () => {
      assert.equal(r.outputs.get('scan-status'), 'success');
    });

    it('outputs that it finished', () => {
      assert.equal(r.outputs.get('finished'), 'true');
    });

    it('says it finished in the summary', () => {
      assert.deepEqual(r.summaries, [renderStatusSummary(scanStatus('success', true))]);
    });
  });

  describe('a scan that ended in error', () => {
    let r: Run;
    before(async () => {
      r = await run(status(), { status: done(scanStatus('error', true)) });
    });

    it('does not fail: the gate decides', () => {
      assert.equal(r.error, undefined);
      assert.deepEqual(r.failed, []);
    });

    it('outputs its status', () => {
      assert.equal(r.outputs.get('scan-status'), 'error');
    });

    it('outputs that it finished', () => {
      assert.equal(r.outputs.get('finished'), 'true');
    });
  });

  it('stops the CLI at a timeout shorter than 20m', async () => {
    const r = await run(status({ timeoutSeconds: 300 }));
    assert.equal(r.calls[0].timeoutSeconds, 300);
  });

  describe('exit 2', () => {
    const error = `scan ${SCAN_ID} not found (404)`;
    let r: Run;
    before(async () => {
      r = await run(status(), { status: noResult(error) });
    });

    it('fails with the CLI error', () => {
      assert.equal(r.error?.message, error);
    });

    it('outputs the scan id only', () => {
      assert.deepEqual(Object.fromEntries(r.outputs), { 'scan-id': SCAN_ID });
    });

    it('writes no summary', () => {
      assert.equal(r.summaries.length, 0);
    });
  });

  describe('a CLI outside the contract', () => {
    it('fails on a status with no finished', async () => {
      const r = await run(status(), { status: done({ id: SCAN_ID, status: 'success' }) });
      assert.equal(
        r.error?.message,
        `analyzer scan status printed no status: {"id":"${SCAN_ID}","status":"success"}`,
      );
    });

    it('fails on exit 1, which only scan gate does', async () => {
      const r = await run(status(), { status: { code: 1, stdout: '' } });
      assert.equal(r.error?.message, 'analyzer scan status exited 1');
    });
  });
});

describe('configFileInPlay', () => {
  const lookup = (files: string[] = [], configEnv?: string) => ({
    workdir: '/ws',
    fileExists: (file: string) => files.includes(file),
    ...(configEnv ? { configEnv } : {}),
  });

  it('is on with the config input, ANALYZER_CI_CONFIG, or exein-ci-config.toml in the workspace', () => {
    assert.equal(configFileInPlay({ config: 'ci.toml' }, lookup()), true);
    assert.equal(configFileInPlay({}, lookup([], '/etc/ci.toml')), true);
    assert.equal(configFileInPlay({}, lookup([path.join('/ws', 'exein-ci-config.toml')])), true);
  });

  it('is off with none of them', () => {
    assert.equal(configFileInPlay({}, lookup()), false);
  });
});

describe('renderSummary', () => {
  it('says the gate passed, with the counts per severity', () => {
    assert.equal(
      renderSummary(report()),
      [
        '## Exein Analyzer release gate: passed',
        '',
        '**No CVE at `critical` or above blocks this release** — none is reachable or inconclusive.',
        '',
        `[View scan](${SCAN_URL})`,
        '',
        '<details>',
        '<summary>Severity breakdown and scan details</summary>',
        '',
        '| Severity | All | Reachable | Unreachable | Inconclusive | Blocks |',
        '|---|---:|---:|---:|---:|---:|',
        '| Critical | 0 | 0 | 0 | 0 | 0 |',
        '| High | 1 | 1 | 0 | 0 | – |',
        '| Medium | 0 | 0 | 0 | 0 | – |',
        '| Low | 0 | 0 | 0 | 0 | – |',
        '| Unknown | 0 | 0 | 0 | 0 | – |',
        '',
        'Reachable: the vulnerable code path can be triggered in this build. Inconclusive: the analysis could not decide, or has not classified the CVE yet.',
        '',
        "Blocks: the reachable and inconclusive CVEs at `critical` or above — they fail the gate. – marks a severity that fail-on `critical` doesn't gate.",
        '',
        `Scan [22222222…](${SCAN_URL}) · status \`success\` · checked 5 Nov 2026, 10:00 UTC · classification \`settled\` · fail-on: \`critical\``,
        '',
        '</details>',
        '',
      ].join('\n'),
    );
  });

  it('marks the blocking counts at fail-on and above', () => {
    const md = renderSummary(
      report({ 'fail-on': 'high', passed: false, blocking: 1, failures: ['1 CVE blocks'] }),
    );
    assert.ok(md.includes('| High | 1 | 1 | 0 | 0 | **1** |'));
  });

  it('names the classification when it has not settled, and the catalog date', () => {
    const md = renderSummary(
      report({ 'cve-counts': counts({ settled: false, 'catalog-as-of': '2026-11-04T00:00:00Z' }) }),
    );
    assert.ok(
      md.includes(
        'checked 5 Nov 2026, 10:00 UTC · CVE catalog as of 4 Nov 2026 · classification `settled`, not settled',
      ),
      md,
    );
  });

  it('notes a scan with no reachability classification', () => {
    const md = renderSummary(report({ 'cve-counts': counts({ classification: 'not-applicable' }) }));
    assert.ok(
      md.includes(
        'This scan has no reachability classification, so each of its CVEs counts as inconclusive.',
      ),
    );
  });

  describe('a canceled scan with no counts', () => {
    const md = renderSummary(
      report({
        status: 'canceled',
        passed: false,
        blocking: null,
        'cve-counts': null,
        'no-counts-reason': 'the scan has no CVE check',
        'vex-path': null,
        failures: [
          `Scan ${SCAN_ID} ended with status canceled`,
          `The VEX of scan ${SCAN_ID} is missing: 404`,
        ],
      }),
    );

    it('says the gate failed', () => {
      assert.ok(md.startsWith('## Exein Analyzer release gate: failed\n'));
    });

    it('lists why', () => {
      assert.ok(
        md.includes(
          `\n- Scan ${SCAN_ID} ended with status canceled\n- The VEX of scan ${SCAN_ID} is missing: 404\n`,
        ),
      );
    });

    it('says why it has no counts', () => {
      assert.ok(md.includes('The scan has no CVE counts: the scan has no CVE check'));
    });

    it('shows no table', () => {
      assert.ok(!md.includes('| Severity |'));
    });
  });

  it('heads with the Fix Now CVEs that block at fail-on `fix-now`', () => {
    const md = renderSummary(
      report({ 'fail-on': 'fix-now', passed: false, blocking: 2, 'cve-counts': counts({ 'fix-now': 2 }) }),
    );
    assert.ok(
      md.includes(
        '\n**2 Fix Now CVEs block this release** — reachable and in CISA KEV or above the EPSS threshold.\n',
      ),
      md,
    );
    // The headline counts them, so the details don't again.
    assert.ok(!md.includes('Fix Now: 2'), md);
  });

  it("says under a severity rule that the fix-now CVEs don't fail the gate, without bold", () => {
    const md = renderSummary(report({ 'fail-on': 'high', 'cve-counts': counts({ 'fix-now': 2 }) }));
    assert.ok(
      md.includes(
        "\nFix Now: 2 CVEs are reachable and in CISA KEV or above the EPSS threshold. They don't fail the gate at fail-on `high`.\n",
      ),
      md,
    );
    assert.ok(!md.includes('**2**'), md);
  });

  it('says it of a single fix-now CVE, and of fail-on `none`', () => {
    const md = renderSummary(report({ 'fail-on': 'none', 'fix-now': 1 }));
    assert.ok(md.includes(". It doesn't fail the gate at fail-on `none`.\n"), md);
  });

  it('says nothing of the gate when no CVE is fix-now', () => {
    const md = renderSummary(report({ 'fail-on': 'high', 'fix-now': 0 }));
    assert.ok(md.includes('in CISA KEV or above the EPSS threshold.\n'), md);
    assert.ok(!md.includes("don't fail"), md);
  });

  it('shows the fix-now object of the v2 counts, with its split per severity', () => {
    const md = renderSummary(
      report({
        'fail-on': 'fix-now',
        passed: false,
        blocking: 3,
        'cve-counts': counts({
          'fix-now': { total: 3, critical: 1, high: 2, medium: 0, low: 0, unknown: 0 },
        }),
      }),
    );
    assert.ok(
      md.includes(
        '\n**3 Fix Now CVEs block this release** — reachable and in CISA KEV or above the EPSS threshold: 1 critical, 2 high.\n',
      ),
      md,
    );
  });

  it('shows a fix-now object with none, without a split', () => {
    const md = renderSummary(
      report({
        'cve-counts': counts({
          'fix-now': { total: 0, critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
        }),
      }),
    );
    assert.ok(md.includes('\nFix Now: 0 CVEs are reachable and in CISA KEV or above the EPSS threshold.\n'));
  });

  it('ignores a fix-now object with no total', () => {
    const md = renderSummary(
      report({ 'cve-counts': counts({ 'fix-now': { high: 1 } as unknown as FixNow }) }),
    );
    assert.ok(!md.includes('Fix Now:'));
  });

  it('leaves out a severity of the fix-now split that is not a number', () => {
    const md = renderSummary(
      report({
        'cve-counts': counts({
          'fix-now': { total: 2, critical: '1', high: 2, medium: { total: 1 } } as unknown as FixNow,
        }),
      }),
    );
    assert.ok(md.includes("in CISA KEV or above the EPSS threshold: 2 high. They don't fail"), md);
  });

  it('shows no split when the fix-now total is none', () => {
    const md = renderSummary(report({ 'cve-counts': counts({ 'fix-now': { total: 0, high: 1 } }) }));
    assert.ok(md.includes('\nFix Now: 0 CVEs are reachable and in CISA KEV or above the EPSS threshold.\n'));
  });

  it('falls back to the snake-case fix-now when the kebab-case one has no total', () => {
    const md = renderSummary(
      report({ 'cve-counts': counts({ 'fix-now': { high: 1 } as unknown as FixNow, fix_now: 1 }) }),
    );
    assert.ok(md.includes('\nFix Now: 1 CVE is reachable'));
  });

  it('reads the fix-now count in snake case too, and says none', () => {
    const md = renderSummary(report({ 'cve-counts': counts({ fix_now: 0 }) }));
    assert.ok(md.includes('\nFix Now: 0 CVEs are reachable'));
  });

  it('shows no fix-now CVE in the Blocks column when the total is none', () => {
    const md = renderSummary(
      report({ 'fail-on': 'fix-now', 'cve-counts': counts({ 'fix-now': { total: 0, high: 1 } }) }),
    );
    assert.ok(md.includes('| High | 0 | 0 | 0 | 0 | 0 |\n'), md);
    assert.ok(md.includes('Blocks: the Fix Now CVEs'), md);
  });

  it('has no Blocks column when the fix-now split leaves out part of the total', () => {
    const md = renderSummary(
      report({
        'fail-on': 'fix-now',
        passed: false,
        blocking: 3,
        'cve-counts': counts({ 'fix-now': { total: 3, high: 1 } }),
      }),
    );
    // Nor a split in the headline that doesn't add up.
    assert.ok(md.includes('above the EPSS threshold.\n'), md);
    assert.ok(!md.includes('Blocks'), md);
  });

  it('marks unknown as never blocking, not as below fail-on, at fail-on `low`', () => {
    const md = renderSummary(report({ 'fail-on': 'low' }));
    assert.ok(md.includes('| Unknown | 0 | 0 | 0 | 0 | – |\n'), md);
    assert.ok(md.includes("– marks a severity that fail-on `low` doesn't gate."), md);
  });

  it('says a fix-now gate passed with no fix-now CVE', () => {
    const md = renderSummary(report({ 'fail-on': 'fix-now', 'fix-now': 0 }));
    assert.ok(md.includes('\n**No Fix Now CVE blocks this release.**\n'));
    // The top-level total has no split by severity, so the table has no Blocks column.
    assert.ok(md.includes('| Critical | 0 | 0 | 0 | 0 |\n'));
    assert.ok(!md.includes('Blocks'));
  });

  it('reads the top-level fix-now of the gate report when the counts have none', () => {
    const md = renderSummary(report({ 'fix-now': 1 }));
    assert.ok(md.includes('\nFix Now: 1 CVE is reachable and in CISA KEV'));
  });

  it('ignores a null top-level fix-now', () => {
    assert.ok(!renderSummary(report({ 'fix-now': null })).includes('Fix Now'));
  });

  it('treats a null fix-now, as during a deploy, like no count, never as 0', () => {
    const md = renderSummary(report({ 'cve-counts': counts({ 'fix-now': null }) }));
    assert.ok(!md.includes('Fix Now'));
    assert.equal(md, renderSummary(report({ 'cve-counts': counts() })));
  });

  it('says nothing of fix-now when the server sends no count', () => {
    assert.ok(!renderSummary(report()).includes('Fix Now'));
  });

  it('names the object in the heading, for the comment', () => {
    assert.ok(
      renderSummary(report(), 'gateway').startsWith('## Exein Analyzer release gate: passed — `gateway`\n'),
    );
  });

  it('says why the report is missing', () => {
    const md = renderSummary(
      report({
        'report-path': null,
        warnings: [`The PDF report of scan ${SCAN_ID} is missing: the scan has no score`],
      }),
    );
    assert.ok(
      md.includes(
        `\nThe PDF report of scan ${SCAN_ID} is missing: the scan has no score. The gate does not need it.\n`,
      ),
    );
  });
});

describe('renderComparisonLine', () => {
  it('names the severities at fail-on-new or above', () => {
    assert.equal(
      renderComparisonLine({ baseScan: 'b', blockingNew: 2, failOnNew: 'critical' }),
      'New critical: **2** against base scan `b`.',
    );
    assert.equal(
      renderComparisonLine({ baseScan: 'b', blockingNew: 0, failOnNew: 'medium' }),
      'New critical/high/medium: 0 against base scan `b`.',
    );
  });

  it('lists only the totals the CLI sent', () => {
    assert.equal(
      renderComparisonLine({ baseScan: 'b', blockingNew: 0, failOnNew: 'high', fixed: 4 }),
      'New critical/high: 0 against base scan `b` (all severities: 4 fixed).',
    );
  });

  it('says why the scans were not compared', () => {
    assert.equal(
      renderComparisonLine({
        baseScan: 'b',
        failOnNew: 'high',
        notComparedReason: 'scan s ended with status error',
      }),
      'New critical/high: unknown against base scan `b`. Not compared: scan s ended with status error.',
    );
  });

  it('says blocking, and unknown, when the CLI sent no fail-on-new or blocking-new', () => {
    assert.equal(renderComparisonLine({ baseScan: 'b' }), 'New blocking: unknown against base scan `b`.');
  });
});

describe('the config file', () => {
  const CONFIG = path.join(OUT_DIR, 'exein-ci-config.toml');
  const UNSET = gate({ failOn: undefined, timeoutSeconds: undefined });
  const gateArgs = (r: Run) => r.calls[1].args;

  describe('neither a fail-on input nor a config file', () => {
    let r: Run;
    before(async () => {
      r = await run(UNSET, { gate: done(report({ 'fail-on': 'fix-now', 'fix-now': 0 })) });
    });

    it('passes fail-on fix-now and the timeout left of 1h, the defaults of the action', () => {
      assert.deepEqual(gateArgs(r), [
        'scan',
        'gate',
        '--scan',
        SCAN_ID,
        '--fail-on',
        'fix-now',
        '--timeout',
        '3600s',
        '--format',
        'json',
      ]);
    });

    it('says the action set fail-on', () => {
      assert.ok(r.summaries[0].includes('fail-on: `fix-now` (action default)'));
    });
  });

  it('passes the timeout of 1h by object key, with neither a timeout input nor a config file', async () => {
    const r = await run(
      gate({ failOn: undefined, timeoutSeconds: undefined, target: { objectKey: 'gateway-firmware' } }),
    );
    const args = r.calls[0].args;
    assert.equal(args[args.indexOf('--timeout') + 1], '3600s');
  });

  it('leaves the timeout to the config file by object key', async () => {
    const r = await run(
      gate({ failOn: undefined, timeoutSeconds: undefined, target: { objectKey: 'gateway-firmware' } }),
      {},
      { files: [CONFIG] },
    );
    assert.ok(!r.calls[0].args.includes('--timeout'));
  });

  it('passes the fail-on and timeout inputs over a config file', async () => {
    const r = await run(gate({ failOn: 'high', timeoutSeconds: 600 }), {}, { files: [CONFIG] });
    const args = gateArgs(r);
    assert.equal(args[args.indexOf('--fail-on') + 1], 'high');
    assert.equal(args[args.indexOf('--timeout') + 1], '600s');
    assert.ok(!args.includes('--config'));
  });

  it('leaves fail-on and timeout to exein-ci-config.toml in the workspace, which the CLI finds', async () => {
    const r = await run(UNSET, {}, { files: [CONFIG] });
    assert.deepEqual(gateArgs(r), ['scan', 'gate', '--scan', SCAN_ID, '--format', 'json']);
  });

  it('leaves fail-on to the file of ANALYZER_CI_CONFIG', async () => {
    const r = await run(UNSET, {}, { configEnv: 'ci/gate.toml' });
    assert.ok(!gateArgs(r).includes('--fail-on'));
  });

  it('passes the config input as --config, resolved against the workspace, and no fail-on', async () => {
    const file = path.join(OUT_DIR, 'ci', 'gate.toml');
    const r = await run(gate({ failOn: undefined, config: 'ci/gate.toml' }), {}, { files: [file] });
    const args = gateArgs(r);
    assert.equal(args[args.indexOf('--config') + 1], file);
    assert.ok(!args.includes('--fail-on'));
  });

  it('passes the config input to scan new too, which checks the file before it uploads', async () => {
    const file = path.join(OUT_DIR, 'ci', 'gate.toml');
    const r = await run(gate({ config: 'ci/gate.toml' }), {}, { files: [file] });
    const args = r.calls[0].args;
    assert.equal(args[1], 'new');
    assert.equal(args[args.indexOf('--config') + 1], file);
  });

  it('passes no --config to scan new without the config input', async () => {
    const r = await run(UNSET, {}, { files: [CONFIG] });
    assert.ok(!r.calls[0].args.includes('--config'));
  });

  describe('a config input that names no file', () => {
    let r: Run;
    before(async () => {
      r = await run(gate({ config: 'ci/missing.toml' }));
    });

    it('fails before the upload', () => {
      assert.match(
        r.error?.message ?? '',
        /^config: ci\/missing.toml does not exist \(looked for \/work\/ci\/missing.toml\)$/,
      );
      assert.equal(r.calls.length, 0);
    });
  });

  describe('a config file with a CLI older than v1.2.0, which would not read it', () => {
    let r: Run;
    before(async () => {
      r = await run({ ...UNSET, cliVersion: 'v1.1.0' }, {}, { files: [CONFIG] });
    });

    it("fails before the upload, instead of gating on the old CLI's critical", () => {
      assert.match(r.error?.message ?? '', /^cli-version v1\.1\.0 does not read exein-ci-config\.toml/);
      assert.equal(r.calls.length, 0);
    });
  });

  it('runs a config file with a release candidate of v1.2.0', async () => {
    const r = await run({ ...UNSET, cliVersion: 'v1.2.0-rc.1' }, {}, { files: [CONFIG] });
    assert.equal(r.error, undefined);
  });

  it('runs an old CLI without a config file, with fix-now passed', async () => {
    const r = await run(
      { ...UNSET, cliVersion: 'v1.1.0' },
      { gate: done(report({ 'fail-on': 'fix-now', 'fix-now': 0 })) },
    );
    assert.ok(gateArgs(r).includes('fix-now'));
  });

  it('outputs the number of ignored CVEs', async () => {
    const r = await run(UNSET, { gate: done(report({ ignored: [IGNORED], 'blocking-before-ignores': 1 })) });
    assert.equal(r.outputs.get('ignored'), '1');
  });

  it('counts a CVE ignored of both fail-on and fail-on-new once', async () => {
    const both = [IGNORED, { ...IGNORED, rule: 'fail-on-new' }];
    const r = await run(UNSET, { gate: done(report({ ignored: both, 'blocking-before-ignores': 1 })) });
    assert.equal(r.outputs.get('ignored'), '1');
    assert.ok(r.summaries[0].includes('1 CVE ignored by `exein-ci-config.toml`.'));
  });

  it('outputs no ignored count from a CLI that sends no ignore list', async () => {
    const r = await run(UNSET);
    assert.equal(r.outputs.has('ignored'), false);
  });

  it('shows the ignored CVEs in the pull request comment', async () => {
    const r = await run(UNSET, { gate: done(report({ ignored: [IGNORED], 'blocking-before-ignores': 1 })) });
    assert.ok(r.comments[0].body.includes('1 CVE ignored by exein-ci-config.toml'));
  });
});

const IGNORED: IgnoredCve = {
  id: 'CVE-2023-4911',
  reason: 'glibc tunables; no setuid | binaries <b>',
  expires: '2027-01-31',
  components: ['glibc'],
  rule: 'fail-on',
};

describe('renderSummary with a config file', () => {
  const withFile = report({
    'fail-on': 'high',
    blocking: 0,
    'blocking-before-ignores': 1,
    ignored: [IGNORED, { ...IGNORED, id: 'CVE-2024-1', components: [], rule: 'fail-on-new' }],
    config: { path: '/work/exein-ci-config.toml', sha256: 'ab' },
    sources: { 'fail-on': 'file', timeout: 'default' },
  });
  const md = renderSummary(withFile);

  it('says where fail-on came from', () => {
    assert.ok(md.includes('fail-on: `high` (`exein-ci-config.toml`)'), md);
  });

  it('gives the blocking count after the ignore list, and before', () => {
    assert.ok(
      md.includes('Blocking: 0 after the ignore list (1 before); 2 CVEs ignored by `exein-ci-config.toml`.'),
    );
  });

  it('lists the ignored CVEs, folded, with their reasons escaped', () => {
    assert.ok(md.includes('<details>\n<summary>2 CVEs ignored by exein-ci-config.toml</summary>'));
    assert.ok(
      md.includes(
        '| <code>CVE-2023-4911</code> | glibc tunables; no setuid \\| binaries &lt;b&gt; | 2027-01-31 | glibc | fail-on |',
      ),
    );
    assert.ok(
      md.includes(
        '| <code>CVE-2024-1</code> | glibc tunables; no setuid \\| binaries &lt;b&gt; | 2027-01-31 | all | fail-on-new |',
      ),
    );
  });

  it('escapes a backslash before a pipe, so the cell does not split', () => {
    const slashed = renderSummary(
      report({
        'fail-on': 'high',
        blocking: 0,
        'blocking-before-ignores': 1,
        ignored: [{ ...IGNORED, id: 'CVE-1\\|x', reason: 'a\\|b' }],
        config: { path: '/work/exein\\ci|config.toml', sha256: 'ab' },
        sources: { 'fail-on': 'file' },
      }),
    );
    assert.ok(
      slashed.includes('| <code>CVE-1\\\\\\|x</code> | a\\\\\\|b | 2027-01-31 | glibc | fail-on |'),
      slashed,
    );
    // The summary line is HTML, where a Markdown escape shows as written.
    assert.ok(slashed.includes('<summary>1 CVE ignored by exein\\ci|config.toml</summary>'), slashed);
  });

  it('puts the folded list last, so a cut comment keeps the counts above it', () => {
    assert.ok(md.trimEnd().endsWith('</details>'), md);
    assert.ok(md.indexOf('| High | 1 | 1 | 0 | 0 | **1** |') < md.lastIndexOf('<details>'));
  });

  it('keeps the raw table, and says it counts before the ignore list', () => {
    assert.ok(md.includes('| High | 1 | 1 | 0 | 0 | **1** |'));
    assert.ok(
      md.includes('The table counts every CVE, before the ignore list, so Blocks can count CVEs it cleared.'),
    );
  });

  it('names the flag and the default as sources', () => {
    assert.ok(renderSummary(report({ sources: { 'fail-on': 'flag' } })).includes('(fail-on input)'));
    assert.ok(renderSummary(report({ sources: { 'fail-on': 'default' } })).includes('(CLI default)'));
  });

  it('shows no ignore list, source or note from an older CLI', () => {
    const old = renderSummary(report());
    assert.ok(!old.includes('ignore'));
    assert.ok(old.includes('fail-on: `critical`\n'), old);
  });

  it('shows no ignore list when nothing was ignored', () => {
    const none = renderSummary(
      report({ ignored: [], 'blocking-before-ignores': 0, sources: { 'fail-on': 'file' } }),
    );
    assert.ok(!none.includes('ignore'));
  });

  it('gives the new blocking count before the ignore list when it differs', () => {
    assert.equal(
      renderComparisonLine({ baseScan: 'b', blockingNew: 0, blockingNewBeforeIgnores: 2, failOnNew: 'high' }),
      'New critical/high: 0 (2 before the ignore list) against base scan `b`.',
    );
  });
});

describe('renderSummary with a long list of blocking CVEs', () => {
  /** The CLI's blocking section with `n` rows, each with a long components cell, as blockedSections copies it. */
  const blockingSection = (n: number, cliTotal?: number) =>
    [
      '### Blocking CVEs at fail-on fix-now',
      '',
      '| CVE | Severity | Reachability | Fix now | Components |',
      '|---|---|---|---|---|',
      ...Array.from(
        { length: n },
        (_, i) =>
          `| CVE-2024-${String(i).padStart(5, '0')} | critical | reachable | yes | ${'libfoo 1.0, '.repeat(20)} |`,
      ),
      ...(cliTotal
        ? ['', `The first ${n} of ${cliTotal} blocking CVEs are listed; the VEX holds them all.`]
        : []),
    ].join('\n');
  const failure = '2000 CVEs are fix-now';
  const failed = report({ 'fail-on': 'fix-now', passed: false, blocking: 2000, failures: [failure] });

  it(`lists the first ${MAX_CVE_ROWS}, then how many more, with the scan's link`, () => {
    const md = renderSummary(failed, undefined, { blocked: blockingSection(2000) });
    assert.equal((md.match(/^\| CVE-2024-/gm) ?? []).length, MAX_CVE_ROWS);
    assert.ok(
      md.includes(`\n\n… and ${2000 - MAX_CVE_ROWS} more: [the scan](${SCAN_URL}) lists every CVE.\n`),
      md,
    );
  });

  it("takes the total from the CLI's own line of a list it cut, and replaces that line", () => {
    const md = renderSummary(failed, undefined, { blocked: blockingSection(100, 2000) });
    assert.ok(md.includes(`… and ${2000 - MAX_CVE_ROWS} more`), md);
    assert.ok(!md.includes('The first 100 of 2000'), md);
  });

  it('keeps a short list whole, with no line of more', () => {
    const md = renderSummary(failed, undefined, { blocked: blockingSection(3) });
    assert.equal((md.match(/^\| CVE-2024-/gm) ?? []).length, 3);
    assert.ok(!md.includes('… and'), md);
  });

  it('fits a comment, with the decision, the fix-now line, the counts and the scan first', () => {
    const fixNow = { total: 2000, critical: 2000, high: 0, medium: 0, low: 0, unknown: 0 };
    const big = report({
      ...failed,
      'cve-counts': counts({ critical: tiers({ all: 2000, reachable: 2000 }), 'fix-now': fixNow }),
    });
    // Room for some of the rows of ~280 bytes, not for MAX_CVE_ROWS of them.
    const md = renderSummary(big, 'gw', { blocked: blockingSection(2000) }, 5_000);
    assert.ok(Buffer.byteLength(md) <= 5_000, String(Buffer.byteLength(md)));
    assert.ok(!md.includes('cut to fit'), md);
    assert.ok(md.indexOf('**2000 Fix Now CVEs block this release**') < md.indexOf('| CVE-2024-'), md);
    for (const text of [`- ${failure}`, '[View scan]', `Scan [22222222…]`, '| Critical | 2000 |']) {
      assert.ok(md.includes(text), text);
    }
    const rows = (md.match(/^\| CVE-2024-/gm) ?? []).length;
    assert.ok(rows > 0 && rows < MAX_CVE_ROWS, String(rows));
    assert.ok(md.includes(`… and ${2000 - rows} more`), md);
  });

  it(`stays within ${MAX_COMMENT_SUMMARY_BYTES} bytes for the comment at any list`, () => {
    const ignored: IgnoredCve[] = Array.from({ length: 2000 }, (_, i) => ({
      id: `CVE-2023-${i}`,
      rule: 'fail-on',
      reason: 'x'.repeat(200),
      expires: '2027-01-01',
      components: [],
    }));
    const md = renderSummary(
      report({ ...failed, ignored }),
      'gw',
      { blocked: blockingSection(2000) },
      MAX_COMMENT_SUMMARY_BYTES,
    );
    assert.ok(Buffer.byteLength(md) <= MAX_COMMENT_SUMMARY_BYTES);
    assert.ok(md.includes(`… and ${2000 - MAX_CVE_ROWS} more: \`exein-ci-config.toml\` lists them all.`), md);
    assert.ok(md.trimEnd().endsWith('</details>'), md.slice(-200));
  });

  it('counts the ignored CVEs it leaves out in CVEs, not rows', () => {
    // Each CVE ignored under both rules: two rows apiece.
    const ignored: IgnoredCve[] = Array.from({ length: 30 }, (_, i) =>
      (['fail-on', 'fail-on-new'] as const).map((rule) => ({
        id: `CVE-2023-${i}`,
        rule,
        reason: 'r',
        expires: '2027-01-01',
        components: [],
      })),
    ).flat();
    const md = renderSummary(report({ ignored }));
    assert.ok(md.includes('<summary>30 CVEs ignored by'), md);
    // The first 25 rows hold 13 CVEs.
    assert.ok(md.includes('… and 17 more: `exein-ci-config.toml` lists them all.'), md);
  });

  it('closes the folded list of ignored CVEs when it cuts inside it', () => {
    const ignored: IgnoredCve[] = [
      { id: 'CVE-2023-1', rule: 'fail-on', reason: 'r', expires: '2027-01-01', components: [] },
    ];
    const whole = renderSummary(report({ ...failed, failures: ['x'], ignored }), 'gw');
    // Room for the summary up to 20 bytes into the folded list, the cut's notice and the closing tag.
    const budget = Buffer.byteLength(whole.slice(0, whole.lastIndexOf('<details>'))) + 20 + 52 + 12;
    const md = renderSummary(report({ ...failed, failures: ['x'], ignored }), 'gw', {}, budget);
    assert.ok(Buffer.byteLength(md) <= budget);
    assert.ok(md.endsWith('(cut to fit: the build log has the whole decision)\n'), md);
    assert.ok(md.includes('<details>'), md);
    assert.ok(md.includes('\n\n</details>\n\n(cut to fit'), md);
  });

  it('cuts only a decision that alone is over the budget', () => {
    const md = renderSummary(report({ ...failed, failures: ['x'.repeat(5000)] }), 'gw', {}, 1000);
    assert.ok(Buffer.byteLength(md) <= 1000);
    assert.ok(md.startsWith('## Exein Analyzer release gate: failed'));
    assert.ok(md.endsWith('(cut to fit: the build log has the whole decision)\n'));
  });
});

describe('blockedSections', () => {
  it('takes the blocking and new-findings sections, one heading level down', () => {
    const md =
      '# T\n\n## Why\n\nx\n\n## Blocking CVEs at fail-on high\n\nrows\n\n## New CVE findings against base scan b\n\nnew\n\n## Files\n\nf\n';
    assert.equal(
      blockedSections(md),
      '### Blocking CVEs at fail-on high\n\nrows\n\n### New CVE findings against base scan b\n\nnew',
    );
  });

  it('leaves out the new CVE findings without withNew, as when none of them block', () => {
    const md =
      '# T\n\n## Blocking CVEs at fail-on high\n\nrows\n\n## New CVE findings against base scan b\n\nnew\n';
    assert.equal(blockedSections(md, false), '### Blocking CVEs at fail-on high\n\nrows');
  });

  it('is empty for a report without them', () => {
    assert.equal(blockedSections('# T\n\n## CVE counts\n\nx\n'), '');
  });
});

describe('reshapeBlocked', () => {
  it('lays out the blocking CVEs as CVE, Severity, Component and Blocks because, without their heading', () => {
    const blocked = [
      '### Blocking CVEs at fail-on fix-now',
      '',
      '| CVE | Severity | Reachability | Fix now | Components |',
      '|---|---|---|---|---|',
      '| CVE-1 | critical | reachable | yes (in CISA KEV, EPSS 0.95) | openssl 3.0.1 |',
      '| CVE-2 | high | reachable | yes | busy\\|box 1.36, a\\\\ |',
      '| CVE-3 | medium | unresolved | no | not named in the VEX |',
      '',
      '… and 4 more: [the scan](u) lists every CVE.',
    ].join('\n');
    assert.equal(
      reshapeBlocked(blocked),
      [
        '| CVE | Severity | Component | Blocks because |',
        '|---|---|---|---|',
        '| CVE-1 | Critical | openssl 3.0.1 | CISA KEV, EPSS 0.95 |',
        '| CVE-2 | High | busy\\|box 1.36, a\\\\ | Fix Now |',
        '| CVE-3 | Medium | not named in the VEX | Inconclusive |',
        '',
        '… and 4 more: [the scan](u) lists every CVE.',
      ].join('\n'),
    );
  });

  it('gives the reachability under a severity rule, with a Fix Now CVE noted, not its EPSS as the reason', () => {
    const blocked = [
      '### Blocking CVEs at fail-on high',
      '',
      '| CVE | Severity | Reachability | Fix now | Components |',
      '|---|---|---|---|---|',
      '| CVE-1 | critical | reachable | yes (EPSS 0.8858) | openssl 3.0.1 |',
      '| CVE-2 | high | unresolved | no | zlib 1.2 |',
      '| CVE-3 | high | reachable | yes | musl 1.1 |',
    ].join('\n');
    assert.equal(
      reshapeBlocked(blocked),
      [
        '| CVE | Severity | Component | Blocks because |',
        '|---|---|---|---|',
        '| CVE-1 | Critical | openssl 3.0.1 | Reachable (also Fix Now: EPSS 0.8858) |',
        '| CVE-2 | High | zlib 1.2 | Inconclusive |',
        '| CVE-3 | High | musl 1.1 | Reachable (also Fix Now) |',
      ].join('\n'),
    );
  });

  it('gives a new Fix Now CVE its reachability too, as fail-on-new is a severity rule', () => {
    const blocked = [
      '### New CVE findings against base scan b',
      '',
      '| CVE | Severity | Reachability | Fix now | Component |',
      '|---|---|---|---|---|',
      '| CVE-9 | high | reachable | yes | zlib 1.2 |',
    ].join('\n');
    assert.ok(
      reshapeBlocked(blocked).endsWith('| CVE-9 | High | zlib 1.2 | New, reachable (also Fix Now) |'),
    );
  });

  it('names the base scan of the new CVEs, and leaves out the totals the details give', () => {
    const blocked = [
      '### New CVE findings against base scan b-1',
      '',
      'CVE findings: 2 new, 3 fixed, 4 remaining; 1 of the new block at fail-on-new high.',
      '',
      '| CVE | Severity | Reachability | Fix now | Component |',
      '|---|---|---|---|---|',
      '| CVE-9 | high | reachable | no | zlib 1.2 |',
    ].join('\n');
    assert.equal(
      reshapeBlocked(blocked),
      [
        '**New CVEs that block, against base scan `b-1`**',
        '',
        '| CVE | Severity | Component | Blocks because |',
        '|---|---|---|---|',
        '| CVE-9 | High | zlib 1.2 | New, reachable |',
      ].join('\n'),
    );
  });

  it('keeps a table of another shape, and the lines around it, as they are', () => {
    const blocked = '### Blocking CVEs at fail-on high\n\n| CVE | Score |\n|---|---|\n| CVE-1 | 9 |';
    assert.equal(reshapeBlocked(blocked), '| CVE | Score |\n|---|---|\n| CVE-1 | 9 |');
  });
});

describe('the headline and the next step', () => {
  it('splits the blocking CVEs of a severity gate per severity, when nothing was ignored', () => {
    const md = renderSummary(
      report({
        'fail-on': 'high',
        passed: false,
        blocking: 3,
        failures: ['3 CVEs block'],
        'cve-counts': counts({
          critical: tiers({ all: 1, reachable: 1 }),
          high: tiers({ all: 4, reachable: 1, unresolved: 1, unreachable: 2 }),
        }),
      }),
    );
    assert.ok(
      md.includes(
        '\n**3 CVEs at `high` or above block this release** — reachable or inconclusive: 1 critical, 2 high.\n',
      ),
      md,
    );
    assert.ok(
      md.includes(
        `\nUpgrade or patch the affected components, or ignore a CVE with a reason and an expiry in \`exein-ci-config.toml\` → [View scan](${SCAN_URL})\n`,
      ),
      md,
    );
  });

  it('gives the failures at the top when it has no count to name', () => {
    const md = renderSummary(
      report({ passed: false, blocking: null, 'cve-counts': null, failures: ['the scan failed'] }),
    );
    assert.ok(md.indexOf('- the scan failed') < md.indexOf('<details>'), md);
    assert.ok(md.includes(`\nSee why in the scan → [View scan](${SCAN_URL})\n`), md);
  });

  it('heads with the new CVEs that block against the base scan', () => {
    const md = renderSummary(
      report({
        passed: false,
        failures: ['1 new CVE'],
        comparison: { 'base-scan': 'b', 'blocking-new': 1, 'fail-on-new': 'high' },
      }),
    );
    assert.ok(md.includes('\n**1 new CVE blocks this release** against base scan `b`.\n'), md);
  });
});

describe('humanTime', () => {
  it('writes a timestamp in UTC, or its date only', () => {
    assert.equal(humanTime('2026-12-11T09:46:12Z'), '11 Dec 2026, 09:46 UTC');
    assert.equal(humanTime('2026-12-10'), '10 Dec 2026, 00:00 UTC');
    assert.equal(humanTime('2026-12-10', true), '10 Dec 2026');
  });

  it('keeps what is not a date, as HTML text', () => {
    assert.equal(humanTime('soon <b>'), 'soon &lt;b&gt;');
  });
});
