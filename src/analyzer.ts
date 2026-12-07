import { spawn } from 'child_process';
import * as path from 'path';
import * as readline from 'readline';
import {
  FAIL_ON_SEVERITIES,
  formatSeconds,
  type Comparison,
  type FailOn,
  type LatestOfObject,
  type Severity,
  type Upload,
} from './inputs.js';

/** The CVEs of one severity. */
export interface CveTiers {
  all: number;
  reachable: number;
  unreachable: number;
  unresolved: number;
}

/** The CVE counts of a scan, as the API answers them; the CLI passes them on as they are. */
export interface CveCounts {
  classification: string;
  settled: boolean;
  'checked-at': string;
  'catalog-as-of'?: string | null;
  critical: CveTiers;
  high: CveTiers;
  medium: CveTiers;
  low: CveTiers;
  unknown: CveTiers;
  /**
   * The CVEs that are reachable and dangerous (in CISA KEV or above the EPSS threshold), on servers that send
   * it: an object with the total and the split per severity. A bare number, or `fix_now`, is read too.
   */
  'fix-now'?: FixNow | number | null;
  fix_now?: FixNow | number | null;
}

/** The fix-now CVEs: the total, and per severity. */
export interface FixNow {
  total: number;
  critical?: number;
  high?: number;
  medium?: number;
  low?: number;
  unknown?: number;
}

const FIX_NOW_SEVERITIES = ['critical', 'high', 'medium', 'low', 'unknown'] as const;

/** One fix-now body: a bare number is the total, with no split; a split keeps only the severities that are numbers. */
function readFixNow(body: unknown): FixNow | undefined {
  if (typeof body === 'number') {
    return { total: body };
  }
  if (!body || typeof body !== 'object') {
    return undefined;
  }
  const split = body as Record<string, unknown>;
  if (typeof split.total !== 'number') {
    return undefined;
  }
  const fixNow: FixNow = { total: split.total };
  for (const sev of FIX_NOW_SEVERITIES) {
    const n = split[sev];
    if (typeof n === 'number') {
      fixNow[sev] = n;
    }
  }
  return fixNow;
}

/** The fix-now count of the counts, when the server sends one; a bare number has no split. */
export function fixNowCount(counts: CveCounts): FixNow | undefined {
  return readFixNow(counts['fix-now']) ?? readFixNow(counts.fix_now);
}

/** One list of a comparison: a bare total, or an object with `total`. */
export type ComparisonTotal = number | { total: number };

/**
 * The comparison with the base scan, which `scan gate --fail-on-new --base-scan` adds to its report (CLI v1.2.0).
 * Null or absent when the gate compared nothing.
 */
export interface ComparisonReport {
  'base-scan': string;
  new?: ComparisonTotal | null;
  fixed?: ComparisonTotal | null;
  remaining?: ComparisonTotal | null;
  /** The new CVEs at `fail-on-new` or above that are reachable or unresolved. */
  'blocking-new'?: number | null;
  'fail-on-new'?: Severity | null;
  /** Why the scans were not compared, such as a scan that did not succeed; the counts are then null. */
  'not-compared-reason'?: string | null;
  /** `blocking-new` before the config file's ignore list (CLI v1.2.0); equal to it when nothing was ignored. */
  'blocking-new-before-ignores'?: number | null;
}

/** The comparison of a report, read leniently: each count that is not a number is left out. */
export interface ComparisonCounts {
  baseScan: string;
  new?: number;
  fixed?: number;
  remaining?: number;
  blockingNew?: number;
  blockingNewBeforeIgnores?: number;
  failOnNew?: Severity;
  notComparedReason?: string;
}

function readTotal(value: unknown): number | undefined {
  if (typeof value === 'number') {
    return value;
  }
  const total = (value as { total?: unknown } | null | undefined)?.total;
  return typeof total === 'number' ? total : undefined;
}

/** The comparison of the gate's report, when it ran one; undefined when there is none or it names no base scan. */
export function readComparison(body: unknown): ComparisonCounts | undefined {
  if (!body || typeof body !== 'object') {
    return undefined;
  }
  const c = body as Record<string, unknown>;
  if (typeof c['base-scan'] !== 'string' || !c['base-scan']) {
    return undefined;
  }
  const counts: ComparisonCounts = { baseScan: c['base-scan'] };
  for (const list of ['new', 'fixed', 'remaining'] as const) {
    const total = readTotal(c[list]);
    if (total !== undefined) {
      counts[list] = total;
    }
  }
  if (typeof c['blocking-new'] === 'number') {
    counts.blockingNew = c['blocking-new'];
  }
  if (typeof c['blocking-new-before-ignores'] === 'number') {
    counts.blockingNewBeforeIgnores = c['blocking-new-before-ignores'];
  }
  const failOnNew = c['fail-on-new'];
  if (FAIL_ON_SEVERITIES.includes(failOnNew as Severity)) {
    counts.failOnNew = failOnNew as Severity;
  }
  const reason = c['not-compared-reason'];
  if (typeof reason === 'string' && reason) {
    counts.notComparedReason = reason;
  }
  return counts;
}

/** What `analyzer scan new --format json` prints. */
export interface NewScan {
  id: string;
  'object-id': string;
  /** The scan's page in the Analyzer UI. */
  url: string;
}

/** What `analyzer scan status --format json` prints. */
export interface ScanStatus {
  id: string;
  'object-id': string;
  /** `pending`, `in-progress`, `success`, `error` or `canceled`. */
  status: string;
  /** The scan ended: it succeeded, failed or was canceled. */
  finished: boolean;
}

/** A CVE the config file's ignore list cleared, which would have blocked otherwise (CLI v1.2.0). */
export interface IgnoredCve {
  id: string;
  reason: string;
  /** The date the entry stops applying, `YYYY-MM-DD`. */
  expires: string;
  /** The components it clears the CVE in; empty for every component. */
  components: string[];
  /** The rule it cleared the CVE of. */
  rule: 'fail-on' | 'fail-on-new' | string;
}

/** Where each value of the gate came from (CLI v1.2.0): a flag, the config file, or the CLI's default. */
export interface GateSources {
  'fail-on'?: 'flag' | 'file' | 'default' | string;
  [value: string]: string | undefined;
}

/** What `analyzer scan gate --format json` prints when it decided, on exit 0 and 1. */
export interface GateReport {
  'scan-id': string;
  'object-id': string;
  url: string;
  status: string;
  'fail-on': FailOn;
  passed: boolean;
  /** Null when the scan has no counts. */
  blocking: number | null;
  /** The scan's fix-now total, from a CLI that sends it; null when the server sends none. */
  'fix-now'?: number | null;
  'cve-counts': CveCounts | null;
  'no-counts-reason': string | null;
  /** Each null when that file is missing. */
  'sbom-path': string | null;
  'vex-path': string | null;
  'report-path': string | null;
  /** One line per reason the gate failed; empty when it passed. */
  failures: string[];
  /** Why the report is missing. */
  warnings: string[];
  /** The comparison with the base scan, with `--fail-on-new` and `--base-scan` (CLI v1.2.0); absent otherwise. */
  comparison?: ComparisonReport | null;
  /** `blocking` before the config file's ignore list (CLI v1.2.0). Absent from an older CLI. */
  'blocking-before-ignores'?: number | null;
  /** The CVEs the config file's ignore list cleared (CLI v1.2.0). Absent from an older CLI. */
  ignored?: IgnoredCve[];
  /** The config file the gate read, or null when it read none (CLI v1.2.0). */
  config?: { path: string; sha256: string } | null;
  /** Where each value came from (CLI v1.2.0). */
  sources?: GateSources | null;
  /** The JUnit report once written, with `--junit` or the config file's `[report] junit` (CLI v1.2.0). */
  'junit-path'?: string | null;
  /** The Markdown report once written, with `--markdown` or the config file's `[report] markdown` (CLI v1.2.0). */
  'markdown-path'?: string | null;
}

/** The report's ignored CVEs, read leniently: none from an older CLI, and only entries with an id. */
export function readIgnored(report: GateReport): IgnoredCve[] {
  if (!Array.isArray(report.ignored)) {
    return [];
  }
  return report.ignored
    .filter((e): e is IgnoredCve => !!e && typeof e === 'object' && typeof e.id === 'string')
    .map((e) => ({
      id: e.id,
      reason: typeof e.reason === 'string' ? e.reason : '',
      expires: typeof e.expires === 'string' ? e.expires : '',
      components: Array.isArray(e.components) ? e.components.filter((c) => typeof c === 'string') : [],
      rule: typeof e.rule === 'string' ? e.rule : '',
    }));
}

/** How the action connects the CLI: by environment, so the key stays out of the process list. */
export interface CliEnv {
  ANALYZER_API_KEY: string;
  ANALYZER_URL: string;
  /** The commit `scan new` records when no --commit is given, over the runner's own. */
  GITHUB_SHA?: string;
}

export interface CliCall {
  args: string[];
  env: CliEnv;
  /** Stops the CLI when it runs longer than this. No limit when unset. */
  timeoutSeconds?: number;
}

export interface CliExit {
  code: number;
  stdout: string;
}

/** Runs the Analyzer CLI once, to its exit. */
export type CliRunner = (call: CliCall) => Promise<CliExit>;

/** Done; for `scan gate`, the gate passed. */
export const EXIT_DONE = 0;
/** `scan gate` only: the gate failed. */
export const EXIT_GATE_FAILED = 1;

/** The CLI gave no result: its error, or an exit code outside the contract. */
export class CliError extends Error {
  constructor(
    readonly code: number,
    message: string,
  ) {
    super(message);
    this.name = 'CliError';
  }
}

export function cliEnv(apiKey: string, apiUrl: string): CliEnv {
  return { ANALYZER_API_KEY: apiKey, ANALYZER_URL: apiUrl.replace(/\/+$/, '') };
}

/** The environment without the step's inputs, which the runner passes as `INPUT_*` variables. */
function withoutInputs(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  return Object.fromEntries(Object.entries(env).filter(([name]) => !name.startsWith('INPUT_')));
}

/**
 * Runs the CLI at `analyzerPath`, in `cwd` (the action's own by default). Its stderr is its progress, passed to
 * `log` line by line as it comes, so a wait of hours shows in the job log. Its stdout is kept for the JSON
 * document it ends with.
 */
export function spawnCli(analyzerPath: string, log: (line: string) => void, cwd?: string): CliRunner {
  return ({ args, env, timeoutSeconds }) =>
    new Promise((resolve, reject) => {
      const child = spawn(analyzerPath, args, {
        ...(cwd ? { cwd } : {}),
        // Without the step's inputs (`INPUT_*`), so the CLI never sees the github-token.
        env: { ...withoutInputs(process.env), ...env },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let stopped: Error | undefined;
      const timer =
        timeoutSeconds === undefined
          ? undefined
          : setTimeout(() => {
              stopped = new Error(
                `The Analyzer CLI did not exit within ${formatSeconds(timeoutSeconds)}, so the action stopped it`,
              );
              child.kill('SIGKILL');
            }, timeoutSeconds * 1000);
      const stdout: Buffer[] = [];
      child.stdout.on('data', (chunk: Buffer) => stdout.push(chunk));
      readline.createInterface({ input: child.stderr, crlfDelay: Infinity }).on('line', log);
      child.on('error', (err) => {
        clearTimeout(timer);
        reject(
          new Error(`Could not run the Analyzer CLI at ${analyzerPath}: ${err.message}`, { cause: err }),
        );
      });
      child.on('close', (code, signal) => {
        clearTimeout(timer);
        if (stopped) {
          reject(stopped);
        } else if (code === null) {
          reject(new Error(`The Analyzer CLI was stopped by ${signal}`));
        } else {
          resolve({ code, stdout: Buffer.concat(stdout).toString('utf8') });
        }
      });
    });
}

function parseJson(stdout: string): unknown {
  try {
    return JSON.parse(stdout);
  } catch {
    return undefined;
  }
}

/** Runs a command with `--format json`, and returns its JSON document when it exits with one of `codes`. */
async function run(
  cli: CliRunner,
  env: CliEnv,
  args: string[],
  codes: number[],
  timeoutSeconds?: number,
): Promise<CliExit & { json: unknown }> {
  const command = `analyzer ${args.slice(0, 2).join(' ')}`;
  const exit = await cli({ args: [...args, '--format', 'json'], env, timeoutSeconds });
  const json = parseJson(exit.stdout);
  const output = exit.stdout.trim().slice(0, 1000);
  if (!codes.includes(exit.code)) {
    const error = (json as { error?: unknown } | undefined)?.error;
    throw new CliError(
      exit.code,
      typeof error === 'string' ? error : `${command} exited ${exit.code}${output ? `: ${output}` : ''}`,
    );
  }
  if (typeof json !== 'object' || json === null) {
    throw new CliError(
      exit.code,
      `${command} exited ${exit.code} without its JSON output${output ? `: ${output}` : ''}`,
    );
  }
  return { ...exit, json };
}

function scanNewArgs(upload: Upload): string[] {
  const object =
    'id' in upload.object
      ? ['--object', upload.object.id]
      : [
          '--object-key',
          upload.object.key,
          ...(upload.object.name ? ['--object-name', upload.object.name] : []),
        ];
  return [
    'scan',
    'new',
    ...object,
    '--file',
    path.resolve(upload.filePath),
    '--type',
    upload.scanType,
    ...(upload.buildVex ? ['--vex', path.resolve(upload.buildVex)] : []),
    ...(upload.label ? ['--label', upload.label] : []),
    ...(upload.commit ? ['--commit', upload.commit] : []),
    ...(upload.digest ? ['--digest', upload.digest] : []),
  ];
}

/**
 * `analyzer scan new`: uploads the image, which starts a scan. The runner stops it after `timeoutSeconds`. With
 * `config`, passed as `--config` (CLI v1.2.0), the CLI checks that config file before it uploads anything.
 */
export async function scanNew(
  cli: CliRunner,
  env: CliEnv,
  upload: Upload,
  timeoutSeconds?: number,
  config?: string,
): Promise<NewScan> {
  // CLI v1.2.0 and later read the commit from GITHUB_SHA; v1.1.0 ignores it.
  const newEnv = upload.defaultCommit ? { ...env, GITHUB_SHA: upload.defaultCommit } : env;
  const args = [...scanNewArgs(upload), ...(config ? ['--config', config] : [])];
  const { json } = await run(cli, newEnv, args, [EXIT_DONE], timeoutSeconds);
  const scan = json as NewScan;
  if (typeof scan.id !== 'string') {
    throw new CliError(EXIT_DONE, `analyzer scan new printed no scan id: ${JSON.stringify(json)}`);
  }
  return scan;
}

/**
 * `analyzer scan status`: one read of the scan, with the CLI's retries. The command takes no --timeout, so
 * the runner stops it after `timeoutSeconds`.
 */
export async function scanStatus(
  cli: CliRunner,
  env: CliEnv,
  scanId: string,
  timeoutSeconds: number,
): Promise<ScanStatus> {
  const { json } = await run(cli, env, ['scan', 'status', '--scan', scanId], [EXIT_DONE], timeoutSeconds);
  const scan = json as ScanStatus;
  if (typeof scan.status !== 'string' || typeof scan.finished !== 'boolean') {
    throw new CliError(EXIT_DONE, `analyzer scan status printed no status: ${JSON.stringify(json)}`);
  }
  return scan;
}

export interface GateArgs {
  /** The scan by its id, or the latest scan of an object's commit (`--object-key`, CLI v1.2.0). */
  target: { scanId: string } | LatestOfObject;
  /** Passed as `--fail-on` when set; unset, the config file or the CLI's default decides. */
  failOn?: FailOn;
  /** The config file, passed as `--config` when set; unset, the CLI finds `exein-ci-config.toml` itself. */
  config?: string;
  comparison?: Comparison;
  /** The JUnit report's path. */
  junit?: string;
  /** The Markdown report's path. */
  markdown?: string;
  /** Passed as `--timeout` when set; unset, the config file or the CLI's default decides. */
  timeoutSeconds?: number;
  /**
   * Passed as `--out-dir` when set. The action leaves it unset, so the config file's `[report] out-dir` applies;
   * the CLI's default is its working directory, the workspace.
   */
  outDir?: string;
}

function targetArgs(target: GateArgs['target']): string[] {
  if ('scanId' in target) {
    return ['--scan', target.scanId];
  }
  return [
    '--object-key',
    target.objectKey,
    ...(target.commit ? ['--commit', target.commit] : []),
    ...(target.label ? ['--label', target.label] : []),
    ...(target.findTimeoutSeconds !== undefined ? ['--find-timeout', `${target.findTimeoutSeconds}s`] : []),
  ];
}

export function scanGateArgs({
  target,
  failOn,
  config,
  comparison,
  junit,
  markdown,
  timeoutSeconds,
  outDir,
}: GateArgs): string[] {
  return [
    'scan',
    'gate',
    ...targetArgs(target),
    ...(config ? ['--config', config] : []),
    ...(failOn ? ['--fail-on', failOn] : []),
    // Whole seconds, so the CLI reads the duration exactly as the action did.
    ...(timeoutSeconds !== undefined ? ['--timeout', `${timeoutSeconds}s`] : []),
    ...(outDir ? ['--out-dir', outDir] : []),
    ...(comparison ? ['--fail-on-new', comparison.failOnNew, '--base-scan', comparison.baseScan] : []),
    ...(junit ? ['--junit', path.resolve(junit)] : []),
    ...(markdown ? ['--markdown', path.resolve(markdown)] : []),
  ];
}

/**
 * `analyzer scan gate`: waits for the scan and its CVE classification, downloads the SBOM, VEX and report,
 * and decides. The exit code is the decision, so `passed` follows it.
 */
export async function scanGate(cli: CliRunner, env: CliEnv, args: GateArgs): Promise<GateReport> {
  // By object key, the CLI reads the commit from GITHUB_SHA, as scan new does, so both jobs name one commit.
  const { target } = args;
  const gateEnv =
    'objectKey' in target && target.defaultCommit ? { ...env, GITHUB_SHA: target.defaultCommit } : env;
  const { code, json } = await run(cli, gateEnv, scanGateArgs(args), [EXIT_DONE, EXIT_GATE_FAILED]);
  const report = json as GateReport;
  if (typeof report.passed !== 'boolean' || !Array.isArray(report.failures)) {
    throw new CliError(code, `analyzer scan gate printed no decision: ${JSON.stringify(json)}`);
  }
  return { ...report, passed: code === EXIT_DONE, warnings: report.warnings ?? [] };
}
