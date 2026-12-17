import * as path from 'path';
import {
  cliEnv,
  fixNowCount,
  readComparison,
  readIgnored,
  scanGate,
  scanNew,
  scanStatus,
  type CliRunner,
  type ComparisonCounts,
  type FixNow,
  type GateArgs,
  type GateReport,
  type IgnoredCve,
  type NewScan,
  type ScanStatus,
} from './analyzer.js';
import { byteLength, capTables, cutToBytes, fitRows } from './fit.js';
import {
  CI_CONFIG_FILE,
  DEFAULT_FAIL_ON,
  DEFAULT_TIMEOUT_SECONDS,
  FAIL_ON_SEVERITIES,
  formatSeconds,
  type FailOn,
  type GateInputs,
  type Inputs,
  type ScanInputs,
  type Severity,
  type StatusInputs,
  type Upload,
} from './inputs.js';

export interface Logger {
  info(message: string): void;
  warning(message: string): void;
}

export interface Deps {
  cli: CliRunner;
  log: Logger;
  setOutput(name: string, value: string): void;
  writeSummary(markdown: string): Promise<void>;
  /**
   * The CLI's working directory, the workspace: where it finds `exein-ci-config.toml`, and writes the SBOM, VEX
   * and report unless the config file names another `out-dir`.
   */
  workdir: string;
  /** Whether a file exists, as `fs.existsSync`. */
  fileExists(file: string): boolean;
  /** A text file's content, or undefined when it can't be read. */
  readText?(file: string): string | undefined;
  /** `ANALYZER_CI_CONFIG` of the step's environment: the config file the CLI reads when no `--config` is given. */
  configEnv?: string;
  /** Milliseconds, as `Date.now`. */
  now(): number;
  /** Fails the step, as `core.setFailed`. */
  setFailed(message: string): void;
  /**
   * Posts or updates the comment of the object `key` on the pull request. Unset outside a pull request, or
   * with `pr-comment: false`. Never throws: a comment that fails only warns.
   */
  prComment?(key: string, body: string): Promise<void>;
  /**
   * Files the gate's issue in the repository, when its input is on. Called with the object's key and the report on
   * a decision (the CLI's exit 0 or 1), and with no report when the gate came to none, which files nothing.
   * Never throws: a step that fails only warns.
   */
  gateOutputs?(key: string | undefined, report: GateReport | undefined): Promise<void>;
  /**
   * Why the job summary, the comment and the build log name no CVE: the repository is public, or its visibility
   * can't be read, and `public-cve-list` is off. Undefined when they may. Asked only when the gate has CVEs to
   * list. Never throws.
   */
  cveListHeldBack(): Promise<string | undefined>;
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** The time a step has left of its `timeout`, counted from its start. */
class Deadline {
  private readonly end: number;

  constructor(
    private readonly deps: Deps,
    private readonly timeoutSeconds: number,
  ) {
    this.end = deps.now() + timeoutSeconds * 1000;
  }

  /**
   * Whole seconds left; throws when none are, with how to gate the scan later. When the CLI's own
   * --timeout runs out instead, its error already names the scan and how to gate it later.
   */
  secondsLeft(scanId: string): number {
    const left = Math.floor((this.end - this.deps.now()) / 1000);
    if (left < 1) {
      throw new Error(
        `The timeout of ${formatSeconds(this.timeoutSeconds)} ran out before scan ${scanId} finished. ` +
          `To gate this scan later, run the gate with scan-id: ${scanId}`,
      );
    }
    return left;
  }
}

/** Outputs the scan as soon as it exists, so a later failure still leaves its id. */
function announce(scan: NewScan, deps: Deps) {
  deps.setOutput('scan-id', scan.id);
  deps.setOutput('object-id', scan['object-id']);
  deps.setOutput('scan-url', scan.url);
}

/** Writes the error summary, and throws the error. */
async function fail(err: unknown, deps: Deps, link?: string): Promise<never> {
  await deps.writeSummary(renderErrorSummary(errorMessage(err), link));
  throw err;
}

/**
 * `gate: false`: uploads the image, which starts a scan, and returns without waiting. A later step gates the
 * scan with `gate: true` and its `scan-id`, or the gate waits for it from the start with `fail-on: none`.
 */
export async function runUpload(inputs: ScanInputs, deps: Deps): Promise<NewScan> {
  let scan: NewScan;
  try {
    scan = await scanNew(deps.cli, cliEnv(inputs.apiKey, inputs.apiUrl), inputs.upload);
  } catch (err) {
    return fail(err, deps);
  }
  announce(scan, deps);
  await deps.writeSummary(renderUploadSummary(inputs.upload, scan));
  return scan;
}

/** Runs the mode the inputs ask for. A gate that does not pass fails the step. */
export async function runMode(inputs: Inputs, deps: Deps): Promise<NewScan | GateReport | ScanStatus> {
  switch (inputs.mode) {
    case 'scan':
      return runUpload(inputs, deps);
    case 'status':
      return runStatus(inputs, deps);
    case 'gate': {
      const report = await runGate(inputs, deps);
      if (!report.passed) {
        deps.setFailed(report.failures.join('\n') || `The gate failed for scan ${report['scan-id']}`);
      }
      return report;
    }
  }
}

/** What the gate passes the CLI of the config file and `fail-on`. */
export interface GateConfig {
  /** `--config`: the `config` input, resolved against the workspace. */
  config?: string;
  /** `--fail-on`: the input, or `DEFAULT_FAIL_ON` when neither the input nor a config file sets it. */
  failOn?: FailOn;
  /** Whether the CLI reads a config file: the `config` input, `ANALYZER_CI_CONFIG`, or one in the workspace. */
  hasFile: boolean;
}

/**
 * Whether a `cli-version` such as `v1.1.0` is older than v1.2.0, the first CLI that reads `exein-ci-config.toml`.
 * A version it can't parse counts as recent enough: the CLI refuses what it doesn't know.
 */
export function readsNoConfigFile(cliVersion: string): boolean {
  const m = /^v?(\d+)\.(\d+)\.\d+/.exec(cliVersion);
  if (!m) return false;
  const [major, minor] = [Number(m[1]), Number(m[2])];
  return major < 1 || (major === 1 && minor < 2);
}

/** Whether the CLI reads a config file: the `config` input, `ANALYZER_CI_CONFIG`, or one in the workspace. */
export function configFileInPlay(
  inputs: Pick<GateInputs, 'config'>,
  deps: Pick<Deps, 'workdir' | 'fileExists' | 'configEnv'>,
): boolean {
  return !!inputs.config || !!deps.configEnv || deps.fileExists(path.join(deps.workdir, CI_CONFIG_FILE));
}

/**
 * The config file and `fail-on` of the gate. A `config` input that names no file throws. With no `fail-on` input
 * and no config file (the input, `ANALYZER_CI_CONFIG`, or `exein-ci-config.toml` in the workspace), the action
 * passes `fail-on fix-now` itself, its default since v3, over the `critical` of a bare CLI before v2.0.0. Otherwise
 * it leaves `fail-on` unset, so the CLI reads it from the file, or the input wins over the file.
 */
export function resolveGateConfig(
  inputs: Pick<GateInputs, 'config' | 'failOn' | 'cliVersion'>,
  deps: Pick<Deps, 'workdir' | 'fileExists' | 'configEnv'>,
): GateConfig {
  const resolved: Omit<GateConfig, 'hasFile'> = {};
  if (inputs.config) {
    const file = path.resolve(deps.workdir, inputs.config);
    if (!deps.fileExists(file)) {
      throw new Error(`config: ${inputs.config} does not exist (looked for ${file})`);
    }
    resolved.config = file;
  }
  const hasFile = configFileInPlay(inputs, deps);
  // Without --fail-on, an older CLI would gate on its own default (critical) and never read the file: weaker
  // than the file asks, without a word. Stop before the upload instead.
  if (hasFile && readsNoConfigFile(inputs.cliVersion)) {
    throw new Error(
      `cli-version ${inputs.cliVersion} does not read ${CI_CONFIG_FILE}, which this run has (config input, ` +
        `ANALYZER_CI_CONFIG or the workspace). Use cli-version v1.2.0 or later, or remove the file.`,
    );
  }
  if (inputs.failOn) {
    resolved.failOn = inputs.failOn;
  } else if (!hasFile) {
    resolved.failOn = DEFAULT_FAIL_ON;
  }
  return { ...resolved, hasFile };
}

/**
 * `gate: true`: uploads the image (or takes a scan made earlier, or the latest scan of an object key's commit),
 * then runs `analyzer scan gate`, which waits until the scan finishes and its CVE classification settles,
 * downloads the SBOM, VEX and report, and decides.
 */
export async function runGate(inputs: GateInputs, deps: Deps): Promise<GateReport> {
  const waitSeconds = inputs.timeoutSeconds ?? DEFAULT_TIMEOUT_SECONDS;
  const deadline = new Deadline(deps, waitSeconds);
  const env = cliEnv(inputs.apiKey, inputs.apiUrl);
  const { target } = inputs;
  // The comment's key: the object as the inputs name it. With scan-id, the object of the scan, once known.
  let key = 'scanId' in target ? undefined : 'objectKey' in target ? target.objectKey : objectName(target);
  let link: string | undefined;
  try {
    // Before the upload, so a config input that names no file costs nothing.
    const { hasFile, ...gateConfig } = resolveGateConfig(inputs, deps);
    let gateTarget: GateArgs['target'];
    // Without the timeout input, a config file sets the timeout: then no --timeout is passed, the step still stops
    // an upload after the default, and the CLI's own timeout counts from the gate's start. With neither, the
    // action keeps its default counted from the step's start, as the CLI's 1h plus the upload could pass the
    // job's timeout.
    const passTimeout = inputs.timeoutSeconds !== undefined || !hasFile;
    const timeLeft = (left: number) => (passTimeout ? left : undefined);
    let timeoutSeconds: number | undefined;
    if ('scanId' in target) {
      gateTarget = target;
      deps.setOutput('scan-id', target.scanId);
      timeoutSeconds = timeLeft(deadline.secondsLeft(target.scanId));
    } else if ('objectKey' in target) {
      // The CLI finds the scan, and its report names it. Nothing ran before, so the whole timeout is left.
      gateTarget = target;
      timeoutSeconds = passTimeout ? waitSeconds : undefined;
      // Said in the log, since an empty file-path and scan-type pick this mode.
      deps.log.info(
        `No file-path or scan-type, so nothing is uploaded: gating the latest scan of object-key ${target.objectKey}` +
          `${target.commit ? ` of commit ${target.commit}` : ' of this commit'}`,
      );
    } else {
      // The timeout counts the upload, so the runner stops an upload that stalls.
      // With the config input, scan new checks that file before it uploads, as it does a discovered one.
      const made = await scanNew(deps.cli, env, target, waitSeconds, gateConfig.config);
      announce(made, deps);
      gateTarget = { scanId: made.id };
      link = made.url;
      timeoutSeconds = timeLeft(deadline.secondsLeft(made.id));
    }
    const report = await scanGate(deps.cli, env, {
      target: gateTarget,
      ...gateConfig,
      ...(inputs.comparison ? { comparison: inputs.comparison } : {}),
      ...(inputs.junit ? { junit: inputs.junit } : {}),
      ...(inputs.markdown ? { markdown: inputs.markdown } : {}),
      ...(timeoutSeconds !== undefined ? { timeoutSeconds } : {}),
    });
    deps.setOutput('scan-id', report['scan-id']);
    deps.setOutput('object-id', report['object-id']);
    deps.setOutput('scan-url', report.url);
    deps.setOutput('scan-status', report.status);
    if (report['cve-counts']) {
      deps.setOutput('cve-counts', JSON.stringify(report['cve-counts']));
    }
    if (typeof report.blocking === 'number') {
      deps.setOutput('blocking', String(report.blocking));
    }
    const fixNow = reportFixNow(report);
    if (fixNow) {
      deps.setOutput('fix-now', String(fixNow.total));
    }
    // Empty from a CLI that sends no ignore list.
    if (Array.isArray(report.ignored)) {
      deps.setOutput('ignored', String(ignoredCount(readIgnored(report))));
    }
    // Empty when no comparison ran, as when fail-on-new is unset.
    const comparison = readComparison(report.comparison);
    for (const [output, value] of [
      ['new', comparison?.new],
      ['fixed', comparison?.fixed],
      ['remaining', comparison?.remaining],
      ['new-blocking', comparison?.blockingNew],
    ] as const) {
      if (value !== undefined) {
        deps.setOutput(output, String(value));
      }
    }
    for (const output of ['sbom-path', 'vex-path', 'report-path'] as const) {
      const file = report[output];
      if (file) {
        deps.setOutput(output, file);
      }
    }
    // A failed gate names its CVEs: in the build log, the job summary and the comment.
    const markdownPath = report['markdown-path'];
    // The new CVE findings only when some of them block: a gate that failed on fail-on alone has none.
    const blocked =
      !report.passed && markdownPath
        ? blockedSections(deps.readText?.(markdownPath) ?? '', (comparison?.blockingNew ?? 0) > 0)
        : '';
    // In a public repository, as the issue and the reports branch, only with public-cve-list: else the counts
    // and the scan's link.
    const heldBack = blocked || readIgnored(report).length > 0 ? await deps.cveListHeldBack() : undefined;
    if (heldBack) {
      deps.log.info(`${heldBack}: the scan lists them, ${report.url}`);
    } else if (blocked) {
      deps.log.info(blocked);
    }
    const context: SummaryContext = {
      failOnByAction: !inputs.failOn && gateConfig.failOn !== undefined,
      ...(heldBack ? { heldBack } : blocked ? { blocked } : {}),
    };
    await deps.writeSummary(renderSummary(report, undefined, context));
    key ??= report['object-id'];
    await deps.prComment?.(key, renderSummary(report, key, context, MAX_COMMENT_SUMMARY_BYTES));
    await deps.gateOutputs?.(key, report);
    return report;
  } catch (err) {
    // The job summary first: the comment's API calls can take a while, and a job near its own timeout
    // must still get the error, which after a timeout says how to gate the scan later.
    await deps.writeSummary(renderErrorSummary(errorMessage(err), link));
    if (key) {
      await deps.prComment?.(key, renderErrorSummary(errorMessage(err), link, key));
    }
    await deps.gateOutputs?.(key, undefined);
    throw err;
  }
}

/**
 * The longest `gate: status` lets the CLI run. The CLI gives up on its own after 15 minutes of errors in a
 * row, so this only stops a CLI that hangs.
 */
export const STATUS_TIMEOUT_SECONDS = 20 * 60;

/**
 * `gate: status`: reads the status of a scan made earlier, once. A scan that ended in `error` or was
 * `canceled` does not fail the step. The step only reports, and the gate decides.
 */
export async function runStatus(inputs: StatusInputs, deps: Deps): Promise<ScanStatus> {
  deps.setOutput('scan-id', inputs.scanId);
  const scan = await scanStatus(
    deps.cli,
    cliEnv(inputs.apiKey, inputs.apiUrl),
    inputs.scanId,
    Math.min(inputs.timeoutSeconds, STATUS_TIMEOUT_SECONDS),
  );
  deps.setOutput('object-id', scan['object-id']);
  deps.setOutput('scan-status', scan.status);
  deps.setOutput('finished', String(scan.finished));
  deps.log.info(`Scan ${scan.id}: status ${scan.status}, ${scan.finished ? 'finished' : 'not finished'}`);
  await deps.writeSummary(renderStatusSummary(scan));
  return scan;
}

/** The severities at or above `failOn`; none for `none`, which only reports, or `fix-now`, which counts instead. */
function gatedSeverities(failOn: FailOn): Severity[] {
  if (failOn === 'none' || failOn === 'fix-now') {
    return [];
  }
  return FAIL_ON_SEVERITIES.slice(0, FAIL_ON_SEVERITIES.indexOf(failOn) + 1);
}

const SEVERITY_ROWS = [...FAIL_ON_SEVERITIES, 'unknown'] as const;

/**
 * The table's Blocks column under `failOn`: per severity, the CVEs that fail the gate, and a note that says
 * what they are. None for `none`, where nothing blocks, or for `fix-now` without a split by severity.
 */
function blocksColumn(
  failOn: FailOn,
  fixNow: FixNow | undefined,
):
  | { cell: (s: (typeof SEVERITY_ROWS)[number], reachableOrUnresolved: number) => string; note: string }
  | undefined {
  const bold = (n: number): string => (n > 0 ? `**${n}**` : '0');
  if (failOn === 'none') {
    return undefined;
  }
  if (failOn === 'fix-now') {
    if (!fixNow || !SEVERITY_ROWS.some((s) => typeof fixNow[s] === 'number')) {
      return undefined;
    }
    const note = 'Blocks: the Fix Now CVEs — they fail the gate.';
    // A total of none wins over its split, as on the fix-now line.
    if (fixNow.total === 0) {
      return { cell: () => '0', note };
    }
    // A split that leaves out some of the total can't say which severity they are.
    if (SEVERITY_ROWS.reduce((sum, s) => sum + (fixNow[s] ?? 0), 0) !== fixNow.total) {
      return undefined;
    }
    return { cell: (s) => bold(fixNow[s] ?? 0), note };
  }
  const gated = new Set<string>(gatedSeverities(failOn));
  return {
    cell: (s, n) => (gated.has(s) ? bold(n) : '–'),
    note:
      `Blocks: the reachable and inconclusive CVEs at \`${failOn}\` or above — they fail the gate. ` +
      `– marks a severity that fail-on \`${failOn}\` doesn't gate.`,
  };
}

function capitalize(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** `s` as Markdown inline code, fenced with more backticks than any run in it, so a backtick can't end it. */
function codeSpan(s: string): string {
  const longest = Math.max(0, ...(s.match(/`+/g) ?? []).map((run) => run.length));
  const fence = '`'.repeat(longest + 1);
  const pad = longest > 0 ? ' ' : '';
  return `${fence}${pad}${s}${pad}${fence}`;
}

/** The fix-now count of the report: from its counts, else the gate's top-level total; none when the server sends none. */
export function reportFixNow(report: GateReport): FixNow | undefined {
  const counts = report['cve-counts'];
  const topLevel = report['fix-now'];
  return (
    (counts ? fixNowCount(counts) : undefined) ??
    (typeof topLevel === 'number' ? { total: topLevel } : undefined)
  );
}

/** The most rows of each CVE table in the job summary and the comment; the scan lists every CVE. */
export const MAX_CVE_ROWS = 25;

/** The job summary's budget in bytes: GitHub takes at most 1 MiB of a step's summary. */
export const MAX_SUMMARY_BYTES = 1_000_000;

/**
 * The comment's budget in bytes, below the 65,536 characters GitHub takes in a comment, with room for the
 * comment's marker and footer. `commentBody` still cuts the whole comment to the limit.
 */
export const MAX_COMMENT_SUMMARY_BYTES = 60_000;

/** What the summary knows beyond the report. */
export interface SummaryContext {
  /** The action passed `fail-on fix-now` itself, as neither the input nor a config file set it. */
  failOnByAction?: boolean;
  /** The CVEs that failed the gate, as `blockedSections` takes them from the CLI's report.md. */
  blocked?: string;
  /**
   * Why no CVE is listed, from `Deps.cveListHeldBack`: the summary then has no list of blocking or ignored CVEs,
   * only this line and the scan's link.
   */
  heldBack?: string;
}

/**
 * The sections of the CLI's report.md that name the CVEs that failed the gate (`## Blocking CVEs…` and
 * `## New CVE findings…`, left out without `withNew`), each heading one level down to sit under the summary's own.
 * Empty when it has none.
 */
export function blockedSections(markdown: string, withNew = true): string {
  const heading = withNew ? /^## (Blocking CVEs|New CVE findings)/ : /^## Blocking CVEs/;
  return markdown
    .split(/\n(?=## )/)
    .filter((section) => heading.test(section))
    .map((section) => `#${section.trim()}`)
    .join('\n\n');
}

/** The config file's name, as the report gives its path; `exein-ci-config.toml` when it gives none. */
function configName(report: GateReport): string {
  const file = report.config?.path;
  return typeof file === 'string' && file ? path.basename(file) : CI_CONFIG_FILE;
}

/** Where `fail-on` came from, from the report's `sources`; undefined from a CLI that sends none. */
function failOnSource(report: GateReport, context: SummaryContext): string | undefined {
  const source = report.sources?.['fail-on'];
  if (context.failOnByAction) {
    return 'action default';
  }
  switch (source) {
    case 'flag':
      return 'fail-on input';
    case 'file':
      return codeSpan(configName(report));
    case 'default':
      return 'CLI default';
    default:
      return undefined;
  }
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/**
 * A server timestamp for people: `11 Dec 2026, 09:46 UTC`, or `10 Dec 2026` with `dateOnly`. What doesn't parse
 * as a date stays as it was, as HTML text.
 */
export function humanTime(s: string, dateOnly = false): string {
  const d = new Date(s);
  if (!/^\d{4}-\d{2}-\d{2}/.test(s) || Number.isNaN(d.getTime())) {
    return htmlText(s);
  }
  const date = `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
  const pad = (n: number) => String(n).padStart(2, '0');
  return dateOnly ? date : `${date}, ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC`;
}

/** The cells of a Markdown table row, as written: a backslash escape, such as `\|`, stays in its cell. */
function rowCells(row: string): string[] {
  const cells: string[] = [];
  let current = '';
  const body = row.trim().replace(/^\|/, '');
  for (let i = 0; i < body.length; i++) {
    const c = body[i]!;
    if (c === '\\' && i + 1 < body.length) {
      current += c + body[i + 1]!;
      i++;
    } else if (c === '|') {
      cells.push(current.trim());
      current = '';
    } else {
      current += c;
    }
  }
  if (current.trim()) {
    cells.push(current.trim());
  }
  return cells;
}

/** The header of the CLI's tables of CVEs, `Components` for the blocking CVEs, `Component` for the new ones. */
const CLI_CVE_HEADER = /^\| CVE \| Severity \| Reachability \| Fix now \| Components? \|$/;

/**
 * Why a CVE of the CLI's table blocks, from its Fix now and Reachability cells. Under fail-on `fix-now` (`byFixNow`)
 * a CVE blocks for its danger, as the CLI names it: `CISA KEV, EPSS 0.95`. Under a severity rule, `fail-on` or
 * `fail-on-new`, it blocks for its reachability, `Reachable` or `Inconclusive`; a Fix Now CVE says so in brackets,
 * `Reachable (also Fix Now: EPSS 0.95)`, as that is not why it blocks there.
 */
function blocksBecause(fixNow: string, tier: string, byFixNow: boolean): string {
  const why = /^yes \((.*)\)$/.exec(fixNow);
  const danger = why ? why[1]!.replace(/^in /, '') : undefined;
  const isFixNow = fixNow === 'yes' || why !== null;
  // The CLI writes the server's tier, `unresolved`; the Analyzer UI calls it Inconclusive.
  const reachability = tier === 'unresolved' ? 'Inconclusive' : capitalize(tier);
  if (byFixNow && isFixNow) {
    return danger ?? 'Fix Now';
  }
  if (!isFixNow) {
    return reachability;
  }
  return `${reachability} (also Fix Now${danger ? `: ${danger}` : ''})`;
}

/**
 * The CLI's table of CVEs (`| CVE | Severity | Reachability | Fix now | Components |`) as the comment shows it:
 * `| CVE | Severity | Component | Blocks because |`. Its cells come escaped from the CLI and stay as they are. A
 * table of another shape, as from another CLI, stays as it is.
 */
function reshapeTable(lines: string[], isNew: boolean, byFixNow: boolean): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < lines.length) {
    if (!CLI_CVE_HEADER.test(lines[i]!.trim())) {
      out.push(lines[i]!);
      i++;
      continue;
    }
    out.push('| CVE | Severity | Component | Blocks because |', '|---|---|---|---|');
    i += 2;
    while (i < lines.length && lines[i]!.startsWith('|')) {
      const [cve = '', severity = '', tier = '', fixNow = '', component = ''] = rowCells(lines[i]!);
      const because = blocksBecause(fixNow, tier, byFixNow && !isNew);
      out.push(
        // A new CVE blocks under fail-on-new, a severity rule: `New, reachable`.
        `| ${cve} | ${capitalize(severity)} | ${component} | ${isNew ? `New, ${because.charAt(0).toLowerCase()}${because.slice(1)}` : because} |`,
      );
      i++;
    }
  }
  return out;
}

/**
 * The CVEs that failed the gate, as `blockedSections` takes them from the CLI's report.md and `capTables` cut them,
 * laid out for the comment: the blocking CVEs without their heading, as the headline says what blocks, and the new
 * ones under a line that names the base scan, each table as `reshapeTable` gives it.
 */
export function reshapeBlocked(blocked: string): string {
  return blocked
    .split(/\n(?=### )/)
    .map((section) => {
      const [heading = '', ...rest] = section.split('\n');
      const body = rest.join('\n').replace(/^\n+/, '').split('\n');
      if (heading.startsWith('### Blocking CVEs')) {
        // The CLI names the rule in the heading: `### Blocking CVEs at fail-on fix-now`.
        return reshapeTable(body, false, /fail-on fix-now\s*$/.test(heading)).join('\n');
      }
      const base = /^### New CVE findings against base scan (\S+)/.exec(heading);
      if (base) {
        // The comparison's totals are in the details; the CLI's own line of them is left out here.
        const rows = body.filter((line) => !line.startsWith('CVE findings:'));
        return [
          `**New CVEs that block, against base scan ${codeSpan(base[1]!)}**`,
          '',
          ...reshapeTable(rows, true, false),
        ]
          .join('\n')
          .replace(/\n{3,}/g, '\n\n');
      }
      return section;
    })
    .join('\n\n')
    .trim();
}

function plural(n: number, one: string, many: string): string {
  return n === 1 ? one : many;
}

/** The split per severity of the blocking CVEs, such as `: 1 critical, 5 high`, when it adds up to `total`. */
function splitText(total: number, per: Partial<Record<(typeof SEVERITY_ROWS)[number], number>>): string {
  const parts = SEVERITY_ROWS.filter((s) => (per[s] ?? 0) > 0);
  if (parts.length === 0 || SEVERITY_ROWS.reduce((sum, s) => sum + (per[s] ?? 0), 0) !== total) {
    return '';
  }
  return `: ${parts.map((s) => `${per[s]} ${s}`).join(', ')}`;
}

/**
 * The headline under the heading: how many CVEs block this release and why they count. Empty when the gate
 * gives no count, as for a scan that ended in error: its failures say why.
 */
function headline(
  report: GateReport,
  fixNow: FixNow | undefined,
  comparison: ComparisonCounts | undefined,
): string[] {
  const failOn = report['fail-on'];
  const counts = report['cve-counts'];
  const lines: string[] = [];
  if (failOn === 'none') {
    lines.push(
      comparison
        ? 'fail-on `none`: only new CVEs against the base scan fail the step.'
        : "fail-on `none`: report only, CVEs don't fail the step.",
    );
  } else if (failOn === 'fix-now') {
    const n = typeof report.blocking === 'number' ? report.blocking : fixNow?.total;
    if (n === 0) {
      lines.push('**No Fix Now CVE blocks this release.**');
    } else if (n !== undefined) {
      const split = fixNow && fixNow.total === n ? splitText(n, fixNow) : '';
      lines.push(
        `**${n} Fix Now ${plural(n, 'CVE blocks', 'CVEs block')} this release** — reachable and in CISA KEV or above ` +
          `the EPSS threshold${split}.`,
      );
    }
  } else if (typeof report.blocking === 'number') {
    const n = report.blocking;
    if (n === 0) {
      lines.push(
        `**No CVE at \`${failOn}\` or above blocks this release** — none is reachable or inconclusive` +
          `${readIgnored(report).length > 0 ? ' after the ignore list' : ''}.`,
      );
    } else {
      // The counts are from before the ignore list, so they split the total only when nothing was ignored.
      const per =
        counts && readIgnored(report).length === 0
          ? Object.fromEntries(
              gatedSeverities(failOn).map((s) => [s, counts[s].reachable + counts[s].unresolved]),
            )
          : {};
      lines.push(
        `**${n} ${plural(n, 'CVE', 'CVEs')} at \`${failOn}\` or above ${plural(n, 'blocks', 'block')} this release** — ` +
          `reachable or inconclusive${splitText(n, per)}.`,
      );
    }
  }
  const k = comparison?.blockingNew;
  if (comparison && k !== undefined && k > 0) {
    lines.push(
      `**${k} new ${plural(k, 'CVE', 'CVEs')} ${plural(k, 'blocks', 'block')} this release** against base scan ` +
        `${codeSpan(comparison.baseScan)}.`,
    );
  }
  return lines.flatMap((l) => [l, '']);
}

/** `s` as HTML text on one line: inside an HTML block, such as `<summary>`, Markdown escapes show as written. */
function htmlText(s: string): string {
  return s.replace(/\r?\n/g, ' ').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/** `s` as the text of a Markdown table cell, on one line, with no pipe or HTML of its own. */
function cell(s: string): string {
  // Backslashes before pipes, in one chain: htmlText adds no backslash, and CodeQL sees the escape order.
  return htmlText(s).replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
}

/** How many CVEs the ignore list cleared: a CVE cleared of both fail-on and fail-on-new has an entry for each. */
function ignoredCount(ignored: IgnoredCve[]): number {
  return new Set(ignored.map((e) => e.id)).size;
}

/** The ignored CVEs, folded: a table of the first `rows` with their reason, expiry and components. */
function renderIgnored(ignored: IgnoredCve[], file: string, rows: number): string[] {
  const count = ignoredCount(ignored);
  const shown = ignored.slice(0, Math.max(0, rows));
  // In CVEs, as the count above: a CVE ignored under both rules has two rows.
  const hidden = count - ignoredCount(shown);
  return [
    '<details>',
    `<summary>${count} ${count === 1 ? 'CVE' : 'CVEs'} ignored by ${htmlText(file)}</summary>`,
    '',
    ...(shown.length > 0 ? ['| CVE | Reason | Expires | Components | Rule |', '|---|---|---|---|---|'] : []),
    ...shown.map(
      (e) =>
        // <code>, not a code span: a code span shows a backslash escape as written, so `\\` would show doubled.
        `| <code>${cell(e.id)}</code> | ${cell(e.reason)} | ${cell(e.expires)} | ` +
        `${e.components.length > 0 ? cell(e.components.join(', ')) : 'all'} | ${cell(e.rule)} |`,
    ),
    ...(hidden > 0
      ? [...(shown.length > 0 ? [''] : []), `… and ${hidden} more: ${codeSpan(file)} lists them all.`]
      : []),
    '',
    '</details>',
  ];
}

/**
 * The job summary, and with `object` the comment on the pull request, whose heading names the object, as a
 * workflow may gate several. As the issue exein-io/roadmap#947 lays it out: the decision; a headline of what
 * blocks this release; the CVEs that block, cut to `MAX_CVE_ROWS`, or the line that says why they are held back
 * (`SummaryContext.heldBack`); what to do next with the scan's link; then, folded, the counts per severity, what
 * they mean and the scan's details; and last the folded list of ignored CVEs.
 *
 * At most `maxBytes`: a summary over it lists fewer CVEs, down to none, so a long list never pushes out the
 * decision. Only a decision that alone is over it is cut.
 */
export function renderSummary(
  report: GateReport,
  object?: string,
  context: SummaryContext = {},
  maxBytes = MAX_SUMMARY_BYTES,
): string {
  const failOn = report['fail-on'];
  const counts = report['cve-counts'];
  const ignored = readIgnored(report);
  const comparison = readComparison(report.comparison);
  const fixNow = reportFixNow(report);
  const head = [
    `## Exein Analyzer release gate: ${report.passed ? 'passed' : 'failed'}${object ? ` — ${codeSpan(object)}` : ''}`,
    '',
    ...headline(report, fixNow, comparison),
  ];
  // The headline names what blocks; without a count to name, the failures say why at the top.
  const named =
    (typeof report.blocking === 'number' && report.blocking > 0) || (comparison?.blockingNew ?? 0) > 0;
  const failures =
    report.failures.length > 0
      ? ['**Why the gate failed**', '', ...report.failures.map((f) => `- ${f}`), '']
      : [];
  if (!named) {
    head.push(...failures);
  }
  if (ignored.length > 0) {
    // The verdict counts after the ignore list; the table in the details counts every CVE.
    const before = report['blocking-before-ignores'];
    const blocking = report.blocking;
    head.push(
      `Blocking: ${typeof blocking === 'number' ? (blocking > 0 ? `**${blocking}**` : '0') : 'unknown'} after the ignore list` +
        `${typeof before === 'number' ? ` (${before} before)` : ''}; ` +
        `${ignoredCount(ignored)} ${plural(ignoredCount(ignored), 'CVE', 'CVEs')} ignored by ${codeSpan(configName(report))}.`,
      '',
    );
  }

  const blocks = named || !!context.blocked;
  const scanLink = `[View scan](${report.url})`;
  // Ignore entries apply to a severity fail-on only, not to fix-now.
  const next = report.passed
    ? scanLink
    : blocks
      ? `Upgrade or patch the affected components${failOn === 'fix-now' ? '' : `, or ignore a CVE with a reason and an expiry in ${codeSpan(configName(report))}`} → ${scanLink}`
      : `See why in the scan → ${scanLink}`;

  const details = ['<details>', '<summary>Severity breakdown and scan details</summary>', ''];
  if (counts) {
    const column = blocksColumn(failOn, fixNow);
    details.push(
      `| Severity | All | Reachable | Unreachable | Inconclusive |${column ? ' Blocks |' : ''}`,
      `|---|---:|---:|---:|---:|${column ? '---:|' : ''}`,
      ...SEVERITY_ROWS.map((s) => {
        const t = counts[s];
        const cell = column ? ` ${column.cell(s, t.reachable + t.unresolved)} |` : '';
        return `| ${capitalize(s)} | ${t.all} | ${t.reachable} | ${t.unreachable} | ${t.unresolved} |${cell}`;
      }),
      '',
      'Reachable: the vulnerable code path can be triggered in this build. Inconclusive: the analysis could not ' +
        'decide, or has not classified the CVE yet.',
    );
    if (column) {
      details.push('', column.note);
    }
    if (ignored.length > 0) {
      details.push(
        '',
        `The table counts every CVE, before the ignore list${column ? ', so Blocks can count CVEs it cleared' : ''}.`,
      );
    }
    if (counts.classification === 'not-applicable') {
      details.push(
        '',
        'This scan has no reachability classification, so each of its CVEs counts as inconclusive.',
      );
    }
  } else {
    const reason = report['no-counts-reason'];
    details.push(`The scan has no CVE counts${reason ? `: ${reason}` : '.'}`);
  }
  // At fail-on fix-now the headline already counts them.
  if (fixNow !== undefined && failOn !== 'fix-now') {
    const { total } = fixNow;
    // A split that contradicts a total of none is not shown.
    const split =
      total > 0
        ? SEVERITY_ROWS.filter((sev) => (fixNow[sev] ?? 0) > 0).map((sev) => `${fixNow[sev]} ${sev}`)
        : [];
    const notGating =
      total > 0
        ? ` ${total === 1 ? "It doesn't" : "They don't"} fail the gate at fail-on \`${failOn}\`.`
        : '';
    details.push(
      '',
      `Fix Now: ${total} ${total === 1 ? 'CVE is' : 'CVEs are'} reachable and in CISA KEV or above the EPSS threshold${split.length > 0 ? `: ${split.join(', ')}` : ''}.${notGating}`,
    );
  }
  if (comparison) {
    details.push('', renderComparisonLine(comparison));
  }
  if (named && failures.length > 0) {
    details.push('', ...failures.slice(0, -1));
  }
  if (!report['report-path']) {
    // The CLI's warnings name the missing report and why.
    const why = report.warnings.length > 0 ? report.warnings.join('; ') : 'The PDF report is missing';
    details.push('', `${why}. The gate does not need it.`);
  }
  const facts = [
    `Scan [${report['scan-id'].slice(0, 8)}…](${report.url})`,
    `status \`${report.status}\``,
    ...(counts
      ? [
          `checked ${humanTime(counts['checked-at'])}`,
          ...(counts['catalog-as-of']
            ? [`CVE catalog as of ${humanTime(counts['catalog-as-of'], true)}`]
            : []),
          `classification \`${counts.classification}\`${counts.settled ? '' : ', not settled'}`,
        ]
      : []),
  ];
  const source = failOnSource(report, context);
  facts.push(`fail-on: \`${failOn}\`${source ? ` (${source})` : ''}`);
  details.push('', facts.join(' · '), '', '</details>');

  // The CVE lists are the only part that shrinks, so a cut never takes the decision, the counts or the link.
  const more = (hidden: number) => `… and ${hidden} more: [the scan](${report.url}) lists every CVE.`;
  const render = (rows: number) => {
    const list: string[] = [];
    if (context.heldBack) {
      list.push(`${context.heldBack}: [the scan](${report.url}) lists them.`, '');
    } else if (context.blocked) {
      list.push(reshapeBlocked(capTables(context.blocked, rows, more)), '');
    }
    const tail =
      !context.heldBack && ignored.length > 0
        ? ['', ...renderIgnored(ignored, configName(report), rows)]
        : [];
    return [...head, ...list, next, '', ...details, ...tail].join('\n') + '\n';
  };
  const fits = fitRows(render, MAX_CVE_ROWS, maxBytes);
  if (fits !== undefined) {
    return fits;
  }
  const cut = '\n\n(cut to fit: the build log has the whole decision)\n';
  // A cut inside a folded part closes it, or the notice would fold away too.
  const close = '\n\n</details>';
  const kept = cutToBytes(render(0), maxBytes - byteLength(cut) - byteLength(close));
  const open = (kept.match(/^<details>$/gm) ?? []).length > (kept.match(/^<\/details>$/gm) ?? []).length;
  return kept + (open ? close : '') + cut;
}

/**
 * The comparison's line: `New critical/high: N against base scan …`, naming the severities at
 * `fail-on-new` or above, and the new, fixed and remaining totals the CLI sent.
 */
export function renderComparisonLine(c: ComparisonCounts): string {
  const severities = c.failOnNew
    ? FAIL_ON_SEVERITIES.slice(0, FAIL_ON_SEVERITIES.indexOf(c.failOnNew) + 1).join('/')
    : 'blocking';
  const before =
    c.blockingNewBeforeIgnores !== undefined && c.blockingNewBeforeIgnores !== c.blockingNew
      ? ` (${c.blockingNewBeforeIgnores} before the ignore list)`
      : '';
  const blocking =
    (c.blockingNew === undefined ? 'unknown' : c.blockingNew > 0 ? `**${c.blockingNew}**` : '0') + before;
  const totals = (['new', 'fixed', 'remaining'] as const)
    .filter((list) => c[list] !== undefined)
    .map((list) => `${c[list]} ${list}`);
  return (
    `New ${severities}: ${blocking} against base scan ${codeSpan(c.baseScan)}` +
    `${totals.length > 0 ? ` (all severities: ${totals.join(', ')})` : ''}.` +
    (c.notComparedReason ? ` Not compared: ${c.notComparedReason}.` : '')
  );
}

/** The object as the inputs name it: its key, or its id. */
export function objectName(upload: Upload): string {
  return 'id' in upload.object ? upload.object.id : upload.object.key;
}

export function renderUploadSummary(upload: Upload, scan: NewScan): string {
  return [
    '## Exein Analyzer upload',
    '',
    `Uploaded \`${path.basename(upload.filePath)}\` to object \`${objectName(upload)}\`: scan [${scan.id}](${scan.url}).`,
    '',
    `Gate it later with \`gate: 'true'\` and \`scan-id: ${scan.id}\`.`,
    '',
  ].join('\n');
}

export function renderStatusSummary(scan: ScanStatus): string {
  return `Exein Analyzer scan \`${scan.id}\`: status \`${scan.status}\`, ${scan.finished ? 'finished' : 'not finished'}.\n`;
}

/** The summary of a step with no result. With `object`, the comment on the pull request. */
export function renderErrorSummary(message: string, link?: string, object?: string): string {
  return [
    `## Exein Analyzer: error${object ? ` for ${codeSpan(object)}` : ''}`,
    '',
    message,
    ...(link ? ['', `[The scan](${link})`] : []),
    '',
  ].join('\n');
}
