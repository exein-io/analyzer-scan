/** The image types the Analyzer CLI scans. */
export const SCAN_TYPES = ['docker', 'linux'] as const;

export type ScanType = (typeof SCAN_TYPES)[number];

export const FAIL_ON_SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;

/** A severity that `fail-on` can name as the lowest that blocks. */
export type Severity = (typeof FAIL_ON_SEVERITIES)[number];

/**
 * The values of `fail-on`: the lowest severity that blocks, `fix-now`, where any fix-now CVE blocks (a CLI and
 * server that send the fix-now count), or `none`, which only reports.
 */
export const FAIL_ON_VALUES = [...FAIL_ON_SEVERITIES, 'fix-now', 'none'] as const;

export type FailOn = (typeof FAIL_ON_VALUES)[number];

/**
 * What `fail-on` gates on when neither the input nor a config file sets it: the fix-now CVEs.
 * The action passes it to the CLI itself, since a bare CLI before v2.0.0 defaults to `critical`. v2 of the action
 * gated on `critical`, which still works when set.
 */
export const DEFAULT_FAIL_ON: FailOn = 'fix-now';

/** The file the CLI finds in its working directory, the repository's gate policy (CLI v1.2.0). */
export const CI_CONFIG_FILE = 'exein-ci-config.toml';

/**
 * How long the step waits when `timeout` is unset: 1h, the CLI's default too. A long scan sets `[gate] timeout` in
 * exein-ci-config.toml, or the `timeout` input.
 */
export const DEFAULT_TIMEOUT_SECONDS = 3_600;

/** The Analyzer CLI release this major of the action is built for. */
export const DEFAULT_CLI_VERSION = 'v2.0.0';

/** What the `gate` input asks for: a scan, the release gate, or a scan's status. */
export type Mode = 'scan' | 'gate' | 'status';

export function parseMode(value: string): Mode {
  switch (value.trim().toLowerCase()) {
    case '':
    case 'false':
      return 'scan';
    case 'true':
      return 'gate';
    case 'status':
      return 'status';
    default:
      throw new Error(`Invalid gate "${value}". Must be true, false or status`);
  }
}

/** Inputs v2 removed. A workflow that still sets one to true gets the way to the same result. */
const REMOVED_DOWNLOAD_INPUTS = ['download-report', 'download-sbom'] as const;

export const REMOVED_DOWNLOADS_MESSAGE =
  "download-report and download-sbom were removed in v2: use gate: 'true' with fail-on: none, " +
  'which waits for the scan and downloads the SBOM, VEX and report without failing on CVEs';

/** The object to upload to: one that exists, by its id, or the one with a key, made when the key is new. */
export type ObjectRef = { id: string } | { key: string; name?: string };

/** An image to upload, which starts a scan. */
export interface Upload {
  object: ObjectRef;
  scanType: ScanType;
  filePath: string;
  /** The build's VEX, sent before the image. */
  buildVex?: string;
  /**
   * The version the scan records, from `label`, `commit` and `digest`: each passed to `scan new` as a flag only
   * when set, since a CLI without version support refuses the flags.
   */
  label?: string;
  commit?: string;
  digest?: string;
  /**
   * The commit to record when `commit` is unset: the pull request's head on a pull request event, where
   * `GITHUB_SHA` is the merge commit. Given to the CLI as `GITHUB_SHA`, which a CLI with version support
   * reads and an older one ignores.
   */
  defaultCommit?: string;
}

interface Common {
  apiKey: string;
  apiUrl: string;
  cliVersion: string;
}

/** `gate: false`: upload an image, which starts a scan, for a later gate by its scan id. */
export interface ScanInputs extends Common {
  mode: 'scan';
  upload: Upload;
}

/**
 * The latest scan of the object with a key, of a commit: what `scan gate --object-key` gates (CLI v1.2.0), for a
 * gate job after an upload job. Nothing is uploaded.
 */
export interface LatestOfObject {
  objectKey: string;
  /** Also requires this label. Unset: any label. */
  label?: string;
  /** The commit whose scan to gate. Unset: the CLI reads it from the CI environment. */
  commit?: string;
  /** As in `Upload`: given to the CLI as `GITHUB_SHA` when `commit` is unset, so both jobs name one commit. */
  defaultCommit?: string;
  /** How long the CLI looks again for a scan not listed yet. Unset: the CLI's default, 2m. */
  findTimeoutSeconds?: number;
}

/** What the gate gates: an upload, a scan made earlier, or the latest scan of an object's commit. */
export type GateTarget = Upload | { scanId: string } | LatestOfObject;

/**
 * `fail-on-new` with `base-scan`: compare the scan with a base scan, and fail on new CVEs at a severity or
 * above. Needs CLI v1.2.0 or later.
 */
export interface Comparison {
  failOnNew: Severity;
  baseScan: string;
}

/** `gate: true`: upload an image, or take a scan made earlier, and gate it. */
export interface GateInputs extends Common {
  mode: 'gate';
  /**
   * The `fail-on` input; unset when the input is, so a config file can set it. With neither, the action passes
   * `DEFAULT_FAIL_ON`.
   */
  failOn?: FailOn;
  /** The `config` input: the path of the config file, passed as `--config`. Unset: the CLI finds the file itself. */
  config?: string;
  /** Unset when `fail-on-new` and `base-scan` are, which is the default: no comparison. */
  comparison?: Comparison;
  /** Where `scan gate --junit` writes its JUnit XML report (CLI v1.2.0). Unset: no report. */
  junit?: string;
  /** Where `scan gate --markdown` writes its Markdown report (CLI v1.2.0). Unset: no report. */
  markdown?: string;
  target: GateTarget;
  /**
   * The `timeout` input: how long the step waits for the scan, counted from its start. Unset when the input is,
   * so a config file can set it; the action then stops an upload after `DEFAULT_TIMEOUT_SECONDS`.
   */
  timeoutSeconds?: number;
}

/** `gate: status`: read the status of a scan made earlier. */
export interface StatusInputs extends Common {
  mode: 'status';
  scanId: string;
  timeoutSeconds: number;
}

export type Inputs = ScanInputs | GateInputs | StatusInputs;

/** The version of the scan, which `scan new` records. */
const VERSION_INPUTS = ['label', 'commit', 'digest'] as const;

/** The inputs of an upload, which `gate: status` refuses. */
const UPLOAD_INPUTS = [
  'object-id',
  'object-key',
  'object-name',
  'scan-type',
  'file-path',
  'build-vex',
  ...VERSION_INPUTS,
] as const;

/** Reads an action input, as `core.getInput` does. */
export type GetInput = (name: string, options?: { required?: boolean }) => string;

/** `find-timeout`: a duration, or `0` (or `0s`, as the CLI takes it), which looks once. In seconds. */
export function parseFindTimeout(value: string): number {
  const v = value.trim();
  if (v && /^(?:0+h)?(?:0+m)?(?:0+s)?$|^0+$/.test(v)) {
    return 0;
  }
  try {
    return parseDuration(value);
  } catch {
    throw new Error(`Invalid find-timeout "${value}". Use a duration such as 2m or 90s, or 0 to look once`);
  }
}

/**
 * `gate: true` with `object-key` and neither `file-path` nor `scan-type`: gate the latest scan of the object, of
 * the commit, that another job uploaded.
 */
function parseLatest(getInput: GetInput, defaults: EventDefaults): LatestOfObject {
  if (getInput('object-id')) {
    throw new Error('Set object-id or object-key, not both');
  }
  for (const name of ['object-name', 'build-vex', 'digest']) {
    if (getInput(name)) {
      throw new Error(
        `${name} goes with the upload of an image. Without file-path and scan-type, the gate gates the latest scan of object-key, and uploads nothing`,
      );
    }
  }
  const label = getInput('label').trim();
  const commit = getInput('commit').trim();
  const findTimeout = getInput('find-timeout').trim();
  const defaultCommit = commit ? undefined : defaults.headSha;
  return {
    objectKey: getInput('object-key'),
    ...(label ? { label } : {}),
    ...(commit ? { commit } : {}),
    ...(defaultCommit ? { defaultCommit } : {}),
    ...(findTimeout ? { findTimeoutSeconds: parseFindTimeout(findTimeout) } : {}),
  };
}

/** `5h30m`, `90m`, `45s`: hours, minutes and seconds, in that order, each optional. In seconds. */
export function parseDuration(value: string): number {
  const match = /^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/.exec(value.trim());
  const seconds = match
    ? Number(match[1] ?? 0) * 3600 + Number(match[2] ?? 0) * 60 + Number(match[3] ?? 0)
    : 0;
  if (seconds <= 0) {
    throw new Error(`Invalid timeout "${value}". Use hours, minutes and seconds, such as 5h30m, 90m or 45s`);
  }
  return seconds;
}

/** `19800` as `5h30m`. */
export function formatSeconds(seconds: number): string {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  return `${h ? `${h}h` : ''}${m ? `${m}m` : ''}${s || (!h && !m) ? `${s}s` : ''}`;
}

function parseObject(getInput: GetInput, mode: Mode): ObjectRef {
  const id = getInput('object-id');
  const key = getInput('object-key');
  const name = getInput('object-name');
  if (id && key) {
    throw new Error('Set object-id or object-key, not both');
  }
  if (id) {
    if (name) {
      throw new Error('object-name names the object that object-key makes, so it goes with object-key');
    }
    return { id };
  }
  if (key) {
    return name ? { key, name } : { key };
  }
  throw new Error(
    mode === 'gate'
      ? 'The gate needs object-id or object-key, to upload an image, scan-id, to gate a scan made earlier, or object-key alone, to gate the latest scan of the object'
      : 'Set object-id or object-key: the object to upload the image to',
  );
}

/** What the inputs default to from the event, outside the inputs themselves. */
export interface EventDefaults {
  /** The pull request's head commit, on a pull request event. */
  headSha?: string;
}

function parseUpload(getInput: GetInput, mode: Mode, defaults: EventDefaults): Upload {
  const object = parseObject(getInput, mode);
  const scanType = getInput('scan-type', { required: true });
  if (!SCAN_TYPES.includes(scanType as ScanType)) {
    const v1 = scanType === 'idf' || scanType === 'sbom' ? `. ${scanType} scans need analyzer-scan v1` : '';
    throw new Error(`Invalid scan-type "${scanType}". Must be one of: ${SCAN_TYPES.join(', ')}${v1}`);
  }
  const buildVex = getInput('build-vex');
  const [label, commit, digest] = VERSION_INPUTS.map((name) => getInput(name).trim());
  // The pull request's head is the default of commit, so an explicit commit replaces it.
  const defaultCommit = commit ? undefined : defaults.headSha;
  return {
    object,
    scanType: scanType as ScanType,
    filePath: getInput('file-path', { required: true }),
    ...(buildVex ? { buildVex } : {}),
    ...(label ? { label } : {}),
    ...(commit ? { commit } : {}),
    ...(digest ? { digest } : {}),
    ...(defaultCommit ? { defaultCommit } : {}),
  };
}

function parseFailOn(value: string): FailOn | undefined {
  const failOn = value.trim().toLowerCase();
  if (!failOn) {
    return undefined;
  }
  if (!FAIL_ON_VALUES.includes(failOn as FailOn)) {
    throw new Error(`Invalid fail-on "${failOn}". Must be one of: ${FAIL_ON_VALUES.join(', ')}`);
  }
  return failOn as FailOn;
}

/** `fail-on-new` and `base-scan`, which go together: both set, or neither. */
function parseComparison(getInput: GetInput): Comparison | undefined {
  const failOnNew = getInput('fail-on-new').trim().toLowerCase();
  const baseScan = getInput('base-scan').trim();
  if (!failOnNew && !baseScan) {
    return undefined;
  }
  if (!failOnNew) {
    throw new Error('base-scan needs fail-on-new, the lowest severity of a new CVE that fails the gate');
  }
  if (!baseScan) {
    throw new Error('fail-on-new needs base-scan, the scan to compare with');
  }
  if (!FAIL_ON_SEVERITIES.includes(failOnNew as Severity)) {
    throw new Error(`Invalid fail-on-new "${failOnNew}". Must be one of: ${FAIL_ON_SEVERITIES.join(', ')}`);
  }
  return { failOnNew: failOnNew as Severity, baseScan };
}

export function parseInputs(getInput: GetInput, defaults: EventDefaults = {}): Inputs {
  if (REMOVED_DOWNLOAD_INPUTS.some((name) => getInput(name).trim().toLowerCase() === 'true')) {
    throw new Error(REMOVED_DOWNLOADS_MESSAGE);
  }
  const mode = parseMode(getInput('gate'));
  const common: Common = {
    apiKey: getInput('api-key', { required: true }),
    apiUrl: getInput('api-url', { required: true }),
    cliVersion: getInput('cli-version') || DEFAULT_CLI_VERSION,
  };
  const scanId = getInput('scan-id');
  // gate: false does not wait, so it does not read the timeout.
  const timeoutSeconds = () =>
    getInput('timeout').trim() ? parseDuration(getInput('timeout')) : DEFAULT_TIMEOUT_SECONDS;

  if (mode === 'status') {
    if (!scanId) {
      throw new Error('gate: status needs scan-id, the scan to check');
    }
    const set = UPLOAD_INPUTS.filter((name) => getInput(name));
    if (set.length > 0) {
      throw new Error(`gate: status uploads nothing, so it does not take ${set.join(', ')}`);
    }
    return { ...common, mode, scanId, timeoutSeconds: timeoutSeconds() };
  }

  if (mode === 'gate') {
    const gate: Omit<GateInputs, 'target'> = { ...common, mode };
    // fail-on and timeout only when set, so the config file can set them: a flag wins over the file.
    const failOn = parseFailOn(getInput('fail-on'));
    if (failOn) {
      gate.failOn = failOn;
    }
    if (getInput('timeout').trim()) {
      gate.timeoutSeconds = parseDuration(getInput('timeout'));
    }
    const config = getInput('config').trim();
    if (config) {
      gate.config = config;
    }
    const comparison = parseComparison(getInput);
    if (comparison) {
      gate.comparison = comparison;
    }
    const junit = getInput('junit').trim();
    if (junit) {
      gate.junit = junit;
    }
    const markdown = getInput('markdown').trim();
    if (markdown) {
      gate.markdown = markdown;
    }
    const byKey = getInput('object-key') && !getInput('file-path') && !getInput('scan-type');
    if (!byKey && getInput('find-timeout')) {
      throw new Error(
        'find-timeout goes with the gate of the latest scan of object-key: without file-path, scan-type and scan-id',
      );
    }
    if (!scanId) {
      return {
        ...gate,
        target: byKey ? parseLatest(getInput, defaults) : parseUpload(getInput, mode, defaults),
      };
    }
    if (getInput('object-id') || getInput('object-key') || getInput('object-name')) {
      throw new Error(
        'Set object-id or object-key (with object-name) to upload an image, or scan-id to gate a scan made earlier, not both',
      );
    }
    for (const name of ['build-vex', 'file-path', 'scan-type', ...VERSION_INPUTS]) {
      if (getInput(name)) {
        throw new Error(`${name} goes with the upload of an image, not with scan-id`);
      }
    }
    return { ...gate, target: { scanId } };
  }

  if (scanId) {
    throw new Error(
      'scan-id names a scan made earlier, for gate: true or status, so it does not go with gate: false',
    );
  }
  return { ...common, mode, upload: parseUpload(getInput, mode, defaults) };
}

/** A `true` or `false` input, in any case; `fallback` when empty. */
function parseBoolean(getInput: GetInput, name: string, fallback: boolean): boolean {
  const raw = getInput(name).trim();
  switch (raw.toLowerCase()) {
    case '':
      return fallback;
    case 'true':
      return true;
    case 'false':
      return false;
    default:
      throw new Error(`Invalid ${name} "${raw}". Must be true or false`);
  }
}

/** `pr-comment`: whether the gate comments on the pull request it runs for. On by default. */
export function parsePrComment(getInput: GetInput): boolean {
  return parseBoolean(getInput, 'pr-comment', true);
}

/** The label of the gate's issue when `issue-label` is empty. */
export const DEFAULT_ISSUE_LABEL = 'exein-gate';

/** The branch `commit-reports` pushes to when `reports-branch` is empty. */
export const DEFAULT_REPORTS_BRANCH = 'exein-reports';

/** What the gate does with its decision in the repository, each off by default. */
export interface GateOutputsInputs {
  /** `issue-on-fail`: open an issue when the gate fails, comment on it, close it when the gate passes. */
  issueOnFail: boolean;
  /** `issue-label`: the issue's label, which the gate finds it by. */
  issueLabel: string;
  /** `public-issues`: file the issue in a public repository too. */
  publicIssues: boolean;
  /** `commit-reports`: commit the gate's reports to `reportsBranch`. */
  commitReports: boolean;
  /** `reports-branch`. */
  reportsBranch: string;
  /** `public-reports`: commit the reports in a public repository too. */
  publicReports: boolean;
  /** `public-cve-list`: list the CVEs in the job summary, the comment and the build log of a public repository too. */
  publicCveList: boolean;
}

/** `issue-on-fail`, `commit-reports`, `public-cve-list` and the inputs that go with them. Read only by the gate. */
export function parseGateOutputs(getInput: GetInput): GateOutputsInputs {
  return {
    issueOnFail: parseBoolean(getInput, 'issue-on-fail', false),
    issueLabel: getInput('issue-label').trim() || DEFAULT_ISSUE_LABEL,
    publicIssues: parseBoolean(getInput, 'public-issues', false),
    commitReports: parseBoolean(getInput, 'commit-reports', false),
    reportsBranch: getInput('reports-branch').trim() || DEFAULT_REPORTS_BRANCH,
    publicReports: parseBoolean(getInput, 'public-reports', false),
    publicCveList: parseBoolean(getInput, 'public-cve-list', false),
  };
}
