/**
 * What the gate does with its decision in the repository, each off by default: the issue (`issue-on-fail`) and
 * the reports commit (`commit-reports`). Only a decision (the CLI's exit 0 or 1) files anything, and each step that fails only warns: nothing here changes
 * the gate's result or the step's.
 */

import * as fs from 'fs';
import * as path from 'path';
import type { GateReport } from './analyzer.js';
import { githubRequest } from './comment.js';
import { readsNoConfigFile, type Deps, type Logger } from './gate.js';
import { fileIssue, issueBody, restIssueApi, type IssueApi } from './issue.js';
import type { GateInputs, GateOutputsInputs, GetInput } from './inputs.js';
import { basicAuth, pathSegment, pushReports, type GitRunner, type ReportFile } from './reports.js';

/** Whether any step that needs the decision's report is on. */
function anyOn(outputs: GateOutputsInputs): boolean {
  return outputs.issueOnFail || outputs.commitReports;
}

/**
 * Where the gate writes its Markdown report when the `markdown` input is empty: a file of its own under `tempDir`,
 * for the issue, the reports commit, and the blocking CVEs the summary and the comment list. Undefined when the
 * input is set, or for a CLI older than v1.2.0, which refuses `--markdown`: the issue then says the gate wrote no
 * report, the commit has none, and the summary lists no CVEs. Also undefined with a config file when neither the
 * issue nor the reports commit is on, as `--markdown` would override the file's `[report] markdown`: the summary
 * then reads the CLI's `markdown-path`, filled from the file when it names one.
 */
export function defaultMarkdownPath(
  inputs: Pick<GateInputs, 'markdown' | 'cliVersion'>,
  outputs: GateOutputsInputs,
  hasConfigFile: boolean,
  tempDir: string,
): string | undefined {
  if (inputs.markdown || (hasConfigFile && !anyOn(outputs)) || readsNoConfigFile(inputs.cliVersion)) {
    return undefined;
  }
  return path.join(tempDir, 'report.md');
}

/**
 * Whether `url` may carry the token: https, or plain http with `EXEIN_GATE_ALLOW_HTTP=1` in the step's
 * environment.
 */
export function tokenMayGo(url: string, env: NodeJS.ProcessEnv): boolean {
  return /^https:\/\//i.test(url) || (/^http:\/\//i.test(url) && env.EXEIN_GATE_ALLOW_HTTP === '1');
}

function httpsWarning(url: string, skipped: string): string {
  return `${url} is not an https URL, and the token would go there unencrypted (EXEIN_GATE_ALLOW_HTTP=1 allows http): ${skipped}.`;
}

/**
 * Whether the repository is private: from the event payload's `repository`, else GitHub's API. Undefined when
 * neither says.
 */
export async function repositoryIsPrivate(
  payload: unknown,
  read: () => Promise<unknown>,
): Promise<boolean | undefined> {
  const fromPayload = (payload as { repository?: { private?: unknown; visibility?: unknown } } | undefined)
    ?.repository;
  if (typeof fromPayload?.private === 'boolean') {
    return fromPayload.private;
  }
  if (typeof fromPayload?.visibility === 'string') {
    return fromPayload.visibility !== 'public';
  }
  try {
    const repo = (await read()) as { private?: unknown } | undefined;
    return typeof repo?.private === 'boolean' ? repo.private : undefined;
  } catch {
    return undefined;
  }
}

function githubApiUrl(env: NodeJS.ProcessEnv): string {
  return (env.GITHUB_API_URL || 'https://api.github.com').replace(/\/+$/, '');
}

/**
 * `repositoryIsPrivate` for the step's repository, asked once: GitHub's API with `github-token` when the event
 * payload does not say.
 */
export function privateRepository(
  ctx: Pick<GateOutputsContext, 'payload' | 'env' | 'getInput' | 'fetch'>,
): () => Promise<boolean | undefined> {
  const { env } = ctx;
  const apiUrl = githubApiUrl(env);
  let isPrivate: Promise<boolean | undefined> | undefined;
  return () =>
    (isPrivate ??= repositoryIsPrivate(ctx.payload, async () => {
      if (!tokenMayGo(apiUrl, env)) {
        throw new Error(httpsWarning(apiUrl, 'not asked'));
      }
      return githubRequest(ctx.getInput('github-token'), ctx.fetch)(
        'GET',
        `${apiUrl}/repos/${env.GITHUB_REPOSITORY ?? ''}`,
      );
    }));
}

/**
 * `Deps.cveListHeldBack`: in a public repository, or one whose visibility can't be read, why the job summary, the
 * pull request comment and the build log name no CVE, unless `public-cve-list` is on. Undefined in a private
 * repository, or with `public-cve-list: true`.
 */
export function cveListHeldBack(
  publicCveList: boolean,
  repository: string,
  privateRepo: () => Promise<boolean | undefined>,
): () => Promise<string | undefined> {
  return async () => {
    if (publicCveList) {
      return undefined;
    }
    const visible = await privateRepo();
    if (visible === undefined) {
      return `Could not read ${repository || 'the repository'}, so the CVEs are not listed (public-cve-list: true lists them anyway)`;
    }
    return visible
      ? undefined
      : `${repository} is public, and the job summary, the pull request comment and the build log would show the CVEs to anyone (public-cve-list: true allows it)`;
  };
}

/** The GitHub events of a pull request, on which the CLI takes the label and commit from the pull request's head. */
const PULL_REQUEST_EVENTS = [
  'pull_request',
  'pull_request_target',
  'pull_request_review',
  'pull_request_review_comment',
];

/**
 * The label and the commit the scan records, as the CLI takes them when the inputs set none: the pull request's
 * head branch and commit on a pull request event, else `GITHUB_REF_NAME` and `GITHUB_SHA`. With `scan-id`, the
 * run's, which may not be the scan's.
 */
export function scanVersion(
  target: { label?: string; commit?: string; defaultCommit?: string },
  env: NodeJS.ProcessEnv,
  payload: unknown,
): { label?: string; commit?: string } {
  const head = (payload as { pull_request?: { head?: { ref?: unknown; sha?: unknown } } } | undefined)
    ?.pull_request?.head;
  const onPullRequest = PULL_REQUEST_EVENTS.includes(env.GITHUB_EVENT_NAME ?? '');
  const text = (v: unknown) => (typeof v === 'string' && v ? v : undefined);
  const label =
    text(target.label) ??
    (onPullRequest ? (text(head?.ref) ?? text(env.GITHUB_HEAD_REF)) : text(env.GITHUB_REF_NAME));
  const commit =
    text(target.commit) ??
    text(target.defaultCommit) ??
    (onPullRequest ? text(head?.sha) : undefined) ??
    text(env.GITHUB_SHA);
  return { ...(label ? { label } : {}), ...(commit ? { commit } : {}) };
}

/** What the steps read from the step: `@actions/core` and the runner's environment, so tests replace them. */
export interface GateOutputsContext {
  outputs: GateOutputsInputs;
  /** The event payload, from `GITHUB_EVENT_PATH`. */
  payload: unknown;
  env: NodeJS.ProcessEnv;
  getInput: GetInput;
  log: Logger;
  setSecret(secret: string): void;
  /** The `markdown` input, or `defaultMarkdownPath`: where the report is when the CLI's JSON has no `markdown-path`. */
  markdown?: string;
  /** The `junit` input: where the JUnit report is when the CLI names none. */
  junit?: string;
  /** The label and commit of the scan, from `scanVersion`, for the reports' directory and commit message. */
  version: { label?: string; commit?: string };
  /** Where the reports' clone goes. */
  tempDir: string;
  fetch?: typeof fetch;
  /** Replaces GitHub's issues API, for tests. */
  issueApi?: IssueApi;
  /** Replaces the git command, for tests. */
  git?: GitRunner;
  /** Whether the repository is private, shared with `cveListHeldBack`. Unset: `privateRepository(ctx)`. */
  privateRepo?: () => Promise<boolean | undefined>;
}

/**
 * Whether the run is for a tag: `GITHUB_REF_TYPE`, else a `GITHUB_REF` under `refs/tags/`. Its reports go under
 * `<object-key>/tags/<label>/`, so a branch named like a tag cannot overwrite a release's evidence.
 */
function tagRun(env: NodeJS.ProcessEnv): boolean {
  return env.GITHUB_REF_TYPE
    ? env.GITHUB_REF_TYPE === 'tag'
    : (env.GITHUB_REF ?? '').startsWith('refs/tags/');
}

/** The link to the workflow run, the issue's and the commit's "Build". */
function runUrl(env: NodeJS.ProcessEnv): string {
  const { GITHUB_SERVER_URL, GITHUB_REPOSITORY, GITHUB_RUN_ID } = env;
  return GITHUB_SERVER_URL && GITHUB_REPOSITORY && GITHUB_RUN_ID
    ? `${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}`
    : 'the workflow run';
}

/**
 * A report the gate wrote: the path in its JSON. Only a CLI that has no such field (undefined) falls back to the
 * input's path; `null` says the CLI did not write it, so a file left there by an earlier run is not taken.
 */
function writtenPath(fromCli: string | null | undefined, input: string | undefined): string | undefined {
  return (fromCli === undefined ? input : fromCli) || undefined;
}

/** The report.md the gate wrote: the path in its JSON, else the `markdown` input's. Undefined when there is none. */
function readReport(report: GateReport, markdown: string | undefined, log: Logger): string | undefined {
  const written = writtenPath(report['markdown-path'], markdown);
  const file = written ? path.resolve(written) : undefined;
  if (!file) {
    log.warning(
      markdown
        ? 'The gate could not write report.md (see its log): the issue gets no report.'
        : 'The gate wrote no report.md (it needs CLI v1.2.0 or later): the issue gets no report.',
    );
    return undefined;
  }
  try {
    return fs.readFileSync(file, 'utf8');
  } catch {
    log.warning(`${file} is missing: the issue gets no report.`);
    return undefined;
  }
}

/**
 * The files of the decision: `scan.json` (the scan's id, object
 * id and link), the SBOM, the VEX, the PDF report, the JUnit and the Markdown report, each that exists.
 */
export function reportFiles(report: GateReport, markdown?: string, junit?: string): ReportFile[] {
  const scan = { id: report['scan-id'], 'object-id': report['object-id'], url: report.url };
  const files: ReportFile[] = [{ name: 'scan.json', content: `${JSON.stringify(scan, null, 2)}\n` }];
  for (const file of [
    report['sbom-path'],
    report['vex-path'],
    report['report-path'],
    writtenPath(report['junit-path'], junit),
    writtenPath(report['markdown-path'], markdown),
  ]) {
    if (!file) continue;
    const source = path.resolve(file);
    try {
      if (fs.statSync(source).isFile()) {
        files.push({ name: path.basename(source), source });
      }
    } catch {
      // Not written: a missing PDF report, or no --junit.
    }
  }
  return files;
}

/** The steps of `ctx.outputs` that are on, for `Deps.gateOutputs`; undefined when none is. */
export function gateOutputs(ctx: GateOutputsContext): Deps['gateOutputs'] {
  const { outputs, env, log } = ctx;
  if (!anyOn(outputs)) {
    return undefined;
  }
  const token = ctx.getInput('github-token');
  if (token) {
    ctx.setSecret(token);
  }
  const repository = env.GITHUB_REPOSITORY ?? '';
  const apiUrl = githubApiUrl(env);
  const privateRepo = ctx.privateRepo ?? privateRepository(ctx);

  async function issueStep(key: string, report: GateReport) {
    const event = env.GITHUB_EVENT_NAME ?? '';
    if (event.startsWith('pull_request')) {
      log.info(
        "A pull request event: no issue (the pull request comment shows the gate), so a branch cannot close the object's issue.",
      );
      return;
    }
    if (!tagRun(env) && env.GITHUB_REF_PROTECTED !== 'true') {
      // A failure warns, else a first push to a feature branch looks like issue-on-fail is broken. A pass,
      // which would only close an issue, stays an info line, so a passing feature branch is not noisy.
      const ref = env.GITHUB_REF_NAME || 'this ref';
      const message =
        `issue-on-fail: ${ref} is not a protected branch or a tag, so the gate files no issue: ` +
        'a feature branch must not close the issue a release branch still fails. ' +
        `To file issues from ${ref}, protect it with a branch protection rule or a ruleset; ` +
        'else turn issue-on-fail on only in the workflows that gate protected branches and tags.';
      if (report.passed) {
        log.info(message);
      } else {
        log.warning(message);
      }
      return;
    }
    if (!token) {
      log.warning('issue-on-fail is on and github-token is empty: no issue.');
      return;
    }
    if (!repository) {
      log.warning('No GITHUB_REPOSITORY: no issue.');
      return;
    }
    if (!tokenMayGo(apiUrl, env)) {
      log.warning(httpsWarning(apiUrl, 'no issue'));
      return;
    }
    const visible = await privateRepo();
    if (visible === undefined) {
      log.warning(`Could not read ${repository}: no issue.`);
      return;
    }
    if (!visible && !outputs.publicIssues) {
      log.warning(
        `${repository} is public, and its issue would show the blocking CVEs to anyone (public-issues: true allows it): no issue.`,
      );
      return;
    }
    const body = issueBody(key, readReport(report, ctx.markdown, log), runUrl(env), report.url);
    const api =
      ctx.issueApi ?? restIssueApi({ apiUrl, repository, token, ...(ctx.fetch ? { fetch: ctx.fetch } : {}) });
    await fileIssue(api, {
      key,
      verdict: report.passed ? 'passed' : 'failed',
      label: outputs.issueLabel,
      repository,
      body,
      log,
    });
  }

  async function reportsStep(key: string, report: GateReport) {
    if (!token) {
      log.warning('commit-reports is on and github-token is empty: no reports pushed.');
      return;
    }
    if (!repository) {
      log.warning('No GITHUB_REPOSITORY: no reports pushed.');
      return;
    }
    const visible = await privateRepo();
    if (visible === undefined) {
      log.warning(`Could not read ${repository}: no reports pushed.`);
      return;
    }
    if (!visible && !outputs.publicReports) {
      log.warning(
        `${repository} is public, and its reports branch would show the blocking CVEs, the SBOM and the VEX to anyone (public-reports: true allows it): no reports pushed.`,
      );
      return;
    }
    const url = `${(env.GITHUB_SERVER_URL || 'https://github.com').replace(/\/+$/, '')}/${repository}.git`;
    if (!tokenMayGo(url, env)) {
      log.warning(httpsWarning(url, 'no reports pushed'));
      return;
    }
    ctx.setSecret(basicAuth(token));
    const verdict = report.passed ? 'passed' : 'failed';
    const { label, commit } = ctx.version;
    const files = reportFiles(report, ctx.markdown, ctx.junit);
    const segment = pathSegment(label ?? commit ?? 'unknown');
    // A branch named `tags` would replace every tag's directory: it takes `_tags`, in any case, as a macOS runner's
    // file system ignores case.
    const version = tagRun(env)
      ? `tags/${segment}`
      : segment.toLowerCase() === 'tags'
        ? `_${segment}`
        : segment;
    await pushReports({
      url,
      token,
      branch: outputs.reportsBranch,
      dir: `${pathSegment(key)}/${version}`,
      files,
      subject: `Exein Analyzer gate ${verdict}: ${key} ${label ?? `commit ${commit ?? 'unknown'}`}`,
      body: `Scan ${report['scan-id']}, commit ${commit ?? 'unknown'}, run ${runUrl(env)}.`,
      tempDir: ctx.tempDir,
      log,
      ...(ctx.git ? { git: ctx.git } : {}),
    });
  }

  return async (key, report) => {
    if (!report || key === undefined) {
      log.info('The gate came to no decision: no issue, no reports pushed.');
      return;
    }
    if (outputs.issueOnFail) {
      try {
        await issueStep(key, report);
      } catch (err) {
        log.warning(`The issue failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    if (outputs.commitReports) {
      try {
        await reportsStep(key, report);
      } catch (err) {
        log.warning(`The reports commit failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
  };
}
