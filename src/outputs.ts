/**
 * What the gate does with its decision in the repository, each off by default: the issue (`issue-on-fail`). Only
 * a decision (the CLI's exit 0 or 1) files anything, and each step that fails only warns: nothing here changes
 * the gate's result or the step's. The same rules as the GitLab template and the Jenkinsfile (ombrello,
 * `clients/analyzer-cli/ci/`), so the docs describe all three alike.
 */

import * as fs from 'fs';
import * as path from 'path';
import type { GateReport } from './analyzer.js';
import { githubRequest } from './comment.js';
import { readsNoConfigFile, type Deps, type Logger } from './gate.js';
import { fileIssue, issueBody, restIssueApi, type IssueApi } from './issue.js';
import type { GateInputs, GateOutputsInputs, GetInput } from './inputs.js';

/** Whether any step that needs the decision's report is on. */
function anyOn(outputs: GateOutputsInputs): boolean {
  return outputs.issueOnFail;
}

/**
 * Where the gate writes its Markdown report for the issue when the `markdown` input is empty: a file of its own
 * under `tempDir`. Undefined when the input is set, when no step needs it, or for a CLI older than v1.2.0, which
 * refuses `--markdown`: the issue then says the gate wrote no report.
 */
export function defaultMarkdownPath(
  inputs: Pick<GateInputs, 'markdown' | 'cliVersion'>,
  outputs: GateOutputsInputs,
  tempDir: string,
): string | undefined {
  if (inputs.markdown || !anyOn(outputs) || readsNoConfigFile(inputs.cliVersion)) {
    return undefined;
  }
  return path.join(tempDir, 'report.md');
}

/**
 * Whether `url` may carry the token: https, or plain http with `EXEIN_GATE_ALLOW_HTTP=1` in the step's
 * environment, as the GitLab template and the Jenkinsfile allow.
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

/** What the steps read from the step: `@actions/core` and the runner's environment, so tests replace them. */
export interface GateOutputsContext {
  outputs: GateOutputsInputs;
  /** The event payload, from `GITHUB_EVENT_PATH`. */
  payload: unknown;
  env: NodeJS.ProcessEnv;
  getInput: GetInput;
  log: Logger;
  setSecret(secret: string): void;
  /** The `markdown` input, or `defaultMarkdownPath`: where the report is when the CLI names none. */
  markdown?: string;
  fetch?: typeof fetch;
  /** Replaces GitHub's issues API, for tests. */
  issueApi?: IssueApi;
}

/** The link to the workflow run, the issue's and the commit's "Build". */
function runUrl(env: NodeJS.ProcessEnv): string {
  const { GITHUB_SERVER_URL, GITHUB_REPOSITORY, GITHUB_RUN_ID } = env;
  return GITHUB_SERVER_URL && GITHUB_REPOSITORY && GITHUB_RUN_ID
    ? `${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}`
    : 'the workflow run';
}

/** The report.md the gate wrote: the path in its JSON, else the `markdown` input's. Undefined when there is none. */
function readReport(report: GateReport, markdown: string | undefined, log: Logger): string | undefined {
  const file = report['markdown-path'] || (markdown ? path.resolve(markdown) : undefined);
  if (!file) {
    log.warning('The gate wrote no report.md (it needs CLI v1.2.0 or later): the issue gets no report.');
    return undefined;
  }
  try {
    return fs.readFileSync(file, 'utf8');
  } catch {
    log.warning(`${file} is missing: the issue gets no report.`);
    return undefined;
  }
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
  const apiUrl = (env.GITHUB_API_URL || 'https://api.github.com').replace(/\/+$/, '');
  let isPrivate: Promise<boolean | undefined> | undefined;
  const privateRepo = () =>
    (isPrivate ??= repositoryIsPrivate(ctx.payload, () =>
      githubRequest(token, ctx.fetch)('GET', `${apiUrl}/repos/${repository}`),
    ));

  async function issueStep(key: string, report: GateReport) {
    const event = env.GITHUB_EVENT_NAME ?? '';
    if (event.startsWith('pull_request')) {
      log.info(
        "A pull request event: no issue (the pull request comment shows the gate), so a branch cannot close the object's issue.",
      );
      return;
    }
    if (env.GITHUB_REF_TYPE !== 'tag' && env.GITHUB_REF_PROTECTED !== 'true') {
      log.info(
        `${env.GITHUB_REF_NAME || 'The ref'} is not a protected branch or a tag: no issue, so a feature branch cannot close the issue a release branch still fails.`,
      );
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
    const body = issueBody(key, readReport(report, ctx.markdown, log), runUrl(env));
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
  };
}
