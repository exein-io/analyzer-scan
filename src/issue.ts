/**
 * The gate's issue (`issue-on-fail`): opened when the gate fails, commented on while it stays open, and commented
 * on and closed when the gate passes, so each object has at most one open issue.
 */

import { GitHubApiError, githubRequest } from './comment.js';
import { byteLength, capTables, cutToBytes, fitRows, longestTable } from './fit.js';
import type { Logger } from './gate.js';

/**
 * The issue's budget in bytes, below the 65,536 characters GitHub takes in an issue or its comment, measured on
 * the whole body: marker, report and build line.
 */
export const MAX_ISSUE_BODY_BYTES = 65_000;

/**
 * The hidden first line of the issue of an object. A valid object key or id is written as it is;
 * anything else is percent-encoded, a hyphen before another hyphen too, so
 * it cannot end the HTML comment.
 */
export function issueMarker(key: string): string {
  const safe = encodeURIComponent(key).replace(/-(?=-)/g, '%2D');
  return `<!-- exein-analyzer-gate:${safe} -->`;
}

export function issueTitle(key: string): string {
  return `Exein Analyzer gate failed: ${key}`;
}

/** The report's place in the issue when the gate wrote none. */
export const NO_REPORT = 'The gate wrote no report.md: see the build.';

/**
 * The issue's body or comment: the marker, the report, and the build's link, within `MAX_ISSUE_BODY_BYTES`.
 * A report over it lists fewer CVEs in its tables, down to none, each with a line that says how many are left
 * out and links `scanUrl`; only then is the report cut. The marker and the build's link always stay.
 * `report` undefined: the gate wrote no report.
 */
export function issueBody(key: string, report: string | undefined, build: string, scanUrl?: string): string {
  const frame = (text: string) =>
    `${issueMarker(key)}\n\n${text.replace(/\n*$/, '\n')}\n---\nBuild: ${build}\n`;
  const text = report ?? NO_REPORT;
  const whole = frame(text);
  if (byteLength(whole) <= MAX_ISSUE_BODY_BYTES) {
    return whole;
  }
  const more = (hidden: number) =>
    `… and ${hidden} more, left out to fit an issue${scanUrl ? `: [the scan](${scanUrl}) lists every CVE` : ''}.`;
  const fits = fitRows(
    (rows) => frame(capTables(text, rows, more)),
    longestTable(text),
    MAX_ISSUE_BODY_BYTES,
  );
  if (fits !== undefined) {
    return fits;
  }
  const cut = '\n\n(cut to fit an issue: report.md has the whole report)';
  const room = MAX_ISSUE_BODY_BYTES - byteLength(frame(cut));
  return frame(cutToBytes(capTables(text, 0, more), room) + cut);
}

export interface GitHubIssue {
  number: number;
  body?: string | null;
  user?: { login?: string; type?: string } | null;
  author_association?: string;
  /** Set when the issue is a pull request: the issues API lists both. */
  pull_request?: unknown;
  html_url?: string;
}

/** The calls the issue needs, so tests replace GitHub's API. */
export interface IssueApi {
  /** The login of the token's user. Throws `GitHubApiError`: 403 for an app's installation token. */
  whoami(): Promise<string | undefined>;
  /** The open issues with `label`, newest first; only those `creator` opened, when given. */
  listOpen(label: string, creator?: string): Promise<GitHubIssue[]>;
  create(title: string, body: string, label: string): Promise<GitHubIssue>;
  comment(issueNumber: number, body: string): Promise<void>;
  close(issueNumber: number): Promise<void>;
}

/** The most pages of open issues read: 10 pages of 100. */
const MAX_ISSUE_PAGES = 10;

export function restIssueApi({
  apiUrl,
  repository,
  token,
  fetch: doFetch = fetch,
}: {
  apiUrl: string;
  repository: string;
  token: string;
  fetch?: typeof fetch;
}): IssueApi {
  const api = apiUrl.replace(/\/+$/, '');
  const issues = `${api}/repos/${repository}/issues`;
  const request = githubRequest(token, doFetch);
  return {
    async whoami() {
      const user = (await request('GET', `${api}/user`)) as { login?: unknown } | undefined;
      return typeof user?.login === 'string' && user.login ? user.login : undefined;
    },
    async listOpen(label, creator) {
      const by = creator ? `&creator=${encodeURIComponent(creator)}` : '';
      const all: GitHubIssue[] = [];
      // Every page, so other issues with the label cannot push the object's off the first one.
      for (let page = 1; page <= MAX_ISSUE_PAGES; page++) {
        const list = await request(
          'GET',
          `${issues}?state=open&labels=${encodeURIComponent(label)}&per_page=100${by}${page > 1 ? `&page=${page}` : ''}`,
        );
        if (!Array.isArray(list)) break;
        all.push(...(list as GitHubIssue[]));
        if (list.length < 100) break;
      }
      return all;
    },
    async create(title, body, label) {
      return ((await request('POST', issues, { title, body, labels: [label] })) ?? {}) as GitHubIssue;
    },
    async comment(issueNumber, body) {
      await request('POST', `${issues}/${issueNumber}/comments`, { body });
    },
    async close(issueNumber) {
      await request('PATCH', `${issues}/${issueNumber}`, { state: 'closed', state_reason: 'completed' });
    },
  };
}

/** The authors an app's installation token trusts, as it cannot ask whose it is: no outside contributor. */
const TRUSTED_ASSOCIATIONS = ['OWNER', 'MEMBER', 'COLLABORATOR'];

/**
 * The open issue of the object that the action may reuse: with the marker first, and opened by the token's own
 * user (`me`). Anyone can paste the marker, and an issue form can set the label. Without `me`, as with an app's
 * installation token, one a bot, an owner, a member or a collaborator opened.
 */
export function findIssue(
  issues: GitHubIssue[],
  key: string,
  me: string | undefined,
): GitHubIssue | undefined {
  const marker = issueMarker(key);
  return issues.find(
    (i) =>
      i.pull_request == null &&
      (i.body ?? '').startsWith(marker) &&
      (me
        ? i.user?.login === me
        : i.user?.type === 'Bot' || TRUSTED_ASSOCIATIONS.includes(i.author_association ?? '')),
  );
}

/** Why a call failed, with what the token needs when GitHub refused it. */
function why(err: unknown, permission: string): string {
  const message = err instanceof Error ? err.message : String(err);
  const hint =
    err instanceof GitHubApiError && [401, 403, 404].includes(err.status)
      ? `. The token needs the ${permission} permission`
      : '';
  return `${message}${hint}`;
}

export interface FileIssueArgs {
  key: string;
  verdict: 'passed' | 'failed';
  label: string;
  /** `owner/repo`, for the log. */
  repository: string;
  /** The issue's body or comment, from `issueBody`. */
  body: string;
  log: Logger;
}

/**
 * Failed: comments on the open issue of the object, or opens one. Passed: comments on that issue and closes it.
 * Each call that fails only warns.
 */
export async function fileIssue(
  api: IssueApi,
  { key, verdict, label, repository, body, log }: FileIssueArgs,
) {
  let me: string | undefined;
  try {
    me = await api.whoami();
    if (!me) {
      log.warning('GitHub did not say whose the token is (/user named no login): no issue.');
      return;
    }
  } catch (err) {
    if (!(err instanceof GitHubApiError && err.status === 403)) {
      log.warning(`GitHub did not say whose the token is: ${why(err, 'issues: write')}. No issue.`);
      return;
    }
    log.info(
      "The token cannot say whose it is, as an app's installation token such as the workflow's GITHUB_TOKEN: " +
        'an issue a bot, an owner, a member or a collaborator opened is reused.',
    );
  }
  let open: GitHubIssue[];
  try {
    // By the creator too when known, so others' issues with the label cannot push the object's off the page.
    open = await api.listOpen(label, me);
  } catch (err) {
    log.warning(`Could not list the issues of ${repository}: ${why(err, 'issues: write')}. No issue.`);
    return;
  }
  const issue = findIssue(open, key, me);
  if (issue) {
    try {
      await api.comment(issue.number, body);
      log.info(`Commented on issue #${issue.number} of ${repository}.`);
    } catch (err) {
      log.warning(
        `Could not comment on issue #${issue.number} of ${repository}: ${why(err, 'issues: write')}`,
      );
    }
    if (verdict === 'passed') {
      try {
        await api.close(issue.number);
        log.info(`The gate passed: closed issue #${issue.number} of ${repository}.`);
      } catch (err) {
        log.warning(`Could not close issue #${issue.number} of ${repository}: ${why(err, 'issues: write')}`);
      }
    }
  } else if (verdict === 'passed') {
    log.info(`The gate passed, and ${repository} has no open issue of it.`);
  } else {
    try {
      const made = await api.create(issueTitle(key), body, label);
      log.info(`Opened ${made.html_url ?? `issue #${made.number} of ${repository}`}`);
    } catch (err) {
      log.warning(`Could not open an issue in ${repository}: ${why(err, 'issues: write')}`);
    }
  }
}
