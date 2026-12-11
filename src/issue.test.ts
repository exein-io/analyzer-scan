import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { after, beforeEach, describe, it } from 'node:test';
import type { GateReport } from './analyzer.js';
import {
  MAX_ISSUE_BODY_BYTES,
  NO_REPORT,
  findIssue,
  issueBody,
  issueMarker,
  issueTitle,
  restIssueApi,
  type GitHubIssue,
} from './issue.js';
import { DEFAULT_ISSUE_LABEL, type GateOutputsInputs } from './inputs.js';
import {
  cveListHeldBack,
  defaultMarkdownPath,
  gateOutputs,
  privateRepository,
  repositoryIsPrivate,
  tokenMayGo,
} from './outputs.js';

const TOKEN = 'ghs_not-a-real-token';
const API = 'https://api.github.test';
const REPO = 'acme/proj';
const KEY = 'gateway-firmware';

interface FakeIssue extends GitHubIssue {
  title: string;
  labels: { name: string }[];
  state: 'open' | 'closed';
  state_reason?: string;
  comments: string[];
}

/**
 * GitHub's REST API for one repository's issues, as `fetch`: what code-host-stub.py is to the shell's tests.
 * `userStatus` 403 answers /user as for an app's installation token.
 */
interface FakeGitHub {
  issues: FakeIssue[];
  requests: string[];
  userStatus: number;
  login: string;
  private: boolean;
  plant(issue: Partial<FakeIssue> & { user: FakeIssue['user'] }): void;
  fetch: typeof fetch;
}

function fakeGitHub(): FakeGitHub {
  const gh: FakeGitHub = {
    issues: [] as FakeIssue[],
    requests: [] as string[],
    userStatus: 200,
    login: 'gate-bot',
    private: true,
    /** Issues made with a 403 on /user are the workflow token's: github-actions[bot]. */
    plant(issue: Partial<FakeIssue> & { user: FakeIssue['user'] }) {
      gh.issues.push({
        number: gh.issues.length + 1,
        title: 'x',
        body: issueMarker(KEY),
        labels: [{ name: DEFAULT_ISSUE_LABEL }],
        state: 'open',
        author_association: 'NONE',
        comments: [],
        ...issue,
      });
    },
    fetch: (async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(String(input));
      const method = init?.method ?? 'GET';
      gh.requests.push(`${method} ${url.pathname}${url.search}`);
      const json = (status: number, body: unknown) =>
        new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
      const headers = new Headers(init?.headers);
      if (headers.get('Authorization') !== `Bearer ${TOKEN}`) {
        return json(401, { message: 'Bad credentials' });
      }
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      const p = url.pathname;
      if (p === '/user') {
        return gh.userStatus === 200
          ? json(200, { login: gh.login })
          : json(gh.userStatus, { message: 'no' });
      }
      if (p === `/repos/${REPO}`) {
        return json(200, { full_name: REPO, private: gh.private });
      }
      if (p === `/repos/${REPO}/issues` && method === 'GET') {
        const label = url.searchParams.get('labels');
        const creator = url.searchParams.get('creator');
        return json(
          200,
          gh.issues
            .filter(
              (i) =>
                i.state === 'open' &&
                i.labels.some((l) => l.name === label) &&
                (!creator || i.user?.login === creator),
            )
            .reverse(),
        );
      }
      if (p === `/repos/${REPO}/issues` && method === 'POST') {
        const user =
          gh.userStatus === 200
            ? { login: gh.login, type: 'User' }
            : { login: 'github-actions[bot]', type: 'Bot' };
        const issue: FakeIssue = {
          number: gh.issues.length + 1,
          title: body.title,
          body: body.body,
          labels: (body.labels as string[]).map((name) => ({ name })),
          state: 'open',
          user,
          author_association: 'NONE',
          comments: [],
          html_url: `https://github.test/${REPO}/issues/${gh.issues.length + 1}`,
        };
        gh.issues.push(issue);
        return json(201, issue);
      }
      const m = new RegExp(`^/repos/${REPO}/issues/(\\d+)(/comments)?$`).exec(p);
      const issue = m && gh.issues.find((i) => i.number === Number(m[1]));
      if (issue && m[2] && method === 'POST') {
        issue.comments.push(body.body);
        return json(201, {});
      }
      if (issue && !m[2] && method === 'PATCH') {
        Object.assign(issue, body);
        return json(200, issue);
      }
      return json(404, { message: 'Not Found' });
    }) as typeof fetch,
  };
  return gh;
}

const OUTPUTS: GateOutputsInputs = {
  issueOnFail: true,
  issueLabel: DEFAULT_ISSUE_LABEL,
  publicIssues: false,
  commitReports: false,
  reportsBranch: 'exein-reports',
  publicReports: false,
  publicCveList: false,
};

/** A run on a protected branch of a private repository. */
const ENV: NodeJS.ProcessEnv = {
  GITHUB_EVENT_NAME: 'push',
  GITHUB_REF_NAME: 'main',
  GITHUB_REF_TYPE: 'branch',
  GITHUB_REF_PROTECTED: 'true',
  GITHUB_REPOSITORY: REPO,
  GITHUB_API_URL: API,
  GITHUB_SERVER_URL: 'https://github.test',
  GITHUB_RUN_ID: '42',
};

const PAYLOAD = { repository: { full_name: REPO, private: true } };

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'issue-test-'));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));
const REPORT_MD = path.join(tmp, 'report.md');

function decision(passed: boolean, markdown: string | null = REPORT_MD): GateReport {
  return {
    'scan-id': 's1',
    'object-id': 'o1',
    url: 'https://analyzer.test/scans/s1',
    status: 'success',
    'fail-on': 'critical',
    passed,
    blocking: passed ? 0 : 1,
    'cve-counts': null,
    'no-counts-reason': null,
    'sbom-path': null,
    'vex-path': null,
    'report-path': null,
    failures: passed ? [] : ['1 blocking CVE'],
    warnings: [],
    'markdown-path': markdown,
  };
}

/** Writes report.md as the gate would, and runs the issue step on its decision. */
async function gate(
  gh: FakeGitHub,
  passed: boolean | 'no decision',
  over: {
    env?: NodeJS.ProcessEnv;
    payload?: unknown;
    outputs?: Partial<GateOutputsInputs>;
    token?: string;
    report?: string | null;
  } = {},
) {
  const log = { infos: [] as string[], warnings: [] as string[], secrets: [] as string[] };
  const heading = passed === true ? 'passed' : passed === false ? 'failed' : 'no decision';
  if (over.report === null) {
    fs.rmSync(REPORT_MD, { force: true });
  } else {
    fs.writeFileSync(REPORT_MD, over.report ?? `# Exein Analyzer gate: ${heading}\n\n| | |\n|---|---|\n`);
  }
  const step = gateOutputs({
    outputs: { ...OUTPUTS, ...over.outputs },
    payload: 'payload' in over ? over.payload : PAYLOAD,
    env: over.env ?? ENV,
    getInput: (name) => (name === 'github-token' ? (over.token ?? TOKEN) : ''),
    log: { info: (m) => log.infos.push(m), warning: (m) => log.warnings.push(m) },
    setSecret: (s) => log.secrets.push(s),
    fetch: gh.fetch,
    version: {},
    tempDir: tmp,
  });
  assert.ok(step);
  await step(KEY, passed === 'no decision' ? undefined : decision(passed));
  return log;
}

const writes = (gh: FakeGitHub) => gh.requests.filter((r) => !r.startsWith('GET'));

describe('issueMarker and issueTitle', () => {
  it('use the exein-analyzer-gate marker and title', () => {
    assert.equal(issueMarker('gateway-firmware'), '<!-- exein-analyzer-gate:gateway-firmware -->');
    assert.equal(issueTitle('gateway-firmware'), 'Exein Analyzer gate failed: gateway-firmware');
  });

  it('keeps a key from closing the HTML comment', () => {
    assert.ok(!issueMarker('a-->b').slice(4, -3).includes('--'));
  });
});

describe('issueBody', () => {
  it('is the marker, the report and the build', () => {
    assert.equal(
      issueBody(KEY, '# Report\n', 'https://run'),
      `${issueMarker(KEY)}\n\n# Report\n\n---\nBuild: https://run\n`,
    );
  });

  it('says so when the gate wrote no report', () => {
    assert.ok(issueBody(KEY, undefined, 'b').includes(NO_REPORT));
  });

  it('lists fewer CVEs to fit an issue, keeping the decision, the marker and the build', () => {
    const head =
      '# Exein Analyzer gate: failed\n\n| Result | **Failed** |\n|---|---|\n\n## Why the gate failed\n\n- 2000 CVEs are fix-now\n';
    const rows = Array.from(
      { length: 2000 },
      (_, i) => `| CVE-2024-${i} | critical | reachable | yes | ${'libfoo, '.repeat(30)} |`,
    );
    const md = `${head}\n## Blocking CVEs at fail-on fix-now\n\n| CVE | Severity | Reachability | Fix now | Components |\n|---|---|---|---|---|\n${rows.join('\n')}\n\n## CVE counts\n\n| Severity | All |\n|---|---:|\n| Critical | 2000 |\n`;
    const body = issueBody(KEY, md, 'https://run', 'https://scan');
    assert.ok(Buffer.byteLength(body) <= MAX_ISSUE_BODY_BYTES);
    assert.ok(body.startsWith(`${issueMarker(KEY)}\n\n${head}`));
    assert.ok(body.endsWith('\n---\nBuild: https://run\n'));
    assert.ok(body.includes('| Critical | 2000 |'), 'the counts after the list stay');
    const shown = (body.match(/^\| CVE-2024-/gm) ?? []).length;
    assert.ok(shown > 0 && shown < 2000);
    assert.ok(
      body.includes(
        `… and ${2000 - shown} more, left out to fit an issue: [the scan](https://scan) lists every CVE.`,
      ),
    );
  });

  it('cuts a long report to fit an issue, never inside a character', () => {
    const body = issueBody(KEY, 'é'.repeat(MAX_ISSUE_BODY_BYTES), 'b');
    assert.ok(Buffer.byteLength(body) <= MAX_ISSUE_BODY_BYTES);
    assert.ok(body.includes('(cut to fit an issue'));
    assert.ok(!body.includes('�'));
  });
});

describe('findIssue', () => {
  const issue = (over: Partial<GitHubIssue>): GitHubIssue => ({ number: 1, body: issueMarker(KEY), ...over });

  it("takes only the token's user's issue when it is known", () => {
    const issues = [issue({ number: 1, user: { login: 'someone' }, author_association: 'OWNER' })];
    assert.equal(findIssue(issues, KEY, 'gate-bot'), undefined);
    assert.equal(findIssue([issue({ user: { login: 'gate-bot' } })], KEY, 'gate-bot')?.number, 1);
  });

  it('skips a pull request and an issue of another object', () => {
    assert.equal(findIssue([issue({ pull_request: {}, user: { login: 'me' } })], KEY, 'me'), undefined);
    assert.equal(findIssue([issue({ user: { login: 'me' } })], 'other', 'me'), undefined);
  });
});

describe('restIssueApi.listOpen', () => {
  it("reads every page, so the object's issue past the first 100 is found", async () => {
    const urls: string[] = [];
    const fetchPages = (async (url: string | URL | Request) => {
      urls.push(String(url));
      const page = Number(new URL(String(url)).searchParams.get('page') ?? '1');
      const count = page === 1 ? 100 : 3;
      const list = Array.from({ length: count }, (_, i) => ({ number: (page - 1) * 100 + i + 1 }));
      return new Response(JSON.stringify(list), { status: 200 });
    }) as typeof fetch;
    const api = restIssueApi({ apiUrl: API, repository: REPO, token: TOKEN, fetch: fetchPages });
    const open = await api.listOpen(DEFAULT_ISSUE_LABEL);
    assert.equal(open.length, 103);
    assert.equal(urls.length, 2);
    assert.ok(urls[1].endsWith('&page=2'));
  });
});

describe('the issue step', () => {
  let gh: FakeGitHub;
  beforeEach(() => {
    gh = fakeGitHub();
  });

  it('opens an issue with the marker, the report and the label when the gate fails', async () => {
    const log = await gate(gh, false);
    assert.equal(gh.issues.length, 1);
    const [i] = gh.issues;
    assert.equal(i.title, 'Exein Analyzer gate failed: gateway-firmware');
    assert.deepEqual(i.labels, [{ name: 'exein-gate' }]);
    assert.ok(i.body?.startsWith('<!-- exein-analyzer-gate:gateway-firmware -->\n'));
    assert.ok(i.body?.includes('# Exein Analyzer gate: failed'));
    assert.ok(i.body?.endsWith('Build: https://github.test/acme/proj/actions/runs/42\n'));
    assert.deepEqual(log.warnings, []);
    assert.ok(log.infos.some((m) => m.startsWith('Opened https://github.test/acme/proj/issues/1')));
    assert.deepEqual(log.secrets, [TOKEN]);
  });

  it('comments on the open issue on the next failure', async () => {
    await gate(gh, false);
    await gate(gh, false);
    assert.equal(gh.issues.length, 1);
    assert.equal(gh.issues[0].comments.length, 1);
    assert.equal(gh.issues[0].state, 'open');
  });

  it('comments and closes the issue when the gate passes, and opens a new one on the failure after', async () => {
    await gate(gh, false);
    await gate(gh, true);
    assert.equal(gh.issues[0].state, 'closed');
    assert.equal(gh.issues[0].state_reason, 'completed');
    assert.ok(gh.issues[0].comments[0].includes('# Exein Analyzer gate: passed'));
    await gate(gh, false);
    assert.equal(gh.issues.length, 2);
    assert.equal(gh.issues[1].state, 'open');
  });

  it('does nothing when the gate passes with no open issue', async () => {
    const log = await gate(gh, true);
    assert.deepEqual(writes(gh), []);
    assert.ok(log.infos.includes('The gate passed, and acme/proj has no open issue of it.'));
  });

  it('ignores an issue with the marker that another user opened', async () => {
    gh.plant({ user: { login: 'someone', type: 'User' }, author_association: 'OWNER' });
    await gate(gh, false);
    assert.equal(gh.issues.length, 2);
    assert.deepEqual(gh.issues[0].comments, []);
    assert.ok(
      gh.requests.includes(
        'GET /repos/acme/proj/issues?state=open&labels=exein-gate&per_page=100&creator=gate-bot',
      ),
    );
  });

  it("reuses a bot's issue with an app's installation token, never one by someone without write access", async () => {
    gh.userStatus = 403;
    gh.plant({ user: { login: 'github-actions[bot]', type: 'Bot' } });
    gh.plant({ user: { login: 'someone', type: 'User' }, author_association: 'NONE' });
    await gate(gh, false);
    assert.equal(gh.issues.length, 2);
    assert.equal(gh.issues[0].comments.length, 1);
    assert.deepEqual(gh.issues[1].comments, []);
  });

  it('files nothing when GitHub does not say whose the token is', async () => {
    gh.userStatus = 502;
    const log = await gate(gh, false);
    assert.deepEqual(writes(gh), []);
    assert.match(log.warnings[0], /GitHub did not say whose the token is/);
  });

  it('does nothing on no decision (exit 2)', async () => {
    const log = await gate(gh, 'no decision');
    assert.deepEqual(gh.requests, []);
    assert.deepEqual(log.infos, ['The gate came to no decision: no issue, no reports pushed.']);
  });

  for (const event of ['pull_request', 'pull_request_target']) {
    it(`does nothing on a ${event} event, so a branch cannot close the issue`, async () => {
      await gate(gh, false);
      const log = await gate(gh, true, { env: { ...ENV, GITHUB_EVENT_NAME: event } });
      assert.equal(gh.issues[0].state, 'open');
      assert.deepEqual(gh.issues[0].comments, []);
      assert.match(log.infos[0], /^A pull request event: no issue/);
      assert.deepEqual(log.warnings, []);
    });
  }

  const UNPROTECTED =
    'issue-on-fail: feat/x is not a protected branch or a tag, so the gate files no issue: ' +
    'a feature branch must not close the issue a release branch still fails. ' +
    'To file issues from feat/x, protect it with a branch protection rule or a ruleset; ' +
    'else turn issue-on-fail on only in the workflows that gate protected branches and tags.';
  const FEATURE = { ...ENV, GITHUB_REF_NAME: 'feat/x', GITHUB_REF_PROTECTED: 'false' };

  it('files nothing on a branch that is not protected, and warns when the gate fails there', async () => {
    const log = await gate(gh, false, { env: FEATURE });
    assert.deepEqual(gh.issues, []);
    assert.deepEqual(log.warnings, [UNPROTECTED]);
  });

  it('does not close the issue from a branch that is not protected, and only says so when the gate passes', async () => {
    await gate(gh, false);
    const log = await gate(gh, true, { env: FEATURE });
    assert.equal(gh.issues[0].state, 'open');
    assert.deepEqual(log.warnings, []);
    assert.ok(log.infos.includes(UNPROTECTED));
  });

  it('files from a tag', async () => {
    await gate(gh, false, { env: { ...ENV, GITHUB_REF_TYPE: 'tag', GITHUB_REF_PROTECTED: 'false' } });
    assert.equal(gh.issues.length, 1);
  });

  it('refuses a public repository unless public-issues is on', async () => {
    const payload = { repository: { private: false } };
    const log = await gate(gh, false, { payload });
    assert.deepEqual(gh.requests, []);
    assert.match(log.warnings[0], /^acme\/proj is public, .*\(public-issues: true allows it\): no issue\.$/);
    await gate(gh, false, { payload, outputs: { publicIssues: true } });
    assert.equal(gh.issues.length, 1);
  });

  it('asks GitHub whether the repository is private when the payload does not say', async () => {
    gh.private = false;
    const log = await gate(gh, false, { payload: {} });
    assert.deepEqual(gh.requests, ['GET /repos/acme/proj']);
    assert.match(log.warnings[0], /is public/);
  });

  it('only warns on a refused token, and changes nothing', async () => {
    const log = await gate(gh, false, { token: 'wrong', payload: {} });
    assert.deepEqual(gh.issues, []);
    assert.equal(log.warnings.length, 1);
  });

  it('warns without a token', async () => {
    const log = await gate(gh, false, { token: '' });
    assert.deepEqual(gh.requests, []);
    assert.deepEqual(log.warnings, ['issue-on-fail is on and github-token is empty: no issue.']);
  });

  it('sends the token over https only', async () => {
    const log = await gate(gh, false, { env: { ...ENV, GITHUB_API_URL: 'http://api.github.test' } });
    assert.deepEqual(gh.requests, []);
    assert.match(log.warnings[0], /is not an https URL/);
  });

  it('files the issue without a report when the gate wrote none, with a warning', async () => {
    const log = await gate(gh, false, { report: null });
    assert.ok(gh.issues[0].body?.includes(NO_REPORT));
    assert.match(log.warnings[0], /is missing: the issue gets no report/);
  });
});

describe('tokenMayGo', () => {
  it('allows https, and http only with EXEIN_GATE_ALLOW_HTTP=1', () => {
    assert.equal(tokenMayGo('https://api.github.com', {}), true);
    assert.equal(tokenMayGo('http://ghe.test/api/v3', {}), false);
    assert.equal(tokenMayGo('http://ghe.test/api/v3', { EXEIN_GATE_ALLOW_HTTP: '1' }), true);
    assert.equal(tokenMayGo('file:///tmp/x', { EXEIN_GATE_ALLOW_HTTP: '1' }), false);
  });
});

describe('repositoryIsPrivate', () => {
  const never = async () => assert.fail('asked the API');

  it("reads the payload's private, else its visibility", async () => {
    assert.equal(await repositoryIsPrivate({ repository: { private: true } }, never), true);
    assert.equal(await repositoryIsPrivate({ repository: { visibility: 'internal' } }, never), true);
    assert.equal(await repositoryIsPrivate({ repository: { visibility: 'public' } }, never), false);
  });

  it('asks the API otherwise, and is undefined when that fails', async () => {
    assert.equal(await repositoryIsPrivate({}, async () => ({ private: true })), true);
    assert.equal(
      await repositoryIsPrivate(undefined, async () => {
        throw new Error('down');
      }),
      undefined,
    );
  });
});

describe('cveListHeldBack', () => {
  const is = (visible: boolean | undefined) => async () => visible;

  it('lists the CVEs in a private repository', async () => {
    assert.equal(await cveListHeldBack(false, REPO, is(true))(), undefined);
  });

  it('holds them back in a public repository, saying why and how to list them', async () => {
    assert.equal(
      await cveListHeldBack(false, REPO, is(false))(),
      'acme/proj is public, and the job summary, the pull request comment and the build log would show the CVEs to anyone (public-cve-list: true allows it)',
    );
  });

  it('holds them back when the visibility cannot be read', async () => {
    assert.match((await cveListHeldBack(false, REPO, is(undefined))()) ?? '', /^Could not read acme\/proj, /);
  });

  it('lists them with public-cve-list, without asking', async () => {
    const never = async () => assert.fail('asked whether the repository is private');
    assert.equal(await cveListHeldBack(true, REPO, never)(), undefined);
  });
});

describe('privateRepository', () => {
  it('asks the API once, with the token, when the payload does not say', async () => {
    const calls: string[] = [];
    const fetch = (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push(`${String(url)} ${new Headers(init?.headers).get('authorization')}`);
      return new Response(JSON.stringify({ private: false }), { status: 200 });
    }) as typeof globalThis.fetch;
    const lookup = privateRepository({
      payload: {},
      env: { GITHUB_REPOSITORY: REPO, GITHUB_API_URL: API },
      getInput: (name) => (name === 'github-token' ? TOKEN : ''),
      fetch,
    });
    assert.equal(await lookup(), false);
    assert.equal(await lookup(), false);
    assert.deepEqual(calls, [`${API}/repos/${REPO} Bearer ${TOKEN}`]);
  });
});

describe('defaultMarkdownPath', () => {
  const inputs = { cliVersion: 'v1.2.0' };
  const off = { ...OUTPUTS, issueOnFail: false, commitReports: false };

  it('is a file of its own when markdown is unset, so a failed gate can list its CVEs', () => {
    assert.equal(defaultMarkdownPath(inputs, off, false, '/tmp/x'), path.join('/tmp/x', 'report.md'));
  });

  it('is unset with the markdown input, or for a CLI that refuses --markdown', () => {
    assert.equal(defaultMarkdownPath({ ...inputs, markdown: 'r.md' }, OUTPUTS, false, '/tmp/x'), undefined);
    assert.equal(defaultMarkdownPath({ cliVersion: 'v1.1.0' }, OUTPUTS, false, '/tmp/x'), undefined);
  });

  it("is unset with a config file and no issue or reports commit, so the file's [report] markdown stands", () => {
    assert.equal(defaultMarkdownPath(inputs, off, true, '/tmp/x'), undefined);
  });

  it('is a file of its own with a config file when the issue or the reports commit needs the report', () => {
    for (const on of [
      { ...off, issueOnFail: true },
      { ...off, commitReports: true },
    ]) {
      assert.equal(defaultMarkdownPath(inputs, on, true, '/tmp/x'), path.join('/tmp/x', 'report.md'));
    }
  });
});

describe('gateOutputs', () => {
  it('is undefined when every step is off', () => {
    assert.equal(
      gateOutputs({
        outputs: { ...OUTPUTS, issueOnFail: false },
        payload: PAYLOAD,
        env: ENV,
        getInput: () => TOKEN,
        log: { info() {}, warning() {} },
        setSecret() {},
        version: {},
        tempDir: tmp,
      }),
      undefined,
    );
  });
});
