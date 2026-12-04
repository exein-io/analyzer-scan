import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  GitHubApiError,
  MAX_COMMENT_LENGTH,
  commentBody,
  commentMarker,
  commentWarning,
  prCommenter,
  pullRequestHeadSha,
  pullRequestNumber,
  restCommentApi,
  upsertComment,
  type CommentApi,
  type IssueComment,
} from './comment.js';

/** An Octokit stand-in that keeps the comments of one pull request, and records the calls. */
function fakeApi(comments: IssueComment[] = [], head = 'abc123') {
  const calls: string[] = [];
  let nextId = 1000;
  const api: CommentApi = {
    async listComments(issue) {
      calls.push(`list ${issue}`);
      return comments;
    },
    async createComment(issue, body) {
      calls.push(`create ${issue}`);
      comments.push({ id: nextId++, body, user: { type: 'Bot' } });
    },
    async headSha(pr) {
      calls.push(`head ${pr}`);
      return head;
    },
    async updateComment(id, body) {
      calls.push(`update ${id}`);
      const c = comments.find((x) => x.id === id);
      assert.ok(c, `no comment ${id}`);
      c.body = body;
    },
  };
  return { api, calls, comments };
}

describe('commentMarker', () => {
  it('names the object in a hidden HTML comment', () => {
    assert.equal(commentMarker('gateway-firmware'), '<!-- exein-analyzer-scan:gateway-firmware -->');
  });

  it('keeps a key from closing the HTML comment', () => {
    assert.equal(commentMarker('a-->b c'), '<!-- exein-analyzer-scan:a%2D-%3Eb%20c -->');
    assert.ok(!commentMarker('a---b').slice(4, -3).includes('--'));
  });

  it('gives two keys two markers', () => {
    assert.notEqual(commentMarker('a b'), commentMarker('a_b'));
    assert.notEqual(commentMarker('a--b'), commentMarker('a-b'));
  });
});

describe('pullRequestNumber', () => {
  const payload = { pull_request: { number: 42 } };

  it('reads the number of a pull_request event', () => {
    assert.equal(pullRequestNumber('pull_request', payload), 42);
  });

  it('reads the number of a pull_request_target event', () => {
    assert.equal(pullRequestNumber('pull_request_target', payload), 42);
  });

  it('is undefined outside a pull request event', () => {
    assert.equal(pullRequestNumber('push', payload), undefined);
    assert.equal(pullRequestNumber(undefined, payload), undefined);
  });

  it('is undefined for a payload with no pull request', () => {
    assert.equal(pullRequestNumber('pull_request', {}), undefined);
    assert.equal(pullRequestNumber('pull_request', undefined), undefined);
  });
});

describe('pullRequestHeadSha', () => {
  const payload = { pull_request: { number: 7, head: { sha: 'abc123' } } };

  it('reads the head commit of a pull_request or pull_request_target event', () => {
    assert.equal(pullRequestHeadSha('pull_request', payload), 'abc123');
    assert.equal(pullRequestHeadSha('pull_request_target', payload), 'abc123');
  });

  it('reads none outside a pull request event', () => {
    assert.equal(pullRequestHeadSha('push', payload), undefined);
  });

  it('reads none from a payload without one', () => {
    assert.equal(pullRequestHeadSha('pull_request', undefined), undefined);
    assert.equal(pullRequestHeadSha('pull_request', { pull_request: { head: { sha: 5 } } }), undefined);
  });
});

describe('commentBody', () => {
  it('puts the marker first and the footer last', () => {
    assert.equal(
      commentBody('gw', '## Gate\n', '<sub>run</sub>'),
      '<!-- exein-analyzer-scan:gw -->\n## Gate\n\n<sub>run</sub>\n',
    );
  });

  it('cuts a body too long for GitHub, keeping the marker and the footer', () => {
    const body = commentBody('gw', 'x'.repeat(MAX_COMMENT_LENGTH * 2), 'footer');
    assert.ok(body.length <= MAX_COMMENT_LENGTH);
    assert.ok(body.startsWith(commentMarker('gw')));
    assert.ok(body.endsWith('the job summary has it all)\n\nfooter\n'));
  });

  it('does not cut a body between the halves of a surrogate pair', () => {
    const head = commentMarker('gw').length + 1;
    const cut = '\n\n(cut to fit a comment: the job summary has it all)\n';
    const close = '\n\n</details>\n';
    // The cut falls right after the high surrogate of the first emoji at the end of the room.
    const end = MAX_COMMENT_LENGTH - head - cut.length - close.length;
    const body = commentBody('gw', 'x'.repeat(end - 1) + '\u{1F600}'.repeat(10));
    assert.ok(!/[\uD800-\uDBFF](?![\uDC00-\uDFFF])/.test(body));
    assert.ok(body.length <= MAX_COMMENT_LENGTH);
  });

  it('closes a folded list the cut falls in, so the notice and the footer stay visible', () => {
    const long = '<details>\n<summary>ignored</summary>\n\n' + '| x |\n'.repeat(MAX_COMMENT_LENGTH);
    const body = commentBody('gw', long, 'footer');
    assert.ok(body.length <= MAX_COMMENT_LENGTH);
    assert.ok(
      body.endsWith('\n\n</details>\n\n\n(cut to fit a comment: the job summary has it all)\n\nfooter\n'),
    );
  });

  it('counts only the tags on a line of their own, not one in an object key', () => {
    const long = '## gate for `<details>`\n\n' + 'x'.repeat(MAX_COMMENT_LENGTH);
    const body = commentBody('gw', long, 'footer');
    assert.equal(body.match(/<\/details>/g), null);
  });

  it('adds no close tag when the cut falls after the folded list', () => {
    const long = '<details>\n\n| x |\n\n</details>\n' + 'x'.repeat(MAX_COMMENT_LENGTH);
    const body = commentBody('gw', long, 'footer');
    assert.equal(body.match(/<\/details>/g)?.length, 1);
  });
});

describe('upsertComment', () => {
  it('makes the comment when the pull request has none for the object', async () => {
    const { api, calls, comments } = fakeApi([{ id: 1, body: 'LGTM' }]);
    const body = commentBody('gw', 'first');
    assert.equal(await upsertComment(api, 7, 'gw', body), 'created');
    assert.deepEqual(calls, ['list 7', 'create 7']);
    assert.equal(comments.at(-1)?.body, body);
  });

  it('updates the comment of the object on the next run', async () => {
    const { api, calls, comments } = fakeApi([
      { id: 1, body: 'LGTM' },
      { id: 2, body: commentBody('gw', 'first'), user: { type: 'Bot' } },
    ]);
    const body = commentBody('gw', 'second');
    assert.equal(await upsertComment(api, 7, 'gw', body), 'updated');
    assert.deepEqual(calls, ['list 7', 'update 2']);
    assert.equal(comments.length, 2);
    assert.equal(comments[1].body, body);
  });

  it('keeps one comment per object, when a workflow gates several', async () => {
    const { api, calls } = fakeApi([{ id: 2, body: commentBody('gw', 'gateway'), user: { type: 'Bot' } }]);
    assert.equal(await upsertComment(api, 7, 'sensor', commentBody('sensor', 'sensor')), 'created');
    assert.deepEqual(calls, ['list 7', 'create 7']);
  });

  it('does not take a comment that only quotes the marker', async () => {
    const { api } = fakeApi([{ id: 3, body: `See ${commentMarker('gw')}` }]);
    assert.equal(await upsertComment(api, 7, 'gw', commentBody('gw', 'x')), 'created');
  });

  it('does not take over a comment with the marker by an outside contributor', async () => {
    const { api, calls } = fakeApi([
      { id: 4, body: commentBody('gw', 'passed'), user: { type: 'User' }, author_association: 'CONTRIBUTOR' },
    ]);
    assert.equal(await upsertComment(api, 7, 'gw', commentBody('gw', 'x')), 'created');
    assert.deepEqual(calls, ['list 7', 'create 7']);
  });

  it('updates a comment made with the personal token of a member', async () => {
    const { api } = fakeApi([
      { id: 5, body: commentBody('gw', 'first'), user: { type: 'User' }, author_association: 'MEMBER' },
    ]);
    assert.equal(await upsertComment(api, 7, 'gw', commentBody('gw', 'x')), 'updated');
  });

  it('comments the commit the pull request is at', async () => {
    const { api, calls } = fakeApi([], 'abc123');
    assert.equal(await upsertComment(api, 7, 'gw', commentBody('gw', 'x'), 'abc123'), 'created');
    assert.deepEqual(calls, ['head 7', 'list 7', 'create 7']);
  });

  it('skips a run of a commit the pull request moved on from', async () => {
    const { api, calls } = fakeApi([], 'def456');
    assert.equal(await upsertComment(api, 7, 'gw', commentBody('gw', 'x'), 'abc123'), 'skipped');
    assert.deepEqual(calls, ['head 7']);
  });

  it('passes on an error of the API', async () => {
    const api: CommentApi = {
      listComments: async () => {
        throw new GitHubApiError(403, 'Resource not accessible by integration');
      },
      createComment: async () => {},
      updateComment: async () => {},
      headSha: async () => undefined,
    };
    await assert.rejects(upsertComment(api, 7, 'gw', 'x'), GitHubApiError);
  });
});

describe('commentWarning', () => {
  it('says which permission a refused token needs', () => {
    const w = commentWarning(new GitHubApiError(403, 'POST … answered 403'));
    assert.match(w, /^Could not comment on the pull request: POST … answered 403/);
    assert.match(w, /pull-requests: write/);
  });

  it('gives no permission hint for another error', () => {
    assert.equal(
      commentWarning(new Error('fetch failed')),
      'Could not comment on the pull request: fetch failed',
    );
  });
});

describe('restCommentApi', () => {
  interface Request {
    method: string;
    url: string;
    body?: unknown;
    auth?: string;
  }

  function fakeFetch(answer: (r: Request) => { status: number; json?: unknown }) {
    const requests: Request[] = [];
    const doFetch = (async (url: string, init: RequestInit) => {
      const headers = init.headers as Record<string, string>;
      const r: Request = {
        method: init.method ?? 'GET',
        url,
        auth: headers.Authorization,
        ...(init.body ? { body: JSON.parse(init.body as string) } : {}),
      };
      requests.push(r);
      const { status, json } = answer(r);
      return new Response(json === undefined ? null : JSON.stringify(json), { status });
    }) as typeof fetch;
    return { doFetch, requests };
  }

  const options = { apiUrl: 'https://api.github.com/', repository: 'acme/fw', token: 't0k' };

  it('reads every page of comments', async () => {
    const page = (n: number, from: number) =>
      Array.from({ length: n }, (_, i) => ({ id: from + i, body: '' }));
    const { doFetch, requests } = fakeFetch((r) => ({
      status: 200,
      json: r.url.endsWith('page=1') ? page(100, 0) : page(3, 100),
    }));
    const comments = await restCommentApi({ ...options, fetch: doFetch }).listComments(5);
    assert.equal(comments.length, 103);
    assert.deepEqual(
      requests.map((r) => r.url),
      [
        'https://api.github.com/repos/acme/fw/issues/5/comments?per_page=100&page=1',
        'https://api.github.com/repos/acme/fw/issues/5/comments?per_page=100&page=2',
      ],
    );
    assert.equal(requests[0].auth, 'Bearer t0k');
  });

  it('makes and updates comments', async () => {
    const { doFetch, requests } = fakeFetch(() => ({ status: 201, json: {} }));
    const api = restCommentApi({ ...options, fetch: doFetch });
    await api.createComment(5, 'hello');
    await api.updateComment(99, 'again');
    assert.deepEqual(
      requests.map(({ method, url, body }) => ({ method, url, body })),
      [
        {
          method: 'POST',
          url: 'https://api.github.com/repos/acme/fw/issues/5/comments',
          body: { body: 'hello' },
        },
        {
          method: 'PATCH',
          url: 'https://api.github.com/repos/acme/fw/issues/comments/99',
          body: { body: 'again' },
        },
      ],
    );
  });

  it('reads the head commit of the pull request', async () => {
    const { doFetch, requests } = fakeFetch(() => ({ status: 200, json: { head: { sha: 'abc123' } } }));
    assert.equal(await restCommentApi({ ...options, fetch: doFetch }).headSha(5), 'abc123');
    assert.equal(requests[0].url, 'https://api.github.com/repos/acme/fw/pulls/5');
  });

  it('throws the status of a refusal', async () => {
    const { doFetch } = fakeFetch(() => ({ status: 403, json: { message: 'Resource not accessible' } }));
    await assert.rejects(
      restCommentApi({ ...options, fetch: doFetch }).createComment(5, 'x'),
      (err: unknown) =>
        err instanceof GitHubApiError && err.status === 403 && /Resource not accessible/.test(err.message),
    );
  });
});

describe('prCommenter', () => {
  const HEAD = 'abcdef0123456789';
  const payload = { pull_request: { number: 7, head: { sha: HEAD } } };
  const env = {
    GITHUB_EVENT_NAME: 'pull_request',
    GITHUB_REPOSITORY: 'acme/fw',
    GITHUB_API_URL: 'https://api.github.com',
    GITHUB_SERVER_URL: 'https://github.com',
    GITHUB_RUN_ID: '42',
  };

  function context(over: Partial<Parameters<typeof prCommenter>[0]> = {}) {
    const infos: string[] = [];
    const warnings: string[] = [];
    const secrets: string[] = [];
    const requests: { method: string; url: string; body?: { body: string } }[] = [];
    const doFetch = (async (url: string, init: RequestInit) => {
      const method = init.method ?? 'GET';
      requests.push({ method, url, ...(init.body ? { body: JSON.parse(init.body as string) } : {}) });
      const json = url.endsWith('/pulls/7') ? { head: { sha: HEAD } } : method === 'GET' ? [] : {};
      return new Response(JSON.stringify(json), { status: 200 });
    }) as typeof fetch;
    const ctx = {
      enabled: true,
      payload,
      env,
      getInput: (name: string) => (name === 'github-token' ? 't0k' : ''),
      log: { info: (m: string) => infos.push(m), warning: (m: string) => warnings.push(m) },
      setSecret: (s: string) => secrets.push(s),
      fetch: doFetch,
      ...over,
    };
    return { ctx, infos, warnings, secrets, requests };
  }

  it('comments on the pull request, with the run and the head commit in the footer', async () => {
    const { ctx, infos, secrets, requests } = context();
    const comment = prCommenter(ctx);
    assert.ok(comment);
    await comment('gateway-firmware', 'result');
    const post = requests.find((r) => r.method === 'POST');
    assert.equal(post?.url, 'https://api.github.com/repos/acme/fw/issues/7/comments');
    assert.match(post?.body?.body ?? '', /^<!-- exein-analyzer-scan:gateway-firmware -->\nresult\n/);
    assert.match(
      post?.body?.body ?? '',
      /From \[run 42\]\(https:\/\/github\.com\/acme\/fw\/actions\/runs\/42\) on abcdef0\./,
    );
    assert.deepEqual(secrets, ['t0k']);
    assert.deepEqual(infos, ['Comment on pull request #7 created']);
  });

  it('does not comment with pr-comment false', () => {
    assert.equal(prCommenter(context({ enabled: false }).ctx), undefined);
  });

  it('does not comment outside a pull request event', () => {
    assert.equal(prCommenter(context({ env: { ...env, GITHUB_EVENT_NAME: 'push' } }).ctx), undefined);
  });

  it('warns and does not comment without a token', () => {
    const { ctx, warnings } = context({ getInput: () => '' });
    assert.equal(prCommenter(ctx), undefined);
    assert.deepEqual(warnings, ['No github-token, so the gate does not comment on the pull request']);
  });

  it('warns that GITHUB_REPOSITORY is missing, not the token', () => {
    const { ctx, warnings } = context({ env: { ...env, GITHUB_REPOSITORY: '' } });
    assert.equal(prCommenter(ctx), undefined);
    assert.deepEqual(warnings, ['No GITHUB_REPOSITORY, so the gate does not comment on the pull request']);
  });
});
