/**
 * The gate's reports in the repository (`commit-reports`): the files of a decision committed to a branch of
 * their own under `<object-key>/<label>/`, or `<object-key>/tags/<label>/` for a tag. The same rules as `gate_reports_push` of the GitLab template and the
 * Jenkinsfile (ombrello, `clients/analyzer-cli/ci/`).
 */

import { spawn } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import type { Logger } from './gate.js';

/**
 * A path segment from a label, a commit or a key: characters other than letters, digits, `.`, `_` and `-` (each
 * byte of one, as `tr` counts them) become `_`, no leading dot, and at most 200 bytes, as a file name takes 255
 * and a label 256.
 */
export function pathSegment(s: string): string {
  const safe = Array.from(Buffer.from(s, 'utf8'), (b) => {
    const c = String.fromCharCode(b);
    return /[A-Za-z0-9._-]/.test(c) ? c : '_';
  })
    .join('')
    .slice(0, 200);
  return safe.startsWith('.') ? `_${safe}` : safe;
}

export interface GitExit {
  code: number;
  stdout: string;
  stderr: string;
}

/** Runs git with `args` in `cwd`, with `env` over the step's environment. */
export type GitRunner = (args: string[], cwd: string, env: Record<string, string>) => Promise<GitExit>;

/** How long one git command may take, so a host that hangs does not hold the step. */
const GIT_TIMEOUT_MS = 5 * 60_000;

export const spawnGit: GitRunner = (args, cwd, env) =>
  new Promise((resolve) => {
    const child = spawn('git', args, {
      cwd,
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: GIT_TIMEOUT_MS,
    });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    child.stdout.on('data', (d: Buffer) => out.push(d));
    child.stderr.on('data', (d: Buffer) => err.push(d));
    child.on('error', (e) => resolve({ code: -1, stdout: '', stderr: e.message }));
    child.on('close', (code) =>
      resolve({
        code: code ?? -1,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
      }),
    );
  });

/**
 * The git configuration that sends the token to the remote's host, as `actions/checkout` does: an
 * `http.<origin>/.extraheader` given by environment (`GIT_CONFIG_COUNT`), so the token is neither in the remote's
 * URL nor on a command line. None for a remote that is not http(s).
 */
export function gitAuthEnv(url: string, token: string): Record<string, string> {
  let origin: string;
  try {
    const u = new URL(url);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') {
      return {};
    }
    origin = u.origin;
  } catch {
    return {};
  }
  return {
    GIT_CONFIG_COUNT: '1',
    GIT_CONFIG_KEY_0: `http.${origin}/.extraheader`,
    GIT_CONFIG_VALUE_0: `AUTHORIZATION: basic ${basicAuth(token)}`,
  };
}

/** The Basic credentials of a token, as GitHub takes them for git over https; also a secret to mask. */
export function basicAuth(token: string): string {
  return Buffer.from(`x-access-token:${token}`).toString('base64');
}

/** A file to commit: copied from `source`, or written from `content`. */
export type ReportFile = { name: string; source: string } | { name: string; content: string };

export interface PushReportsArgs {
  /** The repository, such as `https://github.com/acme/proj.git`. */
  url: string;
  token: string;
  branch: string;
  /** The directory on the branch, `<object-key>/<label>` or `<object-key>/tags/<label>`. */
  dir: string;
  files: ReportFile[];
  subject: string;
  body: string;
  /** Where the clone goes. */
  tempDir: string;
  log: Logger;
  git?: GitRunner;
}

/**
 * Commits `files` as `dir/` on `branch`, in a clone of its own, so the workspace's checkout is untouched. A
 * branch that does not exist starts as an orphan, with no workflow of the repository. A push another job beat is
 * redone on the new tip, three times at most. Each failure only warns.
 */
export async function pushReports({
  url,
  token,
  branch,
  dir,
  files,
  subject,
  body,
  tempDir,
  log,
  git = spawnGit,
}: PushReportsArgs): Promise<'pushed' | 'unchanged' | 'not pushed'> {
  fs.mkdirSync(tempDir, { recursive: true });
  const clone = fs.mkdtempSync(path.join(tempDir, 'exein-reports-'));
  const env = { GIT_TERMINAL_PROMPT: '0', ...gitAuthEnv(url, token) };
  const run = (...args: string[]) => git(args, clone, env);
  const ref = `refs/heads/${branch}`;
  // The whole ref: a bare name also matches team/<branch>.
  const lookUp = async () => (await run('ls-remote', '--exit-code', 'origin', ref)).code;
  try {
    await run('init', '-q');
    // The clone's own config, which a local transport's receive-pack does not inherit: no hooks, no signing, no
    // credential helper of the runner's (the empty value drops them), and the gate as the author.
    for (const [key, value] of [
      ['core.hooksPath', '/dev/null'],
      ['commit.gpgsign', 'false'],
      ['credential.helper', ''],
      ['user.name', 'Exein Analyzer gate'],
      ['user.email', 'analyzer-gate@users.noreply.invalid'],
    ]) {
      await run('config', key, value);
    }
    await run('remote', 'add', 'origin', url);
    let found = await lookUp();
    if (found !== 0 && found !== 2) {
      log.warning(`Could not reach ${url}: no reports pushed.`);
      return 'not pushed';
    }
    let lastRefusal = '';
    for (let attempt = 0; attempt < 3; attempt++) {
      if (found === 0) {
        if (
          (await run('fetch', '-q', '--depth', '1', 'origin', ref)).code !== 0 ||
          (await run('checkout', '-q', '-f', '-B', branch, 'FETCH_HEAD')).code !== 0
        ) {
          log.warning(`Could not fetch ${branch} from ${url}: no reports pushed.`);
          return 'not pushed';
        }
      } else {
        await run('checkout', '-q', '--orphan', branch);
      }
      const target = path.join(clone, dir);
      fs.rmSync(target, { recursive: true, force: true });
      fs.mkdirSync(target, { recursive: true });
      for (const file of files) {
        const to = path.join(target, file.name);
        if ('content' in file) {
          fs.writeFileSync(to, file.content);
        } else {
          fs.copyFileSync(file.source, to);
        }
      }
      await run('add', '-A', '--', dir);
      if ((await run('diff', '--cached', '--quiet')).code === 0) {
        log.info(`The reports in ${dir} on ${branch} are unchanged.`);
        return 'unchanged';
      }
      const commit = await run('commit', '-q', '-m', `${subject} [skip ci]`, '-m', body);
      if (commit.code !== 0) {
        log.warning(`Could not commit the reports: ${commit.stderr.trim()}`);
        return 'not pushed';
      }
      const push = await run('push', '-q', 'origin', `HEAD:${ref}`);
      if (push.code === 0) {
        log.info(`Pushed the reports to ${branch}: ${dir}/`);
        return 'pushed';
      }
      lastRefusal = push.stderr.trim();
      // Rejected: another job pushed first or made the branch, or the token may not push. A branch that is still
      // missing was refused.
      found = await lookUp();
      if (found !== 0) {
        log.warning(
          `Could not push the reports to ${branch}: the push was refused. The token needs the contents: write permission`,
        );
        return 'not pushed';
      }
    }
    // Each try refused, though the branch exists: other jobs that kept pushing first, or a token or a branch rule
    // that refuses the push.
    log.warning(
      `Could not push the reports to ${branch} in 3 tries${lastRefusal ? `: ${lastRefusal}` : ''}. ` +
        'The token needs the contents: write permission, and a rule on the branch must let it push',
    );
    return 'not pushed';
  } finally {
    fs.rmSync(clone, { recursive: true, force: true });
  }
}
