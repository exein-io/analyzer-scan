import { execFileSync } from 'child_process';
import { createHash } from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import type { Logger } from './gate.js';

function detectPlatform(): string {
  let osPart: string;
  switch (os.platform()) {
    case 'linux':
      osPart = 'unknown-linux-gnu';
      break;
    case 'darwin':
      osPart = 'apple-darwin';
      break;
    default:
      throw new Error(`Unsupported OS: ${os.platform()}`);
  }

  let archPart: string;
  switch (os.arch()) {
    case 'x64':
      archPart = 'x86_64';
      break;
    case 'arm64':
      archPart = 'aarch64';
      break;
    default:
      throw new Error(`Unsupported architecture: ${os.arch()}`);
  }

  return `${archPart}-${osPart}`;
}

/** The platform serves the CLI under the API root, `/api`, also when `api-url` is the `/api/v2` form. */
function releaseUrl(apiUrl: string, version: string): string {
  const root = apiUrl.replace(/\/+$/, '').replace(/\/api\/v2$/, '/api');
  return `${root}/releases/analyzer-cli/${encodeURIComponent(version)}`;
}

/** The name of the CLI's archive for `platform`, as the release publishes it. */
export function cliArchiveName(platform: string): string {
  return `analyzer-${platform}.tar.gz`;
}

export function cliDownloadUrl(apiUrl: string, version: string, platform: string): string {
  return `${releaseUrl(apiUrl, version)}/${cliArchiveName(platform)}`;
}

/** The archive's checksum, which the release publishes next to it as `analyzer-<target>.sha256`. */
export function cliChecksumUrl(apiUrl: string, version: string, platform: string): string {
  return `${releaseUrl(apiUrl, version)}/analyzer-${platform}.sha256`;
}

/**
 * The sha256 that a checksum file gives `archive`: from its line (`<sha256>  <archive>`, or `*<archive>` in
 * binary mode), or from a file of the hash alone, as the GitLab template and the Jenkinsfile read it.
 */
export function expectedSha256(checksumFile: string, archive: string): string | undefined {
  for (const line of checksumFile.split('\n')) {
    const fields = line.trim().split(/\s+/).filter(Boolean);
    const names =
      (fields.length === 2 && (fields[1] === archive || fields[1] === `*${archive}`)) || fields.length === 1;
    if (names && /^[0-9a-f]{64}$/i.test(fields[0])) {
      return fields[0].toLowerCase();
    }
  }
  return undefined;
}

/** The step's `env` asks to run a CLI release that has no checksum, as the GitLab template and the Jenkinsfile let it. */
export const ALLOW_UNVERIFIED_ENV = 'ANALYZER_CLI_ALLOW_UNVERIFIED';

/**
 * Checks the downloaded archive against its checksum file, before anything extracts it, and throws on a mismatch.
 * `checksumFile` undefined: the checksum could not be downloaded, which fails too, unless `allowUnverified`.
 */
export function verifyCliArchive({
  archivePath,
  archive,
  checksumFile,
  checksumUrl,
  allowUnverified,
  log,
}: {
  archivePath: string;
  /** The archive's name in the release, which the checksum file names. */
  archive: string;
  checksumFile: string | undefined;
  checksumUrl: string;
  allowUnverified: boolean;
  log: Logger;
}) {
  if (checksumFile === undefined) {
    if (allowUnverified) {
      log.warning(
        `Could not download the checksum of ${archive} (${checksumUrl}): running the Analyzer CLI unchecked, as ${ALLOW_UNVERIFIED_ENV}=1 asks.`,
      );
      return;
    }
    throw new Error(
      `Could not download the checksum of ${archive} (${checksumUrl}), so the Analyzer CLI cannot be checked and does not run. ` +
        'If the platform was down, rerun the job. ' +
        `A release published before checksums, such as v1.1.0, has none: to run it unchecked, set ${ALLOW_UNVERIFIED_ENV}: '1' in the step's env.`,
    );
  }
  const expected = expectedSha256(checksumFile, archive);
  if (!expected) {
    throw new Error(
      `The checksum file ${checksumUrl} names no sha256 for ${archive}, so the Analyzer CLI cannot be checked.`,
    );
  }
  const actual = createHash('sha256').update(fs.readFileSync(archivePath)).digest('hex');
  if (actual !== expected) {
    throw new Error(
      `The sha256 of the downloaded ${archive} is ${actual}, not ${expected} as ${checksumUrl} says: ` +
        'the Analyzer CLI was not extracted or run.',
    );
  }
  log.info(`Checked ${archive} against its sha256`);
}

export function installAnalyzerCli(
  version: string,
  apiKey: string,
  apiUrl: string,
  log: Logger,
  env: NodeJS.ProcessEnv = process.env,
): string {
  const platform = detectPlatform();
  log.info(`Installing Analyzer CLI (${version}) for ${platform}`);

  const archive = cliArchiveName(platform);
  const url = cliDownloadUrl(apiUrl, version, platform);
  // The release workflow writes `analyzer-<target>.sha256`; the GitLab template and the Jenkinsfile also take
  // `<archive>.sha256`, so the action reads both, in that order.
  const checksumUrls = [cliChecksumUrl(apiUrl, version, platform), `${url}.sha256`];

  // A directory of its own, so a concurrent job on the same runner cannot swap the archive between the check and tar.
  const installDir = fs.mkdtempSync(path.join(env.RUNNER_TEMP || os.tmpdir(), 'analyzer-cli-'));
  const archivePath = path.join(installDir, 'analyzer.tar.gz');
  // The header goes in on stdin (-H @-), so the key stays out of the process list.
  const auth = `Authorization: Bearer ${apiKey}\n`;

  try {
    execFileSync('curl', ['-fsSL', '-H', '@-', '-o', archivePath, url], {
      input: auth,
      stdio: ['pipe', 'inherit', 'inherit'],
    });
  } catch {
    throw new Error(`Failed to download Analyzer CLI ${version} for ${platform} from the platform`);
  }

  let checksumFile: string | undefined;
  let checksumUrl = checksumUrls[0];
  for (const candidate of checksumUrls) {
    try {
      checksumFile = execFileSync('curl', ['-fsSL', '-H', '@-', candidate], {
        input: auth,
        encoding: 'utf8',
        stdio: ['pipe', 'pipe', 'inherit'],
      });
      checksumUrl = candidate;
      break;
    } catch {
      checksumFile = undefined;
    }
  }

  // The archive goes once it is extracted, or refused, so runs on a runner without RUNNER_TEMP leave no archives.
  try {
    verifyCliArchive({
      archivePath,
      archive,
      checksumFile,
      checksumUrl,
      allowUnverified: env[ALLOW_UNVERIFIED_ENV] === '1',
      log,
    });
    try {
      execFileSync('tar', ['xzf', archivePath, '-C', installDir], { stdio: 'inherit' });
    } catch {
      throw new Error(`Failed to extract Analyzer CLI ${version} for ${platform}`);
    }
  } finally {
    fs.rmSync(archivePath, { force: true });
  }

  const analyzerPath = path.join(installDir, 'analyzer');
  fs.chmodSync(analyzerPath, 0o755);

  log.info(`Analyzer CLI installed at ${analyzerPath}`);
  return analyzerPath;
}
