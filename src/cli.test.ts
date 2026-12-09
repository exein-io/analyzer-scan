import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { cliChecksumUrl, cliDownloadUrl, expectedSha256, verifyCliArchive } from './cli.js';

const RELEASE = 'releases/analyzer-cli/v1.0.0/analyzer-x86_64-unknown-linux-gnu.tar.gz';

describe('cliDownloadUrl', () => {
  it('downloads from the API root', () => {
    assert.equal(
      cliDownloadUrl('https://analyzer.example.com/api/', 'v1.0.0', 'x86_64-unknown-linux-gnu'),
      `https://analyzer.example.com/api/${RELEASE}`,
    );
  });

  it('downloads from the API root for an /api/v2 URL', () => {
    assert.equal(
      cliDownloadUrl('https://analyzer.example.com/api/v2', 'v1.0.0', 'x86_64-unknown-linux-gnu'),
      `https://analyzer.example.com/api/${RELEASE}`,
    );
  });

  it('downloads from the API root for an /api/v2/ URL', () => {
    assert.equal(
      cliDownloadUrl('https://analyzer.example.com/api/v2/', 'v1.0.0', 'x86_64-unknown-linux-gnu'),
      `https://analyzer.example.com/api/${RELEASE}`,
    );
  });
});

describe('cliChecksumUrl', () => {
  it('names the checksum next to the archive', () => {
    assert.equal(
      cliChecksumUrl('https://analyzer.example.com/api/v2/', 'v1.2.0', 'x86_64-unknown-linux-gnu'),
      'https://analyzer.example.com/api/releases/analyzer-cli/v1.2.0/analyzer-x86_64-unknown-linux-gnu.sha256',
    );
  });
});

const ARCHIVE = 'analyzer-x86_64-unknown-linux-gnu.tar.gz';
const HASH = '6c25434dee5f43a5e73d8fbfdee6e8b746d540d0e6e773eedf85c2b38f014e09';

describe('expectedSha256', () => {
  it("reads the archive's line, as the release workflow writes it", () => {
    assert.equal(expectedSha256(`${HASH}  ${ARCHIVE}\n`, ARCHIVE), HASH);
  });

  it('reads a binary-mode line and a CRLF ending', () => {
    assert.equal(expectedSha256(`${HASH.toUpperCase()} *${ARCHIVE}\r\n`, ARCHIVE), HASH);
  });

  it('reads a file of the hash alone', () => {
    assert.equal(expectedSha256(`${HASH}\n`, ARCHIVE), HASH);
  });

  it("skips the lines of other archives, and finds none when the archive's is missing", () => {
    const other = `${'0'.repeat(64)}  analyzer-aarch64-unknown-linux-gnu.tar.gz\n`;
    assert.equal(expectedSha256(`${other}${HASH}  ${ARCHIVE}\n`, ARCHIVE), HASH);
    assert.equal(expectedSha256(other, ARCHIVE), undefined);
    assert.equal(expectedSha256(`# sha256\n${HASH}  ${ARCHIVE}\n`, ARCHIVE), HASH);
  });

  it('refuses what is not a sha256', () => {
    assert.equal(expectedSha256('<html>Internal Server Error</html>', ARCHIVE), undefined);
    assert.equal(expectedSha256(`abc123  ${ARCHIVE}`, ARCHIVE), undefined);
    assert.equal(expectedSha256('', ARCHIVE), undefined);
  });
});

describe('verifyCliArchive', () => {
  let dir: string;
  let archivePath: string;
  let sha: string;
  const URL =
    'https://analyzer.example.com/api/releases/analyzer-cli/v1.2.0/analyzer-x86_64-unknown-linux-gnu.sha256';

  before(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'analyzer-cli-test-'));
    archivePath = path.join(dir, 'analyzer.tar.gz');
    fs.writeFileSync(archivePath, 'the archive');
    sha = createHash('sha256').update('the archive').digest('hex');
  });

  after(() => fs.rmSync(dir, { recursive: true, force: true }));

  function verify(checksumFile: string | undefined, allowUnverified = false) {
    const log = { infos: [] as string[], warnings: [] as string[] };
    verifyCliArchive({
      archivePath,
      archive: ARCHIVE,
      checksumFile,
      checksumUrl: URL,
      allowUnverified,
      log: { info: (m) => log.infos.push(m), warning: (m) => log.warnings.push(m) },
    });
    return log;
  }

  it('passes an archive that matches its checksum', () => {
    const log = verify(`${sha}  ${ARCHIVE}\n`);
    assert.deepEqual(log.infos, [`Checked ${ARCHIVE} against its sha256`]);
    assert.deepEqual(log.warnings, []);
  });

  it('fails on a mismatch, naming both hashes', () => {
    assert.throws(
      () => verify(`${HASH}  ${ARCHIVE}\n`),
      new Error(
        `The sha256 of the downloaded ${ARCHIVE} is ${sha}, not ${HASH} as ${URL} says: ` +
          'the Analyzer CLI was not extracted or run.',
      ),
    );
  });

  it('fails on a mismatch even when unverified runs are allowed', () => {
    assert.throws(() => verify(`${HASH}  ${ARCHIVE}\n`, true), /is .*, not .* as/);
  });

  it('fails when the checksum is missing', () => {
    assert.throws(
      () => verify(undefined),
      (err: Error) =>
        err.message.startsWith(`Could not download the checksum of ${ARCHIVE} (${URL})`) &&
        err.message.includes("set ANALYZER_CLI_ALLOW_UNVERIFIED: '1' in the step's env"),
    );
  });

  it('fails when the checksum file names no sha256 for the archive', () => {
    assert.throws(
      () => verify('<html>error</html>'),
      new Error(
        `The checksum file ${URL} names no sha256 for ${ARCHIVE}, so the Analyzer CLI cannot be checked.`,
      ),
    );
  });

  it('warns and goes on without a checksum when ANALYZER_CLI_ALLOW_UNVERIFIED is 1', () => {
    const log = verify(undefined, true);
    assert.deepEqual(log.infos, []);
    assert.equal(log.warnings.length, 1);
    assert.match(
      log.warnings[0],
      /running the Analyzer CLI unchecked, as ANALYZER_CLI_ALLOW_UNVERIFIED=1 asks/,
    );
  });
});
