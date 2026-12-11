import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  formatSeconds,
  parseDuration,
  parseInputs,
  parseMode,
  parseGateOutputs,
  parsePrComment,
  type GetInput,
} from './inputs.js';

/** Reads inputs from a record, failing on a missing required one as `core.getInput` does. */
function inputs(values: Record<string, string>): GetInput {
  return (name, options) => {
    const value = values[name] ?? '';
    if (options?.required && !value) {
      throw new Error(`Input required and not supplied: ${name}`);
    }
    return value;
  };
}

const CONNECTION = { 'api-key': 'k', 'api-url': 'https://analyzer.example.com/api' };
const SCAN = { ...CONNECTION, 'object-id': 'o', 'scan-type': 'linux', 'file-path': 'image.tar' };
const GATE = {
  ...CONNECTION,
  gate: 'true',
  'object-key': 'gateway',
  'scan-type': 'linux',
  'file-path': 'image.tar',
};
const STATUS = { ...CONNECTION, gate: 'status', 'scan-id': 's' };

describe('parseDuration', () => {
  it('reads hours and minutes, in seconds', () => {
    assert.equal(parseDuration('5h30m'), 19_800);
  });

  it('reads minutes', () => {
    assert.equal(parseDuration('90m'), 5_400);
  });

  it('reads seconds', () => {
    assert.equal(parseDuration('45s'), 45);
  });

  it('refuses a number without a unit', () => {
    assert.throws(() => parseDuration('90'), /Invalid timeout "90"/);
  });

  it('refuses zero', () => {
    assert.throws(() => parseDuration('0m'), /Invalid timeout/);
  });
});

describe('formatSeconds', () => {
  it('writes hours and minutes', () => {
    assert.equal(formatSeconds(19_800), '5h30m');
  });

  it('writes minutes and seconds', () => {
    assert.equal(formatSeconds(90), '1m30s');
  });

  it('writes whole hours', () => {
    assert.equal(formatSeconds(3_600), '1h');
  });
});

describe('parseMode', () => {
  it('scans by default', () => {
    assert.equal(parseMode(''), 'scan');
  });

  it('scans with false', () => {
    assert.equal(parseMode('false'), 'scan');
  });

  it('gates with true', () => {
    assert.equal(parseMode('true'), 'gate');
  });

  it('reads a status with status', () => {
    assert.equal(parseMode('status'), 'status');
  });

  it('refuses anything else', () => {
    assert.throws(() => parseMode('yes'), /^Error: Invalid gate "yes". Must be true, false or status$/);
  });

  it('refuses upload, which v2 dropped for false', () => {
    assert.throws(() => parseMode('upload'), /^Error: Invalid gate "upload". Must be true, false or status$/);
  });
});

describe('parseInputs', () => {
  describe('every mode', () => {
    it('defaults the CLI to the release this action is built for', () => {
      assert.equal(parseInputs(inputs(SCAN)).cliVersion, 'v1.2.0');
    });

    it('takes a pinned CLI', () => {
      assert.equal(parseInputs(inputs({ ...SCAN, 'cli-version': 'v1.2.0' })).cliVersion, 'v1.2.0');
    });

    it('leaves the timeout of the gate unset, for the config file', () => {
      const parsed = parseInputs(inputs(GATE));
      assert.equal(parsed.mode === 'gate' && parsed.timeoutSeconds, undefined);
    });

    it('defaults the timeout of gate status to 1h', () => {
      const parsed = parseInputs(inputs({ ...CONNECTION, gate: 'status', 'scan-id': 's' }));
      assert.equal(parsed.mode === 'status' && parsed.timeoutSeconds, 3_600);
    });

    it('needs the API key', () => {
      assert.throws(
        () => parseInputs(inputs({ ...SCAN, 'api-key': '' })),
        /Input required and not supplied: api-key/,
      );
    });
  });

  describe('scan types', () => {
    it('take docker', () => {
      const parsed = parseInputs(inputs({ ...SCAN, 'scan-type': 'docker' }));
      assert.equal(parsed.mode === 'scan' && parsed.upload.scanType, 'docker');
    });

    it('refuse idf, which needs v1', () => {
      assert.throws(
        () => parseInputs(inputs({ ...SCAN, 'scan-type': 'idf' })),
        /^Error: Invalid scan-type "idf". Must be one of: docker, linux. idf scans need analyzer-scan v1$/,
      );
    });

    it('refuse sbom, which needs v1', () => {
      assert.throws(
        () => parseInputs(inputs({ ...GATE, 'scan-type': 'sbom' })),
        /sbom scans need analyzer-scan v1$/,
      );
    });

    it('refuse anything else', () => {
      assert.throws(
        () => parseInputs(inputs({ ...SCAN, 'scan-type': 'rtos' })),
        /^Error: Invalid scan-type "rtos". Must be one of: docker, linux$/,
      );
    });
  });

  describe('gate: false', () => {
    it('reads the upload to an object by its id', () => {
      assert.deepEqual(parseInputs(inputs({ ...SCAN, 'build-vex': 'build.vex.json' })), {
        apiKey: 'k',
        apiUrl: 'https://analyzer.example.com/api',
        cliVersion: 'v1.2.0',
        mode: 'scan',
        upload: { object: { id: 'o' }, scanType: 'linux', filePath: 'image.tar', buildVex: 'build.vex.json' },
      });
    });

    it('takes an object key instead, with a name', () => {
      const parsed = parseInputs(
        inputs({ ...SCAN, 'object-id': '', 'object-key': 'gateway', 'object-name': 'Gateway' }),
      );
      assert.deepEqual(parsed.mode === 'scan' && parsed.upload.object, { key: 'gateway', name: 'Gateway' });
    });

    it('does not read the timeout, since it does not wait', () => {
      assert.equal(parseInputs(inputs({ ...SCAN, timeout: 'soon' })).mode, 'scan');
    });

    it('does not read fail-on', () => {
      assert.equal(parseInputs(inputs({ ...SCAN, 'fail-on': 'off' })).mode, 'scan');
    });

    it('needs an object', () => {
      assert.throws(
        () => parseInputs(inputs({ ...SCAN, 'object-id': '' })),
        /^Error: Set object-id or object-key: the object to upload the image to$/,
      );
    });

    it('refuses both object-id and object-key', () => {
      assert.throws(
        () => parseInputs(inputs({ ...SCAN, 'object-key': 'gateway' })),
        /Set object-id or object-key, not both/,
      );
    });

    it('refuses an object name with object-id', () => {
      assert.throws(
        () => parseInputs(inputs({ ...SCAN, 'object-name': 'Gateway' })),
        /object-name names the object that object-key makes/,
      );
    });

    it('needs a file', () => {
      assert.throws(
        () => parseInputs(inputs({ ...SCAN, 'file-path': '' })),
        /Input required and not supplied: file-path/,
      );
    });

    it('refuses scan-id', () => {
      assert.throws(
        () => parseInputs(inputs({ ...SCAN, 'scan-id': 's' })),
        /scan-id names a scan made earlier, for gate: true or status, so it does not go with gate: false/,
      );
    });
  });

  describe('gate: true', () => {
    it('reads the upload to an object by its key', () => {
      assert.deepEqual(parseInputs(inputs(GATE)), {
        apiKey: 'k',
        apiUrl: 'https://analyzer.example.com/api',
        cliVersion: 'v1.2.0',
        mode: 'gate',
        target: { object: { key: 'gateway' }, scanType: 'linux', filePath: 'image.tar' },
      });
    });

    it('takes an object id instead', () => {
      const parsed = parseInputs(inputs({ ...GATE, 'object-key': '', 'object-id': 'o' }));
      assert.deepEqual(parsed.mode === 'gate' && 'object' in parsed.target && parsed.target.object, {
        id: 'o',
      });
    });

    it('reads the timeout', () => {
      const parsed = parseInputs(inputs({ ...GATE, timeout: '90m' }));
      assert.equal(parsed.mode === 'gate' && parsed.timeoutSeconds, 5_400);
    });

    it('leaves fail-on unset, for the config file or the default of the gate', () => {
      const parsed = parseInputs(inputs(GATE));
      assert.equal(parsed.mode === 'gate' && parsed.failOn, undefined);
    });

    it('reads the config file input', () => {
      const parsed = parseInputs(inputs({ ...GATE, config: ' ci/exein-ci-config.toml ' }));
      assert.equal(parsed.mode === 'gate' && parsed.config, 'ci/exein-ci-config.toml');
    });

    it('keeps fail-on critical, the default of v2, when it is set', () => {
      const parsed = parseInputs(inputs({ ...GATE, 'fail-on': 'critical' }));
      assert.equal(parsed.mode === 'gate' && parsed.failOn, 'critical');
    });

    it('reads fail-on in any case', () => {
      const parsed = parseInputs(inputs({ ...GATE, 'fail-on': 'HIGH' }));
      assert.equal(parsed.mode === 'gate' && parsed.failOn, 'high');
    });

    it('reads fail-on none, which only reports', () => {
      const parsed = parseInputs(inputs({ ...GATE, 'fail-on': 'none' }));
      assert.equal(parsed.mode === 'gate' && parsed.failOn, 'none');
    });

    it('reads fail-on fix-now, in any case', () => {
      const parsed = parseInputs(inputs({ ...GATE, 'fail-on': 'Fix-Now' }));
      assert.equal(parsed.mode === 'gate' && parsed.failOn, 'fix-now');
    });

    it('names fix-now and none among the values of fail-on', () => {
      assert.throws(
        () => parseInputs(inputs({ ...GATE, 'fail-on': 'off' })),
        /Invalid fail-on "off". Must be one of: critical, high, medium, low, fix-now, none$/,
      );
    });

    it('gates a scan made earlier by its id', () => {
      const parsed = parseInputs(inputs({ ...CONNECTION, gate: 'true', 'scan-id': 's' }));
      assert.deepEqual(parsed.mode === 'gate' && parsed.target, { scanId: 's' });
    });

    it('refuses both object-key and scan-id', () => {
      assert.throws(() => parseInputs(inputs({ ...GATE, 'scan-id': 's' })), /not both/);
    });

    it('refuses both object-id and scan-id', () => {
      assert.throws(
        () => parseInputs(inputs({ ...CONNECTION, gate: 'true', 'object-id': 'o', 'scan-id': 's' })),
        /not both/,
      );
    });

    it('refuses neither an object nor scan-id', () => {
      assert.throws(
        () => parseInputs(inputs({ ...CONNECTION, gate: 'true' })),
        /The gate needs object-id or object-key, to upload an image, scan-id, to gate a scan made earlier, or object-key alone/,
      );
    });

    it('reads the build VEX of the upload', () => {
      const parsed = parseInputs(inputs({ ...GATE, 'build-vex': 'build.vex.json' }));
      assert.equal(
        parsed.mode === 'gate' && 'object' in parsed.target && parsed.target.buildVex,
        'build.vex.json',
      );
    });

    it('refuses an object name with scan-id', () => {
      assert.throws(
        () => parseInputs(inputs({ ...CONNECTION, gate: 'true', 'scan-id': 's', 'object-name': 'Gateway' })),
        /not both/,
      );
    });

    it('refuses a build VEX with scan-id, which has nothing to upload', () => {
      assert.throws(
        () =>
          parseInputs(inputs({ ...CONNECTION, gate: 'true', 'scan-id': 's', 'build-vex': 'build.vex.json' })),
        /build-vex goes with the upload of an image, not with scan-id/,
      );
    });

    it('refuses a file path with scan-id, which has nothing to upload', () => {
      assert.throws(
        () => parseInputs(inputs({ ...CONNECTION, gate: 'true', 'scan-id': 's', 'file-path': 'image.tar' })),
        /file-path goes with the upload of an image, not with scan-id/,
      );
    });

    for (const name of ['label', 'commit', 'digest']) {
      it(`refuses ${name} with scan-id, which has nothing to upload`, () => {
        assert.throws(
          () => parseInputs(inputs({ ...CONNECTION, gate: 'true', 'scan-id': 's', [name]: 'x' })),
          new RegExp(`${name} goes with the upload of an image, not with scan-id`),
        );
      });
    }

    it('takes no default commit with scan-id', () => {
      const parsed = parseInputs(inputs({ ...CONNECTION, gate: 'true', 'scan-id': 's' }), { headSha: 'abc' });
      assert.deepEqual(parsed.mode === 'gate' && parsed.target, { scanId: 's' });
    });

    it('refuses a scan type with scan-id, which has nothing to upload', () => {
      assert.throws(
        () => parseInputs(inputs({ ...CONNECTION, gate: 'true', 'scan-id': 's', 'scan-type': 'linux' })),
        /scan-type goes with the upload of an image, not with scan-id/,
      );
    });
  });

  describe('gate: true by object key, without an upload', () => {
    const BY_KEY = { ...CONNECTION, gate: 'true', 'object-key': 'gateway' };

    it('gates the latest scan of the object, uploading nothing', () => {
      const parsed = parseInputs(inputs(BY_KEY));
      assert.deepEqual(parsed.mode === 'gate' && parsed.target, { objectKey: 'gateway' });
    });

    it('reads label, commit and find-timeout', () => {
      const parsed = parseInputs(inputs({ ...BY_KEY, label: ' v1 ', commit: ' abc ', 'find-timeout': '5m' }));
      assert.deepEqual(parsed.mode === 'gate' && parsed.target, {
        objectKey: 'gateway',
        label: 'v1',
        commit: 'abc',
        findTimeoutSeconds: 300,
      });
    });

    it("defaults the commit to the pull request's head, as the upload does", () => {
      const parsed = parseInputs(inputs(BY_KEY), { headSha: 'head' });
      assert.deepEqual(parsed.mode === 'gate' && parsed.target, {
        objectKey: 'gateway',
        defaultCommit: 'head',
      });
    });

    it('takes find-timeout 0, which looks once', () => {
      const parsed = parseInputs(inputs({ ...BY_KEY, 'find-timeout': '0' }));
      assert.equal(
        parsed.mode === 'gate' && 'objectKey' in parsed.target && parsed.target.findTimeoutSeconds,
        0,
      );
    });

    for (const zero of ['0s', '0m', '0h0m0s']) {
      it(`takes find-timeout ${zero}, which looks once too`, () => {
        const parsed = parseInputs(inputs({ ...BY_KEY, 'find-timeout': zero }));
        assert.equal(
          parsed.mode === 'gate' && 'objectKey' in parsed.target && parsed.target.findTimeoutSeconds,
          0,
        );
      });
    }

    it('refuses a find-timeout that is not a duration', () => {
      assert.throws(
        () => parseInputs(inputs({ ...BY_KEY, 'find-timeout': '2' })),
        /Invalid find-timeout "2"/,
      );
    });

    for (const name of ['object-name', 'build-vex', 'digest']) {
      it(`refuses ${name}, which goes with an upload`, () => {
        assert.throws(
          () => parseInputs(inputs({ ...BY_KEY, [name]: 'x' })),
          new RegExp(`^Error: ${name} goes with the upload of an image`),
        );
      });
    }

    it('refuses object-id with object-key, as an upload does', () => {
      assert.throws(
        () => parseInputs(inputs({ ...BY_KEY, 'object-id': 'o' })),
        /^Error: Set object-id or object-key, not both$/,
      );
    });

    it('still needs both file-path and scan-type for an upload', () => {
      assert.throws(
        () => parseInputs(inputs({ ...BY_KEY, 'file-path': 'image.tar' })),
        /Input required and not supplied: scan-type/,
      );
    });

    it('refuses object-id without an upload: the CLI finds a scan by key only', () => {
      assert.throws(
        () => parseInputs(inputs({ ...CONNECTION, gate: 'true', 'object-id': 'o' })),
        /Input required and not supplied: scan-type/,
      );
    });

    it('refuses find-timeout with an upload', () => {
      assert.throws(
        () => parseInputs(inputs({ ...GATE, 'find-timeout': '2m' })),
        /^Error: find-timeout goes with the gate of the latest scan of object-key/,
      );
    });

    it('refuses find-timeout with scan-id', () => {
      assert.throws(
        () => parseInputs(inputs({ ...CONNECTION, gate: 'true', 'scan-id': 's', 'find-timeout': '2m' })),
        /^Error: find-timeout goes with/,
      );
    });
  });

  describe('junit', () => {
    it('is unset by default', () => {
      const parsed = parseInputs(inputs(GATE));
      assert.equal(parsed.mode === 'gate' && 'junit' in parsed, false);
    });

    it('reads the path, trimmed', () => {
      const parsed = parseInputs(inputs({ ...GATE, junit: ' evidence/junit.xml ' }));
      assert.equal(parsed.mode === 'gate' && parsed.junit, 'evidence/junit.xml');
    });
  });

  describe('markdown', () => {
    it('is unset by default', () => {
      const parsed = parseInputs(inputs(GATE));
      assert.equal(parsed.mode === 'gate' && 'markdown' in parsed, false);
    });

    it('reads the path, trimmed', () => {
      const parsed = parseInputs(inputs({ ...GATE, markdown: ' evidence/report.md ' }));
      assert.equal(parsed.mode === 'gate' && parsed.markdown, 'evidence/report.md');
    });
  });

  describe('the comparison with a base scan', () => {
    it('is off by default', () => {
      const parsed = parseInputs(inputs(GATE));
      assert.equal(parsed.mode === 'gate' && 'comparison' in parsed, false);
    });

    it('reads fail-on-new and base-scan, trimmed and in any case', () => {
      const parsed = parseInputs(inputs({ ...GATE, 'fail-on-new': ' High ', 'base-scan': ' b ' }));
      assert.deepEqual(parsed.mode === 'gate' && parsed.comparison, { failOnNew: 'high', baseScan: 'b' });
    });

    it('takes them with a scan made earlier too', () => {
      const parsed = parseInputs(
        inputs({ ...CONNECTION, gate: 'true', 'scan-id': 's', 'fail-on-new': 'critical', 'base-scan': 'b' }),
      );
      assert.deepEqual(parsed.mode === 'gate' && parsed.comparison, { failOnNew: 'critical', baseScan: 'b' });
    });

    it('refuses fail-on-new without base-scan', () => {
      assert.throws(
        () => parseInputs(inputs({ ...GATE, 'fail-on-new': 'high' })),
        /^Error: fail-on-new needs base-scan/,
      );
    });

    it('refuses base-scan without fail-on-new', () => {
      assert.throws(
        () => parseInputs(inputs({ ...GATE, 'base-scan': 'b' })),
        /^Error: base-scan needs fail-on-new/,
      );
    });

    for (const value of ['fix-now', 'none', 'severe']) {
      it(`refuses fail-on-new ${value}, which is not a severity`, () => {
        assert.throws(
          () => parseInputs(inputs({ ...GATE, 'fail-on-new': value, 'base-scan': 'b' })),
          new RegExp(`Invalid fail-on-new "${value}". Must be one of: critical, high, medium, low$`),
        );
      });
    }

    it('is not read by gate: false', () => {
      const parsed = parseInputs(inputs({ ...SCAN, 'fail-on-new': 'high' }));
      assert.equal(parsed.mode, 'scan');
    });
  });

  describe('the version of the scan', () => {
    const upload = (values: Record<string, string>, headSha?: string) => {
      const parsed = parseInputs(inputs(values), headSha ? { headSha } : {});
      assert.ok(parsed.mode === 'gate' && 'object' in parsed.target);
      return parsed.target;
    };

    it('reads label, commit and digest, trimmed', () => {
      const target = upload({ ...GATE, label: ' v1.2.0 ', commit: 'abc123', digest: 'sha256:00' });
      assert.deepEqual(
        [target.label, target.commit, target.digest, target.defaultCommit],
        ['v1.2.0', 'abc123', 'sha256:00', undefined],
      );
    });

    it('leaves each one out when unset', () => {
      assert.deepEqual(upload(GATE), {
        object: { key: 'gateway' },
        scanType: 'linux',
        filePath: 'image.tar',
      });
    });

    it("defaults the commit to the pull request's head, as GITHUB_SHA, not as a flag", () => {
      const target = upload(GATE, 'head123');
      assert.deepEqual([target.commit, target.defaultCommit], [undefined, 'head123']);
    });

    it("takes a commit that is set over the pull request's head", () => {
      const target = upload({ ...GATE, commit: 'abc123' }, 'head123');
      assert.deepEqual([target.commit, target.defaultCommit], ['abc123', undefined]);
    });

    it('reads them for gate: false too', () => {
      const parsed = parseInputs(inputs({ ...SCAN, label: 'main' }), { headSha: 'head123' });
      assert.ok(parsed.mode === 'scan');
      assert.deepEqual([parsed.upload.label, parsed.upload.defaultCommit], ['main', 'head123']);
    });
  });

  describe('gate: upload, which v2 dropped', () => {
    it('is refused, with the values gate takes', () => {
      assert.throws(
        () => parseInputs(inputs({ ...GATE, gate: 'upload' })),
        /^Error: Invalid gate "upload". Must be true, false or status$/,
      );
    });
  });

  describe('download-report and download-sbom, which v2 removed', () => {
    const removed =
      /^Error: download-report and download-sbom were removed in v2: use gate: 'true' with fail-on: none, which waits for the scan and downloads the SBOM, VEX and report without failing on CVEs$/;

    it('fail at once on download-report: true', () => {
      assert.throws(() => parseInputs(inputs({ ...SCAN, 'download-report': 'true' })), removed);
    });

    it('fail at once on download-sbom: true', () => {
      assert.throws(() => parseInputs(inputs({ ...SCAN, 'download-sbom': 'true' })), removed);
    });

    it('fail before any other input is read', () => {
      const read: string[] = [];
      try {
        parseInputs((name, options) => {
          read.push(name);
          return inputs({ 'download-sbom': 'true' })(name, options);
        });
      } catch {
        // The removed input; the test is what was read before it.
      }
      assert.deepEqual(read, ['download-report', 'download-sbom']);
    });

    it('fail with the gate too', () => {
      assert.throws(() => parseInputs(inputs({ ...GATE, 'download-report': 'TRUE' })), removed);
    });

    it('pass when false', () => {
      assert.equal(
        parseInputs(inputs({ ...SCAN, 'download-report': 'false', 'download-sbom': 'false' })).mode,
        'scan',
      );
    });
  });

  describe('gate: status', () => {
    it('reads the scan id, with no upload', () => {
      assert.deepEqual(parseInputs(inputs(STATUS)), {
        apiKey: 'k',
        apiUrl: 'https://analyzer.example.com/api',
        cliVersion: 'v1.2.0',
        timeoutSeconds: 3_600,
        mode: 'status',
        scanId: 's',
      });
    });

    it('reads the timeout', () => {
      const parsed = parseInputs(inputs({ ...STATUS, timeout: '5m' }));
      assert.equal(parsed.mode === 'status' && parsed.timeoutSeconds, 300);
    });

    it('needs scan-id', () => {
      assert.throws(
        () => parseInputs(inputs({ ...STATUS, 'scan-id': '' })),
        /^Error: gate: status needs scan-id, the scan to check$/,
      );
    });

    it('does not read fail-on', () => {
      assert.equal(parseInputs(inputs({ ...STATUS, 'fail-on': 'off' })).mode, 'status');
    });

    for (const name of [
      'object-id',
      'object-key',
      'object-name',
      'scan-type',
      'file-path',
      'build-vex',
      'label',
      'commit',
      'digest',
    ]) {
      it(`refuses ${name}`, () => {
        assert.throws(
          () => parseInputs(inputs({ ...STATUS, [name]: 'x' })),
          new RegExp(`^Error: gate: status uploads nothing, so it does not take ${name}$`),
        );
      });
    }

    it('names every upload input it refuses', () => {
      assert.throws(
        () => parseInputs(inputs({ ...STATUS, 'object-key': 'gateway', 'file-path': 'image.tar' })),
        /does not take object-key, file-path$/,
      );
    });
  });
});

describe('parsePrComment', () => {
  it('is on by default', () => {
    assert.equal(parsePrComment(inputs({})), true);
  });

  it('reads true and false, in any case', () => {
    assert.equal(parsePrComment(inputs({ 'pr-comment': 'TRUE' })), true);
    assert.equal(parsePrComment(inputs({ 'pr-comment': 'false' })), false);
  });

  it('refuses anything else', () => {
    assert.throws(() => parsePrComment(inputs({ 'pr-comment': 'No' })), /Invalid pr-comment "No"/);
  });
});

describe('parseGateOutputs', () => {
  it('is all off by default, with the exein-gate label and exein-reports branch', () => {
    assert.deepEqual(parseGateOutputs(inputs({})), {
      issueOnFail: false,
      issueLabel: 'exein-gate',
      publicIssues: false,
      commitReports: false,
      reportsBranch: 'exein-reports',
      publicReports: false,
      publicCveList: false,
    });
  });

  it('reads each input', () => {
    assert.deepEqual(
      parseGateOutputs(
        inputs({
          'issue-on-fail': 'true',
          'issue-label': ' release-gate ',
          'public-issues': 'TRUE',
          'commit-reports': 'true',
          'reports-branch': 'evidence',
          'public-reports': 'true',
          'public-cve-list': 'True',
        }),
      ),
      {
        issueOnFail: true,
        issueLabel: 'release-gate',
        publicIssues: true,
        commitReports: true,
        reportsBranch: 'evidence',
        publicReports: true,
        publicCveList: true,
      },
    );
  });

  it('refuses a switch that is not true or false', () => {
    assert.throws(
      () => parseGateOutputs(inputs({ 'commit-reports': 'yes' })),
      /Invalid commit-reports "yes"/,
    );
  });
});
