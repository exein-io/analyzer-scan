import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

// The CLI's README and example config point editors at this file through the
// `#:schema` URL; the URL resolves only while the file stays at that path.
const root = path.join(__dirname, '..');
const schemaPath = path.join(root, 'schema', 'exein-ci-config.v1.json');
const url = 'https://raw.githubusercontent.com/exein-io/analyzer-scan/v3/schema/exein-ci-config.v1.json';

describe('the exein-ci-config.toml schema', () => {
  const schema = JSON.parse(fs.readFileSync(schemaPath, 'utf8')) as Record<string, unknown>;

  it('names the URL the #:schema lines use as its $id', () => {
    assert.equal(schema.$id, url);
  });

  it('is the URL of the README example', () => {
    const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');
    assert.ok(readme.includes(`#:schema ${url}`));
  });

  it('describes a version 1 file with gate and report', () => {
    const properties = schema.properties as Record<string, unknown>;
    assert.deepEqual(Object.keys(properties).sort(), ['gate', 'report', 'version']);
    assert.ok((schema.required as string[]).includes('version'));
  });
});
