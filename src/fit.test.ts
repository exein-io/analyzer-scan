import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { capTables, cutToBytes, fitRows, longestTable } from './fit.js';

const more = (hidden: number) => `… and ${hidden} more.`;

const section = (heading: string, rows: number) =>
  [
    `## ${heading}`,
    '',
    '| CVE | Severity |',
    '|---|---|',
    ...Array.from({ length: rows }, (_, i) => `| CVE-${i} | high |`),
  ].join('\n');

describe('capTables', () => {
  it('keeps the first rows of each CVE list, and says how many it left out', () => {
    const md = `${section('Blocking CVEs at fail-on high', 5)}\n\n${section('New CVE findings against base scan b', 1)}\n`;
    assert.equal(
      capTables(md, 2, more),
      `${section('Blocking CVEs at fail-on high', 2)}\n\n… and 3 more.\n\n${section('New CVE findings against base scan b', 1)}\n`,
    );
  });

  it('leaves every other table alone', () => {
    const md = `# Gate\n\n| Result | **Failed** |\n|---|---|\n| Rule | x |\n| Scan | y |\n\n${section('CVE counts', 5)}\n`;
    assert.equal(capTables(md, 0, more), md);
  });

  it("replaces the CLI's own line of a list it cut, taking its total", () => {
    const md = `${section('Blocking CVEs at fail-on high', 3)}\n\nThe first 3 of 40 blocking CVEs are listed; the VEX holds them all.\n\n## Files\n`;
    assert.equal(
      capTables(md, 2, more),
      `${section('Blocking CVEs at fail-on high', 2)}\n\n… and 38 more.\n\n## Files\n`,
    );
  });

  it('drops the header of a table with no rows left', () => {
    assert.equal(
      capTables(section('Ignored by the CI config file', 4), 0, more),
      '## Ignored by the CI config file\n\n… and 4 more.',
    );
  });
});

describe('longestTable', () => {
  it('counts the rows under the header', () => {
    assert.equal(longestTable(`${section('A', 2)}\n\n${section('B', 7)}\n`), 7);
    assert.equal(longestTable('no table'), 0);
  });
});

describe('fitRows', () => {
  const render = (rows: number) => 'x'.repeat(10 + rows * 10);

  it('takes the most rows that fit', () => {
    assert.equal(fitRows(render, 100, 55), 'x'.repeat(50));
    assert.equal(fitRows(render, 3, 1000), 'x'.repeat(40));
  });

  it('is undefined when not even no rows fit', () => {
    assert.equal(fitRows(render, 3, 5), undefined);
  });
});

describe('cutToBytes', () => {
  it('never cuts inside a character', () => {
    assert.equal(cutToBytes('éé', 3), 'é');
    assert.equal(cutToBytes('abc', 10), 'abc');
  });
});
