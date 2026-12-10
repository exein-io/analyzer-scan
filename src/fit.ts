/**
 * Fitting Markdown into GitHub's limits: a comment or an issue takes at most 65,536 characters, a step summary
 * 1 MiB. Budgets count UTF-8 bytes, never fewer than the characters GitHub counts, so a body within its budget
 * in bytes is within the limit in characters too.
 */

/** The size of `s` in UTF-8 bytes. */
export function byteLength(s: string): number {
  return Buffer.byteLength(s, 'utf8');
}

/** `s` cut to at most `maxBytes` UTF-8 bytes, never inside a character. */
export function cutToBytes(s: string, maxBytes: number): string {
  if (byteLength(s) <= maxBytes) {
    return s;
  }
  // A character cut in two decodes as U+FFFD at the end, which is dropped.
  return Buffer.from(s, 'utf8').subarray(0, Math.max(0, maxBytes)).toString('utf8').replace(/�$/, '');
}

/** The headings of the sections whose tables list CVEs, as the CLI's report.md names them, at `##` or `###`. */
const LIST_SECTION = /^#{2,3} (Blocking CVEs|New CVE findings|Ignored by)/;

/** The CLI's own line under a table it cut at its 100 rows: `The first 100 of 2000 … are listed…`. */
const CLI_FIRST_OF = /^The first \d+ of (\d+) /;

/**
 * The tables of the CVE lists in `markdown` (the sections `Blocking CVEs…`, `New CVE findings…` and
 * `Ignored by…`), each cut to its first `maxRows` rows. Under a table that lost rows, or that the CLI had
 * already cut, `more(hidden)` says how many are left out: the CLI's `The first X of Y` line gives the total,
 * and is replaced. Every other part of `markdown` stays as it is.
 */
export function capTables(markdown: string, maxRows: number, more: (hidden: number) => string): string {
  return markdown
    .split(/\n(?=#{2,3} )/)
    .map((section) => (LIST_SECTION.test(section) ? capSection(section, maxRows, more) : section))
    .join('\n');
}

/** The number of rows of the longest table in `markdown`: as many as `capTables` can keep. */
export function longestTable(markdown: string): number {
  let longest = 0;
  let rows = -2;
  for (const line of markdown.split('\n')) {
    rows = line.startsWith('|') ? rows + 1 : -2;
    longest = Math.max(longest, rows);
  }
  return longest;
}

function capSection(section: string, maxRows: number, more: (hidden: number) => string): string {
  const lines = section.split('\n');
  const out: string[] = [];
  let i = 0;
  while (i < lines.length) {
    const isTable = lines[i]!.startsWith('|') && /^\|(\s*:?-+:?\s*\|)+\s*$/.test(lines[i + 1] ?? '');
    if (!isTable) {
      out.push(lines[i]!);
      i++;
      continue;
    }
    out.push(lines[i]!, lines[i + 1]!);
    i += 2;
    const rows: string[] = [];
    while (i < lines.length && lines[i]!.startsWith('|')) {
      rows.push(lines[i]!);
      i++;
    }
    // The CLI's own count, after one blank line, of a list it cut.
    let total = rows.length;
    const cliTotal = lines[i] === '' ? CLI_FIRST_OF.exec(lines[i + 1] ?? '') : null;
    if (cliTotal) {
      total = Math.max(total, Number(cliTotal[1]));
      i += 2;
    }
    const shown = rows.slice(0, Math.max(0, maxRows));
    if (shown.length > 0) {
      out.push(...shown);
    } else {
      // No rows: no table, as a header alone reads as an empty list.
      out.splice(out.length - 2, 2);
    }
    if (total > shown.length) {
      out.push(...(shown.length > 0 ? [''] : []), more(total - shown.length));
    }
  }
  return out.join('\n');
}

/**
 * `render(rows)` with the most rows, from `maxRows` down to 0, whose size is within `maxBytes`; undefined when
 * not even `render(0)` fits. `render` must grow with `rows`.
 */
export function fitRows(
  render: (rows: number) => string,
  maxRows: number,
  maxBytes: number,
): string | undefined {
  const full = render(maxRows);
  if (byteLength(full) <= maxBytes) {
    return full;
  }
  let fits: string | undefined;
  let [low, high] = [0, maxRows - 1];
  while (low <= high) {
    const mid = Math.floor((low + high) / 2);
    const text = render(mid);
    if (byteLength(text) <= maxBytes) {
      fits = text;
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  return fits;
}
