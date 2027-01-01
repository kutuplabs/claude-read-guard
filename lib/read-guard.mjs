// Pure rules shared by the hook (no node:fs here, so they are easy to test).
export const MAX_FILE_BYTES = 20 * 1024;       // whole-file reads above this are denied
export const BLOCKLIST_BYTES = 8 * 1024;       // stricter limit for blocklisted files
export const NARROW_LIMIT_LINES = 500;         // a blocklisted file is only read with a limit up to this
export const SESSION_CEILING_BYTES = 120 * 1024; // read bytes per session before wide reads are denied
export const CEILING_WIDE_BYTES = 4 * 1024;    // above the ceiling, reads estimated larger than this are denied
export const CEILING_NARROW_LINES = 200;       // ...unless they are line-limited to this many lines
export const LOG_MAX_LINES = 2000;
export const LOG_KEEP_LINES = 1500;

/** Extracts `sed -n 'A,Bp' file` ranges: [{ file, lines }]. A single `'Ap'` counts as 1 line. */
export function sedRanges(command) {
  const out = [];
  for (const m of String(command || '').matchAll(/\bsed\s+-n\s+["']?(\d+)(?:,(\d+))?p["']?\s+("[^"]+"|'[^']+'|[^\s|;&<>]+)/g)) {
    out.push({ file: m[3].replace(/^["']|["']$/g, ''), lines: Math.max(1, Number(m[2] ?? m[1]) - Number(m[1]) + 1) });
  }
  return out;
}

export const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp', '.ico', '.svg', '.pdf', '.ipynb',
  '.zip', '.gz', '.db', '.sqlite', '.mp4', '.mp3', '.wav', '.woff', '.woff2', '.ttf', '.exe', '.dll',
]);

// A bare file dump; segments with a pipe/redirect or a limiting flag (-TotalCount etc.) do not match.
const DUMP_COMMAND = /^(?:cat|type|get-content|gc)$/i;
const CD_COMMAND = /^(?:cd(?:\s+\/d)?|set-location|sl)\s+("[^"]+"|'[^']+'|[^\s|;&<>`$]+)\s*$/i;
const LIMITING_FLAG = /(?:^|\s)-(?:TotalCount|Head|Tail|First|Last|n)\b/i;
// `cat -n` numbers lines, it does not limit them.
const CAT_NUMBERING = /(\s)-n(?=\s|$)/g;
// Dropping stderr does not stop the file from being printed.
const STDERR_REDIRECT = /\s*2>\s*(?:&1|\/dev\/null|\$null)(?=\s|$)/gi;
const VALUE_FLAG = /^-(?:Encoding|Delimiter|ReadCount|Stream|Filter|Include|Exclude|Credential)$/i;
const PATH_FLAG = /^-(?:Path|LiteralPath|PSPath)$/i;
const PATH_FLAG_JOINED = /^-(?:Path|LiteralPath|PSPath):(.+)$/i;

const unquote = (token) => String(token || '').replace(/^["']|["']$/g, '');
const tokenize = (line) => line.match(/"[^"]*"|'[^']*'|[^\s]+/g) || [];

export function normPath(file) {
  return String(file || '').replace(/\\/g, '/');
}

/**
 * Turns a path as typed in a shell into one Node can open: `~/x` everywhere, and on Windows the Git Bash
 * forms `/c/x` and `/tmp/x`.
 */
export function shellPath(file, { platform = '', home = '', tmp = '' } = {}) {
  const f = String(file || '');
  if (home && /^~(?=$|[\\/])/.test(f)) return home + f.slice(1);
  if (platform !== 'win32') return f;
  const drive = /^\/([a-z])(?=$|\/)/i.exec(f);
  if (drive) return `${drive[1]}:${f.slice(2) || '/'}`;
  if (tmp && /^\/tmp(?=$|\/)/.test(f)) return tmp + f.slice(4);
  return f;
}

export function isBinaryFile(file) {
  const m = /\.[^./\\]+$/.exec(String(file || ''));
  return Boolean(m && BINARY_EXTENSIONS.has(m[0].toLowerCase()));
}

/** Blocklist = { "<path or path suffix>": "<hint shown on deny>" }. A matching file is denied above BLOCKLIST_BYTES. */
export function findBlocklistEntry(filePath, blocklist = {}) {
  const p = normPath(filePath).toLowerCase();
  if (!p || !blocklist || typeof blocklist !== 'object') return null;
  const key = Object.keys(blocklist).find((k) => {
    const nk = normPath(k).toLowerCase();
    return p === nk || p.endsWith(`/${nk}`);
  });
  return key ? { key, hint: blocklist[key] } : null;
}

/** Is this Read tool call a narrow read (pages, or a positive limit within the cap)? */
export function isNarrowRead({ limit, pages } = {}, limitCap = NARROW_LIMIT_LINES) {
  if (pages != null) return true;
  if (limit == null) return false;
  const n = Number(limit);
  return Number.isFinite(n) && n > 0 && n <= limitCap;
}

/**
 * Counts the bytes of lines offset..offset+limit-1 as a file streams through `push`, which returns true once
 * the answer is known. `fits` = how many of those lines fit within `max` bytes.
 */
export function rangeCounter({ offset, limit, max = Infinity } = {}) {
  const first = Math.max(1, Number(offset) || 1);
  const count = Number(limit) > 0 ? Number(limit) : Infinity;
  let line = 1, bytes = 0, fits = 0, over = false;
  return {
    push(chunk) {
      for (let p = 0; p < chunk.length;) {
        const nl = chunk.indexOf(10, p), end = nl < 0 ? chunk.length : nl + 1;
        if (line >= first) {
          bytes += end - p;
          if (bytes > max) return (over = true);
          if (nl >= 0) fits += 1;
        }
        if (nl >= 0) line += 1;
        if (line >= first + count) return true;
        p = end;
      }
      return false;
    },
    result: () => ({ bytes, fits, over }),
  };
}

/**
 * Extracts bare dump targets from a Bash / PowerShell command chain (&&, ||, ;, newline).
 * e.g. `cd data && cat big.json` -> [{ file: 'big.json', relCwd: 'data' }].
 * Segments with a pipe (`|`), a redirect (`>`, `<`) or `-TotalCount`/`-Head` are skipped.
 */
export function shellDumpFiles(command) {
  const text = String(command || '').trim();
  if (!text) return [];
  // ponytail: naive split, separators inside quotes are not protected; use a real shell parser if that bites.
  const segments = text.split(/\s*(?:&&|\|\||;|\r?\n)\s*/);
  const results = [];
  let relCwd = null;
  for (const segment of segments) {
    let s = segment.trim().replace(STDERR_REDIRECT, '');
    if (!s) continue;
    if (/^cat\s/i.test(s)) s = s.replace(CAT_NUMBERING, '$1');
    const cd = CD_COMMAND.exec(s);
    if (cd) {
      relCwd = unquote(cd[1]);
      continue;
    }
    if (/[|<>`$]/.test(s) || LIMITING_FLAG.test(s)) continue;
    const tokens = tokenize(s);
    if (tokens.length < 2 || !DUMP_COMMAND.test(tokens[0])) continue;
    const files = [];
    for (let i = 1; i < tokens.length; i += 1) {
      const tok = tokens[i];
      const joined = PATH_FLAG_JOINED.exec(tok);
      if (joined) {
        const f = unquote(joined[1]);
        if (f) files.push(f);
        continue;
      }
      if (PATH_FLAG.test(tok)) {
        const next = tokens[i + 1];
        if (next) {
          const f = unquote(next);
          if (f) files.push(f);
          i += 1;
        }
        continue;
      }
      if (VALUE_FLAG.test(tok)) {
        i += 1; // skip the argument of a value-taking flag such as -Encoding utf8
        continue;
      }
      if (tok.startsWith('-')) continue;
      const f = unquote(tok);
      if (f) files.push(f);
    }
    for (const file of files) results.push({ file, relCwd });
  }
  return results;
}
