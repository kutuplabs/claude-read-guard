import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { shellDumpFiles, isNarrowRead, rangeCounter, findBlocklistEntry, shellPath } from '../lib/read-guard.mjs';

const HOOK = fileURLToPath(new URL('../hook.mjs', import.meta.url));
const tmp = (name) => mkdtempSync(join(tmpdir(), name)).replaceAll('\\', '/');
const run = (input, env) => spawnSync(process.execPath, [HOOK], {
  input: typeof input === 'string' ? input : JSON.stringify(input), encoding: 'utf8',
  env: { ...process.env, ...env }, windowsHide: true,
});
const denied = (r) => r.status === 0 && Boolean(r.stdout) && JSON.parse(r.stdout).hookSpecificOutput.permissionDecision === 'deny';
const reason = (r) => JSON.parse(r.stdout).hookSpecificOutput.permissionDecisionReason;

test('shellDumpFiles resolves chains and flags, skips pipes and limiting flags', () => {
  assert.deepEqual(shellDumpFiles('cd data/state && cat items.json'), [{ file: 'items.json', relCwd: 'data/state' }]);
  assert.deepEqual(shellDumpFiles('echo hi ; Get-Content -Raw "a.json"'), [{ file: 'a.json', relCwd: null }]);
  assert.deepEqual(shellDumpFiles('cat big.json | head -20'), []);
  assert.deepEqual(shellDumpFiles('Get-Content -Encoding utf8 -TotalCount 30 big.json'), []);
  assert.deepEqual(shellDumpFiles('Get-Content "docs/STATUS.md" -Encoding utf8 -Raw'), [{ file: 'docs/STATUS.md', relCwd: null }]);
  assert.deepEqual(shellDumpFiles('Get-Content -LiteralPath:docs/STATUS.md -Encoding:utf8'), [{ file: 'docs/STATUS.md', relCwd: null }]);
  assert.deepEqual(shellDumpFiles('Set-Location /work/app; gc -Encoding utf8 docs/STATUS.md'), [{ file: 'docs/STATUS.md', relCwd: '/work/app' }]);
});

test('isNarrowRead and findBlocklistEntry', () => {
  assert.equal(isNarrowRead({ offset: 1, limit: 500 }), true);
  assert.equal(isNarrowRead({ pages: '1-3' }), true);
  assert.equal(isNarrowRead({ offset: 1, limit: 100000 }), false);
  assert.equal(isNarrowRead({ offset: 1 }), false);
  assert.equal(findBlocklistEntry('/work/app/src/routes.ts', { 'src/routes.ts': 'grep it' })?.key, 'src/routes.ts');
  assert.equal(findBlocklistEntry('/work/app/src/other.ts', { 'src/routes.ts': 'grep it' }), null);
});

test('hook: large whole-file reads are denied, narrow reads allowed, events logged, bad input fails open', () => {
  const dir = tmp('read-guard-');
  const big = `${dir}/big.json`;
  const small = `${dir}/small.json`;
  mkdirSync(`${dir}/sub`);
  writeFileSync(big, `${'x'.repeat(99)}\n`.repeat(256)); // 25 KB in 256 lines
  writeFileSync(`${dir}/sub/hidden.json`, 'y'.repeat(25 * 1024));
  writeFileSync(small, '{}');
  const listed = `${dir}/state/items.json`;
  mkdirSync(`${dir}/state`);
  writeFileSync(listed, 'z'.repeat(10 * 1024)); // above the 8 KB blocklist limit, below the 20 KB general one
  const blocklist = `${dir}/blocklist.json`;
  writeFileSync(blocklist, JSON.stringify({ 'state/items.json': 'query one item by id instead' }));
  const state = `${dir}/guard-state`;
  const h = (input) => run(input, { READ_GUARD_STATE_DIR: state, READ_GUARD_MAX_KB: '20', READ_GUARD_BLOCKLIST: blocklist });

  const r = h({ tool_name: 'Read', tool_input: { file_path: big } });
  assert.equal(denied(r), true);
  assert.match(reason(r), /25 KB.*grep -n/);
  for (const g of [
    { tool_name: 'Read', tool_input: { file_path: big, offset: 1, limit: 50 } },
    { tool_name: 'Read', tool_input: { file_path: big, offset: 1, limit: 200 } },
    { tool_name: 'Read', tool_input: { file_path: small } },
    { tool_name: 'Bash', tool_input: { command: `grep x ${big}` } },
    { tool_name: 'Bash', tool_input: { command: `cat ${big} | head -5` } },
    { tool_name: 'PowerShell', tool_input: { command: `Get-Content -TotalCount 20 ${big}` } },
    { tool_name: 'Read', tool_input: { file_path: `${dir}/image.png` } },
  ]) assert.equal(h(g).stdout, '', JSON.stringify(g));
  assert.equal(denied(h({ tool_name: 'Bash', tool_input: { command: `cat "${big}"` } })), true);
  assert.equal(denied(h({ tool_name: 'PowerShell', tool_input: { command: `Get-Content -Raw ${big}` } })), true);
  const broken = h('{broken');
  assert.deepEqual([broken.status, broken.stdout], [0, '']);
  const events = readFileSync(`${state}/read-guard.jsonl`, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.deepEqual(events.map((e) => e.decision), ['deny', 'allow', 'allow', 'allow', 'deny', 'deny']);
  assert.equal(events[0].tool, 'Read');
  assert.equal(events[0].bytes, 25600);

  // escapes: limit that covers the file, offset without limit, cd && cat, chained ;, blocklisted file > 8 KB
  assert.equal(denied(h({ tool_name: 'Read', tool_input: { file_path: big, offset: 1, limit: 100000 } })), true);
  assert.equal(denied(h({ tool_name: 'Read', tool_input: { file_path: big, offset: 1 } })), true);
  assert.equal(denied(h({ tool_name: 'Bash', cwd: dir, tool_input: { command: 'cd sub && cat hidden.json' } })), true);
  assert.equal(denied(h({ tool_name: 'PowerShell', cwd: dir, tool_input: { command: `Write-Output ok ; Get-Content "${big}"` } })), true);
  const b = h({ tool_name: 'Read', tool_input: { file_path: listed } });
  assert.equal(denied(b), true);
  assert.match(reason(b), /query one item by id instead/);
});

test('rangeCounter: bytes of a line range, across chunk borders', () => {
  const count = (o, text, size = 3) => { const c = rangeCounter(o), b = Buffer.from(text); for (let i = 0; i < b.length; i += size) if (c.push(b.subarray(i, i + size))) break; return c.result(); };
  const text = 'aaaa\nbb\ncccccc\nd';
  assert.deepEqual(count({}, text), { bytes: 16, fits: 3, over: false });
  assert.deepEqual(count({ offset: 2, limit: 2 }, text), { bytes: 10, fits: 2, over: false });
  assert.deepEqual(count({ offset: 4 }, text), { bytes: 1, fits: 0, over: false });
  assert.deepEqual(count({ offset: 9 }, text), { bytes: 0, fits: 0, over: false });
  const o = count({ max: 9 }, text);
  assert.deepEqual([o.fits, o.over], [2, true]);
});

test('hook: a Read range is judged by its bytes, not by its line count', () => {
  const dir = tmp('read-range-');
  const wide = `${dir}/wide.md`; // 60 lines of 600 bytes = 35 KB
  writeFileSync(wide, `${'w'.repeat(599)}\n`.repeat(60));
  writeFileSync(`${dir}/one-line.js`, 'm'.repeat(30 * 1024));
  const long = `${dir}/long.txt`; // 3000 short lines = 29 KB
  writeFileSync(long, 'short row\n'.repeat(3000));
  const h = (ti) => run({ tool_name: 'Read', tool_input: ti }, { READ_GUARD_STATE_DIR: `${dir}/state`, READ_GUARD_MAX_KB: '20', READ_GUARD_BLOCKLIST: '' });
  const r = h({ file_path: wide, limit: 60 });
  assert.equal(denied(r), true);
  const n = Number(/From line 1, limit <=(\d+) /.exec(reason(r))[1]);
  assert.equal(n, 34);
  assert.equal(h({ file_path: wide, limit: n }).stdout, ''); // the suggested limit works
  assert.equal(denied(h({ file_path: wide, limit: n + 1 })), true);
  assert.match(reason(h({ file_path: wide })), /cannot be read whole/);
  assert.doesNotMatch(reason(h({ file_path: wide })), /stays within/); // the exact number here makes the model read up to the limit
  assert.equal(h({ file_path: wide, offset: 40 }).stdout, ''); // the rest of the file is small
  assert.equal(denied(h({ file_path: wide, offset: 2 })), true);
  assert.equal(h({ file_path: long, offset: 1, limit: 1500 }).stdout, ''); // many short lines
  assert.match(reason(h({ file_path: `${dir}/one-line.js`, limit: 1 })), /Line 1 alone is over 20 KB/);
});

test('hook: per-session ceiling denies wide reads once passed; narrow reads and other sessions stay free', () => {
  const dir = tmp('read-ceiling-');
  const mid = `${dir}/mid.txt`;
  writeFileSync(mid, `${'a'.repeat(99)}\n`.repeat(100)); // ~10 KB: below the general limit, above the 4 KB wide threshold
  const tiny = `${dir}/tiny.txt`;
  writeFileSync(tiny, 'k');
  const state = `${dir}/guard-state`;
  const t = (input) => run(input, { READ_GUARD_STATE_DIR: state, READ_GUARD_MAX_KB: '20', READ_GUARD_SESSION_KB: '25', READ_GUARD_BLOCKLIST: '' });
  const read = { tool_name: 'Read', tool_input: { file_path: mid }, session_id: 'A' };
  for (let i = 0; i < 3; i++) assert.equal(t(read).stdout, ''); // 0, 10, 20 KB < 25 KB ceiling: allow
  const r = t(read);
  assert.equal(denied(r), true);
  assert.match(reason(r), /Context ceiling.*subagent.*grep -n/);
  assert.equal(denied(t({ ...read, tool_name: 'Bash', tool_input: { command: `cat ${mid}` } })), true);
  assert.equal(denied(t({ ...read, tool_input: { file_path: mid, offset: 1, limit: 300 } })), true);
  for (const g of [
    { ...read, tool_input: { file_path: mid, offset: 1, limit: 50 } },
    { ...read, tool_name: 'Bash', tool_input: { command: `sed -n 1,50p ${mid}` } },
    { ...read, tool_name: 'Bash', tool_input: { command: `grep -n a ${mid}` } },
    { ...read, tool_input: { file_path: tiny } },
    { ...read, tool_name: 'Edit', tool_input: { file_path: mid } },
    { ...read, session_id: 'B' },
  ]) assert.equal(t(g).stdout, '', JSON.stringify(g));
  const sessions = JSON.parse(readFileSync(`${state}/sessions.json`, 'utf8'));
  assert.equal(sessions.B.bytes, 10000);
  assert.ok(sessions.A.bytes > 30000);
});

test('hook: a subagent is not blocked by the ceiling of the main context, nor counted in it', () => {
  const dir = tmp('read-subagent-');
  const mid = `${dir}/mid.txt`;
  writeFileSync(mid, 'a'.repeat(10 * 1024));
  writeFileSync(`${dir}/big.txt`, 'a'.repeat(25 * 1024));
  const state = `${dir}/guard-state`;
  const t = (extra) => run({ tool_name: 'Read', tool_input: { file_path: mid }, session_id: 'A', ...extra },
    { READ_GUARD_STATE_DIR: state, READ_GUARD_MAX_KB: '20', READ_GUARD_SESSION_KB: '15', READ_GUARD_BLOCKLIST: '' });
  t({}); t({});
  assert.equal(denied(t({})), true);
  const sum = () => JSON.parse(readFileSync(`${state}/sessions.json`, 'utf8')).A?.bytes;
  const before = sum();
  assert.equal(t({ agent_id: 'sub1', agent_type: 'Explore' }).stdout, '');
  assert.equal(sum(), before);
  assert.equal(denied(t({ agent_id: 'sub1', tool_input: { file_path: `${dir}/big.txt` } })), true); // whole-file guard still applies

  // compaction frees the context: the sum starts again; a resume does not reset it
  assert.equal(t({ hook_event_name: 'SessionStart', source: 'resume' }).stdout, '');
  assert.equal(denied(t({})), true);
  assert.equal(t({ hook_event_name: 'SessionStart', source: 'compact' }).stdout, '');
  assert.equal(t({}).stdout, '');
});

test('hook: common ways to dump a file are caught; small dumps and limited ones are not', () => {
  const dir = tmp('read dump-');
  writeFileSync(`${dir}/big.txt`, 'x'.repeat(25 * 1024));
  for (const n of ['a', 'b', 'c']) writeFileSync(`${dir}/${n}.txt`, 'x'.repeat(9 * 1024));
  const h = (command) => run({ tool_name: 'Bash', cwd: dir, tool_input: { command } },
    { READ_GUARD_STATE_DIR: `${dir}/state`, READ_GUARD_MAX_KB: '20', READ_GUARD_BLOCKLIST: '' });
  const absolute = [`cat '${dir}/big.txt'`];
  if (process.platform === 'win32') absolute.push(`cat '/${dir[0].toLowerCase()}${dir.slice(2)}/big.txt'`);
  for (const c of ['cat -n big.txt', 'cat big.txt 2>/dev/null', 'cat big.txt 2>&1', 'cat a.txt big.txt', ...absolute]) {
    assert.equal(denied(h(c)), true, c);
  }
  const several = h('cat a.txt b.txt c.txt');
  assert.equal(denied(several), true);
  assert.match(reason(several), /3 files .*27 KB/);
  for (const c of ['cat a.txt b.txt', 'cat a.txt a.txt a.txt', 'cat big.txt > copy.txt', 'cat big.txt 2>/dev/null | head -5', 'cat missing.txt']) {
    assert.equal(h(c).stdout, '', c);
  }
});

test('shellPath: home and Git Bash paths', () => {
  const win = { platform: 'win32', home: 'C:/Users/me', tmp: 'C:/Temp' };
  assert.equal(shellPath('~/a.txt', win), 'C:/Users/me/a.txt');
  assert.equal(shellPath('/d/x/a.txt', win), 'd:/x/a.txt');
  assert.equal(shellPath('/tmp/a.txt', win), 'C:/Temp/a.txt');
  assert.equal(shellPath('/data/a.txt', win), '/data/a.txt');
  assert.equal(shellPath('/d/x/a.txt', { ...win, platform: 'linux' }), '/d/x/a.txt');
  assert.equal(shellPath('a~b.txt', win), 'a~b.txt');
});
