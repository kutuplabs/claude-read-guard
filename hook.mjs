#!/usr/bin/env node
// Claude Code PreToolUse hook. Denies reads that would return a large amount of text (Read of a whole large file or of a
// range above the limit, or a bare/chained `cat|type|Get-Content X` in Bash/PowerShell) and points to the narrow-read path.
// Contract: deny = stdout {"hookSpecificOutput":{permissionDecision:"deny",...}} + exit 0; allow = silent exit 0.
// It also sums, per session_id, the read bytes returned to the main context (subagent reads are not counted); once the sum passes the
// session ceiling, reads estimated above 4 KB are denied and exploration is steered to a subagent.
// Narrow reads (Read limit<=200, sed -n of <=200 lines, grep) and Edit/Write stay allowed.
// Registered for SessionStart too, it resets that sum after a compaction, when the context is free again.
// Every error fails open (allow): the hook must never lock the agent out.
import { appendFileSync, closeSync, mkdirSync, openSync, readFileSync, readSync, statSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { resolve, join } from 'node:path';
import {
  MAX_FILE_BYTES, BLOCKLIST_BYTES, NARROW_LIMIT_LINES, SESSION_CEILING_BYTES, CEILING_WIDE_BYTES,
  CEILING_NARROW_LINES, LOG_MAX_LINES, LOG_KEEP_LINES,
  isBinaryFile, findBlocklistEntry, isNarrowRead, rangeCounter, shellDumpFiles, normPath, sedRanges, shellPath,
} from './lib/read-guard.mjs';

const STATE = process.env.READ_GUARD_STATE_DIR || join(tmpdir(), 'claude-read-guard');
const MAX = (Number(process.env.READ_GUARD_MAX_KB) || (MAX_FILE_BYTES / 1024)) * 1024;
const CEILING = (Number(process.env.READ_GUARD_SESSION_KB) || (SESSION_CEILING_BYTES / 1024)) * 1024;
const SESSIONS_FILE = join(STATE, 'sessions.json');
const LOG_FILE = join(STATE, 'read-guard.jsonl');
const SESSION_TTL_MS = 12 * 3600 * 1000;
let BLOCKLIST = {};
try {
  if (process.env.READ_GUARD_BLOCKLIST) BLOCKLIST = JSON.parse(readFileSync(process.env.READ_GUARD_BLOCKLIST, 'utf8'));
} catch { /* unreadable blocklist: fail open */ }

const SHELL = { platform: process.platform, home: homedir(), tmp: tmpdir() };
const inShell = (cwd, relCwd, file) => resolve(cwd, shellPath(relCwd || '.', SHELL), shellPath(file, SHELL));

// Byte estimate from a line count: file average x lines, clamped to the file size.
function estimateLines(full, lines) {
  const content = readFileSync(full);
  let nl = 1;
  for (const b of content) if (b === 10) nl++;
  return Math.min(content.length, Math.round((content.length / nl) * lines));
}

// Real size of a Read range: { bytes, fits, over }. Stops as soon as the range is complete or passes `max`.
function scanRange(full, { offset, limit }, max) {
  const counter = rangeCounter({ offset, limit, max });
  const fd = openSync(full, 'r');
  try {
    const chunk = Buffer.alloc(64 * 1024);
    for (let n; (n = readSync(fd, chunk, 0, chunk.length, null)) > 0;) if (counter.push(chunk.subarray(0, n))) break;
  } finally { closeSync(fd); }
  return counter.result();
}

const isRange = (ti) => Number(ti.offset) > 1 || Number(ti.limit) > 0;

// Reads this tool call will bring into the main context: [{ file, estimate, narrow }]. Unreadable files are not counted.
function reads(tool, ti, baseCwd) {
  const out = [];
  const add = (file, cwd, lines, range) => {
    try {
      if (typeof file !== 'string' || !file || isBinaryFile(file)) return;
      const full = resolve(cwd, file);
      const estimate = range ? scanRange(full, range, Infinity).bytes : lines ? estimateLines(full, lines) : statSync(full).size;
      out.push({ file: normPath(full), estimate, narrow: lines != null && lines <= CEILING_NARROW_LINES });
    } catch { /* missing/unreadable */ }
  };
  if (tool === 'Read') {
    if (ti.pages == null) add(ti.file_path, baseCwd, Number(ti.limit) > 0 ? Number(ti.limit) : null, isRange(ti) ? ti : null);
  } else if (tool === 'Bash' || tool === 'PowerShell') {
    for (const { file, relCwd } of shellDumpFiles(ti.command)) {
      add(inShell(baseCwd, relCwd, file), baseCwd, null);
    }
    for (const { file, lines } of sedRanges(ti.command)) add(inShell(baseCwd, null, file), baseCwd, lines);
  }
  return out;
}

// Above the ceiling, returns the first wide read (deny); otherwise adds to the running sum. Old sessions are pruned.
function ceilingDecision(sid, list) {
  if (!sid || list.length === 0) return null;
  let record = {};
  try { record = JSON.parse(readFileSync(SESSIONS_FILE, 'utf8')); } catch { /* first write */ }
  const now = Date.now();
  for (const [k, v] of Object.entries(record)) if (!(now - v.ts < SESSION_TTL_MS)) delete record[k];
  const total = record[sid]?.bytes || 0;
  const wide = total >= CEILING && list.find((o) => !o.narrow && o.estimate > CEILING_WIDE_BYTES);
  if (wide) return { ...wide, total };
  record[sid] = { bytes: total + list.reduce((t, o) => t + o.estimate, 0), ts: now };
  mkdirSync(STATE, { recursive: true });
  writeFileSync(SESSIONS_FILE, JSON.stringify(record));
  return null;
}

// The context was just compacted: earlier reads no longer fill it, so the sum starts again.
function resetSession(sid) {
  const record = JSON.parse(readFileSync(SESSIONS_FILE, 'utf8'));
  delete record[sid];
  writeFileSync(SESSIONS_FILE, JSON.stringify(record));
}

function ceilingText({ file, estimate, total }) {
  return [
    `Context ceiling: ~${Math.round(total / 1024)} KB of reads already returned to the main context this session (ceiling ${Math.round(CEILING / 1024)} KB);`,
    `${file} (~${Math.round(estimate / 1024)} KB) was not read.`,
    "Hand this exploration to a subagent, e.g. Agent(subagent_type:'Explore'), so only a summary returns to the main context.",
    `Narrow reads stay allowed: \`grep -n <pattern> <file>\`, \`sed -n 'A,Bp' <file>\` or Read with offset/limit (<=${CEILING_NARROW_LINES} lines).`,
  ].join(' ');
}

function evaluateFile(file, baseCwd) {
  if (typeof file !== 'string' || !file || isBinaryFile(file)) return null;
  const full = resolve(baseCwd || process.cwd(), file);
  const bytes = statSync(full).size;
  const path = normPath(full);
  const blocked = findBlocklistEntry(path, BLOCKLIST);
  const allow = blocked ? bytes <= BLOCKLIST_BYTES : bytes <= MAX;
  return { file: path, bytes, allow, hint: blocked?.hint || null };
}

// A Read call is judged by the bytes it would return, not by its line count: 60 long lines can be 30 KB.
function evaluateRead(ti, baseCwd) {
  if (ti.pages != null) return { file: normPath(ti.file_path), allow: true };
  const whole = evaluateFile(ti.file_path, baseCwd);
  if (!whole || whole.allow) return whole;
  if (whole.hint && !isNarrowRead(ti, NARROW_LIMIT_LINES)) return whole;
  const full = resolve(baseCwd, ti.file_path);
  const range = isRange(ti) ? ti : {};
  const { fits, over } = scanRange(full, range, MAX);
  if (!over) return { ...whole, allow: true };
  return { ...whole, fits, from: Math.max(1, Number(range.offset) || 1), range: isRange(ti) };
}

function decide(input) {
  const { tool_name: tool, tool_input: ti = {}, cwd } = input;
  const baseCwd = cwd || process.cwd();
  if (tool === 'Read') {
    return evaluateRead(ti, baseCwd);
  }
  if (tool === 'Bash' || tool === 'PowerShell') {
    const targets = shellDumpFiles(ti.command);
    if (targets.length === 0) return null;
    const allowed = new Map();
    for (const { file, relCwd } of targets) {
      try {
        const result = evaluateFile(inShell(baseCwd, relCwd, file), baseCwd);
        if (!result) continue;
        if (!result.allow) return result;
        allowed.set(result.file, result);
      } catch { /* missing file: try the next target */ }
    }
    // Each file is small enough on its own, but one command returns them all.
    const list = [...allowed.values()];
    const bytes = list.reduce((t, r) => t + r.bytes, 0);
    if (list.length > 1 && bytes > MAX) return { file: list[0].file, count: list.length, bytes, allow: false };
    return list.at(-1) || null;
  }
  return null;
}

function denyText({ file, bytes, hint, count, fits, from, range }) {
  const kb = Math.round(MAX / 1024);
  // Only a denied range gets the exact number: on a whole-file deny it makes the model read right up to the limit.
  const size = fits === 0
    ? `Line ${from} alone is over ${kb} KB: use \`grep -o\` or \`sed -n '${from}p' <file> | cut -c1-2000\`.`
    : fits && range ? `From line ${from}, limit <=${fits} stays within ${kb} KB.` : null;
  if (range) return [`Read guard: this range of ${file} is over ${kb} KB and was not read.`, size, 'Or find the lines first: `grep -n <pattern> <file>`.'].join(' ');
  const what = count ? `${count} files (${file}, ...) cannot be dumped whole in one command` : `${file} cannot be read whole`;
  return [
    `Read guard: ${what} (${Math.round(bytes / 1024)} KB, ~${Math.round(bytes / 4)} tokens).`,
    hint ? `Policy (blocklist): ${hint}` : null,
    `Narrow read: \`grep -n <pattern> <file>\` then Read with offset/limit (limit <=${NARROW_LIMIT_LINES}); for JSON,`,
    "`node -e \"const d=require('<file>');console.log(JSON.stringify(d.<key>))\"`.",
    size,
  ].filter(Boolean).join(' ');
}

// JSONL event log, trimmed to the last LOG_KEEP_LINES once it passes LOG_MAX_LINES. Fail open.
function logEvent(event) {
  try {
    mkdirSync(STATE, { recursive: true });
    appendFileSync(LOG_FILE, `${JSON.stringify(event)}\n`, 'utf8');
    const all = readFileSync(LOG_FILE, 'utf8').split('\n').filter(Boolean);
    if (all.length > LOG_MAX_LINES) writeFileSync(LOG_FILE, `${all.slice(-LOG_KEEP_LINES).join('\n')}\n`, 'utf8');
  } catch { /* logging never breaks the hook */ }
}

try {
  const input = JSON.parse(readFileSync(0, 'utf8'));
  if (input.hook_event_name === 'SessionStart') {
    if (input.source === 'compact') resetSession(input.session_id);
    process.exit(0);
  }
  let d = decide(input);
  let ceilingReason = null;
  // A subagent shares the session_id but has its own context: only the main context has a ceiling.
  if ((!d || d.allow) && !input.agent_id) {
    try {
      const c = ceilingDecision(input.session_id, reads(input.tool_name, input.tool_input || {}, input.cwd || process.cwd()));
      if (c) { d = { file: c.file, bytes: c.estimate, allow: false }; ceilingReason = ceilingText(c); }
    } catch { /* ceiling error: fail open without touching the base rule */ }
  }
  if (d) {
    logEvent({
      ts: new Date().toISOString(),
      tool: input.tool_name,
      path: d.file,
      bytes: d.bytes ?? null,
      decision: d.allow ? 'allow' : 'deny',
      ...(ceilingReason ? { reason: 'ceiling' } : {}),
    });
    if (!d.allow) {
      process.stdout.write(JSON.stringify({
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: ceilingReason || denyText(d),
        },
      }));
    }
  }
} catch { /* fail open */ }
process.exit(0);
