# claude-read-guard

<img src="https://github.com/kutuplabs.png?size=96" width="48" alt="Kutup Labs"> **By Kutup Labs** · free and open source

A [Claude Code](https://docs.claude.com/en/docs/claude-code/hooks) `PreToolUse` hook that keeps large files out of the context window.

- **Whole-file guard.** A `Read` that would return more than 20 KB is denied, for a whole file and for an `offset`/`limit` range alike: 60 long lines can be 30 KB. So is a bare dump in `Bash` / `PowerShell`, also when several smaller files add up to more than the limit: `cat X`, `cat A B`, `type X`, `Get-Content X`, `gc X`, including chained forms such as `cd dir && cat X`. The deny message tells the model how to read narrowly instead (`grep -n`, `sed -n 'A,Bp'`, `Read` with `offset`/`limit`).
- **Session ceiling.** The hook sums the bytes each session reads. After 120 KB, any further read estimated above 4 KB is denied and the model is told to delegate exploration to a subagent. A subagent has its own context, so its reads are not counted and the ceiling does not apply to it; the whole-file guard does. The sum starts again after a compaction. The ceiling never blocks reads of <= 200 lines, `grep`, or `Edit`/`Write`.
- **Fail open.** Any error (bad input, missing file, unwritable state) means allow. Binary and image extensions are ignored.

No dependencies. Node 18+.

## Sample output

What Claude Code receives when it tries to read a 39 KB file whole (real hook output, path shortened):

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Read guard: /tmp/demo/big.log cannot be read whole (39 KB, ~10000 tokens). Narrow read: `grep -n <pattern> <file>` then Read with offset/limit (limit <=500); ..."}}
```

## Does it save anything?

It depends on the task. I ran four tasks with and without the plugin, 8 runs each, on Claude Code 2.1.354 with Sonnet. The files come from js-yaml 4.3.0 and eslint-plugin-import. All 64 answers were correct.

| Task | Cost without | Cost with | Context at the end |
| --- | --- | --- | --- |
| Explain one part of a 50 KB source file | $0.154 | $0.086 | 50k -> 31k tokens |
| Find and fix a bug in the same file | $0.099 | $0.067 | 38k -> 28k tokens |
| Find one entry in a 116 KB changelog | $0.049 | $0.050 | 28k -> 29k tokens |
| Read a 30 KB file completely and list every function | $0.117 | $0.130 | 42k -> 42k tokens |

So it helps when Claude would load a big file to use a small part of it. It does nothing when Claude searches anyway, and it costs about 11% more when you really need the whole file, because the read is split into parts. It also takes a few more turns: three of the four tasks took 2 to 5 seconds longer.

The table was measured with 0.1.3, which counted lines: any range of up to 500 lines passed. Since 0.1.4 the size of the range counts. In 2,131 such reads from my own sessions, 51 returned more than 20 KB and made up 20% of the text; those are now denied. When Claude was asked to read 400 lines of a 49 KB README with long lines at once, 0.1.4 denied it, and Claude read a smaller part and searched: $0.172 -> $0.135, but 10 seconds instead of 5 (3 runs each, all answers correct). On four other tasks, two of them like those in the table, both versions cost the same within 5% (4 or 5 runs each).

Claude Code has its own read limits, but they are much higher: in 2.1.354 a 50 KB file is still read whole.

## Examples

Nothing to call; it works in the background. Prompts where you will see it act, in a project with files over 20 KB:

- "Explain how `src/parser.js` handles comments." The whole-file read is denied, Claude searches and reads that part.
- "Show me what is in `server.log`." `cat server.log` is denied, Claude looks at a slice.
- "Read `src/parser.js` completely and list every function." Claude reads it in parts of up to 20 KB.

## Install

In Claude Code 2.1.275 or later:

```
/plugin install read-guard --marketplace kutuplabs/claude-read-guard
```

From a terminal (2.1.292 or later): `claude plugin install read-guard --marketplace kutuplabs/claude-read-guard`. Then start a new session. To remove it: `claude plugin uninstall read-guard`.

To see it work, ask Claude to read a file larger than 20 KB whole: the read is denied and Claude searches the file instead.

### Manual install

Use this instead of the plugin, not together with it.

```
git clone https://github.com/kutuplabs/claude-read-guard
```

Then add the hook to `.claude/settings.json` (project) or `~/.claude/settings.json` (user). Replace `/path/to` with the full path of the folder; on Windows write it with forward slashes, e.g. `C:/tools/claude-read-guard/hook.mjs`. If the file already has a `hooks` section, merge the entries into it.

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Read|Bash|PowerShell",
        "hooks": [{ "type": "command", "command": "node \"/path/to/claude-read-guard/hook.mjs\"" }]
      }
    ],
    "SessionStart": [
      {
        "matcher": "compact",
        "hooks": [{ "type": "command", "command": "node \"/path/to/claude-read-guard/hook.mjs\"" }]
      }
    ]
  }
}
```

Start a new session. The `SessionStart` entry only resets the session sum after a compaction.

## Configuration (environment variables)

| Variable | Default | Meaning |
| --- | --- | --- |
| `READ_GUARD_MAX_KB` | `20` | Largest amount one `Read` or shell dump may return |
| `READ_GUARD_SESSION_KB` | `120` | Read bytes per session before wide reads are denied |
| `READ_GUARD_STATE_DIR` | `<os tmpdir>/claude-read-guard` | Where `sessions.json` and the `read-guard.jsonl` event log live |
| `READ_GUARD_BLOCKLIST` | unset | Path to a JSON file `{ "<path suffix>": "<hint>" }`; matching files above 8 KB are only read with a `limit` of up to 500 lines, and the hint is shown on deny |

Blocklist example:

```json
{ "data/items.json": "Query one item by id with node -e instead of reading the file." }
```

## What it runs and stores

One Node script, `hook.mjs`, runs before each `Read`, `Bash` and `PowerShell` call and after a compaction. It makes no network requests and does not change your files or permission settings. It writes two files in `READ_GUARD_STATE_DIR`: read totals per session ID, and a log with the time, tool name, file path, size and decision. File contents and commands are not stored. Delete the folder whenever you like.

## Test

```
node --test
```

## Limits

- Shell parsing is a heuristic: it catches bare file dumps. Anything with a pipe, a redirect other than dropping stderr, `$`, backtick or a limiting flag is let through, and other readers (`less`, `python -c`, `head -c 1000000`) are not detected.
- The session ceiling counts estimated bytes from file sizes, not real tokens, and does not see output of other tools.
- Session totals expire after 12 hours; the event log keeps the last 1,500-2,000 lines.
- Hook input and output follow the Claude Code hook contract at the time of writing; check the hooks documentation if a release changes it.

## Price

| Edition | Price |
|---|---|
| This repository (MIT) | Free |

## More from Kutup Labs

Other tools: [github.com/kutuplabs](https://github.com/kutuplabs). Turkish finance and regulation data APIs: [apify.com/kutuplabs](https://apify.com/kutuplabs).

## License

MIT
