# claude-read-guard

<img src="https://github.com/kutuplabs.png?size=96" width="48" alt="Kutup Labs"> **By Kutup Labs** · free and open source

A [Claude Code](https://docs.claude.com/en/docs/claude-code/hooks) `PreToolUse` hook that keeps large files out of the context window.

- **Whole-file guard.** `Read` of a file above 20 KB without a narrow `limit` (<= 500 lines) is denied. So is a bare dump in `Bash` / `PowerShell`, also when several smaller files add up to more than the limit: `cat X`, `cat A B`, `type X`, `Get-Content X`, `gc X`, including chained forms such as `cd dir && cat X`. The deny message tells the model how to read narrowly instead (`grep -n`, `sed -n 'A,Bp'`, `Read` with `offset`/`limit`).
- **Session ceiling.** The hook sums the bytes each session reads. After 120 KB, any further read estimated above 4 KB is denied and the model is told to delegate exploration to a subagent. A subagent has its own context, so its reads are not counted and the ceiling does not apply to it; the whole-file guard does. The sum starts again after a compaction. Reads of <= 200 lines, `grep`, and `Edit`/`Write` are never blocked.
- **Fail open.** Any error (bad input, missing file, unwritable state) means allow. Binary and image extensions are ignored.

No dependencies. Node 18+.

## Sample output

What Claude Code receives when it tries to read a 39 KB file whole (real hook output, path shortened):

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Read guard: /tmp/demo/big.log cannot be read whole (39 KB, ~10000 tokens). Narrow read: `grep -n <pattern> <file>` then Read with offset/limit (limit <=500); ..."}}
```

## Install

In Claude Code 2.1.275 or later:

```
/plugin install read-guard --marketplace kutuplabs/claude-read-guard
```

From a terminal: `claude plugin install read-guard --marketplace kutuplabs/claude-read-guard`. Then start a new session. To remove it: `claude plugin uninstall read-guard`.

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
| `READ_GUARD_MAX_KB` | `20` | Largest file that may be read whole |
| `READ_GUARD_SESSION_KB` | `120` | Read bytes per session before wide reads are denied |
| `READ_GUARD_STATE_DIR` | `<os tmpdir>/claude-read-guard` | Where `sessions.json` and the `read-guard.jsonl` event log live |
| `READ_GUARD_BLOCKLIST` | unset | Path to a JSON file `{ "<path suffix>": "<hint>" }`; matching files get a stricter 8 KB limit and the hint is shown on deny |

Blocklist example:

```json
{ "data/items.json": "Query one item by id with node -e instead of reading the file." }
```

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
