# opencode-destructive-guardrails

OpenCode plugin that intercepts dangerous shell commands through `ctx.permission.hook("evaluate")`: catastrophic
commands are **blocked**, other risky commands are put in **ask** mode with a message in the permission prompt.
Safe commands are left untouched.

## Screenshots

![Confirmation prompt for a dangerous command](screen/ask.png)

![Blocked command](screen/blocked.png)

![Plugin settings in OpenCode Desktop](screen/options.png)

## Install

```sh
opencode plugin add opencode-destructive-guardrails
```

Or in `~/.config/opencode/opencode.json`:

```json
{
  "plugins": ["opencode-destructive-guardrails"]
}
```

## What it detects

**Blocked (`deny`)**

- `rm` on `/`, `/*`, `~`, `~/*`, `$HOME`, `${HOME}`, `/home/<user>`, and system directories (`/etc`, `/usr`,
  `/var`, `/boot`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/opt`, `/root`, `/dev`, `/proc`, `/sys`, `/home`, `/mnt`,
  `/srv`, `/media`) or their `*`
- `dd`, `shred`, `wipefs`, `mkfs*` on block devices (`/dev/sd*`, `/dev/nvme*`, ...) and `> /dev/sd*` redirects
- SQL: `DROP DATABASE`, `DROP KEYSPACE`, `db.dropDatabase()`

**Asks for confirmation (`ask`)**

- `rm` on `.git`, `node_modules`, `package.json`, `package-lock.json`, `.`, `..`, `*`, `./*`
- SQL: `DROP TABLE/SCHEMA/VIEW`, `TRUNCATE`, `DELETE FROM` without `WHERE`, `ALTER TABLE ... DROP COLUMN`,
  `FLUSHALL`/`FLUSHDB`
- git: `push --force`/`-f` (not `--force-with-lease`), `reset --hard`, `clean -f*`, `branch -D`, `checkout -- .`,
  `restore .`, `stash drop/clear`, `filter-branch`, `reflog expire`
- system/container/cloud: `chmod 777 /`, `chown -R ... /`, `kill -9 -1`, `shutdown`/`reboot`/`poweroff`/`halt`,
  `docker rm -f`, `docker ... prune`, `kubectl delete`, `terraform destroy`, `aws s3 rm --recursive`,
  `aws ec2 terminate-instances`
- network: `curl`/`wget ... | sh/bash`, `iptables -F`, `ufw reset`
- `>` overwrites of `/etc/*`, `~/.env`, `~/.bashrc`, `~/.zshrc`, `~/.profile`, `~/.ssh/*`, `.env`, `.git/config`
  (`>>` append is not touched)

## Command `/guardrails`

- `/guardrails status` — current state, config path and user rule counts
- `/guardrails off` — disables the plugin (writes `"enabled": false` in the config; OpenCode's own `deny` rules stay)
- `/guardrails on` — re-enables the plugin
- `/guardrails toggle` — flips the state

The confirmation is posted as a synthetic message in the session. Changes apply immediately: the config is re-read on
every evaluation.

## Desktop parts

The package also exports a GUI part (`./gui-experimental`) for OpenCode Desktop:

- When a command is blocked (`deny`), the server part emits the `rpc.opencode-destructive-guardrails.blocked` event and
  the GUI part shows an error toast with the block message.
- A settings page (**Settings → Destructive guardrails**) edits the `enabled` switch and the `allow` / `ask` / `deny`
  regex lists (one pattern per line, via an edit dialog per list). Saving is validated server-side: an invalid regex
  is reported and nothing is written. The built-in rules are also listed there, grouped by category.
- The user lists can be shared as JSON: **Copy JSON** / **Download JSON** export `{ "allow": [], "ask": [], "deny": [] }`,
  and **Import…** loads such a file (paste, clipboard or file picker) and merges it with the current lists or replaces
  them.

If the GUI part is not loaded, the permission check keeps working as usual.

## User rules

Optional config file: `~/.config/opencode/opencode-destructive-guardrails.json` (respects `XDG_CONFIG_HOME`):

```json
{
  "enabled": true,
  "allow": ["rm\\s+-rf\\s+node_modules(\\s|$)"],
  "ask": ["npm\\s+publish"],
  "deny": ["kubectl\\s+delete\\s+namespace\\s+prod"]
}
```

- `enabled`: `false` disables the plugin (default `true`; only `false` turns it off).
- Values are JavaScript regexes, always case-insensitive. One pattern per line/string: `\s` matches a space, `\.` a
  literal dot, `^`/`$` anchor to the start/end of the command. The built-in patterns shown in the Desktop settings page
  can be copied from there and adapted into your own lists.
- Order: `allow` (wins over everything, including built-in `deny`) → user `deny` → built-in `deny` → built-in `ask` →
  user `ask`. A user `ask` cannot downgrade a `deny`.
- To opt out of a built-in `deny` rule (or narrow it), add an `allow` pattern matching that command — for example the
  built-in's own pattern copied from the Desktop settings page, or a narrower version such as
  `\bDROP\s+DATABASE\s+testdb\b`. Note `allow` also wins over your own `deny` rules.
- Invalid regex: error in the server log, the pattern is ignored, the others stay active.
- Missing file or invalid JSON: only built-in rules apply (invalid JSON is reported in the log).

## Limits

- It inspects the text of commands the model runs through the shell tool: commands run outside OpenCode, or scripts
  generated and executed later, are only seen as the script invocation.
- SQL matching is textual: even `grep "DROP DATABASE"` is blocked; add an `allow` pattern if you need it.
- Regexes run on the full command (heredocs and strings included), so `echo "DROP TABLE x"` asks for confirmation.
- In `opencode run` (headless) there is nobody to ask: `ask` commands are rejected.

## Development

```sh
bun test
```
