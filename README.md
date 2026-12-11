<div align="center">

<img src="assets/logo.svg" width="96" alt="Passkey for AI logo"/>

# Passkey for AI

**Put your fingerprint between Claude Code and the actions that can hurt you.**

A tiny native hook that blocks dangerous tool calls outright and asks for Touch ID before risky ones.<br/>
Payments by default. Pushes, deploys and deletes if you opt in. You decide with a finger, never a typed password.

[![macOS](https://img.shields.io/badge/macOS-12%2B-000?logo=apple&logoColor=white)](#requirements)
[![Swift](https://img.shields.io/badge/Swift-single%20file-F05138?logo=swift&logoColor=white)](src/passkey.swift)
[![Claude Code](https://img.shields.io/badge/Claude%20Code-PreToolUse%20hook-D97757)](https://docs.claude.com/en/docs/claude-code/hooks)
[![Tests](https://github.com/shreyvaughn/passkey-for-ai/actions/workflows/test.yml/badge.svg)](https://github.com/shreyvaughn/passkey-for-ai/actions/workflows/test.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

[Quick start](#quick-start) · [Two modes](#two-modes) · [Presets](#presets) · [Write a rule](#write-your-own-rules) · [Security model](#security-model) · [FAQ](#faq)

<br/>

<img src="assets/dialog.svg" width="440" alt="The Touch ID dialog: Claude in acme-shop wants to create a payment link for $100.00 (LIVE)."/>

</div>

<br/>

## Why

Coding agents now hold real keys: Stripe, GitHub, your cloud, your database. Permission prompts in the terminal help, but the agent's own session can answer them, a prompt injection can talk it into things, and "allow always" is one click away.

Passkey for AI moves the decision to hardware. Every risky call becomes a macOS Touch ID sheet that says, in plain words, what Claude is about to do. Things you never want an agent to do are blocked with no prompt at all.

<div align="center">
<img src="assets/terminal.svg" width="720" alt="Terminal: a refund is blocked, a payment link asks for Touch ID, a push passes inside the approval window, npm test runs normally."/>
</div>

## Quick start

```bash
curl -fsSL https://passkeyforai.com/install | sh
```

```bash
~/.claude/passkey/bin/passkey test-dialog
```

Passkey for AI is free and open source. The command downloads the compiled release for macOS 12 or later, checks its sha256 against `latest.json` before it unpacks anything, and runs `install.sh` from it. It needs no Xcode tools and must not be run with sudo. Pass options after `sh -s --`, for example `curl -fsSL https://passkeyforai.com/install | sh -s -- --presets git --hardened`.

### Build from source

You need the Xcode Command Line Tools (`xcode-select --install`).

```bash
git clone https://github.com/shreyvaughn/passkey-for-ai.git
cd passkey-for-ai
bash tests/run.sh   # builds a test binary and runs the suite (needs Node.js)
./install.sh        # compiles src/passkey.swift and installs it
```

Run `install.sh` yourself in a terminal. `bash scripts/build-release.sh` makes the same universal tarball that the download serves, in `dist/`.

The installer lists the presets and asks about each one. `git` is recommended and on by default; everything else stays off unless you say yes. Then it asks for Touch ID once to approve your choice. Restart Claude Code. That's it.

<details>
<summary><b>Install options</b></summary>

<br/>

| Flag | What it does |
|---|---|
| `--presets git,stripe` | Skip the questions and turn on exactly these presets (`--presets none` for only the built-in guard) |
| `--mode window` | One Touch ID opens a window per Claude session (see [Two modes](#two-modes)) |
| `--window-minutes 30` | Window length, 1 to 120 minutes (default 15) |
| `--hardened` | Root-owned binary in `/usr/local/libexec/passkey` and config in `/usr/local/etc/passkey`. Claude cannot edit either without your password. **Recommended.** |

The installer asks for Touch ID once, to approve your config (see [Config approval](#config-approval)). Re-running the install command installs the current release, refreshes the presets and asks before it changes your `config.json`. The first run backs up `~/.claude/settings.json` to `settings.json.bak-passkey` before changing it, and leaves your other hooks alone.

</details>

## How it decides

```mermaid
flowchart LR
    A[Claude wants to<br/>run a tool] --> B{Any <b>block</b><br/>rule matches?}
    B -- yes --> X[Blocked<br/>no prompt]
    B -- no --> C{Any <b>auth</b><br/>rule matches?}
    C -- no --> OK[Runs normally]
    C -- yes --> W{Window mode,<br/>window open,<br/>not always_ask?}
    W -- yes --> OK
    W -- no --> T[Touch ID]
    T -- approved --> OK
    T -- cancelled --> X
```

Block always wins. A call that matches nothing runs untouched, so normal coding stays fast. Every decision goes to `~/.claude/passkey/audit.log`.

**It never locks you out.** If the config is broken, or was changed without your Touch ID, passkey keeps enforcing the rules you approved last (or the built-in Stripe rules, if you never approved any), adds whatever the current files ask for, and drops to per-call mode. Everything that matches no rule keeps running. `passkey status` tells you what is going on, and `passkey approve` fixes it.

## Two modes

|  | **per-call** (default) | **window** |
|---|---|---|
| Touch ID | Every matching call | First matching call, then none for N minutes |
| Scope of an approval | That one call | That Claude session only. Other sessions still ask. |
| Good for | Money, production, anything rare | Long sessions with many small routine actions |
| Block rules | Always block | Always block |
| `always_ask` rules | Ask | Still ask every time |
| Close early | n/a | `passkey lock` |

Switch any time in `~/.claude/passkey/config.json`:

```json
{
  "mode": "window",
  "window_minutes": 15,
  "presets": ["stripe", "git", "publish"]
}
```

<details>
<summary><b>How the window is protected</b></summary>

<br/>

An approval writes a token `expiry hmac` to `~/.claude/passkey/state/`. The HMAC key is 256 random bits in a mode-600 file next to it, created on first use. The built-in guard blocks Claude from reading, searching, editing or deleting that folder, and the installer adds a matching `Read` deny rule to Claude Code's own permissions. The token is bound to the Claude session id and checked in constant time, and an expiry further out than the configured window is rejected. So Claude can delete a token (which only closes the window), but it cannot write one that opens it.

</details>

## Free, and one paid plan

Everything that runs on your Mac is free and open source under Apache-2.0: the built-in guard, all four presets, your own rules, both modes and the hardened install. There is no license to buy or install.

**Team** is the one paid plan. It is a hosted service for companies, billed per seat each month: one audit log for every Mac, approval from a phone, two-person approval and a shared signed policy. The hosted Team service and website are closed source. The Mac client that talks to it is in this repository. Details: https://passkeyforai.com/team-guide

### Team

Team adds a signed policy from your admin, audit shipping and extra approval channels. A Mac without Team does none of this: with no `team/team.json` and no managed preference, passkey makes no network calls and behaves exactly as before.

```bash
passkey team join <member key>     # join with a key from your admin (pkm_...)
passkey team enroll <token>        # enroll with a team enrollment token (pke_...) and get a key
passkey team sync                  # fetch the license and policy now, ship the audit log
passkey team status                # team, license, policy version and what is sent
passkey team leave                 # remove the team files from this Mac
```

What Team stores is in `~/.claude/passkey/team/` (`team.json`, `license.json`, `policy.json`, `ship.offset`). The built-in guard covers that folder like the approval record: Claude cannot read or edit it, and `passkey team join`, `enroll` and `leave` cannot be run from a Claude shell.

**Privacy.** With Team enrolled, passkey sends the audit log lines (the action summary, rule name, decision, session id and time), the device name and the version to passkeyforai.com, plus approval requests. It never sends file contents, command output or prompts. A Mac without Team sends nothing. Lines written before you joined stay on your Mac; shipping starts at the join. An admin can switch shipping off in the policy.

**License.** A Team license comes with each sync, is checked offline against a public key built into the program and is cached in `team/license.json`. If the team ends, the cached license keeps working until its own end date. After that the team policy stops applying and your local config runs as before.

**Policy.** The admin's policy is signed. passkey checks the signature and that it names your team before it applies, and it ignores and logs (`TEAM-POLICY-REJECTED`) anything else, including a file edited on disk. A policy only adds protection: extra rules and presets, `always` instead of a window, and a shorter window. It never switches anything off or loosens a local setting.

**Sync.** The hook starts a background sync at most once an hour, after it has made its decision, so it never delays an approval. A Mac that cannot reach the server keeps using the cached license and policy.

**Managed enrollment (MDM).** To enroll a fleet, push the managed preference domain `com.passkeyforai.passkey` with the string key `TeamEnrollToken` set to the team enrollment token. The next sync on that Mac enrolls it under the name `user@host`. Only a managed (forced) preference counts; a value a user sets in their own preferences does not enroll a Mac.

**Approval channels.** The policy sets how a covered action is approved:

| Channel | Behavior |
|---|---|
| `touchid` | Touch ID on this Mac (the default) |
| `touchid_or_phone` | Touch ID, or an approval from a team approver's phone. The first answer wins; a phone denial denies. With no approver or no network it falls back to Touch ID alone. |
| `two_person` | Touch ID on this Mac and an approval from a second person on a phone. Both are needed. Either missing, no approver or no network denies. No approval window opens. |

Phone approvals and the wait for them finish inside passkey's 55 second approval clamp. The audit log records `APPROVED-PHONE`, `APPROVED-TWO` and `DENIED-PHONE` for these.

## Presets

Presets live in `presets/` and are switched on by name. Each one is a short JSON file you can read in a minute.

<details>
<summary><b>built-in guard</b> &nbsp; always on, not a preset</summary>

<br/>

It fires on what a tool call does, not on what it says. Naming passkey in a commit message, listing its folder, reading its config, grepping a repo for "passkey" or running `passkey status` all pass. Shell commands are read the way the shell reads them (quotes, escapes, variables, `cd`, globs, redirects, heredocs, pipes, and wrappers such as `sudo`, `env`, `xargs` and `find -exec`), so the guard knows which paths a command writes, deletes or reads.

| Action | What |
|---|---|
| block | Changing or deleting the installed gate (`~/.claude/passkey`, `/usr/local/etc/passkey`, `/usr/local/libexec/passkey`) by Edit, Write, shell or MCP tool |
| block | Reading, copying, linking, archiving, staging in git, serving over HTTP, uploading or searching the signing key and approval record in `~/.claude/passkey/state` |
| block | Running `passkey approve`, `install-hook`, `uninstall-hook`, `uninstall` or `seal` from Claude, or stopping passkey with `kill`, `pkill`, `killall` or `launchctl` |
| block | While a Touch ID sheet is open: any command that can stop a process (`kill`, interpreters, `eval`, `bash -c` and similar). Plain commands still run. |
| block | Hook input that cannot be read (including a `Bash` call with no command text), or nesting too deep to check |
| ask, always | Changing any `.claude/settings.json` or `settings.local.json`, or the managed settings in `/Library/Application Support/ClaudeCode`, by tool, shell or MCP tool. That is how a hook gets removed, so removal needs your finger. Reading settings passes. |
| ask, always | Starting Claude Code without your settings (`claude --setting-sources` without `user`, `claude --settings`, `CLAUDE_CONFIG_DIR`, `launchctl setenv CLAUDE_CONFIG_DIR`) |

</details>

<details>
<summary><b>stripe</b> &nbsp; Stripe MCP, Stripe CLI and <code>api.stripe.com</code></summary>

<br/>

| Action | What |
|---|---|
| block | Refunds, payouts, transfers, top-ups, credit notes, disputes, deletes, coupons, API keys, webhooks, connected accounts, bank accounts, Treasury, Issuing |
| block | Any amount over $1,000 (any field with "amount" in its name above 100000 cents, including JSON packed in strings). An amount it cannot read also blocks. Edit the limit to fit your business. |
| block | Live secret keys (`sk_live_`, `rk_live_`) in shell commands, and tools whose names mean money out, deletes or cancellations |
| ask, always | Customer-facing actions (finalize, send, payment links, checkout, subscriptions, void, quotes), even inside a window |
| block | Account creation and account permission tools |
| ask | Everything else that touches the account, including reads. The dialog says what and how much: *create a payment link for $100.00 (LIVE)* |
| pass | Docs search and API schema lookups |

</details>

<details>
<summary><b>git</b></summary>

<br/>

| Action | What |
|---|---|
| block | Force push to `main` or `master` (`--force`, `-f`, `+ref`), deleting it, or any `--mirror` push |
| ask | A push to `main` or `master`, a push of `HEAD`, `@`, a glob or `--all`, a push that names no branch (`git push`, `git push origin`), and git aliases that push. Pushing a named branch passes |

</details>

<details>
<summary><b>publish</b></summary>

<br/>

| Action | What |
|---|---|
| ask, always | `npm`/`pnpm`/`yarn publish`, `cargo publish`, `twine upload`, `vercel --prod`, `fly deploy`, `wrangler deploy`, `gh release create`, `terraform apply`, `kubectl apply/delete` |

</details>

<details>
<summary><b>shell-danger</b></summary>

<br/>

| Action | What |
|---|---|
| block | `rm -rf` of `/`, `~` or your home folder, `diskutil erase`, `mkfs` |
| ask | Any other recursive `rm` |
| ask, always | `sudo`, `DROP DATABASE/SCHEMA/TABLE`, `TRUNCATE TABLE`, `docker compose down -v`, `docker volume rm` or `prune` (in the shell or any MCP tool) |

</details>

## Write your own rules

Add rules to `"rules"` in your config, or drop a new file into `presets/`.

```json
{
  "name": "prod-db-writes",
  "tool": "mcp__supabase__execute_sql",
  "field": "query",
  "pattern": "\\b(insert|update|delete)\\b",
  "not_pattern": "^\\s*select\\b",
  "action": "auth",
  "always_ask": true,
  "describe": { "*": "write to the production database: {value}" }
}
```

<details>
<summary><b>All rule fields</b></summary>

<br/>

| Field | Meaning |
|---|---|
| `name` | Shown in the audit log and block message |
| `tool` | Regex, must match the whole tool name (case-insensitive). `Bash`, `Edit`, `mcp__stripe__.*` |
| `field` | Dot path inside the tool input to test. Default: the command for `Bash`, otherwise the whole input as JSON |
| `pattern` | Regex, or a list of regexes that must all match |
| `scope` | `"command"` makes every pattern match inside one command the shell runs, with commit messages, `echo`, `grep` and PR text left out. Default: the whole command text |
| `not_pattern` | Regex that cancels the match |
| `max` | `{ "keys": ["amount"], "limit": 100000 }` matches if any number under those keys, at any depth, is above the limit |
| `action` | `block` or `auth` |
| `reason` | Text for the block message |
| `describe` | Map from field value to dialog text. Keys can be exact, a prefix like `Get*`, or `*`. Use `{value}` and `{tool}` |
| `amount` | `{ "keys": ["amount"], "divisor": 100, "prefix": "$" }` appends "for $X.XX" to the dialog |
| `live_flag` | Input key holding a boolean; appends "(LIVE)" or "(test)" |
| `always_ask` | Ask even inside an open window |

Check a config with `passkey check-config`. A broken config, or one with a wrong type anywhere, does not lock you out: passkey falls back to the rules you approved last, as described in [How it decides](#how-it-decides).

After you edit the config or a preset, run `passkey approve` in your own terminal. It prints every file with its hash, marks the ones that changed since the last approval (a tampered record shows every file as unknown), lists each rule, and then asks for Touch ID. Until you approve, new rules already apply, but removed rules and window mode do not take effect.

</details>

## Commands

| Command | What it does |
|---|---|
| `passkey status` | Config path, approval state, mode, presets, rule counts, open windows |
| `passkey lock` | Close every approval window now |
| `passkey check-config` | Validate config and presets |
| `passkey approve` | Approve config or preset changes with Touch ID (user installs). `seal` is an alias. |
| `passkey test-dialog` | Show a Touch ID prompt to confirm the sensor works |
| `passkey install-hook <path>` | Register the hook and approve the config. The Touch ID prompt names the binary path and the settings file. |
| `passkey uninstall-hook` | Remove the hook. Needs Touch ID. |
| `passkey builtin stripe` | Print the built-in Stripe fallback rules |
| `passkey team join`, `enroll`, `sync`, `status`, `leave` | Team plan: join, sync the license and policy, show status, leave (see Free, and one paid plan) |

## Security model

**What it is:** a guardrail that turns risky agent actions into a deliberate human act, with a readable description and a hardware check.

**What it is not:** a sandbox. Hooks run as you. Pattern rules over shell commands can be dodged by a determined process (an obfuscated command, a script written first and run later, a tool the presets do not know). Treat Passkey for AI as one layer.

**Shell rules cover terminal tools too.** MCP tools that type a command into a shell (for example a desktop app's `run_in_terminal`) get the `Bash` rules as well as their own. A hook stopped by a catchable signal blocks the call. `SIGKILL` cannot be caught, so while a Touch ID sheet is open the guard refuses any command that can stop a process: `kill` and its relatives, and commands it cannot see into (interpreters, `eval`, `bash -c`, `xargs`, `find -exec`).

<a id="config-approval"></a>
**What the shell check cannot see.** The guard fires on actions, not mentions: a command that only names passkey (`echo`, `grep`, `ls`, `cat` of the config) passes, and one that changes, deletes, stops, serves or reads its secrets is caught. It reads a command's words, not the contents of script files. `bash x.sh` and `python3 x.py` are checked on their arguments only, and work split across two tool calls (write a script, then run it) is not linked. Inline code is checked as text, so a path built at run time (string joins, base64, `$(rev ...)`) is not seen. Extended globs (`?(a|b)`, zsh `^x`) and unknown variables in a passkey path are treated as touching passkey. The git rules read each command the shell runs and leave out the text after the subcommand of `git commit` and similar, `gh pr create` and similar, and `echo`, `grep` and `cat`, so naming a force push there passes. Variable assignments, `git -c` options and every other command keep all their words, so `ssh host "git push -f origin main"` and `bash -c` are still caught. The publish and shell-danger rules match the command text on purpose, so a quoted `"rm -rf"` inside a commit message can still ask. Unicode lookalike paths and processes killed from outside a tool call are out of scope. Hardened mode is the backstop for what a same-user check cannot see.

**Config approval.** In a user install, Claude runs as the same user that owns the config. So `passkey approve` (Touch ID) stores a signed record of `config.json` and every preset it loads, including a copy of their bytes. Each file is read once, symlinks are refused, and the bytes it parses are the bytes it hashes. If the live files differ from the record, the hook keeps enforcing the approved copy and adds the live rules on top. So adding a rule works at once, while removing one or switching to window mode needs your finger. No Keychain is involved, so rebuilding the binary never brings up a Keychain prompt. A **user install is a speed bump, not a wall**: the guard blocks the obvious ways in, but a same-user process that writes a script first and runs it later can get around it. `--hardened` moves the binary and config to root-owned folders and checks the owner and permissions of every file and parent folder on each call.

**Timing.** Claude Code gives a hook 75 seconds, and a hook that times out does not block. So Passkey for AI waits at most 15 seconds for another open prompt, gives the Touch ID sheet 45 seconds, and a watchdog blocks the call at 70 seconds no matter what.

What we recommend:

- **Use `--hardened`.** Root-owned config and binary mean Claude cannot edit its own rules.
- **Use restricted API keys.** For Stripe, a [restricted key](https://docs.stripe.com/keys#limit-access) without refund or payout scopes makes the block rules a second line, not the only one.
- **Read `audit.log` now and then**, and check `passkey status` after you edit the config.
- **Prefer MCP tools over shell for sensitive services.** MCP calls have structured inputs, which rules match exactly. Shell commands are free text.
- Touch ID proves you were present, not that you read the dialog. Read it.

Found a gap? Please report it privately, see [SECURITY.md](SECURITY.md).

## Requirements

- macOS with Touch ID (a Mac with a sensor, or a Magic Keyboard with Touch ID). **Touch ID only**: the sheet has no password button, and there is no password fallback. With the lid closed and no Touch ID keyboard, gated actions are refused; everything else keeps running.
- macOS 12 or later.
- Claude Code with hooks support.
- Xcode Command Line Tools (`xcode-select --install`) only to build from source. The one-line install does not need them.

## Uninstall

Run it yourself in a terminal. Removing passkey needs Touch ID: if you do not confirm, nothing is removed. The guard also blocks Claude from running the removal commands.

```bash
~/.claude/passkey/bin/uninstall.sh
```

A hardened install keeps the same script at `/usr/local/libexec/passkey/uninstall.sh`. From a source checkout, `./uninstall.sh` does the same job.

It removes the hook and the install folders, and saves your audit log to `~/passkey-audit-<date>.log`.

## Development

```bash
bash tests/run.sh
```

The test build (`-D TESTING`) fakes Touch ID and the clock, and uses a temp folder, so it never touches your real setup. The suite covers every preset, the built-in guard, known bypass attempts (path tricks, variables, globs, `cd`, `bash -c`, `xargs`, `find -exec`, symlinks, archives, piped code, MCP file tools, SDK calls, packed amounts, terminal tools, quoting and CRLF tricks, extended globs, `~user`, patch and apply, web servers, plist and git readers, Claude CLI flags), commands that only mention passkey and must pass, both modes, token forgery, expiry, config approval and tampering, the no-lockout fallback, lock timeouts, kills during a prompt, the settings merge and the Team plan (signed policy, no loosening, audit shipping, phone and two-person approval, run against a fake server in `tests/fake-team-server.mjs`).

With passkey installed, Claude can work in this repo as usual, but it cannot change the installed copy in `~/.claude/passkey`. Run `./install.sh` from this checkout (it builds from `src/`), or the install command above, yourself to update it.

## FAQ

<details>
<summary><b>Does it slow Claude down?</b></summary>
<br/>
No. Calls that match no rule return in a few milliseconds. Only matching calls wait for you.
</details>

<details>
<summary><b>What happens if I am away from the Mac?</b></summary>
<br/>
The prompt times out after 45 seconds and the call is blocked. Claude gets a message telling it to ask you, then retry.
</details>

<details>
<summary><b>Can Claude approve its own prompt?</b></summary>
<br/>
No. The prompt is a system Touch ID sheet that needs your finger. Claude cannot click it, and there is no password field to type into.
</details>

<details>
<summary><b>Is this a WebAuthn passkey?</b></summary>
<br/>
No. The name is about the feeling: your fingerprint is the key Claude has to ask for. Under the hood it is the same macOS Touch ID check that unlocks your Mac (LocalAuthentication, biometrics only). Nothing is registered with a website and nothing leaves the Mac.
</details>

<details>
<summary><b>Face ID on my iPhone?</b></summary>
<br/>
Not yet. The hook runs on the Mac where Claude Code runs, so the sheet appears there and uses Touch ID. Approving from a phone with Face ID would need a companion app, which is on the list.
</details>

<details>
<summary><b>Does it work with other agents?</b></summary>
<br/>
It speaks the Claude Code hook protocol (JSON on stdin, exit code 2 to block). Any tool that uses the same protocol can call <code>passkey hook</code>.
</details>

<details>
<summary><b>Linux or Windows?</b></summary>
<br/>
Not yet. The rule engine is portable; the Touch ID prompt is macOS-only today.
</details>

<br/>

<div align="center">

[Apache-2.0](LICENSE). The name Passkey for AI and the logo are trademarks of OsmoSync LLC, see [TRADEMARKS.md](TRADEMARKS.md). Not affiliated with or endorsed by Anthropic.

</div>
