# claudes

Run Claude Code on several accounts as one. `claudes` shows every account's usage, starts each session on an account with room, the one whose weekly limit resets first, and moves a session to another account when a usage limit stops it, or when the account is refused: its seat or login taken away. The session continues in the same conversation, permission mode, model and folder. When every account is at a limit, it starts all the same on the one whose limit resets first, and waits there.

```
$ claudes ls
ACCOUNT           AUTOSWITCH  5-HOUR                             WEEKLY
ali@example.com   on             0%  ░░░░░░░░░░                   100%  ██████████  ↻ Wed 16:00     at its weekly limit until Wed 16:00
work@example.com  on            11%  █░░░░░░░░░  ↻ 14:30           30%  ███░░░░░░░  ↻ Mon 21:00     1 session · ← next
```

## Requirements

- Linux (WSL included) or macOS. Native Windows is not supported.
- Python 3.9 or newer; nothing outside the standard library. On macOS, the `python3` that comes with the Xcode Command Line Tools (`xcode-select --install`) will do.
- [Claude Code](https://code.claude.com) (`claude`) logged in to at least one account.

## Install

Clone the repository and run its installer. The installer links `claudes` into `~/.local/bin` and runs `claudes setup`:

```sh
git clone https://github.com/aliyousefiaan/claudes.git ~/.local/share/claudes
~/.local/share/claudes/install.sh
```

To upgrade, run `git -C ~/.local/share/claudes pull`. A session already open keeps the claudes it started with until it ends: only the hooks it runs are new, and they ask it only for what it can do. While another account such a session could go to is refused (one whose autoswitch is on, or the one it was started on by name, or if claudes can't tell which that was, any whose autoswitch is off), it moves at a limit only when its claudes would go straight to an account with room that isn't refused, and otherwise waits out the limit where it is. Restart it to have the new claudes run it.

You can also install it with uv or pipx, then run `claudes setup` yourself:

```sh
uv tool install git+https://github.com/aliyousefiaan/claudes.git      # or: pipx install git+https://…
claudes setup
```

To upgrade, run the same install command again with `--reinstall` (uv) or `--force` (pipx).

## Set up

`claudes setup` makes two changes:

- **The login already in `~/.claude`** becomes an account. Plain `claude` keeps using it.
- **`~/.claude/settings.json`** gets claudes' status line and two hooks: on `StopFailure`, which moves a session at a limit or a refusal, and on `UserPromptSubmit`, which records the session's permission mode for a switch to reopen it in. If you already have a status line, it is kept. Each session claudes starts brings those hooks up to date, so an upgrade needs no setup again. A hook you take out stays out, `claudes setup` included, while `settings.json` still has a status line or one of claudes' hooks: `claudes setup --remove`, then `claudes setup`, puts them all back.

Then add your other accounts:

- `claudes add` logs in a new account in your browser.
- `claudes add --from DIR` brings in a folder you have been using with `CLAUDE_CONFIG_DIR`. The folder is moved in, login and all.

An account goes by its login's email; there are no names to choose.

## Use

| Command | What it does |
|---|---|
| `claudes [claude args]` | Open a session on an account with room, the one whose weekly limit resets first. When every account is at a limit, it opens on the one with room again first, and a turn its limit stops waits for room. |
| `claudes ACCOUNT [claude args]` | Start on a given account: its email, or a unique start of it, such as `claudes work`. If claudes was passing that account over for a refusal (below), naming it to open a session tries it again. |
| `claudes ls` | Show every account's 5-hour and weekly usage, whether claudes may pick it (AUTOSWITCH), why it can't be used if it can't, its open sessions, and where the next session starts. |
| `claudes add [--from DIR]` | Add an account. |
| `claudes rm ACCOUNT` | Log an account out and delete its folder. Of the login in `~/.claude`, which plain `claude` uses, it removes only its link, once `claude auth logout` has logged it out. |
| `claudes autoswitch off ACCOUNT` | Never pick this account by itself, to start a session or at a limit: it is used only when you name it (`claudes ACCOUNT`). |
| `claudes autoswitch on ACCOUNT` | Let claudes pick the account again, as it does every account at first. |
| `claudes setup` / `claudes setup --remove` | Add or remove the status line and hooks. |
| `claudes --help` | Show these commands, then `claude`'s own help. |

Any argument claudes doesn't use goes to `claude`, so `claudes -c` and `claudes work --model opus` work as you'd expect. `claudes -p`, `--bg` and `claude`'s subcommands also start on the best account, but they can't switch accounts partway through or wait for room. A subcommand such as `claudes mcp list` goes to `claude` even if an email starts with it. `--help` is claudes' own only as the first argument or after one of its commands; anywhere else it is `claude`'s, so `claudes work --help` shows `claude`'s help alone.

`claudes --resume ID` opens the conversation in the folder it belongs to, wherever you run it: the folder it began in, or the one `/cd` moved it to. Paths you give `claude`'s options, such as `--add-dir ../lib` or `--mcp-config ./mcp.json`, still count from the folder you typed them in. Claude Code ties each conversation to its folder, and refuses one from another project in `/resume` ("This session is from a different directory"); the picker that `claudes --resume` shows without an ID works the same way, so start it in the project's folder.

## How it works

- **Sharing.** `~/.claude` is shared by every account: memory, sessions, settings, skills, plugins and history. Each other account is a folder `~/.claude-accounts/EMAIL` that keeps only its login and the files tied to it. Everything else in that folder is a link into `~/.claude`, so a session started on one account can continue on any other. Each account's `.claude.json` holds its login beside what every account should see: the folders you trusted, your answers to Claude Code's one-time prompts, MCP servers, per-project settings. Each time a Claude Code is about to start, at a switch too, claudes merges that second part into every account, so a session that moved asks nothing it asked before. What Claude Code ties to a login stays with that account.
- **Logins on macOS.** Claude Code keeps each login in the login keychain rather than in `.credentials.json`, in items it names after the account's folder (the login in `~/.claude` has its own, unnamed by any folder). claudes reads a login there with `security`, the tool Claude Code itself uses, and moves the items along whenever it moves a folder: `claudes add`, `claudes add --from`, and `claudes setup` when it renames an account after its email. `claudes rm` deletes them. If the keychain is locked, as it can be over SSH, a command that would move or delete a login kept there stops and changes nothing (`claudes setup` renames the other accounts and leaves that one as it is): unlock it (`security unlock-keychain`) and run it again.
- **Picking.** An account at 95% or more of either limit is skipped, and so is one whose autoswitch is off (`claudes autoswitch off ACCOUNT`), and one that was refused (below). Of the rest, a session starts on the account whose weekly limit resets soonest, because whatever is left there is lost at that reset. If every account is at a limit, the session starts on the one with room again first, or with no reset known, on the first account that isn't refused: Claude Code opens, and a turn its limit stops waits there for room, as below. If every account is refused or logged out, nothing starts, and claudes says why.
- **Switching.** When a limit stops a turn, Claude Code runs the `StopFailure` hook, and the hook confirms the limit with Anthropic. claudes then ends that Claude Code and reopens the session with `--resume` on the next account with room, in the session's own folder. It never moves a session to an account whose autoswitch is off, though a session you started on one can go on there once that account has room again. If no account it can use has room, it waits for the earliest reset, and checks again every 15 minutes. If nothing claudes can read would give any of them room again, as when each is refused in a way only you can end, it stops and says how to go on.
- **Refusals.** An account can be refused whatever its usage. Its organization may take away its seat or turn Claude Code off for it, Anthropic may put it on hold, its login may be revoked, or its billing may fail. When such a refusal stops a turn, claudes records it and passes the account over until the refusal ends. A login error on a login Anthropic still accepts is not a refusal: a switch wouldn't mend it, so Claude Code's own message stays. claudes moves the session on as at a limit when another account can take it now, or will once its limit resets or its billing error is tried again; while the session waits, it goes back to the refused account should that refusal end first. Otherwise Claude Code stays on its own message, which says what to do. A hold, or a request to verify the account, always leaves the session where it is: those are for you to answer. A lost seat ends when the account's profile shows a seat again, which claudes checks each time it reads usage, while the account's login is valid. A revoked login ends once the usage endpoint takes the account's login again, after you log it in again (`claudes ACCOUNT`, then `/login`). A billing error is tried again after an hour. Any other refusal ends when a usage limit stops a turn on the account, which shows the account served that turn. A refusal belongs to the login it stopped: it ends when another login takes the account's folder (`/login`). And any refusal ends when you name the account to open a session on it (`claudes ACCOUNT`), the way to end one claudes can't see end: Claude Code turned off for the account, a hold, a request to verify. `claudes ls` says why each refused account can't be used, and what ends it.
- **Usage.** Usage comes from the endpoint behind Claude Code's `/usage` and from the status line. claudes never renews a login itself, because a renewal would log out any session open on that account. An account idle for more than about 8 hours therefore shows its last known numbers until a session uses it again. The endpoint answers an account without a seat as it answers one it throttles ("rate limited"), and refuses a revoked login as it refuses one for other reasons, so when it refuses an account, claudes reads the account's profile to tell which it is.

## Limits

- **Each session switches by itself, after a turn fails.** Several sessions started at once all begin on the same account.
- **A switch restarts the session.** Anything running in its background (shell commands, subagents, workflows) stops and must be started again. The first request on the new account may also cost more, because it can't reuse the old account's cache.
- **Published pages and docs belong to the login that made them**, so a session that switched can't edit the earlier account's pages.
- **What an organization asks of its logins is asked once per account**: its managed-settings consent and notices, and an API key's approval, because each answer binds that login alone.
- **While `CLAUDE_CODE_CUSTOM_OAUTH_URL` is set, settings are not shared and usage is not read**: Claude Code then keeps its config in a file of another name, which claudes doesn't read, and its logins are another server's, which the usage endpoint doesn't answer for. claudes then knows an account's usage only from the status line. Nor can it ask whether a login was revoked or a seat taken away: a login error moves a session on only once that login's token has expired, and a lost seat counts as Claude Code turned off for the account, which ends when you name the account.

## Uninstall

To delete an account for good, run `claudes rm ACCOUNT` before you uninstall. It logs the account out and, on macOS, takes its login out of the keychain, which deleting its folder doesn't do.

```sh
claudes setup --remove        # takes the status line and hooks out of ~/.claude/settings.json
rm ~/.local/bin/claudes       # or: uv tool uninstall claudes / pipx uninstall claudes
```

Your accounts stay in `~/.claude-accounts`. The login in `~/.claude` is what plain `claude` uses; to use another without claudes, run `CLAUDE_CONFIG_DIR=~/.claude-accounts/EMAIL claude`. On macOS, write that path exactly so, with no trailing slash: Claude Code files each login in the keychain under the folder's path as written.

## Development

```sh
python3 -m unittest discover -s tests
```

The tests run a fake `claude`, a stand-in for macOS's `security` and a local stand-in for the usage and profile endpoints, so they never touch a real account or keychain. On macOS, `CLAUDES_TEST_KEYCHAIN=1` also runs the real `security`, on throwaway items in your default keychain.
