#!/usr/bin/env python3
"""claudes: run Claude Code on several accounts, see their usage, and switch account at a limit or a
refusal.

Usage
  claudes [ACCOUNT] [claude args...]  open a session. ACCOUNT, an account's email or a unique start
                                      of one (one of claude's commands, such as mcp, goes to
                                      claude), picks where it starts, and tries it again if it was
                                      refused; without it an account with room starts it, the one
                                      whose week resets first, or with none, the one with room again
                                      first. When a usage limit stops a turn, the session moves to
                                      the next account with room and continues, or waits for one;
                                      when the account is refused (its seat or login taken away), it
                                      moves only to an account that can take it now, or will once a
                                      limit resets or a billing error is tried again. With --resume
                                      ID, it opens in the folder that conversation is in.
  claudes ls                          every account's 5-hour and weekly usage
  claudes add                         log in a new account, which goes by its email
  claudes add --from DIR              bring in a config folder used with CLAUDE_CONFIG_DIR
  claudes rm ACCOUNT                  log an account out and delete its folder; of the login in
                                      ~/.claude, only its link, once plain claude is logged out
  claudes autoswitch off ACCOUNT      never pick ACCOUNT by itself, to start a session or at a
                                      limit: it is used only when named (claudes ACCOUNT)
  claudes autoswitch on ACCOUNT       let claudes pick ACCOUNT again, as it does every new account
  claudes setup                       add the status line and hooks to ~/.claude/settings.json,
                                      and name every account after its email
  claudes setup --remove              take the status line and hooks out again
  claudes --help                      this help, then claude's own (also -h and help). After a
                                      claudes command it shows this help alone; after an account
                                      or a claude option, claude's alone

Layout
  ~/.claude                 shared by every account: settings, sessions and memory (projects/),
                            skills, plugins, history. It also holds the default account's login,
                            the one plain `claude` uses; the symlink ~/.claude-accounts/EMAIL ->
                            ~/.claude names that account.
  ~/.claude-accounts/EMAIL  one folder per other account, named after its login's email. It keeps
                            only what belongs to its login (entry_kind); every other entry is a
                            symlink into ~/.claude, so a session started on one account resumes
                            on any other.
  ~/.claude-accounts/.state the usage cache and the refusals (refused/), the shared-config merge
                            base, the parsed `claude --help`, the accounts whose autoswitch is off
                            (manual.json), and the events claudes put its hooks on (hooks.json).

A global config (.claude.json) mixes an account's login with what every account should see: the
folders trusted, the answers to Claude Code's one-time prompts, settings, MCP servers. claudes keeps
what Claude Code itself ties to the login per account (shared_key), and merges the rest into every
account (sync_config) each time a Claude Code is about to start (share), so that a session moved to
another account asks nothing it asked before.

On macOS, Claude Code keeps a login in the login keychain rather than in .credentials.json, in
items named after the CLAUDE_CONFIG_DIR it runs with (keychain_items). claudes reads the login
there, and moves those items along whenever it moves an account's folder (keychain_follows).

Usage numbers come from the endpoint behind Claude Code's /usage while an account's access token
is valid, and from the status line and the limit hook while a session runs on it. claudes never
refreshes a token: a refresh replaces the refresh token, which logs out any session open on that
account. An account whose token has expired shows its last known numbers, with any window that
has reset since counted as empty.

An account can be refused whatever its usage: its organization took its seat away or turned
Claude Code off for it, Anthropic put it on hold or asked to verify it, its login was revoked, its
billing failed. A refusal that stops a turn (REFUSALS) is recorded on the account (refuse), and
claudes passes the account over until what ends that kind of refusal shows (REFUSED). Without a
seat the usage endpoint answers the account "rate limited" (a 429), and a revoked login as it does
a login it refuses for other reasons (a 401): either alone would leave the last reading standing
in, as room. The account's profile tells which it is (check_access), while its login is valid.

Switching: the shared settings.json runs `claudes hook` on StopFailure (its usage limits and
refusals) and UserPromptSubmit, and `claudes statusline` as the status line; each session start
brings those hooks up to this claudes (refresh_hooks). In a session claudes started, the prompt
hook and the status line record its permission mode and model; at a limit or a refusal the hook
confirms it, records it on the account and signals claudes, which ends that Claude Code and
resumes the session on the next account with room (or waits for one), in the mode and model it
was in, and in the folder it belongs to (session_dir): the one it began in, or the one /cd moved
it to, not wherever its shell had wandered. Before that Claude Code starts, the account gets every
other's shared config (share), and in the home folder the trust the session was given there
(HOME_TRUST). At a refusal it signals only a claudes that can move a session on from one
(SWITCHES), never from a hold or a request to verify (STAYS), and only when an account can take the
session now or another will by itself (may_go_on): else Claude Code stays on its own message. A
usage limit that stops a turn ends the refusal the account held then, of any kind this claudes
knows but a billing error's: the account served that turn (SERVED). An older claudes, which knows
nothing of refusals, it signals at a limit as before while no account it may go to but the one it
stopped on is refused, and otherwise only where it goes at once to an account with room that isn't
refused, or back to that one, whose refusal awaits it either way (older_goes_clear).
"""

import sys

if sys.version_info < (3, 9) or not sys.platform.startswith(('linux', 'darwin')):
    # Sessions are found through the kernel's process table (/proc on Linux) and suspended with
    # Unix job control.
    sys.exit('claudes runs on Linux (WSL included) and macOS, with Python 3.9 or newer')

# After the check, so an unsupported system gets its message rather than an ImportError.
import contextlib
import copy
import email.utils
import errno
import fcntl
import functools
import hashlib
import http.client
import json
import math
import os
import pwd
import re
import shlex
import shutil
import signal
import struct
import subprocess
import tempfile
import threading
import time
import unicodedata
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

MACOS = sys.platform == 'darwin'
if MACOS:
    import ctypes

HOME = Path.home()
SHARED = HOME / '.claude'
ACCOUNTS = HOME / '.claude-accounts'
STATE = ACCOUNTS / '.state'
DEFAULT_GLOBAL_CONFIG = HOME / '.claude.json'

USAGE_URL = 'https://api.anthropic.com/api/oauth/usage'
# What Claude Code reads of its login: its organization, and the seat it has there (profile).
PROFILE_URL = 'https://api.anthropic.com/api/oauth/profile'
# Both answer in well under a second; past this the cached reading stands in.
API_TIMEOUT = 10
# A login the endpoints refuse though its token is this far from expiring was revoked; one nearer
# may only have expired by the clock that checked it. Counted by the endpoint's own clock (the Date
# of its answer): this machine's can be far off, as on a laptop or in WSL back from sleep. Five
# minutes: the clock skew Kerberos allows.
LOGIN_SKEW = 300
# A reading this recent is used as is rather than asking again: the 5-hour window moves a few
# points in a minute at most, and every launch and `ls` would otherwise wait on the network.
USAGE_FRESH = 60
# An account this far into either window is passed over when starting: what is left covers about
# one long turn, so a session started there would move on almost at once.
FULL_AT = 95
# How long an account is passed over for a stop no reading dates: a rate limit or a billing error
# with no reading to confirm it, or a limit hit whose reading gives no reset (block), and a billing
# error a reading shows no limit for (refuse). Too short and a session bounces back to the account
# that just stopped it; too long only costs that account's leftover.
UNVERIFIED_BLOCK = 3600
# Seconds a Claude Code told to exit gets before it is killed: room for its SessionEnd hooks.
EXIT_GRACE = 30
# The longest a session waiting for room goes without reading every account's usage again: room
# comes sooner than the reset readings give only by an admin's change, and each pass asks
# Anthropic's endpoints about every account at once.
WAIT_CHECK = 900
# What a session reopened at a limit is told. It names no account: the model needs only to know
# that it may go on.
CONTINUE_PROMPT = ('The usage limit that stopped your last turn has reset. Continue where you '
                   'stopped.')
# And one reopened after an error no limit explains, such as its account's refusal.
CONTINUE_AFTER_ERROR = ('The API error that stopped your last turn has cleared. Continue where you '
                        'stopped.')
# What a session's claudes can do at a switch, as it says in its run folder (wrapper.json): 1, a
# claudes from before that file, moves a session on at a usage limit alone and knows nothing of
# refusals; 2 at a refusal too, and it names the account the session was started on by name. The
# hook asks no older claudes for a switch that could take a session to another account that is
# refused, which would refuse it again with nothing to move it on (older_goes_clear).
SWITCHES = 2
LIMIT_ERRORS = ('rate_limit', 'billing_error')
# StopFailure errors that say the account itself can't serve the session, whatever its usage, and
# that no retry clears: the account is refused (refuse), for the kind given here (REFUSED).
REFUSALS = {'oauth_org_not_allowed': 'org', 'account_on_hold': 'hold',
            'verification_required': 'verify', 'authentication_failed': 'login'}
# The kinds a session stays on: a hold is Anthropic's action against the account, and a request to
# verify one a person must answer, which carrying the work on to another account would go around.
# Claude Code's own message, which says what to do, stays on screen.
STAYS = frozenset({'hold', 'verify'})
# Each kind of refusal: what claudes says of the account, and what `ls` notes of it. How each ends:
# 'seat', an organization's refusal its profile explains, when the profile shows a seat again,
# which claudes reads while the account's login is valid (check_access); 'login' when the
# endpoints take its login again; 'billing', a billing error no limit explains, after
# UNVERIFIED_BLOCK; every other kind once a turn on the account stops at a usage limit (SERVED);
# any kind once its folder holds another login (login_of), which /login puts there; and any kind
# when the account is named to open a session on it (cmd_run), which tries it again: nothing else
# claudes can read says that 'org', 'hold' or 'verify' ended.
REFUSED = {
    'seat': ('has no seat in its organization',
             'no seat in its organization since {since}: `claudes {name}` tries it again'),
    'org': ('was refused Claude Code by its organization', 'refused Claude Code by its '
            'organization since {since}: `claudes {name}` tries it again'),
    'hold': ('is on hold', 'on hold since {since}: once that ends, `claudes {name}` tries it again'),
    'verify': ('was asked to verify', 'asked to verify since {since}: once that is done, '
               '`claudes {name}` tries it again'),
    'login': ('had its login refused',
              'its login was refused at {since}: log it in again (`claudes {name}`, then /login)'),
    'billing': ('met a billing error', 'met a billing error at {since}: tried again at {until}'),
}
# A kind a newer claudes wrote, which ends here only as any kind does: by its time (until), another
# login in its folder (login_of), or a named start (cmd_run).
REFUSED_ELSE = ('was refused', 'refused since {since}: `claudes {name}` tries it again')
# The kinds a turn the account served ends, as one a usage limit stops is (cmd_hook): the API
# answers an account refused so with that refusal. Only the refusal it held as the turn stopped: one
# another session records meanwhile stands. Not a billing error, which a limit leaves open.
SERVED = ('seat', 'org', 'hold', 'verify', 'login')
RESERVED = {'add', 'ls', 'rm', 'setup', 'help', 'hook', 'statusline', 'autoswitch'}
HIDDEN_COMMANDS = {'remote-control', 'rc'}     # claude commands its --help doesn't list
# claude options that open no interactive session in this terminal, so there is nothing to move.
PASSTHROUGH = {'--print', '--help', '--version', '--background', '--cloud', '--teleport',
               '--desktop', '--environment'}
# claude options that choose which conversation to open; a restart names it with --resume instead.
SESSION_CHOICE = {'--continue', '--resume', '--session-id', '--fork-session', '--from-pr',
                  '--worktree', '--tmux'}
# What claudes records about a running session, in its run folder, to reopen it the same way: the
# permission mode from the UserPromptSubmit hook (its only source), the model from the status line.
SESSION_STATE = {'--permission-mode': 'mode', '--model': 'model'}
# Words in the value of a claude option, as its --help names it, that say the value is a path:
# --add-dir <directories...>, --settings <file-or-json>, --mcp-config <configs...>, and the like.
PATH_WORDS = {'path', 'paths', 'file', 'files', 'dir', 'dirs', 'directory', 'directories', 'configs'}
MISSING = object()
# Claude Code keeps a home folder's trust for its session alone, and hands it on to its own restart
# in this variable, naming the process it restarts as by its pid and start time. A switch restarts
# the session too: claudes starts that claude through HOME_TRUST_SHIM, which names itself so and
# becomes claude, the same process (Session._once).
HOME_TRUST = 'CLAUDE_CODE_RELAUNCH_HOME_TRUST'
HOME_TRUST_SHIM = r'''
import os, subprocess, sys
pid = os.getpid()
try:
    with open(f'/proc/{pid}/stat') as f:
        stat = f.read()
    start = stat[stat.rindex(')') + 2:].split(' ')[19]
except OSError:
    start = subprocess.run(['ps', '-o', 'lstart=', '-p', str(pid)], capture_output=True, text=True,
                           env={**os.environ, 'LC_ALL': 'C', 'TZ': 'UTC'}).stdout.strip()
os.environ['CLAUDE_CODE_RELAUNCH_HOME_TRUST'] = f'{pid}:{start}'
os.execv(sys.argv[1], sys.argv[1:])
'''
# On macOS Claude Code keeps its logins in the login keychain and reaches them through this tool;
# claudes does the same.
SECURITY = '/usr/bin/security' if MACOS else None
# Long enough to answer a prompt to unlock the keychain; a lookup takes milliseconds.
SECURITY_TIMEOUT = 30
NOT_FOUND = 44             # security's exit code when there is no such item
# The longest command line security -i takes on stdin, as Claude Code counts it.
SECURITY_LINE = 4032


def say(msg):
    print(f'claudes: {msg}', file=sys.stderr)


def die(msg, code=1):
    say(msg)
    raise SystemExit(code)


def claude_bin():
    local = HOME / '.local' / 'bin' / 'claude'
    return str(local) if local.exists() else (shutil.which('claude') or 'claude')


def read_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def make_dir(d):
    """Make folder d, and those it is in. ~/.claude-accounts is made its owner's alone (0700):
    its entries name every account's email, and its .state holds their usage and refusals."""
    d = Path(d)
    if d == ACCOUNTS or ACCOUNTS in d.parents:
        ACCOUNTS.mkdir(mode=0o700, parents=True, exist_ok=True)
    d.mkdir(parents=True, exist_ok=True)


def write_json(path, obj, indent=None):
    """Replace path atomically, keeping its mode (0600 for a new file)."""
    make_dir(Path(path).parent)
    os.replace(*stage_json(path, obj, indent))


def stage_json(path, obj, indent=None):
    """A temp file holding obj, ready to replace path: (temp, target). The target is what path
    names, through a link (Claude Code writes its config so), and the temp has its mode."""
    target = Path(os.path.realpath(path))
    try:
        mode = target.stat().st_mode & 0o777
    except FileNotFoundError:
        mode = 0o600
    # Of its own per thread too: readings() saves several accounts' usage at once.
    tmp = target.with_name(f'.{target.name}.claudes-{os.getpid()}-{threading.get_ident()}.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(json.dumps(obj, indent=indent))
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    return tmp, target


# --- accounts ---------------------------------------------------------------------------------

@dataclass(frozen=True)
class Account:
    name: str        # its login's email (accounts)
    dir: Path        # the resolved config folder
    default: bool    # the login in ~/.claude, run without CLAUDE_CONFIG_DIR

    @property
    def global_config(self):
        """The global config Claude Code uses: beside the folder by default and inside it under
        CLAUDE_CONFIG_DIR, unless the folder holds a .config.json, its older name, with anything
        in it, which Claude Code still prefers."""
        legacy = self.dir / '.config.json'
        with contextlib.suppress(OSError):
            if legacy.is_file() and legacy.stat().st_size > 0:
                return legacy
        return DEFAULT_GLOBAL_CONFIG if self.default else self.dir / '.claude.json'

    @property
    def credentials(self):
        return self.dir / '.credentials.json'

    @property
    def keychain(self):
        """Its items in the macOS keychain, named after the CLAUDE_CONFIG_DIR it runs with."""
        return keychain_items(None if self.default else self.dir)

    def login(self):
        """Its login as Claude Code reads it: the keychain's item on macOS, else .credentials.json."""
        if SECURITY:
            try:
                login = json.loads(keychain_read(self.keychain[0]) or 'null')
            except (OSError, ValueError):
                login = None
            if isinstance(login, dict):
                return login
        return read_json(self.credentials)

    def logged_in(self):
        """Whether it has a login. A keychain that can't be searched counts as yes: claude then
        asks for the keychain, or for a login, itself."""
        if SECURITY:
            try:
                if keychain_find(self.keychain[0]) is not None:
                    return True
            except OSError:
                return True
        return self.credentials.exists()

    def env(self):
        # CLAUDE_SECURESTORAGE_CONFIG_DIR would have every account use the one login it names.
        # A home folder's trust is handed over by Session._once alone, to the claude it names.
        env = {k: v for k, v in os.environ.items()
               if k not in ('CLAUDES_RUN', 'CLAUDES_PID', 'CLAUDE_SECURESTORAGE_CONFIG_DIR', HOME_TRUST)}
        # Moving a conversation between its owner's logins is what claudes is for: Claude Code
        # must not stop to ask whether it may (its account dialog, which a server flag turns on).
        env['CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG'] = '1'
        if self.default:
            env.pop('CLAUDE_CONFIG_DIR', None)
        else:
            env['CLAUDE_CONFIG_DIR'] = str(self.dir)
        return env

    def email(self):
        cfg = read_json(self.global_config) or {}
        return (cfg.get('oauthAccount') or {}).get('emailAddress')


def accounts():
    """Every account, the default one first, by its entry in ~/.claude-accounts, which is named
    after its login's email (name_accounts). The default login has none until `claudes setup`
    gives it one: until then it goes by its email too, or by 'default' when it has none, or when a
    folder here goes by it already (plain claude logged in to that login as well): two accounts of
    one name would share its cached usage and its autoswitch."""
    shared = real(SHARED)
    found = []
    if ACCOUNTS.is_dir():
        for entry in sorted(ACCOUNTS.iterdir(), key=lambda p: p.name.lower()):
            if entry.name.startswith('.'):
                continue
            if entry.is_symlink():
                if real(entry) == shared:
                    found.append(Account(entry.name, shared, True))
            elif entry.is_dir():
                found.append(Account(entry.name, real(entry), False))
    default = Account('default', shared, True)
    if not any(a.default for a in found) and default.logged_in():
        email = default.email()
        if email and not any(same_name(a.name, email) for a in found):
            default = Account(email, shared, True)
        found.append(default)
    return sorted(found, key=lambda a: not a.default)


def real(path):
    """path with every link in it followed. Not Path.resolve(), which before Python 3.13 raises
    RuntimeError on a link that loops: realpath gives that one back as it is."""
    return Path(os.path.realpath(path))


def matching(accts, word):
    """The accounts word names, and how: by an account's name or its login's email in full
    ('name', 'email'), else by a start of a name or email ('start'). An account not named after
    its email yet, as /login can leave one, goes by both until `claudes setup` names it so."""
    w = word.lower()
    found = [a for a in accts if a.name.lower() == w]
    if found:
        return found, 'name'
    emails = [(a, (a.email() or '').lower()) for a in accts]
    found = [a for a, e in emails if e and e == w]
    if found:
        return found, 'email'
    return [a for a, e in emails if a.name.lower().startswith(w) or e.startswith(w)], 'start'


def one_account(accts, word, found=None):
    """The one account word names (matching, or found, what it gave already), or stop."""
    m, _ = found or matching(accts, word)
    if len(m) == 1:
        return m[0]
    names = ', '.join(a.name for a in (m or accts)) or 'none yet'
    die(f"'{word}' {'matches several accounts' if m else 'is no account'}: {names}")


def account_for(config_dir):
    """The account the Claude Code this process runs under works on, from its CLAUDE_CONFIG_DIR
    (config_folder), or None."""
    def cwd():
        pid = claude_ancestor()
        if pid is None:
            raise ProcessLookupError('no Claude Code runs this process')
        return cwd_of(pid)
    try:
        d = config_folder(config_dir, None, cwd)
    except OSError:
        return None
    return next((a for a in accounts() if a.dir == d), None)


def same_name(a, b):
    """Whether two names are one: names that differ only in case or Unicode normalization are one
    folder on macOS."""
    return unicodedata.normalize('NFC', a).casefold() == unicodedata.normalize('NFC', b).casefold()


def name_problem(name, others):
    """Why an account can't go by name, or None."""
    if (not name or name in RESERVED or name.startswith(('.', '-')) or '/' in name
            or name != name.strip() or any(c in name for c in '\0\n\r\t')):
        return (f"'{name}' can't name an account's folder: it would need no '/' or surrounding "
                f"spaces, not to start with '.' or '-', and not to be one of "
                f"{', '.join(sorted(RESERVED))}")
    if any(same_name(a.name, name) for a in others):
        return f'there is already an account named {name}'
    return None


def check_name(name, others):
    problem = name_problem(name, others)
    if problem:
        die(problem)


# --- logins in the keychain (macOS) -----------------------------------------------------------

def custom_oauth():
    """Whether Claude Code logs in through another OAuth server than Anthropic's
    (CLAUDE_CODE_CUSTOM_OAUTH_URL, FedStart's, say): it files those logins apart (keychain_items),
    and Anthropic's endpoints can say nothing of them (oauth_get)."""
    return bool(os.environ.get('CLAUDE_CODE_CUSTOM_OAUTH_URL'))


def keychain_items(config_dir):
    """The keychain items Claude Code keeps a login in when it runs with CLAUDE_CONFIG_DIR set to
    config_dir (None: unset): the login, the two it overflows into, and an older API key. Their
    names carry a hash of that path as written, so they have to follow a folder that moves."""
    suffix = ''
    if config_dir is not None:
        path = unicodedata.normalize('NFC', str(config_dir))
        suffix = '-' + hashlib.sha256(os.fsencode(path)).hexdigest()[:8]
    prefix = 'Claude Code' + ('-custom-oauth' if custom_oauth() else '')
    login = f'{prefix}-credentials{suffix}'
    return login, f'{login}-overflow-a', f'{login}-overflow-b', f'{prefix}{suffix}'


def keychain_user():
    """The keychain account Claude Code files its items under."""
    try:
        user = os.environ.get('USER') or pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        user = ''
    return user if re.fullmatch(r'[A-Za-z0-9._-]+', user) else 'claude-code-user'


def security(*args, stdin=None):
    """Run macOS's keychain tool: (exit code, output), the code None when it couldn't run."""
    try:
        r = subprocess.run([SECURITY, *args], input=stdin, capture_output=True,
                           timeout=SECURITY_TIMEOUT)
    except (OSError, subprocess.SubprocessError):
        return None, b''
    return r.returncode, r.stdout


def keychain_find(service):
    """An item's attributes as security prints them, or None when there is no such item. OSError
    when security can't tell. A locked keychain still answers: only reading a password
    (keychain_read) and adding an item need it unlocked."""
    code, out = security('find-generic-password', '-a', keychain_user(), '-s', service)
    if code == NOT_FOUND:
        return None
    if code != 0:
        raise OSError(f"security couldn't look for {service}")
    return out.decode(errors='replace')


def keychain_file(attributes):
    """The keychain file an item is in, from its attributes."""
    m = re.match(r'keychain: "(/[^"\\\n]+)"\n', attributes)
    return m.group(1) if m else None


def keychain_read(service):
    """An item's password, or None when there is no such item; OSError when it can't be read."""
    code, out = security('find-generic-password', '-a', keychain_user(), '-w', '-s', service)
    if code == NOT_FOUND:
        return None
    if code != 0:
        raise OSError(f"security couldn't read {service}")
    return out[:-1] if out.endswith(b'\n') else out


def keychain_write(service, password, keychain=None):
    """Add or replace an item as Claude Code does: in hex on security -i's stdin, which keeps the
    password out of the process list, unless the line is too long for stdin, where Claude Code
    passes it as an argument too. It goes in the keychain file given, if that still fits."""
    user, data = keychain_user(), password.hex()
    line = f'add-generic-password -U -a "{user}" -s "{service}" -X "{data}"'
    if keychain and len(f'{line} "{keychain}"\n') <= SECURITY_LINE:
        line += f' "{keychain}"'
    if len(f'{line}\n') <= SECURITY_LINE:
        code, _ = security('-i', stdin=f'{line}\n'.encode())
    else:
        code, _ = security('add-generic-password', '-U', '-a', user, '-s', service, '-X', data,
                           *([keychain] if keychain else []))
    return code == 0


def keychain_delete(service):
    """Delete an item; whether it is gone."""
    code, _ = security('delete-generic-password', '-a', keychain_user(), '-s', service)
    return code in (0, NOT_FOUND)


def keychain_drop(config_dir):
    """Delete the keychain items of a config folder that is going away; whether they're gone."""
    if not SECURITY:
        return True
    return all([keychain_delete(service) for service in keychain_items(config_dir)])


def same_folder(a, b):
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


@contextlib.contextmanager
def keychain_follows(src, dst, what, undone):
    """Move a config folder's login in the keychain from path src to dst, while the with block
    moves the folder itself to dst, which must not exist yet. dst's items become copies of src's
    (a stale one src lacks goes); src's go once the folder has moved, the copies if it hasn't."""
    if os.path.lexists(dst) and (os.path.islink(dst) or not same_folder(src, dst)):
        die(f'{dst} already exists, so {undone}')
    if not SECURITY or keychain_items(src) == keychain_items(dst):
        yield           # no keychain, or one folder under two spellings: nothing to move
        return
    copied = []
    try:
        for old, new in zip(keychain_items(src), keychain_items(dst)):
            found = keychain_find(old)
            if found is None:
                if not keychain_delete(new):
                    raise OSError(f"couldn't delete the stale {new}")
                continue
            password = keychain_read(old)
            if password is None:
                raise OSError(f'{old} went away')
            copied.append(new)
            if not keychain_write(new, password, keychain_file(found)):
                raise OSError(f"couldn't write {new}")
            if keychain_read(new) != password:
                raise OSError(f"{new} didn't keep what was written to it")
    except OSError as e:
        for service in copied:
            keychain_delete(service)
        die(f"couldn't move {what} in the keychain ({e}), so {undone}. If the keychain is "
            'locked, unlock it and try again')
    try:
        yield
    except BaseException:
        # The folder may have moved before this: then the copies are its login now. A rename in
        # case only, where the system ignores case, leaves one folder: the name it is under tells.
        try:
            moved = (os.path.basename(dst) in os.listdir(os.path.dirname(dst))
                     if same_folder(src, dst) else
                     os.path.lexists(dst) and not os.path.lexists(src))
        except OSError:
            moved = False
        for service in keychain_items(src) if moved else copied:
            keychain_delete(service)
        raise
    if not keychain_drop(src):
        say(f'{what} moved, but its old copy is still in the keychain under {src}')


def keychain_spelling(paths):
    """Of the ways a folder may have been written in CLAUDE_CONFIG_DIR, the one whose login the
    keychain saved last, or None. OSError when the keychain can't be searched."""
    best, newest = None, ''
    for path in paths:
        found = keychain_find(keychain_items(path)[0])
        if found is not None:
            m = re.search(r'"mdat"<timedate>=\S+ +"(\d{14})Z', found)
            if best is None or (m and m.group(1) > newest):
                best, newest = path, m.group(1) if m else ''
    return best


def login_locked(acc):
    """Whether an account's login is in the keychain but the keychain won't give it out, as when
    it is locked: it still says the login is there (keychain_find), but reading it fails."""
    if not SECURITY:
        return False
    try:
        keychain_read(acc.keychain[0])
    except OSError:
        return True
    return False


# --- processes --------------------------------------------------------------------------------
#
# Linux shows processes in /proc. macOS has none: its kernel answers through sysctl and libproc,
# and shows the arguments and environment of this user's processes only.

if MACOS:
    _libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
    _libc.sysctl.argtypes = (ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p,
                             ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t)
    _libc.proc_listpids.argtypes = (ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int)
    _libc.proc_pidinfo.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p,
                                   ctypes.c_int)


def _sysctl(mib, size):
    """A kernel value by its sysctl name (macOS), at most size bytes of it."""
    buf, n = ctypes.create_string_buffer(size), ctypes.c_size_t(size)
    if _libc.sysctl((ctypes.c_int * len(mib))(*mib), len(mib), buf, ctypes.byref(n), None, 0):
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return ctypes.string_at(buf, n.value)


@functools.lru_cache(maxsize=None)
def _argmax():
    return int.from_bytes(_sysctl((1, 8), 4), sys.byteorder)           # CTL_KERN, KERN_ARGMAX


def parse_procargs(data):
    """(argv, environment) from the kernel's KERN_PROCARGS2 answer: argc, the executable's path,
    then the strings of argv and of the environment, each ending in NUL. A process that rewrote
    its title in place, as Node does, leaves NULs where its arguments were; they are skipped."""
    argc = int.from_bytes(data[:4], sys.byteorder)
    end = data.find(b'\0', 4)
    strings = data[end:].lstrip(b'\0').split(b'\0') if end >= 0 else []
    argv, env = strings[:argc], []
    for s in strings[argc:]:
        if s:
            env.append(s)
        elif env:
            break
    return argv, env


def _procargs(pid):
    return parse_procargs(_sysctl((1, 49, pid), _argmax()))          # CTL_KERN, KERN_PROCARGS2


def argv0(pid):
    """A process's argv[0], or None when it can't be read."""
    try:
        if MACOS:
            argv = _procargs(pid)[0]
        else:
            argv = Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0', 1)
    except OSError:
        return None
    return argv[0].decode(errors='replace') if argv else None


def environ(pid):
    """A process's environment as b'NAME=value' strings; OSError when it can't be read. macOS
    hides the environment of some processes (its own, as /bin/sleep): theirs comes back empty."""
    if MACOS:
        return _procargs(pid)[1]
    return Path(f'/proc/{pid}/environ').read_bytes().split(b'\0')


def cwd_of(pid):
    """A process's working folder; OSError when it can't be read."""
    if MACOS:
        info = ctypes.create_string_buffer(2352)                        # struct proc_vnodepathinfo
        if _libc.proc_pidinfo(pid, 9, 0, info, 2352) != 2352:          # PROC_PIDVNODEPATHINFO
            raise ProcessLookupError(f'no process {pid}')
        path = info.raw[152:1176].split(b'\0', 1)[0]                   # its pvi_cdir.vip_path
        if not path:                # XNU fills the rest though it can't name the folder
            raise FileNotFoundError(errno.ENOENT, f'no path for the working folder of {pid}')
        return Path(os.fsdecode(path))
    return Path(os.readlink(f'/proc/{pid}/cwd'))


def proc_status(pid):
    """(its parent's pid, whether it is stopped); OSError when there is no such process."""
    if MACOS:
        info = ctypes.create_string_buffer(64)                          # struct proc_bsdshortinfo
        if _libc.proc_pidinfo(pid, 13, 0, info, 64) != 64:             # PROC_PIDT_SHORTBSDINFO
            raise ProcessLookupError(f'no process {pid}')
        _, ppid, _, status = struct.unpack_from('=4I', info.raw)
        return ppid, status == 4                                        # SSTOP
    stat = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    return int(stat[1]), stat[0] == 'T'


def pids():
    """The processes to look through: this user's on macOS, every one in /proc on Linux."""
    if not MACOS:
        return [int(p.name) for p in Path('/proc').iterdir() if p.name.isdigit()]
    uid = os.getuid()
    n = _libc.proc_listpids(4, uid, None, 0)                            # PROC_UID_ONLY
    if n > 0:
        buf = (ctypes.c_int * (n // 4 + 64))()          # room for processes started meanwhile
        n = _libc.proc_listpids(4, uid, buf, ctypes.sizeof(buf))
    if n <= 0:          # there is always this process: none means it wasn't allowed to look
        raise OSError(ctypes.get_errno(), "couldn't list this user's processes")
    return [p for p in buf[:n // 4] if p > 0]


def is_claude(pid):
    # argv[0], not the executable: the claude binary also runs as other tools (ugrep) under
    # other names, and those are not sessions.
    return os.path.basename(argv0(pid) or '') == 'claude'


def parent_of(pid):
    return proc_status(pid)[0]


def stopped(pid):
    try:
        return proc_status(pid)[1]
    except OSError:
        return False


def config_folder(cfg, home, cwd):
    """The config folder a Claude Code works on, resolved, from the CLAUDE_CONFIG_DIR and HOME it
    runs with (None: unset), and cwd, which gives its working folder; OSError when it can't be told.
    Without CLAUDE_CONFIG_DIR, its .claude is its own HOME's, which need not be this claudes': a
    claude another HOME runs is no session here. A relative folder it opens from its working
    folder, which need not be this process's."""
    d = Path(cfg) if cfg else Path(home) / '.claude' if home else SHARED
    return real(d if d.is_absolute() else cwd() / d)


def claude_processes():
    """{pid: (ppid, resolved config folder)} for every claude process of this user."""
    procs = {}
    me = os.getpid()
    for pid in pids():
        if pid == me or not is_claude(pid):
            continue
        try:
            env = environ(pid)
            ppid = parent_of(pid)
            var = {k: os.fsdecode(v) for k, _, v in (e.partition(b'=') for e in env)}
            # An environment macOS hides comes back empty: that one is taken as this claudes' own.
            procs[pid] = (ppid, config_folder(var.get(b'CLAUDE_CONFIG_DIR'), var.get(b'HOME'),
                                              lambda: cwd_of(pid)))
        except OSError:
            continue
    return procs


def sessions(procs):
    """{config folder: number of sessions}; a claude process started by another is not one."""
    out = {}
    for ppid, d in procs.values():
        if ppid not in procs:
            out[d] = out.get(d, 0) + 1
    return out


def claude_ancestor():
    pid = os.getppid()
    for _ in range(16):
        if pid <= 1:
            return None
        if is_claude(pid):
            return pid
        try:
            pid = parent_of(pid)
        except OSError:
            return None
    return None


# --- sharing ----------------------------------------------------------------------------------

def entry_kind(name):
    """How an entry of a config folder is treated: 'private' to its login, 'transient', or 'shared'."""
    if (name in ('.credentials.json', 'backups')
            or name.startswith(('.claude.json', '.config.json', 'policy-limits', 'remote-settings'))
            or 'oauth' in name.lower()):
        # The login, its tokens, its global config (.config.json is an older name Claude Code
        # still prefers) and the backups of it, and its org's policy, managed settings and the
        # consent given to them, which Claude Code reads only from a file, never through a link.
        return 'private'
    if re.search(r'\.lock(\.owner)?$|\.tmp$|\.tmp\.|\.claudes-\d+\.tmp$', name):
        return 'transient'    # a lock is live state: shared, accounts would wait on each other
    return 'shared'


@contextlib.contextmanager
def flocked(name):
    """Hold the lock file ~/.claude-accounts/.state/NAME through the with block. An flock: it
    goes with its holder, should that die."""
    make_dir(STATE)
    with open(STATE / name, 'a') as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def state_lock():
    return flocked('sync.lock')


def reconcile(acc, stamp=None):
    """Make every shared entry of an account folder a symlink into ~/.claude, and drop a link to
    one that is the login's now.

    A real entry the account made is moved into ~/.claude; one both have is merged, and of two
    clashing files the newer is kept and the other goes to .state/attic. Call only for an account
    with no claude process running, since entries move.
    """
    notes = []
    stamp = stamp or datetime.now().strftime('%Y%m%d-%H%M%S')
    attic = STATE / 'attic' / acc.name / stamp
    for entry in sorted(acc.dir.iterdir()):
        name = entry.name
        target = SHARED / name
        if entry_kind(name) == 'private' and entry.is_symlink() and os.readlink(entry) == str(target):
            entry.unlink()          # linked by a claudes that shared it: the account makes its own
            continue
        if entry_kind(name) != 'shared':
            continue
        if entry.is_symlink():
            if os.readlink(entry) == str(target) and not os.path.lexists(target):
                entry.unlink()                     # removed from ~/.claude: drop the link too
            continue
        if not os.path.lexists(target):
            os.rename(entry, target)
            notes.append(f'{acc.name}: moved {name} into ~/.claude')
        else:
            notes += merge_into(entry, target, attic, Path(name), acc.name)
        entry.symlink_to(target)
    for target in sorted(SHARED.iterdir()):
        if entry_kind(target.name) == 'shared' and not os.path.lexists(acc.dir / target.name):
            (acc.dir / target.name).symlink_to(target)
    return notes


def merge_into(src, dst, attic, rel, who):
    if src.is_dir() and not src.is_symlink() and dst.is_dir():
        notes = []
        for child in sorted(src.iterdir()):
            d = dst / child.name
            if os.path.lexists(d):
                notes += merge_into(child, d, attic, rel / child.name, who)
            else:
                os.rename(child, d)
        src.rmdir()
        return notes
    keep_src = src.lstat().st_mtime > dst.lstat().st_mtime
    loser = dst if keep_src else src
    (attic / rel).parent.mkdir(parents=True, exist_ok=True)
    os.rename(loser, attic / rel)
    if keep_src:
        os.rename(src, dst)
    return [f"{who}: {rel} differed from ~/.claude's; kept the newer, the other is in {attic / rel}"]


# Of a global config, what belongs to its account's login, by Claude Code's own line: what it clears
# whenever the login changes (a sign-out, or a sign-in replacing the account), what its logout resets
# of the login's subscription, and what the server said for the login or its org, a cache by its
# name (shared_key), fast mode's availability, the first token's date and others by these: Claude
# Code acts on a change of one as a change of the account. Running at once, two logins would swap them.
LOGIN_KEYS = frozenset({
    'oauthAccount', 'replacedEndedLogin', 'primaryApiKey', 'connectorFileSendsAllowedV1',
    'managedSettingsNoticeSeenOrg', 'trainingConsentSettledAt', 'firstWeek',
    'additionalModelOptionsAnsweredAt', 'codeReviewOffer', 'codeReviewOffOrgUuid',
    'artifactRosterDenied', 'lastSeenOrgDefaultUpdatedAt', 'promoCreditCheck',
    'stopHoldSecondsByAccount', 'startupPrefetchedAt', 'subscriptionNoticeCount',
    'hasAvailableSubscription', 'hostBootstrapSeed', 'penguinModeOrgEnabled',
    'claudeCodeFirstTokenDate', 'hasRemoteEnvironment', 'feedbackRefusedByServer',
    'passesLastSeenRemaining', 'hasVisitedPasses', 'passesUpsellSeenCount'})
# Below a shared key, the login's: the API keys it agreed to bill (a key refused stays refused for
# every account, as Claude Code keeps it through a logout).
LOGIN_PATHS = frozenset({('customApiKeyResponses', 'approved')})
# What a logout resets for the next login: the config's own while it has none, so that the next
# start walks through onboarding and the login again, and no other account follows.
LOGOUT_PATHS = frozenset({('hasCompletedOnboarding',), ('seenNotifications', 'subscription-switch')})
# What describes the file rather than its user: when Claude Code first started on it (a new value
# marks a new file: base_of), how far its contents are migrated, the ids it made for itself (but
# userID, the install's: records in the shared plugins folder are proved with it), the Claude Code
# processes using it, and the mark of claudes' last write to it (SYNC_MARK).
SYNC_MARK = 'claudesSync'
FILE_KEYS = frozenset({
    'firstStartTime', 'firstStartVersion', 'migrationVersion', 'fable51OrgPickMoveDone',
    'fable51OrgPickMoveWaitingSince', 'sonnet46PickMoveDone', 'sonnet46PickMoveTimestamp',
    'machineID', 'remoteControlMachineId', 'summonSidKey', 'workspaceDiffRootIdKey',
    'fullscreenBootPending', 'replBridgePlaceholders', SYNC_MARK})
# How deep a shared map merges entry by entry: each field of each project, each entry of any other
# map (an MCP server, a tip, a skill's count); a value or list deeper down is one leaf.
DEPTH = {'projects': 3}
# Claude Code holds its config's lock for milliseconds a save: about 1.6 s waits it out. One whose
# holder died is taken after 10 s, Claude Code's own rule, its holder renewing it every 5 s.
LOCK_WAITS = (0.025, 0.05, 0.1, 0.2, 0.4, 0.8)
LOCK_STALE = 10
# Writes of one config that another write overtakes before claudes' lands (write_shared).
WRITE_TRIES = 3


def shared_key(key):
    """Whether a top-level key of a global config goes to every account (sync_config).

    Every key does but the login's and the file's: so a session that moves to another account
    finds there the folders trusted, the prompts answered and the settings chosen on any, those of
    a Claude Code newer than claudes included.
    """
    return not (key in LOGIN_KEYS or key in FILE_KEYS or key.startswith('cached')
                or 'Cache' in key or 'Migration' in key or 'oauth' in key.lower())


def own_paths(logged_in):
    """The paths below shared keys that are a config's own: its login's, and while it has none
    what its logout reset."""
    return LOGIN_PATHS if logged_in else LOGIN_PATHS | LOGOUT_PATHS


def is_own(path, own):
    return any(tuple(path[:len(p)]) == p for p in own)


def config_leaves(cfg, logged_in=None):
    """The shared part of a global config, flattened: {json.dumps(path): value} down to DEPTH (2
    elsewhere), so that two accounts' changes to different entries of a map both survive. An empty
    map holds none: one whose last entry went is that entry's removal."""
    own = own_paths(bool(cfg.get('oauthAccount')) if logged_in is None else logged_in)
    leaves = {}

    def walk(path, v, depth):
        if is_own(path, own):
            return
        if depth > 1 and isinstance(v, dict):
            for k, x in v.items():
                walk(path + [k], x, depth - 1)
        else:
            leaves[json.dumps(path)] = v
    for k, v in cfg.items():
        if shared_key(k):
            walk([k], v, DEPTH.get(k, 2))
    return leaves


def settle(leaves):
    """Where accounts disagree whether something is a map, the map wins: a leaf with others below
    it goes."""
    above = {json.dumps(p[:i]) for p in map(json.loads, leaves) for i in range(1, len(p))}
    for k in above & leaves.keys():
        del leaves[k]
    return leaves


def apply_leaves(cfg, leaves, logged_in=None):
    """cfg with its shared part made leaves (config_leaves'): what it shares and leaves lack goes,
    what leaves hold is set, and its own part stays. logged_in: whether to take it as logged in,
    by default whether it is."""
    logged_in = bool(cfg.get('oauthAccount')) if logged_in is None else logged_in
    own = own_paths(logged_in)
    mine = config_leaves(cfg, logged_in)
    want = {k: v for k, v in leaves.items() if not is_own(json.loads(k), own)}
    for key in mine.keys() - want.keys():
        path = json.loads(key)
        nodes = [cfg]
        for p in path[:-1]:
            nodes.append(nodes[-1][p])
        del nodes[-1][path[-1]]
        for i in range(len(path) - 1, 1, -1):       # a map below the top it left empty goes too
            if nodes[i]:
                break
            del nodes[i - 1][path[i - 1]]
    for key in sorted(want, key=lambda k: len(json.loads(k))):
        if mine.get(key, MISSING) != want[key]:
            path = json.loads(key)
            node = cfg
            for p in path[:-1]:
                if not isinstance(node.get(p), dict):
                    node[p] = {}
                node = node[p]
            node[path[-1]] = copy.deepcopy(want[key])
    cfg.setdefault('projects', {})        # a config with none is one claudes has not synced
    return cfg


def is_list(*vals):
    """Whether every one is a list of plain values: such a list merges by item (merge_list)."""
    return all(isinstance(v, list) and all(x is None or isinstance(x, (str, int, float, bool))
                                            for x in v) for v in vals)


def merge_list(shared, base, cur):
    """shared with an account's changes to a list since base: the items it removed go, those it
    added come last. Two accounts that each add one keep both (the accounts asked once, say)."""
    gone = [x for x in base if x not in cur]
    kept = [x for x in shared if x not in gone]
    return kept + [x for x in cur if x not in base and x not in kept]


def fold(canonical, base, cur, had):
    """Into the shared leaves canonical, an account's leaves cur: what it changed since base (its
    leaves as last synced), removals included. With no base, claudes can't tell what it changed:
    it adds what canonical lacks, and changes nothing canonical had before this sync (had).

    A leaf it added that canonical holds already was made there without sight of the shared one:
    the newer wins, but a False never replaces a True, as when Claude Code writes a folder's entry
    from its defaults (untrusted) after another account trusted the folder.
    """
    for k in cur.keys() | (base.keys() if base is not None else set()):
        v = cur.get(k, MISSING)
        was = base.get(k, MISSING) if base is not None else MISSING
        if v == was:
            continue
        now = canonical.get(k, MISSING)
        if v is MISSING:
            canonical.pop(k, None)
        elif was is not MISSING:
            canonical[k] = merge_list(now, was, v) if is_list(now, was, v) else v
        elif now is MISSING:
            canonical[k] = v
        elif is_list(now, v):
            canonical[k] = merge_list(now, [], v)
        elif not ((base is None and k in had) or (now is True and v is False)):
            canonical[k] = v


def base_of(rec, cfg):
    """The leaves cfg held when claudes last synced it (rec, its record), or None when claudes
    can't tell: a config it hasn't synced, or one made anew since (no projects, or another
    firstStartTime), or one another process wrote from what it read before claudes' last write.
    That last one, rewritten from what it held before claudes' write (prev), is based on that."""
    if rec is None or 'projects' not in cfg:
        return None
    if rec['mark'] is not None and cfg.get('firstStartTime') != rec['mark']:
        return None
    sync = cfg.get(SYNC_MARK)
    if sync == rec['sync']:
        base = rec['base']
    elif sync is not None and sync == rec['prev_sync']:
        base = rec['prev']
    else:
        return None
    own = own_paths(bool(cfg.get('oauthAccount')))
    return {k: v for k, v in base.items() if not is_own(json.loads(k), own)}


def record(cfg, leaves, prev=None, unwritten=False):
    """What claudes keeps of an account's config after a sync (base_of): its leaves, its
    firstStartTime and SYNC_MARK, and what it held before claudes wrote it."""
    return {'base': leaves, 'mark': cfg.get('firstStartTime'), 'sync': cfg.get(SYNC_MARK),
            'prev': prev[1] if prev else None, 'prev_sync': prev[0] if prev else None,
            'unwritten': unwritten}


def identity(path):
    """What changes whenever a file is written (claudes' writes and Claude Code's replace it)."""
    st = os.stat(path)
    return st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size


@contextlib.contextmanager
def config_lock(path):
    """Claude Code's own lock on a global config, the directory <file>.lock: yields None if it
    couldn't be had, else a function that says whether it is still claudes'."""
    lock = Path(f'{path}.lock')
    mine, waits = None, iter(LOCK_WAITS)
    while mine is None:
        try:
            lock.mkdir()
            mine = lock.stat()
            continue
        except FileExistsError:
            pass
        with contextlib.suppress(OSError):
            if time.time() - lock.stat().st_mtime > LOCK_STALE:
                lock.rmdir()            # its holder died: Claude Code takes it as well
                continue
        wait = next(waits, None)
        if wait is None:
            yield None
            return
        time.sleep(wait)

    def ours():
        try:
            st = lock.stat()
        except OSError:
            return False
        # Taken over only by a Claude Code that found it stale, claudes having stalled meanwhile.
        return (st.st_dev, st.st_ino, st.st_mtime_ns) == (mine.st_dev, mine.st_ino, mine.st_mtime_ns)
    try:
        yield ours
    finally:
        if ours():
            with contextlib.suppress(OSError):
                lock.rmdir()


def load_shared_state(path):
    """The shared leaves and each account's record (record) as sync_config left them, and the
    file as read. The records are kept as their differences from the shared leaves."""
    raw = read_json(path)
    raw = raw if isinstance(raw, dict) else {}
    canonical = dict(raw['canonical']) if isinstance(raw.get('canonical'), dict) else {}

    def unpack(d):
        out = dict(canonical)
        for k in d.get('del') or ():
            out.pop(k, None)
        out.update(d.get('set') or {})
        return out
    recs = {}
    if isinstance(raw.get('accounts'), dict):
        for k, r in raw['accounts'].items():
            if isinstance(r, dict) and isinstance(r.get('base'), dict):
                prev = r.get('prev')
                recs[k] = {'base': unpack(r['base']), 'mark': r.get('mark'), 'sync': r.get('sync'),
                           'prev': unpack(prev) if isinstance(prev, dict) else None,
                           'prev_sync': r.get('prev_sync'), 'unwritten': False}
    else:
        # As claudes kept it before it marked its writes: a merge base per account, from the time
        # it shared MCP servers and projects alone. The changes since are each account's own.
        for k, base in (raw.get('seen') or {}).items():
            if isinstance(base, dict):
                recs[k] = record({}, base)
    return raw, canonical, recs


def pack_shared_state(canonical, recs):
    def pack(leaves):
        return {'set': {k: v for k, v in leaves.items() if canonical.get(k, MISSING) != v},
                'del': sorted(k for k in canonical if k not in leaves)}
    out = {}
    for k, r in recs.items():
        out[k] = {'base': pack(r['base']), 'mark': r['mark'], 'sync': r['sync']}
        if r['prev'] is not None:
            out[k].update(prev=pack(r['prev']), prev_sync=r['prev_sync'])
    return {'canonical': canonical, 'accounts': out}


def read_config(path):
    """A global config and its file's identity as read; an OSError if there is none."""
    ident = identity(path)
    return read_json(path), ident


def sync_config(accts, last=None):
    """Give every account's global config the shared part of all of them: (the shared leaves,
    notes on what could not be done).

    A three-way merge per leaf (config_leaves, fold): what an account changed since claudes last
    synced it goes to the shared copy, a removal too, the most recently written config's last, so
    that its change wins. Then the shared copy goes into every account (write_shared), last into
    last, the account about to start, which so gets what the others changed meanwhile. An account
    in use is written too: Claude Code re-reads its config before each save of its own, and
    reloads it when another process writes it.

    A config with no login keeps what its logout reset (LOGOUT_PATHS) and shares the rest. One
    claudes can't tell the changes of (base_of) adds what the shared copy lacks and removes nothing.

    Each account's record is kept under its name, the default's under '', which names no account:
    the default's config stays put while its name follows its login's email until setup links it
    (accounts).
    """
    path = STATE / 'shared-config.json'
    raw, canonical, recs = load_shared_state(path)
    had, found, notes = set(canonical), [], []

    def key(a):
        return '' if a.default else a.name
    for a in accts:
        with contextlib.suppress(OSError):        # none yet, or its folder went meanwhile
            cfg, ident = read_config(a.global_config)
            if isinstance(cfg, dict):
                found.append((ident, a, cfg))
    leaves = {}
    for _, a, cfg in sorted(found, key=lambda f: f[0][2]):
        leaves[key(a)] = config_leaves(cfg)
        fold(canonical, base_of(recs.get(key(a)), cfg), leaves[key(a)], had)
    settle(canonical)
    for ident, a, cfg in sorted(found, key=lambda f: f[1] == last):
        k, old = key(a), recs.get(key(a))
        try:
            rec = write_shared(a, canonical, cfg, ident, leaves[k], had)
            why = 'Claude Code kept its config locked' if rec['unwritten'] else None
        except OSError as e:
            rec, why = record(cfg, leaves[k], unwritten=True), str(e)
            if a != last:
                notes.append(f"couldn't share settings with {a.name}: {why}")
        if why and a == last:
            notes.append(f"couldn't bring {a.name} up to date with the other accounts ({why}): "
                         'it may ask again what was answered on them')
        if old and rec['prev'] is None and rec['sync'] == old['sync']:
            # Not written this time: a save from what it held before claudes' last write still
            # counts from that (base_of), and a sync with nothing new writes nothing at all.
            rec.update(prev=old['prev'], prev_sync=old['prev_sync'])
        recs[k] = rec
    keep = {key(a) for a in accts} | {''}
    st = pack_shared_state(canonical, {k: r for k, r in recs.items() if k in keep})
    if st != raw:
        try:
            write_json(path, st)
        except OSError as e:
            notes.append(f"couldn't save what the accounts share ({e}): the next start merges again")
    return canonical, notes


def write_shared(acc, canonical, cfg, ident, leaves, had):
    """Put the shared leaves into acc's config, read as cfg (its file's identity, its leaves),
    and return its record. claudes writes only a file no other write has replaced since it was
    read, checked under Claude Code's lock; a newer one is read again, and what changed in it goes
    into the shared leaves first. Each write is marked (SYNC_MARK), so a later sync can tell that
    another process wrote over it from what it read before (base_of)."""
    path = acc.global_config
    for _ in range(WRITE_TRIES):
        want = apply_leaves(copy.deepcopy(cfg), canonical)
        if want == cfg and cfg.get(SYNC_MARK):
            return record(cfg, leaves)
        want[SYNC_MARK] = os.urandom(8).hex()
        tmp, target = stage_json(path, want, indent=2)
        try:
            with config_lock(path) as ours:
                if ours is None:
                    return record(cfg, leaves, unwritten=True)
                if ours() and identity(path) == ident:
                    os.replace(tmp, target)
                    return record(want, config_leaves(want), prev=(cfg.get(SYNC_MARK), leaves))
        finally:
            with contextlib.suppress(FileNotFoundError):
                tmp.unlink()
        was, (cfg, ident) = cfg, read_config(path)
        if not isinstance(cfg, dict):
            return record(was, leaves, unwritten=True)
        now = config_leaves(cfg)
        fold(canonical, base_of(record(was, leaves), cfg), now, had)
        settle(canonical)
        leaves = now
    return record(cfg, leaves, unwritten=True)


def tidy(accts, procs, last=None):
    """Keep every account sharing: relink idle account folders, merge the shared config (last:
    the account about to start). Notes on what was done or failed."""
    busy = {d for _, d in procs.values()}
    notes = []
    with state_lock():
        for a in accts:
            if not a.default and a.dir not in busy:
                try:
                    notes += reconcile(a)
                except OSError as e:
                    notes.append(f"couldn't relink {a.name}'s folder: {e}")
        notes += sync_config(accts, last)[1]
    return notes


def share(acc=None):
    """Bring every account up to date with the others, as a Claude Code is about to start on acc:
    what was answered or changed on any is there when it reads its config. What fails is said, and
    Claude Code starts all the same: without it, a moved session asks again, nothing worse."""
    try:
        notes = tidy(accounts(), claude_processes(), acc)
    except OSError as e:
        notes = [f"couldn't share the accounts' settings ({e}); starting anyway"]
    for note in notes:
        say(note)


# --- usage ------------------------------------------------------------------------------------

def _epoch(iso):
    """Seconds since the epoch of an ISO 8601 time; None when it can't be read, or when this
    machine's clock can't show it (fmt_time), as past the year 9999 in its zone."""
    try:
        t = datetime.fromisoformat(iso).timestamp() if iso else None
        if t is not None:
            datetime.fromtimestamp(t)
        return t
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def login_token(acc):
    """The account's access token and when it expires (seconds since the epoch), from one read of
    its login; None when it has none."""
    try:
        oauth = (acc.login() or {})['claudeAiOauth']
        return oauth['accessToken'], oauth.get('expiresAt', 0) / 1000
    except (KeyError, TypeError, OverflowError):
        return None


def access_token(acc, margin=30):
    """The account's access token, or None when it has none or it expires within margin seconds:
    claudes never renews one."""
    got = login_token(acc)
    return got[0] if got and got[1] >= time.time() + margin else None


@dataclass
class Answer:
    """An endpoint's answer to a request made as an account (oauth_get)."""
    status: int
    body: object        # parsed as JSON; None if it isn't
    left: float         # how long the token sent had left, by the endpoint's clock if it gave it


def answered_at(headers):
    """When an endpoint answered, by its own clock (its Date header), else by this machine's. An
    HTTP date is GMT, whether or not it says so."""
    try:
        at = email.utils.parsedate_to_datetime(headers['Date'])
        return (at if at.tzinfo else at.replace(tzinfo=timezone.utc)).timestamp()
    except (KeyError, TypeError, ValueError, IndexError, OverflowError):
        return time.time()


def oauth_get(acc, url):
    """GET url as the account, with its login's access token: its Answer. None when it has no token
    to send (access_token), no answer came, or the login is another OAuth server's
    (custom_oauth): what these endpoints would say of it says nothing."""
    got = login_token(acc)
    if not got or got[1] < time.time() + 30 or custom_oauth():
        return None
    token, expires = got
    req = urllib.request.Request(url, headers={
        'Authorization': f'Bearer {token}', 'anthropic-beta': 'oauth-2025-04-20',
        'User-Agent': 'claudes'})
    try:
        try:
            with urllib.request.urlopen(req, timeout=API_TIMEOUT) as r:
                status, headers, raw = r.status, r.headers, r.read()
        except urllib.error.HTTPError as e:
            with e:
                status, headers, raw = e.code, e.headers, e.read()
    # A request that can't be made (a proxy variable or a token urllib can't send) is no answer too.
    except (OSError, ValueError, OverflowError, http.client.HTTPException):
        return None
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):        # RecursionError: nested past what json reads
        body = None
    return Answer(status, body, expires - answered_at(headers))


def fetch_live(acc):
    """The account's usage now: (reading, HTTP status). The reading is None when no answer came
    (oauth_get; the status is None too), the endpoint refused (the status says how: it answers
    an account without a seat with a 429), or its answer isn't in the shape it is read in: a use
    read from anything but a finite number would be a guess, and 0% is room. A reset or a model it
    can't read is left unknown, as is a reset this machine's clock can't show (_epoch)."""
    got = oauth_get(acc, USAGE_URL)
    if not got:
        return None, None
    status, body = got.status, got.body
    if status != 200 or not isinstance(body, dict):
        return None, status

    def used(v):            # JSON's finite number (a bool is none), null for nothing used
        if v is not None and (isinstance(v, bool) or not isinstance(v, (int, float))):
            raise ValueError(v)
        v = float(v or 0)
        if not math.isfinite(v):        # 1e400, Infinity and NaN, which json reads as numbers
            raise ValueError(v)
        return v

    def part(v, kind=dict):     # a part of the answer of that kind, or None for null
        if v is not None and not isinstance(v, kind):
            raise ValueError(v)
        return v

    def window(w):
        if part(w) is None:
            return None
        return {'pct': used(w.get('utilization')), 'resets_at': _epoch(w.get('resets_at'))}

    def limit(lim):
        lim = part(lim)
        scope = lim.get('scope')
        model = scope.get('model') if isinstance(scope, dict) else None
        return {'kind': part(lim.get('kind'), str),
                'model': model.get('display_name') if isinstance(model, dict) else None,
                'pct': used(lim.get('percent_precise', lim.get('percent'))),
                'resets_at': _epoch(lim.get('resets_at'))}
    try:
        limits = [limit(lim) for lim in part(body.get('limits'), list) or [] if lim is not None]
        return {'at': time.time(), 'source': 'live', 'five_hour': window(body.get('five_hour')),
                'seven_day': window(body.get('seven_day')), 'limits': limits}, status
    except (ValueError, OverflowError):         # OverflowError: a number no float holds
        return None, status


def profile(acc):
    """What the account's profile says it lacks: 'login' when the endpoint refuses its login though
    its token had more than LOGIN_SKEW left, 'seat' when its organization left it without a seat
    (seat_tier 'unassigned'), '' when nothing; None when the profile can't be read, or is refused
    a token about to expire. A login with no organization, or one that has no seats, has no seat
    to lose."""
    got = oauth_get(acc, PROFILE_URL)
    if not got:
        return None
    if got.status == 401:
        return 'login' if got.left > LOGIN_SKEW else None
    if got.status != 200 or not isinstance(got.body, dict):
        return None
    org = got.body.get('organization')
    return 'seat' if isinstance(org, dict) and org.get('seat_tier') == 'unassigned' else ''


WINDOWS = (('five_hour', 'session', '5-hour'), ('seven_day', 'weekly_all', 'weekly'))


def describe_limit(kind, model=None):
    return {'session': '5-hour limit', 'weekly_all': 'weekly limit'}.get(
        kind, f'weekly {model} limit' if kind == 'weekly_scoped' and model else 'usage limit')


def limits_hit(reading):
    """[(description, resets_at, account_wide)] for every limit a live reading is at."""
    lims = reading.get('limits') or [
        {'kind': kind, 'pct': reading[k]['pct'], 'resets_at': reading[k]['resets_at']}
        for k, kind, _ in WINDOWS if reading.get(k)]
    return [(describe_limit(lim['kind'], lim.get('model')), lim.get('resets_at'),
             lim['kind'] in ('session', 'weekly_all'))
            for lim in lims if lim['pct'] >= 100]


def usage_path(name):
    return STATE / 'usage' / f'{name}.json'


def refusal_path(name):
    return STATE / 'refused' / f'{name}.json'


def load_usage(name):
    """The account's usage record, with its refusal (refuse), if it has one, as 'refused'. That is
    kept in a file of its own: a claudes from before refusals, still running a session, writes the
    usage record anew from each reading."""
    rec = read_json(usage_path(name))
    refused = read_json(refusal_path(name))
    if isinstance(refused, dict):
        rec = {**(rec if isinstance(rec, dict) else {'at': 0, 'source': 'none'}), 'refused': refused}
    return rec


def usage_lock():
    """Held to read an account's usage record or refusal and write it back: the hook, the status
    line and readings update one at once, and a block or a refusal written or ended between
    another's read and write would be lost."""
    return flocked('usage.lock')


def save_usage(name, reading):
    """Record a reading, keeping the block the hook set unless a live reading shows no limit hit.
    A live reading, which only a login the endpoint takes gets, ends a refused login. The account's
    record.

    Only a limit that stopped a session blocks an account: a limit on one model (weekly_scoped)
    leaves the account usable for the others until a session on that model meets it.
    """
    with usage_lock():
        old = read_json(usage_path(name)) or {}
        rec = dict(reading)
        live = reading.get('source') == 'live'
        if not (live and not limits_hit(reading)):
            for k in ('blocked_until', 'blocked_reason'):
                if k in old:
                    rec[k] = old[k]
        write_json(usage_path(name), rec)
        if live:
            _unrefuse(name, 'login')
    return load_usage(name)


def block(name, until, reason):
    with usage_lock():
        rec = read_json(usage_path(name)) or {'at': 0, 'source': 'none'}
        rec.update(blocked_until=until, blocked_reason=reason)
        write_json(usage_path(name), rec)


def refusal(rec, now=None):
    """The kind of refusal rec, an account's record (load_usage), holds now (REFUSED), or None."""
    r = (rec or {}).get('refused')
    if not isinstance(r, dict) or r.get('until') and r['until'] <= (now or time.time()):
        return None
    return r.get('kind')


def login_of(acc):
    """Which login the account's folder holds, as its global config names it: its account and
    organization at Anthropic, else its email; None when it names none."""
    cfg = read_json(acc.global_config)
    o = cfg.get('oauthAccount') if isinstance(cfg, dict) else None
    if not isinstance(o, dict):
        return None
    ids = (o.get('accountUuid'), o.get('organizationUuid'))
    return '/'.join(str(i or '') for i in ids) if any(ids) else o.get('emailAddress')


def another_login(r, login):
    """Whether refusal r, as written, is about another login than login, the one its folder holds
    now (login_of): /login put that one there since. One that names none, or a folder that names
    none, tells nothing: it is taken as the folder's."""
    return isinstance(r, dict) and bool(r.get('login')) and bool(login) and login != r['login']


def refuse(name, kind, until=None, over=None):
    """Pass the account over, whatever its usage, for a refusal of kind (REFUSED), until what ends
    that kind shows, or the time until. A refusal of the kind it has keeps the time it began. It
    names the login the account holds (login_of), which it is about: another login's refusal counts
    as none. With over, only in place of a refusal of one of those kinds as the account holds it now
    (None: no refusal), whatever one the caller read before. The account's record."""
    acc = next((a for a in accounts() if a.name == name), None)
    login = acc and login_of(acc)
    with usage_lock():
        was = read_json(refusal_path(name))
        now = None if another_login(was, login) else refusal({'refused': was})
        if over is None or now in over:
            since = (was.get('since') if now == kind else None) or time.time()
            new = {'kind': kind, 'since': since, **({'until': until} if until else {}),
                   **({'login': login} if login else {})}
            if new != was:
                write_json(refusal_path(name), new)
    return load_usage(name)


def drop_refusal(name, was):
    """End the account's refusal was, if that is the one it holds still. The account's record."""
    with usage_lock():
        if read_json(refusal_path(name)) == was:
            with contextlib.suppress(FileNotFoundError):
                refusal_path(name).unlink()
    return load_usage(name)


def _unrefuse(name, *kinds):
    """unrefuse, with usage_lock held."""
    r = read_json(refusal_path(name))
    if r is not None and (not kinds or isinstance(r, dict) and r.get('kind') in kinds):
        with contextlib.suppress(FileNotFoundError):
            refusal_path(name).unlink()


def unrefuse(name, *kinds):
    """End the account's refusal; with kinds, only one of those kinds: a refusal of another kind
    recorded since the caller read the account's still holds. The account's record."""
    with usage_lock():
        _unrefuse(name, *kinds)
    return load_usage(name)


def check_access(acc, lacks):
    """Record what the account's profile says it lacks (profile): a login the endpoint refuses is
    refused ('login'), and one its organization left without a seat ('seat'), unless the account is
    refused for what a person must see to (STAYS) or a kind this claudes doesn't know; a login or a
    seat back ends that refusal. Decided on the refusal the account holds as it is written: one a
    hook records while the endpoints answer stands. The account's record."""
    if lacks:
        return refuse(acc.name, lacks, over=(None, 'org', 'billing', 'seat', 'login'))
    if lacks == '':
        return unrefuse(acc.name, 'seat', 'login')
    return load_usage(acc.name)


def view(rec, now=None):
    """What a reading says about now: a window whose reset has passed is empty. 'refused' is the
    kind of the account's refusal, if it has one, 'refused_since' when it began and
    'refused_until' when it ends by itself, if it does."""
    if not rec:
        return None
    now = now or time.time()
    out = dict(rec)
    for k in ('five_hour', 'seven_day'):
        w = rec.get(k)
        if w and w.get('resets_at') and w['resets_at'] <= now:
            out[k] = {'pct': 0.0, 'resets_at': None}
    out['blocked'] = bool(rec.get('blocked_until') and rec['blocked_until'] > now)
    out['refused'] = refusal(rec, now)
    r = rec['refused'] if out['refused'] else {}
    out['refused_since'], out['refused_until'] = r.get('since'), r.get('until')
    return out


def pct(v, k):
    return (v.get(k) or {}).get('pct') or 0.0


def readings(accts, fresh=USAGE_FRESH):
    """Every account's record (load_usage), its usage read again once its reading is more than
    fresh seconds old, and always while the account is refused for its login or its seat. Its
    profile is read (check_access) when the usage endpoint refuses it, or after any answer while it
    is refused for want of a seat or by its organization: that records or ends a lost seat or a
    revoked login. A refusal of a login its folder no longer holds ends. When the usage endpoint
    gave no reading and no profile read showed the account lacks nothing, the record is marked
    'unverified', here and not where it is kept: its last reading may be from before its seat
    went."""
    def one(a):
        rec = load_usage(a.name)
        r = (rec or {}).get('refused')
        if r and another_login(r, login_of(a)):
            rec = drop_refusal(a.name, r)
        # A session on a refused account keeps its record fresh: the refusal needs reading anyway.
        if (rec and rec.get('source') != 'none' and time.time() - rec.get('at', 0) < fresh
                and refusal(rec) not in ('seat', 'login')):
            return rec
        live, status = fetch_live(a)
        if live:
            rec = save_usage(a.name, live)
        # The usage endpoint answers an account its organization left without a seat as one it
        # throttles (429), and refuses a login (401) for more than the login: the profile tells
        # which. Not when no answer came, which the profile would take as long to give.
        lacks = None
        if status in (401, 403, 429) or status and refusal(rec) in ('seat', 'org'):
            lacks = profile(a)
            rec = check_access(a, lacks)
        if not live and lacks != '' and rec:
            rec = {**rec, 'unverified': True}
        return rec
    if not accts:
        return {}
    with ThreadPoolExecutor(max_workers=len(accts)) as ex:
        return dict(zip((a.name for a in accts), ex.map(one, accts)))


def pick(accts, recs, exclude=(), now=None, room_only=False):
    """The account to start on, or None when every one is at a limit or unavailable (held).

    Of the accounts with room, the one whose weekly window resets soonest: what it has left is
    lost at that reset, while the others keep theirs. An account with no reading yet comes next,
    then one near its limit; with room_only, neither does.
    """
    now = now or time.time()
    room, unknown, tight = [], [], []
    for i, a in enumerate(accts):
        if a.name in exclude or not a.logged_in():
            continue
        v = view(recs.get(a.name), now)
        if v is None:
            unknown.append(a)
            continue
        if v['blocked'] or v['refused']:
            continue
        if v.get('source') == 'none':       # a block or a refusal ended, and no reading since
            unknown.append(a)
            continue
        five, week = pct(v, 'five_hour'), pct(v, 'seven_day')
        if five < FULL_AT and week < FULL_AT:
            reset = (v.get('seven_day') or {}).get('resets_at') or float('inf')
            room.append((reset, five, i, a))
        elif five < 100 and week < 100:
            tight.append((max(five, week), i, a))
    if room or room_only:
        return min(room)[-1] if room else None
    if unknown:
        return unknown[0]
    return min(tight)[-1] if tight else None


def manual_accounts():
    """The names of the accounts whose autoswitch is off: claudes never picks one by itself, and
    one starts only when named."""
    return set(read_json(STATE / 'manual.json') or [])


def automatic(accts):
    """The accounts claudes may pick to start or continue a session on."""
    manual = manual_accounts()
    return [a for a in accts if a.name not in manual]


def spare(accts, recs):
    """Of accts, whose autoswitch is off, one with room by a reading claudes can trust: its login is
    valid, and the usage endpoint gave no reading this pass only for a reason its profile told
    (readings: 'unverified'). Else its last reading may be from before its seat was taken away."""
    trusted = [a for a in accts
               if access_token(a) and not (recs.get(a.name) or {}).get('unverified')]
    return pick(trusted, recs, room_only=True)


def older_goes_clear(stopped, accts, named=MISSING):
    """Whether an older claudes (SWITCHES), told to move a session off account stopped at a limit,
    takes it to no other account a refusal awaits; stopped's own refusal awaits the session whether
    it moves or not. It knows nothing of refusals: it reads every account's usage anew and, by those
    records alone (a block's placeholder counting as empty), goes at once to an automatic account
    with room but stopped (pick); without one, to one with room of those and the account it was
    started on by name (named: None for none, MISSING when that can't be told, as any whose
    autoswitch is off), stopped included; else to an unread account, one near its limit or the
    first whose limit ends, any of which may be refused. So, on the accounts read as it is about to
    read them: when none it may go to but stopped is refused, or when where it goes at once is not;
    with named MISSING, only its first choice can be told."""
    recs = readings(accts, fresh=0)
    here = {a.name for a in accts if same_account(a, stopped.dir, stopped.email())}
    auto = automatic(accts)
    mine = [a for a in accts
            if a not in auto and (named is MISSING or named and a.name == named.name)]
    refused = {a.name for a in auto + mine        # not a folder that only goes by stopped's email
               if a.dir != stopped.dir and a.logged_in() and refusal(recs.get(a.name))}
    if not refused:
        return True
    seen = {a.name: {**rec, 'source': 'older'} if rec.get('source') == 'none' else rec
            for a in accts for rec in [read_json(usage_path(a.name))] if isinstance(rec, dict)}
    first = pick(auto, seen, exclude=here, room_only=True)
    if first is None and named is not MISSING:
        first = pick(auto + mine, seen, room_only=True)
    return first is not None and first.name not in refused


def named_at_start(pid, accts):
    """Of accts, the account the claudes process pid was started on by name, from its command line
    as cmd_run reads it: None when it was started on none, as with one of claude's commands its
    --help doesn't list (HIDDEN_COMMANDS) or a prompt, a word with a space in it, which no email
    holds; MISSING when that can't be told, as when the word names no account now, or several."""
    try:
        argv = (_procargs(pid)[0] if MACOS
                else Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')[:-1])
    except OSError:
        return MISSING
    args = [os.fsdecode(a) for a in argv[1:]]
    # The interpreter's options, the script it runs, then claudes' own arguments.
    script = next((i for i, a in enumerate(args) if not a.startswith('-')), None)
    if script is None or not Path(args[script]).name.startswith('claudes'):
        return MISSING
    rest = args[script + 1:]
    if not rest or rest[0].startswith('-'):
        return None
    m, how = matching(accts, rest[0])
    if how == 'start' and rest[0] in HIDDEN_COMMANDS:
        return None
    if len(m) == 1:
        return m[0]
    return None if not m and any(c.isspace() for c in rest[0]) else MISSING


def frees_up(accts, recs, now=None, retries=True):
    """(time, account name) of the soonest account to have room again, or (None, None): once its
    block ends and each window at its limit resets, when pick takes it again, if only as near a
    limit. One that is unavailable (held) has room at no time anyone knows, unless its refusal
    ends by a time: then it is tried again, which without retries doesn't count."""
    now = now or time.time()
    best = (None, None)
    for a in accts:
        v = view(recs.get(a.name), now)
        if (v is None or v['refused'] and not (retries and v['refused_until'])
                or not a.logged_in()):
            continue
        times = [v['blocked_until']] if v['blocked'] else []
        times += [v['refused_until']] if v['refused'] else []
        times += [w['resets_at'] for w in (v.get('five_hour'), v.get('seven_day'))
                  if w and w['pct'] >= 100 and w.get('resets_at')]
        if times and (best[0] is None or max(times) < best[0]):
            best = (max(times), a.name)
    return best


def held(a, recs):
    """What keeps account a from taking a session whatever its usage, as a switch says it: that it
    is not logged in, or its refusal (REFUSED). None when nothing does."""
    if not a.logged_in():
        return 'is not logged in'
    kind = refusal(recs.get(a.name))
    return REFUSED.get(kind, REFUSED_ELSE)[0] if kind else None


def no_room(subject, accts, recs):
    """Why none of accts has room, subject naming them all ('every account', ...): the ones held
    back whatever their usage (held) say why, and the rest are at a limit."""
    why = [f'{a.name} {h}' for a in accts for h in [held(a, recs)] if h]
    if not why:
        return f'{subject} is at a limit'
    if len(why) == len(accts):
        return f"{subject} is unavailable: {', '.join(why)}"
    return f"{subject} is at a limit or unavailable ({', '.join(why)})"


def soonest(accts, recs):
    """Of accts, none of which has room (pick), the one to start on all the same, and when it has
    room again: the first whose limit ends (frees_up), where a session's turn its limit stops waits
    for room and goes on (Session._next). Never an account held (held), which takes no turn
    before someone acts or, for a refusal that ends by a time, before then. (None, None) when
    every one is held."""
    when, who = frees_up(accts, recs, retries=False)
    if who:
        return next(a for a in accts if a.name == who), when
    # At a limit whose reset no reading gives: the first that can take a session at all.
    return next((a for a in accts if not held(a, recs)), None), None


def ends_by_itself(a, recs):
    """Whether what keeps account a from taking a session ends with nobody acting: a limit resets,
    and a refusal with a time to it ends then."""
    if not a.logged_in():
        return False
    v = view(recs.get(a.name))
    return not v or not v['refused'] or bool(v['refused_until'])


def seat_shows(a, recs):
    """Whether claudes would see account a's seat given back: it was refused for want of one, and
    its login is valid, so its profile can be read (access_token)."""
    return refusal(recs.get(a.name)) == 'seat' and access_token(a) is not None


def fmt_time(t, now=None):
    """A time of day, with its weekday once it is not within the day, and with its date instead
    once it is six days or more away, either way: from then on its weekday may be today's, a week
    off (a weekly reset is up to seven days ahead)."""
    if not t:
        return ''
    now = now or time.time()
    d = datetime.fromtimestamp(t)
    if abs(t - now) < 20 * 3600:
        return d.strftime('%H:%M')
    return d.strftime('%a %H:%M') if abs(t - now) < 6 * 86400 else f'{d.day} {d:%b %H:%M}'


def fmt_ago(secs):
    return f'{int(secs // 60)}m' if secs < 3600 else (f'{int(secs // 3600)}h' if secs < 86400 else f'{int(secs // 86400)}d')


def tint(text, p, on):
    if not on:
        return text
    return f"\x1b[{'31' if p >= FULL_AT else '33' if p >= 75 else '32'}m{text}\x1b[0m"


# --- claude's command line --------------------------------------------------------------------

def claude_cli():
    """claude's options and commands, parsed from its --help once per installed version."""
    try:
        version = real(claude_bin()).name
    except OSError:
        version = 'unknown'
    cache = STATE / f'claude-cli-{version}.json'
    spec = read_json(cache)
    if spec:
        return spec
    try:
        text = subprocess.run([claude_bin(), '--help'], capture_output=True, text=True,
                              timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    options, commands, paths, metavar, described, section, canon = {}, [], [], {}, {}, None, None
    for line in text.splitlines():
        if line[:1].strip():
            section = line.split(':', 1)[0].strip().lower()
            continue
        if section == 'options':
            m = re.match(r'^  (-[^ ,]+(?:, -[^ ,]+)*)(?: ([<\[][^ ]*[>\]]))?(?: |$)', line)
            if m:
                names, arg = m.group(1).split(', '), m.group(2) or ''
                kind = ('flag' if not arg else 'variadic' if '...' in arg
                        else 'required' if arg.startswith('<') else 'optional')
                canon = ([n for n in names if n.startswith('--')] or names)[-1]
                for n in names:
                    options[n] = [canon, kind]
                if set(re.findall(r'[a-z]+', arg.lower())) & PATH_WORDS:
                    paths.append(canon)
                metavar[canon] = arg
                line = line[m.end():]
            if canon:
                described[canon] = described.get(canon, '') + ' ' + line.strip()
        elif section == 'commands':
            m = re.match(r'^  ([a-z][\w-]*(?:\|[\w-]+)*)', line)
            if m:
                commands += m.group(1).split('|')
    if not options:
        return None
    choices = {}
    for opt, desc in described.items():
        m = re.search(r'\(choices: ([^)]*)', desc)
        if m:
            choices[opt] = re.findall(r'"([^"]+)"', m.group(1))
    # Of the options that take a path, those that take JSON as well: --settings, --mcp-config...
    json_too = [o for o in paths if 'json' in (metavar.get(o, '') + described.get(o, '')).lower()]
    spec = {'options': options, 'commands': commands, 'choices': choices, 'paths': paths,
            'json': json_too}
    write_json(cache, spec)
    return spec


def absolute(path, json_too=False):
    """A path an option was given, made absolute from this folder. Left as they are: ~, '-', a value
    that starts with blanks or a byte order mark (claude trims those before it tells JSON from a
    path), JSON for an option that takes JSON as well: a value bracketed {...} or [...], as claude
    tells it, so [x].json is a path, and every path when this folder is gone."""
    if (not path or path != path.lstrip() or path.startswith((chr(0xFEFF), '~', '-'))
            or json_too and path[:1] + path.rstrip()[-1:] in ('{}', '[]') or os.path.isabs(path)):
        return path
    try:
        return os.path.abspath(path)
    except OSError:                     # this folder was deleted: there is nothing to count from
        return path


def scan(args, spec):
    """Read claude's arguments as its parser (Commander) does.

    Returns (interactive, kept, chosen, args): whether they open an interactive session in this
    terminal, which claudes can move between accounts; the options to reopen it with, as
    [canonical name, [arguments]] pairs: all but the prompt and the choice of conversation; that
    choice, {canonical name: its value, or None}; and the arguments to start claude with in
    another folder. Those are the ones given, but with relative paths given to an option that
    takes one made absolute (spec['paths']): claude reads them from the folder it runs in.
    """
    options, commands = spec['options'], set(spec['commands'])
    paths, json_too = set(spec.get('paths') or ()), set(spec.get('json') or ())
    given, args = list(args), list(args)
    where = list(range(len(args)))       # where each argument is in given; None for one split off
    kept, chosen, interactive, positional, i = [], {}, True, 0, 0

    def put(j, value):
        args[j] = value
        if where[j] is not None:
            given[where[j]] = value

    while i < len(args):
        a = args[i]
        i += 1
        if a == '--':
            break                        # what follows is the prompt
        if a.startswith('-') and a != '-':
            inline = None
            if a.startswith('--'):
                name, eq, rest = a.partition('=')
                inline = rest if eq else None
            elif len(a) > 2 and options.get(a[:2], [a[:2], 'flag'])[1] == 'flag':
                args[i:i] = ['-' + a[2:]]       # -pc is -p -c, and -pr ID is -p -r ID
                where[i:i] = [None]
                name = a = a[:2]
            elif len(a) > 2:
                name, inline = a[:2], a[2:]
            else:
                name = a
            canon, kind = options.get(name, [name, 'flag'])
            first = i
            if inline is None and kind == 'required' and i < len(args):
                i += 1
            elif inline is None and kind in ('optional', 'variadic'):
                while i < len(args) and not args[i].startswith('-'):
                    i += 1
                    if kind == 'optional':
                        break
            if canon in paths:
                if inline is not None and a.startswith('--'):
                    a = f'{name}={absolute(inline, canon in json_too)}'
                    put(first - 1, a)
                for j in range(first, i):
                    put(j, absolute(args[j], canon in json_too))
            taken = [a, *args[first:i]]
            if canon in PASSTHROUGH:
                interactive = False
            if canon not in SESSION_CHOICE:
                kept.append([canon, taken])
            else:
                chosen[canon] = inline if inline is not None else (taken[1:] or [None])[0]
        else:
            if positional == 0 and a in commands:
                interactive = False
            positional += 1
    return interactive, kept, chosen, given


def reopen_args(kept, run_dir, choices):
    """The options to reopen a session with: its own, with what it changed to since it started.

    A resumed session starts in the default permission mode and model, not the ones it was in, so
    claudes records both while it runs (SESSION_STATE) and passes them. A value claude would
    refuse is left out rather than make the restart fail.
    """
    now = {}
    for opt, name in SESSION_STATE.items():
        try:
            v = (run_dir / name).read_text().strip()
        except OSError:
            continue
        if v and (opt not in choices or v in choices[opt]):
            now[opt] = v
    args = [t for canon, taken in kept if canon not in now for t in taken]
    for opt, v in now.items():
        args += [opt, v]
    return args


# --- sessions ---------------------------------------------------------------------------------

def wait_child(pid):
    while True:
        _, status = os.waitpid(pid, os.WUNTRACED)
        if os.WIFSTOPPED(status):
            # Claude Code stopped itself (Ctrl-Z): stop too, so the shell gets the terminal back;
            # its `fg` continues the whole process group. If both were stopped together, the
            # child is running again by the time we see this, and there is nothing to do.
            if stopped(pid):
                os.kill(os.getpid(), signal.SIGSTOP)
            continue
        code = os.waitstatus_to_exitcode(status)
        return 128 - code if code < 0 else code


def at_home(folder):
    """Whether folder is the home folder, whose trust Claude Code never saves (HOME_TRUST)."""
    try:
        return os.path.samefile(folder, HOME)
    except OSError:
        return False


def same_account(acc, folder, email):
    """Whether acc is the account whose folder was folder and whose email was email, which `claudes
    setup` may have renamed after its email since."""
    return acc.dir == folder or bool(email) and same_name(acc.name, email)


def pool_of(stopped, stopped_email, named=None, named_email=None):
    """The accounts a session a stop took off an account may go on with, read anew: an account may
    have been renamed, or had its autoswitch turned on or off, since the session started. stopped
    and named are the folders of the account it stopped on and of the one it was started on by
    name, as they were (same_account). (every account, the automatic ones, the named one as a
    list, the pool: those two together, the names the account it stopped on goes by.)"""
    manual, accts = manual_accounts(), accounts()
    auto = [a for a in accts if a.name not in manual]
    here = {a.name for a in accts if same_account(a, stopped, stopped_email)}
    mine = [a for a in accts if (named or named_email) and same_account(a, named, named_email)]
    return accts, auto, mine, auto + [a for a in mine if a not in auto], here


def choose(auto, pool, here, recs):
    """The account a session stopped on here goes on with, or None: room anywhere it may go comes
    before an account near its limit, or unread."""
    return (pick(auto, recs, exclude=here, room_only=True) or pick(pool, recs, room_only=True)
            or pick(auto, recs, exclude=here) or pick(pool, recs))


def may_go_on(stopped, named=None):
    """Whether a session a refusal stopped on account stopped can go on elsewhere: an account takes
    it now (choose; stopped too, should its refusal have ended meanwhile), or another will with
    nobody acting (ends_by_itself). Not stopped's own retry, nor its seat given back: for those
    alone Claude Code stays on its message rather than end, though a wait it is already in goes
    back for them (Session._plan). named: the account it was started on by name, as its claudes
    gave it (wrapper.json), or None."""
    named = named if isinstance(named, dict) else {}
    folder = Path(named['dir']) if isinstance(named.get('dir'), str) else None
    accts, auto, _, pool, here = pool_of(stopped.dir, stopped.email(), folder, named.get('email'))
    recs = readings(accts)
    return bool(choose(auto, pool, here, recs)
                or any(ends_by_itself(a, recs) for a in pool if a.name not in here))


def terminal():
    """Whether claudes runs at a terminal, in and out: where a session it opens is one it runs."""
    return sys.stdin.isatty() and sys.stdout.isatty()


def opens_session(args):
    """Whether claude given args opens a session claudes runs (Session): one in this terminal, which
    it moves to another account and which waits for room. Not -p, a background session, claude's
    own commands (scan), nor a claude whose input or output isn't the terminal: those it hands to
    claude (launch), which ends at a limit."""
    spec = claude_cli()
    return (scan(args, spec)[0] if spec else True) and terminal()


def resume_cmd(sid, name=None):
    """The command that resumes conversation sid: on account name, or where a start puts it."""
    return f'claudes {shlex.quote(name)} --resume {sid}' if name else f'claudes --resume {sid}'


@dataclass
class Plan:
    """One pass of a session's wait for room (Session._plan): the account to go on with, or None;
    how to resume later; what to say; when room comes, if a reading says; whether the wait stops,
    nothing it can read giving any account room."""
    nxt: object
    resume: str
    msg: str = ''
    when: object = None
    stop: bool = False


class Session:
    """One interactive conversation, reopened on the next account each time a usage limit or the
    account's refusal stops it."""

    def __init__(self, kept, choices, named=None):
        self.kept, self.choices = kept, choices
        # The account the session was started on by name (claudes ACCOUNT), and its email, by
        # which `claudes setup` may rename it meanwhile.
        self.named, self.named_email = named, named.email() if named else None
        self.child = None
        self.kill_timer = None
        self.switching = False
        self.ending = None          # the signal that ends claudes, once one has
        self.waiting = False        # for an account with room (_next)
        self.run_dir = None

    def _on_switch(self, *_):
        self.switching = True
        child = self.child
        if child:
            os.kill(child, signal.SIGTERM)
            # Claude Code exits within a second of SIGTERM; one still there after its exit hooks
            # have had their time is stuck, and the conversation is already on disk.
            self.kill_timer = threading.Timer(EXIT_GRACE, self._kill, (child,))
            self.kill_timer.daemon = True
            self.kill_timer.start()

    def _kill(self, pid):
        if self.child == pid:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)

    def _on_end(self, sig, _):
        self.ending = sig
        if self.child:
            os.kill(self.child, sig)
        elif self.waiting:              # nothing to pass it to: end the wait
            raise KeyboardInterrupt

    def run(self, acc, args, cwd=None, sid=None):
        """Run the session on acc, and again on the next account at each limit or refusal. sid
        names the conversation it resumes: None for a new one, '' when claude picks it (-c, the
        picker) or claudes can't tell."""
        try:
            cwd = cwd or os.getcwd()
        except FileNotFoundError:
            die('the folder this runs in is gone: cd to one that exists')
        # A new folder of the session's own (0700): the hooks find it through CLAUDES_RUN. Not in
        # an XDG_RUNTIME_DIR this user can't write to, as `su` can leave behind.
        runtime, run_dir = os.environ.get('XDG_RUNTIME_DIR', ''), None
        if os.path.isabs(runtime):
            with contextlib.suppress(OSError):
                os.makedirs(runtime, mode=0o700, exist_ok=True)
                run_dir = tempfile.mkdtemp(prefix='claudes-', dir=runtime)
        self.run_dir = Path(os.path.abspath(run_dir or tempfile.mkdtemp(prefix='claudes-')))
        # What the hook asks of this claudes (SWITCHES); without it, it asks what an older one does.
        with contextlib.suppress(OSError):
            write_json(self.run_dir / 'wrapper.json', {'switches': SWITCHES, 'named': self.named and {
                'dir': str(self.named.dir), 'email': self.named_email}})
        signal.signal(signal.SIGUSR1, self._on_switch)
        for s in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(s, self._on_end)
        # The terminal sends these to Claude Code as well, and it decides what they mean. A
        # handler, not SIG_IGN: an ignored signal would stay ignored in Claude Code after exec.
        for s in (signal.SIGINT, signal.SIGQUIT):
            signal.signal(s, lambda *_: None)
        again = False           # the first claude, or one a limit restarted
        try:
            while True:
                # Where the conversation is as this claude starts: nowhere yet for a new one. Which
                # one claude picks (-c, the picker, a name) only its limit says.
                was = session_dir(sid, gone_too=True)
                picked = sid is not None and was is None
                code = self._once(acc, args, cwd, again)
                again = True
                sw = read_json(self.run_dir / 'switch.json') if self.switching else None
                if self.ending or not sw or not sw.get('session_id'):
                    return code
                sid = sw['session_id']
                if picked:          # where it was before it worked in this folder, if anywhere
                    was = session_dir(sid, gone_too=True, upto=os.path.realpath(cwd))
                # In the session's own folder, not wherever its shell had moved to: resumed
                # from another folder, Claude Code works there and later refuses /resume. A
                # folder /cd moved it to as this claude ran is its own even once gone, so it
                # stops; one gone before is not: it was resumed elsewhere since, as advised below.
                now = session_dir(sid, gone_too=True)
                cwd = (now if now and now != was and not os.path.isdir(now)
                       else session_dir(sid) or cwd)
                # Before the wait for room, and after it: the folder may go meanwhile.
                email = acc.email()
                nxt = self._next(acc, sw) if os.path.isdir(cwd) else None
                if not nxt or not os.path.isdir(cwd):
                    say(f"{cwd} is gone, so the session can't go on there. Resume it in a folder "
                        f'that exists: {self._resume(acc, sw, nxt)}')
                    return code
                if self.ending:     # a signal to end claudes, come as the wait ended
                    say(f'stopped. Resume with: {self._resume(acc, sw, nxt)}')
                    return 128 + self.ending
                if same_account(nxt, acc.dir, email):     # what stopped it there has ended
                    say(f'{acc.name} can take the session again. Continuing there.')
                else:
                    until = f" (resets {fmt_time(sw['until'])})" if sw.get('until') else ''
                    why = sw.get('why') or f"hit its {sw.get('reason') or 'usage limit'}{until}"
                    say(f'{acc.name} {why}. Continuing on {nxt.name}.')
                if self.kept is None:
                    say("couldn't read claude's options, so this restart drops yours")
                prompt = CONTINUE_PROMPT if sw.get('limit', True) else CONTINUE_AFTER_ERROR
                args = [*reopen_args(self.kept or [], self.run_dir, self.choices),
                        '--resume', sw['session_id'], prompt]
                acc = nxt
        finally:
            shutil.rmtree(self.run_dir, ignore_errors=True)

    def _once(self, acc, args, cwd, again=False):
        (self.run_dir / 'switch.json').unlink(missing_ok=True)
        self.switching = False
        share(acc)          # at a switch too: the account it goes on with asks nothing again
        env = acc.env()
        env.update(CLAUDES_RUN=str(self.run_dir), CLAUDES_PID=str(os.getpid()))
        cmd = [claude_bin(), *args]
        # The claude a limit stopped got past the trust question, which in the home folder holds
        # for the session alone: the next is handed it, as Claude Code's own restart does.
        if again and at_home(cwd) and sys.executable:
            cmd = [sys.executable, '-I', '-c', HOME_TRUST_SHIM, *cmd]
        proc = subprocess.Popen(cmd, env=env, cwd=cwd)
        self.child = proc.pid
        if self.ending:             # it came while there was no Claude Code to pass it to
            os.kill(proc.pid, self.ending)
        (self.run_dir / 'child').write_text(str(proc.pid))
        try:
            proc.returncode = wait_child(proc.pid)
            return proc.returncode
        finally:
            self.child = None
            if self.kill_timer:
                self.kill_timer.cancel()
                self.kill_timer = None

    def _resume(self, stopped, sw, nxt=None):
        """How to resume the session later: nxt, the account _next chose, by name if its autoswitch
        is off (it was named for the session); else as the wait would say, from the records claudes
        has (_plan)."""
        if nxt:
            return resume_cmd(sw['session_id'], nxt.name if nxt.name in manual_accounts() else None)
        return self._plan(stopped, stopped.email(), sw, fresh=False).resume

    def _plan(self, stopped, email, sw, fresh=True):
        """One pass of the wait for an account to go on with, on usage read anew, or without fresh,
        the records claudes has. Another account with room comes first, then the one it stopped on,
        or the one it was started on by name; of the accounts whose autoswitch is off, it only ever
        goes on with that one, and back to one that refused it once that refusal ends. It stops
        when nothing would give any of them room without someone acting (ends_by_itself), or a
        seat back that claudes would see (seat_shows)."""
        named = (self.named.dir, self.named_email) if self.named else (None, None)
        sid, manual = sw['session_id'], manual_accounts()
        accts, auto, mine, pool, here = pool_of(stopped.dir, email, *named)
        recs = readings(accts, fresh=0) if fresh else {a.name: load_usage(a.name) for a in accts}
        nxt = choose(auto, pool, here, recs)
        if nxt:
            return Plan(nxt, resume_cmd(sid, nxt.name if nxt.name in manual else None))
        when, who = frees_up(pool, recs)
        subject = ('every account' if len(pool) == len(accts) else
                   'every account this session can use')
        other = spare([a for a in accts if a not in pool], recs)
        there = (f', or `claudes {shlex.quote(other.name)} --resume {sid}` now: {other.name} has '
                 'room, with its autoswitch off' if other else '')
        if when is None and pool and not any(
                ends_by_itself(a, recs) or seat_shows(a, recs) for a in pool):
            return Plan(None, f'claudes ACCOUNT --resume {sid}', no_room(subject, pool, recs)
                        + ', and nothing claudes reads would end that: `claudes ACCOUNT --resume '
                        f'{sid}` goes on there anyway (`claudes ls` says what each account needs)'
                        + there, stop=True)
        if auto:
            # Named, the account the wait is for, unless a start that names none goes there.
            to = who or next((a.name for a in pool
                              if ends_by_itself(a, recs) or seat_shows(a, recs)), None)
            starts = pick(auto, recs) or soonest(auto, recs)[0]
            resume = resume_cmd(sid, None if not to or starts and to in {a.name for a in auto}
                                else to)
            retry = who and refusal(recs.get(who))
            msg = (no_room(subject, pool, recs)
                   + (f"; {who} {'is tried again' if retry else 'has room again'} at "
                      f'{fmt_time(when)}' if when else '') + '. ')
        elif mine:      # only the account named for it may take it, and only by name
            name, why = mine[0].name, held(mine[0], recs)
            resume = resume_cmd(sid, name)
            msg = (f'{name} {why}' + (f', tried again at {fmt_time(when)}' if when else '')
                   if why else f'{name} is at a limit'
                   + (f' until {fmt_time(when)}' if when else ''))
            msg += (', and autoswitch is off for every other account: `claudes autoswitch on '
                    'ACCOUNT` lets this session move to one. ' if len(accts) > 1 else '. ')
        else:           # autoswitch is off for every account, and no account was named for it
            resume = resume_cmd(sid, min(here, default=stopped.name))
            msg = ('autoswitch is off for every account: `claudes autoswitch on ACCOUNT` lets '
                   'this session go on. ')
        return Plan(None, resume, f'{msg}Waiting: Ctrl-C stops, and `{resume}` resumes later{there}',
                    when)

    def _next(self, stopped, sw):
        """The account to go on with (_plan), waiting for one: reading usage again by the soonest
        reset, and every WAIT_CHECK at most. Should the session end meanwhile, SystemExit: 130, or
        128 and the signal, at Ctrl-C or a signal to end claudes; 1 when nothing claudes reads would
        give an account room (Plan.stop)."""
        email = stopped.email()
        told, resume = None, self._plan(stopped, email, sw, fresh=False).resume
        try:
            signal.signal(signal.SIGINT, signal.default_int_handler)
            self.waiting = True
            if self.ending:             # it came before the wait, with nothing to pass it to
                raise KeyboardInterrupt
            while True:
                manual = manual_accounts()
                plan = self._plan(stopped, email, sw)
                resume = plan.resume
                if plan.nxt:
                    return plan.nxt
                if plan.stop:
                    say(plan.msg)
                    raise SystemExit(1)
                if plan.msg != told:
                    say(plan.msg + '.')
                    told = plan.msg
                # Sleep to the reset, checking at least every 15 minutes for room freed sooner
                # (or, with no reset known, for a seat given back), and every minute for an
                # account made automatic (or manual) since this pass began.
                when = plan.when
                end = time.time() + (WAIT_CHECK if when is None else
                                     max(60, min(when - time.time() + 60, WAIT_CHECK)))
                while time.time() < end and manual_accounts() == manual:
                    time.sleep(max(0, min(60, end - time.time())))
        except KeyboardInterrupt:       # Ctrl-C, or a signal to end claudes (_on_end)
            say(f'stopped. Resume with: {resume}')
            raise SystemExit(128 + self.ending if self.ending else 130)
        finally:
            self.waiting = False
            signal.signal(signal.SIGINT, lambda *_: None)


def session_dir(sid, gone_too=False, upto=None):
    """The folder a conversation belongs to, as Claude Code sees it: the one /cd last moved it to
    (a "relocated" entry in its transcript), else the first working folder its transcript
    records. Claude Code resumes it there without complaint. None when there is no such
    conversation, or its folder is gone (unless gone_too). With upto, a real path: the folder it
    belonged to before the first entry its transcript has from there; None if it began there."""
    if not re.fullmatch(r'[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}', sid or ''):
        return None                   # not a session id: a name, which claude looks up itself
    real = {}                         # of each folder its entries name: most name a few
    for path in sorted((SHARED / 'projects').glob(f'*/{sid}.jsonl')):
        first = moved = None
        cut = False
        try:
            with open(path, errors='replace') as f:
                for line in f:
                    if '"relocated"' not in line and (first and not upto or '"cwd"' not in line):
                        continue
                    try:
                        entry = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(entry, dict):
                        continue
                    if entry.get('type') == 'relocated':
                        if isinstance(entry.get('relocatedCwd'), str) and entry['relocatedCwd']:
                            moved = entry['relocatedCwd']
                    elif isinstance(entry.get('cwd'), str) and entry['cwd']:
                        here = entry['cwd']
                        if upto and here not in real:
                            real[here] = os.path.realpath(here)
                        if upto and real[here] == upto:
                            cut = True
                            break
                        first = first or here
        except OSError:
            continue
        cwd = moved or first
        if cwd or cut:
            return cwd if cwd and (gone_too or os.path.isdir(cwd)) else None
    return None


def launch(acc, args, named=False):
    spec = claude_cli()
    interactive, kept, chosen, moved = scan(args, spec) if spec else (True, None, {}, args)
    # A conversation opens in the folder it belongs to, wherever claudes was started: elsewhere
    # Claude Code would work in the wrong folder, and its /resume there would refuse the
    # project's other conversations ("This session is from a different directory").
    cwd = session_dir(chosen.get('--resume'))
    if cwd and not same_folder(cwd, '.'):       # '.', which works even in a deleted folder
        say(f"{chosen['--resume']} is a conversation in {cwd}: opening it there")
        # Relative paths still count from here. In this folder claude gets the arguments as
        # typed, so it still says when it took a prompt for an option's value (--add-dir ../lib
        # "fix it"). Restarts use kept, which has them made absolute.
        args = moved
    if not interactive or not terminal():          # as opens_session says
        if cwd:
            os.chdir(cwd)
        share(acc)
        exe = claude_bin()
        os.execve(exe, [exe, *args], acc.env())
    if spec is None:                        # claude's options unread: which it opens is unknown
        sid = '' if args else None
    elif '--resume' in chosen:
        sid = chosen['--resume'] or ''      # '' for the picker: claude asks which
    elif chosen.keys() & {'--continue', '--from-pr'}:
        sid = ''                            # an earlier one, which claude finds
    else:
        sid = None                          # a new one
    return Session(kept, (spec or {}).get('choices', {}), acc if named else None).run(acc, args, cwd, sid)


# --- commands ---------------------------------------------------------------------------------

def cmd_run(argv):
    accts = accounts()
    if not accts:
        die('no accounts yet: log one in with `claudes add`')
    chosen = None
    if argv and not argv[0].startswith('-'):
        found = matching(accts, argv[0])
        m, how = found
        # One of claude's own commands goes to claude, though an email may start with it.
        commands = HIDDEN_COMMANDS | set((claude_cli() or {}).get('commands') or ()) if how == 'start' else ()
        if m and argv[0] not in commands:
            chosen = one_account(accts, argv[0], found)
            argv = argv[1:]
    named = chosen is not None
    refresh_hooks()
    session = opens_session(argv)
    recs = readings(accts)
    if chosen is None:
        auto = automatic(accts)
        if not auto:
            die('autoswitch is off for every account: start on one by naming it (claudes '
                'ACCOUNT), or turn it on for one with `claudes autoswitch on ACCOUNT`')
        chosen = pick(auto, recs)
        if chosen is None:
            chosen, when = soonest(auto, recs)
            why = no_room('every account' if len(auto) == len(accts) else
                          'every account with autoswitch on', auto, recs)
            other = spare([a for a in accts if a not in auto], recs)
            there = (f'{other.name} has room, with its autoswitch off: `claudes '
                     f'{shlex.join([other.name, *argv])}` starts there' if other else '')
            if chosen is None:
                die(why + '. `claudes ACCOUNT` starts on one anyway (`claudes ls` says what each '
                    'account needs)' + (f'. {there}' if there else ''))
            # Claude Code waits at a limit only in a session claudes runs, which moves it on.
            say(f'{why}: starting on {chosen.name}'
                + (f', which has room again at {fmt_time(when)}' if when else '')
                + ('; a turn its limit stops waits for room, then goes on' if session else '')
                + (f'. {there} instead' if there else ''))
    else:
        v = view(recs.get(chosen.name)) or {}
        kind = v.get('refused')
        if kind and session:
            # Named to open a session: that tries it again. A refusal still there is recorded
            # again (readings, cmd_hook), which a claude claudes doesn't run can't do.
            unrefuse(chosen.name, kind)
            say(f"{chosen.name} {REFUSED.get(kind, REFUSED_ELSE)[0]} (seen "
                f"{fmt_time(v['refused_since'])}); trying it again, as you named it")
        elif kind:
            say(f'{chosen.name} {REFUSED.get(kind, REFUSED_ELSE)[0]}; starting there anyway, as you '
                'named it')
        elif v and (v['blocked'] or max(pct(v, 'five_hour'), pct(v, 'seven_day')) >= FULL_AT):
            say(f'{chosen.name} is at a limit; starting there anyway'
                + ('; a turn its limit stops goes on where there is room, or waits for it'
                   if session else ''))
    return launch(chosen, argv, named)


def cmd_ls(argv):
    if argv:
        die('usage: claudes ls')
    accts = accounts()
    if not accts:
        die('no accounts yet: log one in with `claudes add`')
    procs = claude_processes()
    for note in tidy(accts, procs):
        say(note)
    recs = readings(accts)
    manual = manual_accounts()
    auto = [a for a in accts if a.name not in manual]
    nxt = pick(auto, recs) or soonest(auto, recs)[0]       # where a session starts, as cmd_run
    count = sessions(procs)
    color = sys.stdout.isatty() and 'NO_COLOR' not in os.environ
    now = time.time()
    plan = None             # what setup would do with the names: read once, if a row needs it
    wn = max(len('ACCOUNT'), *(len(a.name) for a in accts))
    print(f"{'ACCOUNT':<{wn}}  {'AUTOSWITCH':<10}  {'5-HOUR':<33}  {'WEEKLY':<33}")
    for a in accts:
        v = view(recs.get(a.name), now)
        cells, notes = ' ' * 68, []
        email = a.email()
        if email and not same_name(email, a.name):      # /login took it to another login
            if plan is None:
                plan = setup_plan(accts)
            notes.append(f'logged in as {email}, but keeps its name: {plan[a.dir]}' if a.dir in plan
                         else f'logged in as {email}: `claudes setup` names it so')
        if not a.logged_in():
            notes.append('not logged in: open a session on it to log in')
        elif v and v['refused']:            # its usage, whatever it is, is no room to use
            notes.append(REFUSED.get(v['refused'], REFUSED_ELSE)[1].format(
                since=fmt_time(v['refused_since'], now), until=fmt_time(v['refused_until'], now),
                name=shlex.quote(a.name)))
        elif (v is None or v.get('source') == 'none') and login_locked(a):
            notes.append("no reading: the keychain won't give its login; if it is locked, unlock it")
        elif v is None or v.get('source') == 'none':    # a block or a refusal ended: no reading
            if v and v['blocked']:
                notes.append(f"stopped by its {v.get('blocked_reason') or 'limit'} until "
                             f"{fmt_time(v['blocked_until'], now)}")
            notes.append('no reading yet: with CLAUDE_CODE_CUSTOM_OAUTH_URL set, only a session on '
                         'it reads its usage' if custom_oauth() else
                         'no reading yet: its login has expired, and its next session renews it'
                         if access_token(a) is None else 'no reading yet: the usage endpoint gave none')
        else:
            cells, more = usage_cells(v, now, color)
            notes += more
        n = count.get(a.dir, 0)
        if n:
            notes.append(f"{n} session{'s' if n > 1 else ''}")
        if nxt and a.name == nxt.name:
            notes.append('← next')
        switch = 'off' if a.name in manual else 'on'
        print(f"{a.name:<{wn}}  {switch:<10}  {cells}  {' · '.join(notes)}".rstrip())
    return 0


def usage_cells(v, now, color):
    """The 5-hour and weekly columns of one `ls` row (68 visible characters), and its notes."""
    cells, notes = [], []
    for k, _, label in WINDOWS:
        w = v.get(k) or {'pct': 0.0, 'resets_at': None}
        p = w['pct']
        filled = max(0, min(10, round(p / 10)))
        reset = f"↻ {fmt_time(w['resets_at'], now)}" if w['resets_at'] and p > 0 else ''
        cells.append(f"{p:>4.0f}%  {tint('█' * filled + '░' * (10 - filled), p, color)}  {reset:<14}")
        if p >= 100 and not v['blocked']:
            notes.append(f'at its {label} limit' + (f" until {fmt_time(w['resets_at'], now)}" if w['resets_at'] else ''))
    if v['blocked']:
        notes.insert(0, f"stopped by its {v.get('blocked_reason') or 'limit'} until {fmt_time(v['blocked_until'], now)}")
    if now - v.get('at', now) > 300:
        notes.append(f"as of {fmt_ago(now - v['at'])} ago")
    return '  '.join(cells), notes


def seed_config(acc, accts):
    """A new account's global config: the shared part of every account's, as of now, that of a
    login included, as it is one's before its first start."""
    with state_lock():
        canonical, _ = sync_config(accts)
    write_json(acc.global_config, apply_leaves({}, canonical, logged_in=True), indent=2)


def already(email, dup):
    """What to say when the login being added is an account already."""
    return f'{email} is already an account' + ('' if same_name(dup.name, email) else f' ({dup.name})')


def cmd_add(argv):
    args, source = list(argv), None
    if '--from' in args:
        i = args.index('--from')
        if i + 1 >= len(args):
            die('usage: claudes add --from DIR')
        source = args[i + 1]
        del args[i:i + 2]
    if args:
        die('usage: claudes add [--from DIR]. An account goes by its email: it takes no name')
    accts = accounts()
    make_dir(ACCOUNTS)
    if source is not None:
        return import_folder(source, accts)
    work = ACCOUNTS / f'.adding-{os.getpid()}'
    work.mkdir(mode=0o700)
    acc = Account(work.name, real(work), False)
    try:
        with state_lock():
            reconcile(acc)
        seed_config(acc, accts)
        r = subprocess.run([claude_bin(), 'auth', 'login'], env=acc.env())
        email = acc.email()
        if r.returncode != 0 or not acc.logged_in() or not email:
            die('the login did not finish, so nothing was added')
        accts = accounts()          # a login takes a while: another claudes may have added one
        dup = next((a for a in accts if (a.email() or '').lower() == email.lower()), None)
        problem = None if dup else name_problem(email, accts)
        if dup or problem:          # a login that won't be kept is logged out, which revokes it
            subprocess.run([claude_bin(), 'auth', 'logout'], env=acc.env(), capture_output=True)
        if dup:
            die(already(email, dup))
        if problem:
            # The account of that name: a folder /login took to another login, or with no login,
            # or the link of ~/.claude, logged in to another since setup named it, or logged out.
            other = next((a for a in accts if same_name(a.name, email)), None)
            moved = other.email() if other else None
            why = setup_plan(accts).get(other.dir) if moved else None
            q = shlex.quote(other.name) if other else ''
            if moved and not why:
                die(f'{other.name} is logged in as {moved} now: run `claudes setup`, which names it '
                    'so, then `claudes add` again')
            # Its login is the only one of that email here, and a name could take it: whatever
            # stops setup goes, not the login.
            if moved and not name_problem(moved, []) and not any(
                    a is not other and same_name(a.email() or '', moved) for a in accts):
                die(f'{other.name} is logged in as {moved} now, the only account that is, and keeps '
                    f'its name: {why}. Once that is cleared up (`claudes ls` says why each account '
                    'keeps its name), `claudes setup` names it so; then `claudes add` again')
            if moved:
                die(f'{other.name} is logged in as {moved} now, and keeps its name: {why}. '
                    + (f'Log plain `claude` in to {email} again' if other.default else
                       f'Log it in to {email} again (`claudes {q}`, then /login), or remove it '
                       f'with `claudes rm {q}` and `claudes add` again'))
            if other and not other.logged_in():
                die(f'{problem}, with no login: remove it with `claudes rm {q}`, then `claudes add` '
                    'again')
            die(problem)
        forget(email)           # state a folder of that name, deleted by hand, may have left
        with keychain_follows(acc.dir, acc.dir.parent / email, 'the new login', 'nothing was added'):
            os.rename(work, ACCOUNTS / email)
        work = None
        org = ((read_json(ACCOUNTS / email / '.claude.json') or {}).get('oauthAccount') or {}).get('organizationName')
        print(f'✓ {email}' + (f'  ({org})' if org else ''))
        return 0
    finally:
        if work is not None:
            if not keychain_drop(acc.dir):
                say(f"couldn't take the unfinished login out of the keychain: it stays under {acc.dir}")
            shutil.rmtree(work, ignore_errors=True)


def import_folder(typed, accts):
    """Move a config folder used with CLAUDE_CONFIG_DIR in as an account, login and all.

    Its own copies of shared entries (projects, settings…) merge into ~/.claude as reconcile does:
    of two clashing files the newer stays and the other goes to .state/attic, and each is reported.
    On macOS its login is in the keychain, filed under the folder's path as CLAUDE_CONFIG_DIR gave
    it, which may be any of a few spellings of it; that login moves along.
    """
    typed = os.path.expanduser(typed)
    src = Path(typed)
    if not src.is_dir() or src.is_symlink():
        die(f'{src} is not a folder')
    d = real(src)
    if d == real(SHARED) or d.parent == real(ACCOUNTS):
        die(f'{src} is already an account')
    spelled = None
    if SECURITY:
        paths = dict.fromkeys(p.rstrip('/') + end for p in (typed, os.path.abspath(typed), str(d))
                              for end in ('', '/'))
        try:
            spelled = keychain_spelling(paths)
        except OSError as e:
            die(f"couldn't look in the keychain for the login of {src} ({e}), so nothing was "
                'moved. If the keychain is locked, unlock it and try again')
    if spelled is None and not (d / '.credentials.json').exists():
        die(f'{src} holds no login; log in a new account with `claudes add`')
    if d in {p for _, p in claude_processes().values()}:
        die(f'{src} has sessions open; close them first')
    email = ((read_json(d / '.claude.json') or {}).get('oauthAccount') or {}).get('emailAddress')
    if not email:
        die(f'{src} names no login email in its .claude.json, and an account goes by its email')
    dup = next((a for a in accts if (a.email() or '').lower() == email.lower()), None)
    if dup:
        die(already(email, dup))
    final = email
    check_name(final, accts)
    forget(final)               # state a folder of that name, deleted by hand, may have left
    # Without a login in the keychain, there is none to move, but a stale one filed under the
    # new path still goes: it would shadow the folder's .credentials.json.
    with keychain_follows(spelled or str(d), real(ACCOUNTS) / final, f'the login of {src}',
                          'nothing was moved'):
        try:
            copied = move_folder(d, ACCOUNTS / final)
        except OSError as e:
            die(f"couldn't move {src} in ({e}), so nothing was moved")
    if copied:          # from another volume: the original goes now that its login has moved
        try:
            shutil.rmtree(d)
        except OSError as e:
            say(f"{src} is copied in, but couldn't all be deleted ({e}): delete what is left")
    acc = Account(final, real(ACCOUNTS / final), False)
    with state_lock():
        for note in reconcile(acc):
            say(note)
    print(f'✓ {final}  (moved from {src}; open sessions on it with `claudes {final}`)')
    return 0


def move_folder(src, dst):
    """Move a folder to dst, which must not exist yet. One on another volume is copied, and a copy
    that fails partway is taken back; then whether the original is left for the caller to delete."""
    try:
        os.rename(src, dst)
        return False
    except OSError as e:
        if e.errno != errno.EXDEV:
            raise
    try:
        shutil.copytree(src, dst, symlinks=True)
    except FileExistsError:
        raise                               # dst appeared meanwhile: not a copy of ours
    except BaseException:
        shutil.rmtree(dst, ignore_errors=True)
        raise
    return True


SETTINGS_HOOKS = (('StopFailure', '|'.join((*LIMIT_ERRORS, *REFUSALS))), ('UserPromptSubmit', None))
# What a session goes without once claudes' hook on an event is taken out, as setup says. Without
# StopFailure's, first, nothing switches, so the others' matter no more.
WITHOUT_HOOK = {'StopFailure': 'no session moves at a limit or a refusal',
                'UserPromptSubmit': 'a switched session reopens in the permission mode it started in'}
# The events claudes' hooks are on, and those they were taken out of since (hook_events).
HOOKS_PUT = STATE / 'hooks.json'
# The events every claudes from before HOOKS_PUT put its hooks on: what an install with no record
# was set up with. Not SETTINGS_HOOKS, which a later claudes adds to.
PRE_RECORD = ('StopFailure', 'UserPromptSubmit')


def own_path():
    """How settings should call this claudes: the path it was started by (a uv or pipx shim, or the
    link install.sh made), else the one on PATH, else this file."""
    if os.path.basename(sys.argv[0]) in ('claudes', 'claudes.py'):
        return os.path.abspath(sys.argv[0])
    return shutil.which('claudes') or os.path.abspath(__file__)


def own_command(cmd, verb):
    """Whether a settings command is claudes' own `hook` or `statusline`, from any install path."""
    return bool(re.search(rf"(^|/)claudes(\.py)?'?\s+{verb}$", (cmd or '').strip()))


def own_status(status):
    """Whether a settings statusLine is claudes' own: one whose command isn't text is not."""
    return (isinstance(status, dict) and isinstance(status.get('command'), str)
            and own_command(status['command'], 'statusline'))


def split_hooks(settings):
    """settings' hooks without claudes' own, and claudes' own: [(event, matcher, command)]."""
    hooks, ours = {}, []
    for event, entries in (settings.get('hooks') or {}).items():
        kept = []
        for entry in entries:
            mine = [h for h in entry.get('hooks') or [] if own_command(h.get('command'), 'hook')]
            if mine:
                ours += [(event, entry.get('matcher'), h['command']) for h in mine]
                entry = {**entry, 'hooks': [h for h in entry['hooks'] if h not in mine]}
            if entry.get('hooks') or not mine:
                kept.append(entry)
        if kept:
            hooks[event] = kept
    return hooks, ours


def add_hooks(hooks, command, events=None):
    """hooks with claudes' own added, as this claudes has them (SETTINGS_HOOKS), run as command: on
    every event, or only on events."""
    for event, matcher in SETTINGS_HOOKS:
        if events is not None and event not in events:
            continue
        entry = {'hooks': [{'type': 'command', 'command': command}]}
        hooks.setdefault(event, []).append({'matcher': matcher, **entry} if matcher else entry)
    return hooks


def hook_events(ours, status):
    """(the events claudes' hooks go on, the record of them for HOOKS_PUT). An event claudes put
    its hook on stays out once that hook is taken out; every other event this claudes has a hook
    for (SETTINGS_HOOKS) gets one, a new one included. ours: claudes' hooks in the settings
    (split_hooks); status: their statusLine. The record holds the events the hooks go on and those
    they were taken out of. An event whose hook this claudes takes off, as it does one of a later
    claudes' events it lacks, leaves the record: that claudes puts its hook back. Settings with no
    claudes hook and no status line left, as after a reset, are set up afresh. With no record, a
    claudes hook or its status line shows a claudes from before the record set them up, on
    PRE_RECORD."""
    every = [e for e, _ in SETTINGS_HOOKS]
    on = {e for e, _, _ in ours}
    record = read_json(HOOKS_PUT)
    if not on and status is None:
        put = set()
    elif isinstance(record, list):
        put = {e for e in record if isinstance(e, str)}
    else:
        put = set(PRE_RECORD) if on or own_status(status) else set()
    out = put - on
    events = {e for e in every if e not in out}
    return events, sorted(events | out)


def hooks_lock():
    """Held to read claudes' hooks in the shared settings and write them back with their record
    (HOOKS_PUT): a start and a setup at once would each write over what the other wrote."""
    return flocked('hooks.lock')


def refresh_hooks():
    """Bring claudes' hooks in the shared settings up to this claudes on the events it keeps them on
    (hook_events), keeping the command `claudes setup` gave them: an upgrade that changes them (the
    errors a StopFailure hook is run for, or the events) needs no setup again, and a hook taken out
    stays out. Settings in a shape setup would not write are left as they are, and so is a write
    that fails: the session starts all the same."""
    path = SHARED / 'settings.json'
    with contextlib.ExitStack() as held:
        with contextlib.suppress(OSError):          # no lock to be had: go on, as the session starts
            held.enter_context(hooks_lock())
        settings = read_json(path)
        try:
            hooks, ours = split_hooks(settings)
        except (AttributeError, KeyError, TypeError):    # no settings, or hooks setup didn't write
            return
        if not ours:                    # setup never ran, or its hooks were taken out
            return
        command = ours[0][2]
        events, put = hook_events(ours, settings.get('statusLine'))
        if sorted(ours, key=repr) != sorted(((e, m, command) for e, m in SETTINGS_HOOKS
                                             if e in events), key=repr):
            settings['hooks'] = add_hooks(hooks, command, events)
            try:
                write_json(path, settings, indent=2)
            except OSError as e:
                say(f"couldn't bring claudes' hooks in {path} up to date ({e.strerror or e}): "
                    'run `claudes setup`')
                return
        if read_json(HOOKS_PUT) != put:
            with contextlib.suppress(OSError):
                write_json(HOOKS_PUT, put)


def cmd_setup(argv):
    remove = '--remove' in argv
    if [a for a in argv if a != '--remove']:
        die('usage: claudes setup   or   claudes setup --remove. An account goes by its email: '
            'setup takes no name')
    path = SHARED / 'settings.json'
    again = 'claudes setup' + (' --remove' if remove else '')
    at = STATE / 'hooks.lock'
    try:
        with hooks_lock():
            at = path
            settings = read_json(path) if path.exists() else {}
            put, notes, put_in = set_up(path, settings, remove, again)
            write_json(path, settings, indent=2)
            at = HOOKS_PUT
            if remove:
                with contextlib.suppress(FileNotFoundError):
                    HOOKS_PUT.unlink()
            else:
                write_json(HOOKS_PUT, put)
    except OSError as e:
        die(f"couldn't write {at} ({e.strerror or e}): run `{again}` again once it can be written")
    if remove:
        print(f'✓ took the claudes status line and hooks out of {path}')
        return 0
    if put_in:
        print(f"✓ {' and '.join(put_in)} in {path}")
    for note in notes:
        say(note)
    make_dir(ACCOUNTS)
    if ACCOUNTS.stat().st_mode & 0o077:     # as an older claudes made it, run before setup
        try:
            ACCOUNTS.chmod(0o700)
            print('· made ~/.claude-accounts yours alone: others here could list your accounts')
        except OSError as e:
            say(f"couldn't make ~/.claude-accounts yours alone ({e.strerror or e}): run "
                '`chmod 700 ~/.claude-accounts`')
    return 0 if name_accounts() else 1


def set_up(path, settings, remove, again):
    """Put claudes' status line and hooks in settings, read from path, or with remove take them
    out: (the record of its hooks, for HOOKS_PUT; notes for the user; what it put in). Settings it
    can't read stop it, saying what to fix before running `again`."""
    if not isinstance(settings, dict):
        die(f'{path} is not valid JSON; fix it, then run `{again}` again')
    try:
        hooks, hooked = split_hooks(settings)
    except (AttributeError, KeyError, TypeError):
        die(f'{path} has hooks in a shape claudes can\'t read: under "hooks", each event takes a list '
            'of {"matcher": ..., "hooks": [{"type": "command", "command": ...}]}; fix it, then run '
            f'`{again}` again')
    status = settings.get('statusLine')
    ours = own_status(status)
    put, notes, put_in = None, [], []
    if remove:
        if ours:
            del settings['statusLine']
    else:
        exe = shlex.quote(own_path())
        events, put = hook_events(hooked, status)
        add_hooks(hooks, f'{exe} hook', events)
        every = [e for e, _ in SETTINGS_HOOKS]
        out = [e for e in every if e not in events]
        if out:
            it = 'them' if len(out) > 1 else 'it'
            lost = [WITHOUT_HOOK[e] for e in out if e in WITHOUT_HOOK]
            notes.append(f"kept claudes' hook out of {' and '.join(out)}, as you took {it} out"
                         + (f', so {lost[0]}' if lost else '') + ': `claudes setup --remove`, '
                         f'then `claudes setup`, puts {it} back')
        if status is None or ours:
            settings['statusLine'] = {'type': 'command', 'command': f'{exe} statusline'}
            put_in.append('status line')
        else:
            notes.append("kept your own status line. Without claudes', `claudes ls` gets fewer "
                         'readings and a switched session reopens in the model it started with; to '
                         'use it, remove yours and run `claudes setup` again')
        kept = [e for e in every if e in events]
        if kept:
            put_in.append('hooks' if not out else
                          f"the {' and '.join(kept)} hook{'s' if len(kept) > 1 else ''}")
    if hooks:
        settings['hooks'] = hooks
    else:
        settings.pop('hooks', None)
    return put, notes, put_in


def name_accounts():
    """Name every account after its login's email: give the login in ~/.claude its link in
    ~/.claude-accounts, and rename an account named otherwise, as a folder /login took to another
    login is. It says what it does as it goes, and why an account keeps its name; whether no
    rename failed."""
    accts = accounts()
    if not any(a.default for a in accts):
        print('· no login in ~/.claude yet: log in with `claude`, or add accounts with `claudes add`')
    for a in accts:
        if a.default and is_linked(a) and same_name(a.email() or a.name, a.name):
            print(f'✓ {a.name} is the login in ~/.claude')
    state = {'busy': None, 'failed': False, 'left': {}}

    def rename(acc, name, linked):
        if not acc.default:
            if state['busy'] is None:
                state['busy'] = {d for _, d in claude_processes().values()}
            why = ('has sessions open: close them' if acc.dir in state['busy'] else
                   "the keychain won't give out its login: unlock it (`security unlock-keychain`)"
                   if login_locked(acc) else None)
            if why:
                state['left'][acc.dir] = (f'{acc.name} is logged in as {name}, but {why}, then '
                                          'run `claudes setup` again to name it so')
                return None
        spot = ACCOUNTS / name
        if spot.is_symlink() and not spot.exists():
            spot.unlink()               # a link left dangling, by a home folder moved, say
        try:
            new = rename_account(acc, name)
        except SystemExit:              # keychain_follows said why, before it changed anything
            state['failed'] = True
            return None
        print(f'✓ {acc.name} is now {name}' if linked else f'✓ {name} is the login in ~/.claude')
        return new
    names, kept = {a.dir: a.name for a in accts}, name_passes(accts, rename)
    for where, problem in kept.items():
        say(f'{names[where]} keeps its name: {problem}')
    for where, note in state['left'].items():
        if where not in kept:       # else another account took that name since: that says why
            say(note)
    return not state['failed']


def setup_plan(accts):
    """What `claudes setup` would do with the names, were every rename to go through: {account
    dir: why it keeps its name}. Any other account not named after its email yet takes it."""
    return name_passes(accts, lambda acc, name, linked: Account(name, acc.dir, acc.default))


def is_linked(acc):
    """Whether an account has its entry in ~/.claude-accounts: a folder always does; the login in
    ~/.claude once setup gave it its link."""
    entry = ACCOUNTS / acc.name
    return not acc.default or entry.is_symlink() and same_folder(entry, SHARED)


def name_passes(accts, rename):
    """`claudes setup`'s naming of the accounts after their emails, in passes: a rename may free
    the name another account waits for. rename(acc, name, linked) renames one and gives it renamed,
    or None when it stays as it is; each is tried once. Returns {account dir: why it keeps its
    name}: its email can't name it, another account goes by it, or ~/.claude-accounts has something
    else by that name (not a dangling link: setup replaces that). An account rename() left as it
    was is among them once another account has taken its name."""
    current, tried, vacated, kept = list(accts), set(), [], {}
    # Each account is tried once at most, so this ends; the bound only makes sure.
    for _ in range(len(current) + 1):
        renamed, kept = False, {}
        for i, acc in enumerate(current):
            name = acc.email() or acc.name
            linked = is_linked(acc)
            if linked and same_name(name, acc.name):
                continue
            problem = name_problem(name, current[:i] + current[i + 1:])
            spot = ACCOUNTS / name
            if (not problem and not any(same_name(name, v) for v in vacated)
                    and os.path.lexists(spot) and (not spot.is_symlink() or spot.exists())):
                problem = f'~/.claude-accounts/{name} is in the way'
            if problem:
                kept[acc.dir] = problem
                continue
            if acc.dir in tried:
                continue
            tried.add(acc.dir)
            new = rename(acc, name, linked)
            if new is not None:
                if linked:              # its entry is gone from that name (or will be)
                    vacated.append(acc.name)
                current[i], renamed = new, True
        if not renamed:
            break
    return kept


def forget(name, new=None):
    """Move or drop an account's cached usage and refusal, its record in the shared config
    (sync_config) and its autoswitch being off."""
    with usage_lock():
        for path in (usage_path, refusal_path):     # new gets exactly what name had
            p = path(name)
            if p.exists():
                if new:
                    os.replace(p, path(new))
                else:
                    p.unlink()
            elif new:               # one a folder of that name, deleted by hand, left
                path(new).unlink(missing_ok=True)
    with state_lock():
        st = read_json(STATE / 'shared-config.json')
        # Its record, or as claudes kept it before it marked its writes, its merge base.
        held = [part for part in ('accounts', 'seen')
                if isinstance(st, dict) and name in (st.get(part) or {})]
        for part in held:
            was = st[part].pop(name)
            if new:
                st[part][new] = was
        if held:
            write_json(STATE / 'shared-config.json', st)
        manual = manual_accounts()
        if name in manual or new in manual:     # new gets exactly what name had
            write_json(STATE / 'manual.json',
                       sorted((manual - {name, new}) | ({new} if new and name in manual else set())))


def cmd_rm(argv):
    if len(argv) != 1:
        die('usage: claudes rm ACCOUNT')
    acc = one_account(accounts(), argv[0])
    if acc.default and acc.logged_in():
        die(f'{acc.name} is the login in ~/.claude that plain `claude` uses; '
            'log it out with `claude auth logout`')
    if acc.default:         # logged out: only its link goes; ~/.claude stays, plain claude's
        link = ACCOUNTS / acc.name
        if link.is_symlink():
            link.unlink()
        forget(acc.name)
        print(f'✓ removed {acc.name}, the link to ~/.claude, which has no login now')
        return 0
    if acc.dir in {d for _, d in claude_processes().values()}:
        die(f'{acc.name} has sessions open; close them first')
    if sys.stdin.isatty():
        email = acc.email()
        who = acc.name if email and same_name(email, acc.name) else f'{acc.name} ({email or "no login"})'
        ans = input(f'Log out {who} and delete its folder? [y/N] ')
        if ans.strip().lower() not in ('y', 'yes'):
            die('nothing removed', 0)
    unlock = 'so nothing was removed. If the keychain is locked, unlock it and try again'
    # A logout that can't read the login can't revoke it either: Claude Code then only forgets it.
    if login_locked(acc):
        die(f"the keychain won't give out {acc.name}'s login, {unlock}")
    if acc.logged_in():
        subprocess.run([claude_bin(), 'auth', 'logout'], env=acc.env())   # it says how that went
    # Whatever logout left in the keychain: once the folder is gone, nothing would find it.
    if not keychain_drop(acc.dir):
        die(f"couldn't delete {acc.name}'s login from the keychain, {unlock}")
    shutil.rmtree(ACCOUNTS / acc.name)      # removes the symlinks inside, never what they point to
    forget(acc.name)
    print(f'✓ removed {acc.name}')
    return 0


def rename_account(acc, new):
    """Give an account another name: its entry in ~/.claude-accounts, with on macOS its login's
    keychain items, which are filed under its folder's path; its cached usage and its autoswitch
    follow. The caller checks the name, and that no session runs from the folder. The renamed
    account."""
    old_path = ACCOUNTS / acc.name
    make_dir(ACCOUNTS)
    named = not acc.default or old_path.is_symlink()
    if not named:
        (ACCOUNTS / new).symlink_to(SHARED)      # the default had no name yet
    elif acc.default:
        os.rename(old_path, ACCOUNTS / new)      # its login is filed under no path: it stays put
    else:
        with keychain_follows(acc.dir, acc.dir.parent / new, f"{acc.name}'s login",
                              f'{acc.name} keeps its name'):
            os.rename(old_path, ACCOUNTS / new)
    if new != acc.name:
        forget(acc.name, new)
    return Account(new, acc.dir if acc.default else real(ACCOUNTS / new), acc.default)


def cmd_autoswitch(argv):
    """Turn off claudes' own picking of an account, to start a session or at a limit, so it starts
    one only when named; or turn it on again, as it is for every new account."""
    if len(argv) != 2 or argv[0] not in ('on', 'off'):
        die('usage: claudes autoswitch on|off ACCOUNT')
    off = argv[0] == 'off'
    with state_lock():                  # forget() renames it under this lock too
        acc = one_account(accounts(), argv[1])
        names = manual_accounts()
        write_json(STATE / 'manual.json', sorted(names | {acc.name} if off else names - {acc.name}))
    print(f'✓ autoswitch off for {acc.name}: claudes uses it only when you name it, as in '
          f'`claudes {acc.name}`' if off else
          f'✓ autoswitch on for {acc.name}: claudes may start sessions on it or move them to it')
    return 0


def own_session():
    """The run folder of the claudes session this process serves, or None.

    CLAUDES_RUN reaches whatever a session starts, other claude processes included; only the one
    claudes is running speaks for the session.
    """
    run, wrapper = os.environ.get('CLAUDES_RUN'), os.environ.get('CLAUDES_PID')
    if not run or not wrapper:
        return None
    try:
        child = int((Path(run) / 'child').read_text())
    except (OSError, ValueError):
        return None
    return Path(run) if claude_ancestor() == child else None


def remember(path, value):
    """Write a session fact for reopen_args, skipping the write when nothing changed."""
    with contextlib.suppress(OSError):
        if path.read_text() == value:
            return
    tmp = path.with_name(f'.{path.name}.{os.getpid()}')
    tmp.write_text(value)
    os.replace(tmp, path)


def cmd_hook(argv):
    """In a session claudes started: record its permission mode at each prompt (UserPromptSubmit);
    when a usage limit or the account's refusal stops a turn (StopFailure), confirm it, record it
    on the account, and ask claudes to switch, where it can."""
    try:
        data = json.load(sys.stdin)
    except ValueError:
        return 0
    run_dir = own_session() if isinstance(data, dict) else None
    if run_dir is None:
        return 0
    event, error = data.get('hook_event_name'), data.get('error')
    if event == 'UserPromptSubmit':
        if data.get('permission_mode'):
            remember(run_dir / SESSION_STATE['--permission-mode'], data['permission_mode'])
        return 0
    if (event != 'StopFailure' or (error not in LIMIT_ERRORS and error not in REFUSALS)
            or not data.get('session_id')):
        return 0
    wrapper = os.environ['CLAUDES_PID']
    acc = account_for(os.environ.get('CLAUDE_CONFIG_DIR'))
    if acc is None:
        return 0
    sw = {'session_id': data['session_id'], 'account': acc.name}
    # The refusal the account held as its turn stopped, read before the usage endpoint is asked: a
    # turn it served disproves that one, not one another session's hook records meanwhile.
    was = read_json(refusal_path(acc.name))
    live, _ = fetch_live(acc)
    if live:
        save_usage(acc.name, live)
    hit = limits_hit(live) if live else []
    mine = read_json(run_dir / 'wrapper.json')
    mine = mine if isinstance(mine, dict) else {}
    newer = isinstance(mine.get('switches'), int) and mine['switches'] >= 2     # SWITCHES
    if error in REFUSALS or error == 'billing_error' and live and not hit:
        kind = REFUSALS.get(error, 'billing')
        if kind == 'login':
            # A login the endpoints take is not what failed but something a switch would not mend
            # (an API key, a gateway): Claude Code's own message says what to do. So is one they
            # can't be asked about (custom_oauth) while its token is valid: only once it has
            # expired, and Claude Code could not renew it, is the login lost.
            lacks = None if live else profile(acc)
            if live or lacks == '' or custom_oauth() and access_token(acc):
                return 0
            kind = 'seat' if lacks == 'seat' else 'login'
        elif kind == 'org' and profile(acc) == 'seat':
            kind = 'seat'           # the refusal its profile explains, which ends with a seat
        # A billing error no limit explains is tried again in a while.
        refuse(acc.name, kind, time.time() + UNVERIFIED_BLOCK if kind == 'billing' else None)
        # Moved on only by a claudes that can, from a kind a session doesn't stay on, and where it
        # can go on now or later by itself. Else Claude Code keeps its own message on screen, which
        # says what to do.
        if not newer or kind in STAYS or not may_go_on(acc, mine.get('named')):
            return 0
        sw.update(why=REFUSED[kind][0], refused=kind, limit=False)
    else:
        if refusal({'refused': was}) in SERVED:     # a limit stopped this turn: the account served it
            drop_refusal(acc.name, was)
        if hit:
            cause = [h for h in hit if h[2]] or hit      # an account-wide limit explains it first
            until = max((t or 0) for _, t, _ in cause) or time.time() + UNVERIFIED_BLOCK
            reason = ' and '.join(d for d, _, _ in cause)
        elif live:
            return 0              # no plan limit reached: a brief throttle, not worth a switch
        else:                     # no reading to confirm it: a limit, held back a while
            until, reason = time.time() + UNVERIFIED_BLOCK, 'usage limit'
        block(acc.name, until, reason)
        sw.update(reason=reason, until=until)
    # An older claudes could take the session where a refusal awaits it, with nothing to move it on
    # from there: Claude Code stays where it is instead, waiting out its limit, or at a billing
    # error on its message.
    if not newer:
        accts = accounts()
        if not older_goes_clear(acc, accts, named_at_start(int(wrapper), accts)):
            return 0
    write_json(run_dir / 'switch.json', sw)
    os.kill(int(wrapper), signal.SIGUSR1)
    return 0


def cmd_statusline(argv):
    """The status line: the session's account and its usage, recorded for `claudes ls`."""
    try:
        data = json.load(sys.stdin)
    except ValueError:
        data = {}
    cfg = os.environ.get('CLAUDE_CONFIG_DIR')
    acc = account_for(cfg)
    reading = {'at': time.time(), 'source': 'statusline'}
    for k in ('five_hour', 'seven_day'):
        w = (data.get('rate_limits') or {}).get(k)
        if isinstance(w, dict) and w.get('used_percentage') is not None:
            reading[k] = {'pct': float(w['used_percentage']), 'resets_at': w.get('resets_at')}
    if acc and len(reading) > 2:
        old = load_usage(acc.name) or {}
        same = all(old.get(k) == reading.get(k) for k in ('five_hour', 'seven_day'))
        if not same or time.time() - old.get('at', 0) > 30:
            save_usage(acc.name, reading)
    model = (data.get('model') or {}).get('id')
    run_dir = own_session() if model else None
    if run_dir:
        remember(run_dir / SESSION_STATE['--model'], model)
    parts = [acc.name if acc else Path(cfg or SHARED).name]
    for k, label in (('five_hour', '5h'), ('seven_day', 'wk')):
        w = reading.get(k)
        if w:
            reset = f" ↻{fmt_time(w['resets_at'])}" if w['pct'] > 0 and w.get('resets_at') else ''
            used = '%.0f%%' % w['pct']
            parts.append(f'{label} {tint(used, w["pct"], True)}{reset}')
    print(' · '.join(parts))
    return 0


HELP_FLAGS = ('-h', '--help')


def cmd_help(claude_too=True):
    """claudes' usage, then claude's own help: every argument claudes doesn't take goes to claude."""
    print(__doc__.split('\nLayout')[0].strip())
    if not claude_too:
        return 0
    try:
        text = subprocess.run([claude_bin(), '--help'], capture_output=True, text=True,
                              timeout=30).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        text = ''
    if text:
        print(f'\nAny other argument goes to claude, whose own help follows.\n\n{text}')
    else:
        print('\nAny other argument goes to claude; `claude --help` lists them.')
    return 0


def main(argv):
    commands = {'ls': cmd_ls, 'add': cmd_add, 'rm': cmd_rm, 'autoswitch': cmd_autoswitch,
                'setup': cmd_setup, 'hook': cmd_hook, 'statusline': cmd_statusline}
    # Help is claudes' own as the first argument and after its commands, which then do nothing.
    # Anywhere else --help is claude's, so `claudes work --help` shows claude's help alone.
    if argv and argv[0] in ('help', *HELP_FLAGS):
        return cmd_help()
    if argv and argv[0] in commands:
        if argv[0] not in ('hook', 'statusline') and any(a in HELP_FLAGS for a in argv):
            return cmd_help(claude_too=False)
        return commands[argv[0]](argv[1:])
    return cmd_run(argv)


def entry():
    try:
        return main(sys.argv[1:])
    except KeyboardInterrupt:
        return 130


if __name__ == '__main__':
    sys.exit(entry())
