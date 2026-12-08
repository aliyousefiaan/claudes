"""Tests for claudes. Run from the repository root: python3 -m unittest discover -s tests

Each test gets a throwaway HOME with a fake `claude` (a script whose process is named claude, as
the real one's is), a stand-in for macOS's keychain tool `security`, and a local HTTP server
standing in for the usage and profile endpoints, so nothing here touches a real account or
keychain.
CLAUDES_TEST_KEYCHAIN=1 adds TestRealKeychain: macOS's own security, on throwaway items.
"""

import contextlib
import email.utils
import errno
import fcntl
import http.server
import importlib.util
import io
import json
import os
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import sysconfig
import tempfile
import textwrap
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
TOOL = HERE.parent / 'src' / 'claudes.py'


def python_named_claude():
    """The Python binary for `exec -a claude` to run. A framework build's bin/python3 (Homebrew's,
    python.org's, macOS's own) starts Python.app with that app's path as argv[0], so the fake
    claude would lose its name; Python.app itself keeps it."""
    framework = sysconfig.get_config_var('PYTHONFRAMEWORK')
    if sys.platform == 'darwin' and framework:
        macos = Path(sys.base_prefix, 'Resources', 'Python.app', 'Contents', 'MacOS')
        for name in (framework, 'Python'):          # macOS's own Python3 framework names it Python
            if (macos / name).exists():
                return str(macos / name)
    return sys.executable


FAKE_CLAUDE = r'''
import glob, json, os, signal, subprocess, sys, time
log, mode = os.environ['FAKE_LOG'], os.environ.get('FAKE_MODE', 'exit')
config = os.path.join(os.environ.get('CLAUDE_CONFIG_DIR') or os.environ['HOME'], '.claude.json')
try:
    with open(config) as f:
        found = json.load(f)
except (OSError, ValueError):
    found = {}
def me():                # this process as Claude Code names it in CLAUDE_CODE_RELAUNCH_HOME_TRUST
    try:
        with open(f'/proc/{os.getpid()}/stat') as f:
            stat = f.read()
        start = stat[stat.rindex(')') + 2:].split(' ')[19]
    except OSError:
        start = subprocess.run(['ps', '-o', 'lstart=', '-p', str(os.getpid())], capture_output=True, text=True,
                               env={**os.environ, 'LC_ALL': 'C', 'TZ': 'UTC'}).stdout.strip()
    return f'{os.getpid()}:{start}'
with open(log, 'a') as f:      # with what it would ask again: prompts answered, its folder trusted
    f.write(json.dumps({'args': sys.argv[1:], 'config': os.environ.get('CLAUDE_CONFIG_DIR'),
                        'cwd': os.getcwd(), 'run': os.environ.get('CLAUDES_RUN'),
                        'answered': found.get('hasSeenAutoModeOutsideReadPrompt'),
                        'trusted': ((found.get('projects') or {}).get(os.getcwd()) or {}).get('hasTrustDialogAccepted'),
                        'home_trust': os.environ.get('CLAUDE_CODE_RELAUNCH_HOME_TRUST'), 'me': me(),
                        'account_dialog_off': os.environ.get('CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG')}) + '\n')
def answer():           # the user answers its prompts: the folder is trusted, the outside read allowed
    found.setdefault('projects', {}).setdefault(os.getcwd(), {})['hasTrustDialogAccepted'] = True
    found['hasSeenAutoModeOutsideReadPrompt'] = True
    with open(config, 'w') as f:
        json.dump(found, f)
if sys.argv[1:2] == ['auth']:      # the login: in the keychain on macOS (FAKE_SECURITY), else a file
    import hashlib, pwd, re, unicodedata
    cfg = unicodedata.normalize('NFC', os.environ['CLAUDE_CONFIG_DIR'])
    item = 'Claude Code-credentials-' + hashlib.sha256(cfg.encode()).hexdigest()[:8]
    try:                           # the keychain account, as Claude Code picks it
        user = os.environ.get('USER') or pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        user = ''
    user = user if re.fullmatch(r'[A-Za-z0-9._-]+', user) else 'claude-code-user'
    keychain, file = os.environ.get('FAKE_SECURITY'), os.path.join(cfg, '.credentials.json')
    if sys.argv[2:3] == ['login']:
        login = json.dumps({'claudeAiOauth': {'accessToken': 'tok-new', 'expiresAt': (time.time() + 3600) * 1000}})
        if keychain:
            subprocess.run([keychain, '-i'], check=True, text=True,
                           input=f'add-generic-password -U -a "{user}" -s "{item}" -X "{login.encode().hex()}"\n')
        else:
            with open(file, 'w') as f:
                f.write(login)
        with open(os.path.join(cfg, '.claude.json')) as f:
            config = json.load(f)
        if os.environ.get('FAKE_LOGIN'):
            config['oauthAccount'] = {'emailAddress': os.environ['FAKE_LOGIN']}
        with open(os.path.join(cfg, '.claude.json'), 'w') as f:
            json.dump(config, f)
    elif sys.argv[2:3] == ['logout']:
        if os.environ.get('FAKE_LOGOUT_SAYS'):
            print(os.environ['FAKE_LOGOUT_SAYS'])
        if keychain:
            subprocess.run([keychain, 'delete-generic-password', '-a', user, '-s', item])
        elif os.path.exists(file):
            os.unlink(file)
    sys.exit(0)
def hook():
    error = os.environ.get('FAKE_ERROR', 'rate_limit')
    session = os.environ.get('FAKE_SESSION', 'S1')
    try:
        cwd = os.getcwd()
    except FileNotFoundError:       # its folder was deleted meanwhile
        cwd = None
    data = {'hook_event_name': 'StopFailure', 'error': error, 'session_id': session, 'cwd': cwd}
    # not sys.executable: under the name claude, Python finds that on PATH
    subprocess.run([os.environ['PY'], os.environ['HOOK_RUNNER']], input=json.dumps(data), text=True, check=True)
def wait_for_term_if_switching():
    if os.path.exists(os.path.join(os.environ['CLAUDES_RUN'], 'switch.json')):
        time.sleep(20)       # claudes ends us with SIGTERM long before this
        sys.exit(3)
    sys.exit(0)
def note(entry):        # an entry Claude Code adds to the conversation's transcript
    sid = os.environ.get('FAKE_SESSION', 'S1')
    for path in glob.glob(os.path.join(os.environ['HOME'], '.claude', 'projects', '*', sid + '.jsonl')):
        with open(path, 'a') as f:
            f.write(json.dumps({**entry, 'sessionId': sid}) + '\n')
again = os.path.join(os.environ['HOME'], 'again')
if '--resume' in sys.argv and os.environ.get('FAKE_AGAIN') and not os.path.exists(again):
    # The claude a limit restarted hits one too, its account full by then, once /cd took it to
    # FAKE_AGAIN, deleted meanwhile.
    open(again, 'w').close()
    os.environ.update(FAKE_CD=os.environ['FAKE_AGAIN'], FAKE_RMDIR=os.environ['FAKE_AGAIN'])
    with open(os.path.join(os.environ['CLAUDE_CONFIG_DIR'], '.credentials.json'), 'w') as f:
        json.dump({'claudeAiOauth': {'accessToken': 'tok-full', 'expiresAt': (time.time() + 3600) * 1000}}, f)
    mode = 'limit'
elif '--resume' in sys.argv or mode == 'exit':
    sys.exit(0)
def prompt_and_status(mode='auto', model='claude-x'):
    for arg, data in (('hook', {'hook_event_name': 'UserPromptSubmit', 'permission_mode': mode, 'prompt': 'go'}),
                      ('statusline', {'model': {'id': model}})):
        subprocess.run([os.environ['PY'], os.environ['HOOK_RUNNER'], arg], input=json.dumps(data), text=True,
                       check=True, capture_output=True)
if mode == 'limit':
    if os.environ.get('FAKE_ANSWER'):
        answer()
    if os.environ.get('FAKE_WORKS'):        # the entries it adds say where it works
        note({'type': 'user', 'cwd': os.getcwd()})
    if os.environ.get('FAKE_CD'):           # /cd FAKE_CD
        note({'type': 'relocated', 'relocatedCwd': os.environ['FAKE_CD']})
    if os.environ.get('FAKE_RMDIR'):
        os.rmdir(os.environ['FAKE_RMDIR'])
    prompt_and_status(os.environ.get('FAKE_PERMISSION_MODE', 'auto')); hook(); wait_for_term_if_switching()
if mode == 'nested':      # a claude this session started calls the hook: not claudes' session
    subprocess.run([os.environ['FAKE_BIN']], env={**os.environ, 'FAKE_MODE': 'limit-nested'})
    wait_for_term_if_switching()
if mode == 'limit-nested':
    hook(); sys.exit(0)
if mode == 'sleep':
    if os.environ.get('FAKE_CHILD'):
        subprocess.Popen([os.environ['FAKE_BIN']], env={**os.environ, 'FAKE_CHILD': ''})
    time.sleep(30)
'''

FAKE_SECURITY = r'''
"""A stand-in for macOS's security: generic passwords kept in a JSON file, FAKE_KEYCHAIN.

It speaks what Claude Code and claudes use of it: find-, add- and delete-generic-password, and -i,
which reads such commands from stdin. FAKE_SECURITY_FAIL lists commands to refuse (find, add,
delete); FAKE_SECURITY_LOCKED acts as a locked keychain does, which still finds and deletes items
but won't give out a password or add one; FAKE_SECURITY_LOG names a file to record each command
line in.
"""
import json, os, shlex, sys, time
STORE = os.environ['FAKE_KEYCHAIN']
LOCKED = 36                  # errSecInteractionNotAllowed, as security exits on a locked keychain


def run(cmd, *args):
    if cmd.split('-')[0] in os.environ.get('FAKE_SECURITY_FAIL', '').split(','):
        return 1
    locked = os.environ.get('FAKE_SECURITY_LOCKED')
    opts, keychains, args = {}, [], list(args)
    while args:
        a = args.pop(0)
        if a in ('-a', '-s', '-X') or (a == '-w' and cmd == 'add-generic-password'):
            opts[a] = args.pop(0)
        elif a.startswith('-'):
            opts[a] = True
        else:
            keychains.append(a)
    try:
        with open(STORE) as f:
            items = json.load(f)
    except FileNotFoundError:
        items = []
    match = [x for x in items if x['service'] == opts['-s'] and x['account'] == opts.get('-a', x['account'])]
    if cmd == 'add-generic-password':
        if locked:
            return LOCKED
        if match and '-U' not in opts:
            return 45
        password = bytes.fromhex(opts['-X']).decode() if '-X' in opts else opts['-w']
        items = [x for x in items if x not in match] + [{
            'service': opts['-s'], 'account': opts['-a'], 'password': password,
            'keychain': keychains[0] if keychains else STORE + '.keychain-db',
            'mdat': time.strftime('%Y%m%d%H%M%S', time.gmtime())}]
    elif not match:
        print('security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.', file=sys.stderr)
        return 44
    elif cmd == 'delete-generic-password':
        items.remove(match[0])
    elif '-w' in opts:
        if locked:
            return LOCKED
        print(match[0]['password'])
        return 0
    else:
        x = match[0]
        print(f'keychain: "{x["keychain"]}"\nversion: 512\nclass: "genp"\nattributes:\n'
              f'    "acct"<blob>="{x["account"]}"\n'
              f'    "mdat"<timedate>=0x{(x["mdat"] + "Z").encode().hex().upper()}00  "{x["mdat"]}Z\\000"\n'
              f'    "svce"<blob>="{x["service"]}"')
        return 0
    with open(STORE + '.tmp', 'w') as f:
        json.dump(items, f)
    os.replace(STORE + '.tmp', STORE)
    return 0


if os.environ.get('FAKE_SECURITY_LOG'):
    with open(os.environ['FAKE_SECURITY_LOG'], 'a') as f:
        f.write(json.dumps(sys.argv[1:]) + '\n')
if sys.argv[1:] == ['-i']:
    # The real tool reads at most 4095 characters of a line: a longer one breaks into pieces.
    sys.exit(max([1 if len(line.rstrip('\n')) > 4095 else run(*shlex.split(line))
                  for line in sys.stdin if line.strip()], default=0))
sys.exit(run(*sys.argv[1:]))
'''

RUNNER = r'''
import importlib.util, json, os, sys
spec = importlib.util.spec_from_file_location('claudes', os.environ['CLAUDES_TOOL'])
c = importlib.util.module_from_spec(spec); spec.loader.exec_module(c)
c.USAGE_URL, c.PROFILE_URL = os.environ['FAKE_USAGE_URL'], os.environ['FAKE_PROFILE_URL']
if c.MACOS:
    c.SECURITY = os.environ['FAKE_SECURITY']    # never the real keychain
if os.environ.get('FAKE_NO_SPACE'):             # every config claudes would write: the disk is full
    def stage_json(*a, **k):
        raise OSError(28, 'No space left on device')
    c.stage_json = stage_json
if sys.argv[1:2] == ['main']:                   # a whole claudes command line
    sys.exit(c.main(sys.argv[2:]))
if os.environ.get('FAKE_AT_NEXT'):     # as the wait for room ends: the folder goes, or a signal comes
    real_next = c.Session._next

    def _next(self, *a):
        nxt = real_next(self, *a)
        what = os.environ['FAKE_AT_NEXT']
        if what.isdigit():
            os.kill(os.getpid(), int(what))
        else:
            os.rmdir(what)
        return nxt
    c.Session._next = _next
if os.environ.get('FAKE_BEFORE_NEXT'):  # as the wait begins, `claudes NAME` elsewhere tries it again
    before_next = c.Session._next

    def _next(self, *a):
        c.unrefuse(os.environ['FAKE_BEFORE_NEXT'])
        return before_next(self, *a)
    c.Session._next = _next
if 'FAKE_WRAPPER' in os.environ:    # what an older claudes says of itself: nothing, or this
    real_write = c.write_json

    def write_json(path, obj, indent=None):
        if os.path.basename(path) != 'wrapper.json':
            real_write(path, obj, indent)
        elif os.environ['FAKE_WRAPPER']:
            real_write(path, json.loads(os.environ['FAKE_WRAPPER']), indent)
    c.write_json = write_json
if sys.argv[1:2] == ['session']:      # FAKE_NAMED: the account named for it; FAKE_SID: the one resumed
    accts = c.accounts()
    acc = next(a for a in accts if a.name == sys.argv[2])
    named = next((a for a in accts if a.name == os.environ.get('FAKE_NAMED')), None)
    kept, choices = json.loads(sys.argv[3]), json.loads(sys.argv[4])
    resumed = () if os.environ.get('FAKE_SID') is None else (None, os.environ['FAKE_SID'])
    sys.exit(c.Session(kept, choices, named).run(acc, sys.argv[5:], *resumed))
sys.exit(c.main(sys.argv[1:2] or ['hook']))
'''

HELP = textwrap.dedent('''\
    Usage: claude [options] [command] [prompt]

    Claude Code - starts an interactive session by default, use -p/--print for
    non-interactive output

    Arguments:
      prompt                                Your prompt

    Options:
      --add-dir <directories...>            More directories Claude can access
      --allowedTools, --allowed-tools <tools...>
          Comma or space-separated list of tool names to allow
      --bg, --background                    Start the session in the background
      -c, --continue                        Continue the most recent conversation in
                                            the current directory
      -d, --debug [filter]                  Enable debug mode
      --fork-session                        When resuming, create a new session ID
      --from-pr [value]                     Resume a session linked to a PR
      --mcp-config <configs...>             Load MCP servers from JSON files or strings
      --model <model>                       Model for the current session
      --permission-mode <mode>              Permission mode to use for the session
                                            (choices: "acceptEdits", "auto",
                                            "manual", "plan")
      -p, --print                           Print response and exit (useful for
                                            pipes).
      -r, --resume [value]                  Resume a conversation by session ID or
                                            name
      --session-id <uuid>                   Use a specific session ID
      --settings <file-or-json>             Settings file or JSON string to load
      -w, --worktree [name]                 Create a git worktree for this session

    Commands:
      auth                                  Manage authentication
      mcp                                   Configure and manage MCP servers
      plugin|plugins                        Manage Claude Code plugins
      stop|kill <id>                        Stop a background session.
    ''')


class UsageServer:
    """The usage endpoint: answers each bearer token with the body set for it, with the status set
    for it (statuses; 200 by default); a token with no body set gets no reading (503). And the
    profile endpoint, which shows each such token a seat unless its organization left it without
    one (seatless), with the status set for it there (profile_statuses), else the usage endpoint's
    401: a revoked login is refused by both. raw: the bytes to send instead, by (endpoint, token),
    the endpoint 'usage' or 'profile'; cut: the (endpoint, token)s whose answer ends before the
    length it gives. skew: how far its clock (its answers' Date) runs ahead. asked: every request,
    as (path, token)."""

    def __init__(self):
        self.bodies, self.statuses, self.profile_statuses = {}, {}, {}
        self.seatless, self.asked, self.raw, self.cut, self.skew = set(), [], {}, set(), 0
        bodies, statuses, profile_statuses = self.bodies, self.statuses, self.profile_statuses
        seatless, asked, raw, cut, server = self.seatless, self.asked, self.raw, self.cut, self

        class Handler(http.server.BaseHTTPRequestHandler):
            def date_time_string(self, timestamp=None):
                return email.utils.formatdate((timestamp or time.time()) + server.skew, usegmt=True)

            def do_GET(self):
                token = self.headers.get('Authorization', '').removeprefix('Bearer ')
                asked.append((self.path, token))
                status = statuses.get(token, 200) if token in bodies else 503
                endpoint = 'profile' if self.path.endswith('/profile') else 'usage'
                if endpoint == 'profile':
                    tier = 'unassigned' if token in seatless else 'team_tier_1'
                    status = profile_statuses.get(token, status if status in (401, 503) else 200)
                    body = {'organization': {'seat_tier': tier}} if status == 200 else {}
                elif status == 200:
                    body = bodies[token]
                else:
                    body = {'error': {'type': 'rate_limit_error',
                                      'message': 'Rate limited. Please try again later.'}}
                data = raw.get((endpoint, token), json.dumps(body).encode())
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data) + 100 * ((endpoint, token) in cut)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        # A short poll: close() waits for the server loop to notice it, once per test.
        threading.Thread(target=self.httpd.serve_forever, kwargs={'poll_interval': 0.05},
                         daemon=True).start()
        self.url = f'http://127.0.0.1:{self.httpd.server_port}/api/oauth/usage'
        self.profile_url = f'http://127.0.0.1:{self.httpd.server_port}/api/oauth/profile'

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def usage_body(five, week, five_reset=None, week_reset=None):
    iso = lambda t: time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(t)) if t else None
    return {'five_hour': {'utilization': five, 'resets_at': iso(five_reset)},
            'seven_day': {'utilization': week, 'resets_at': iso(week_reset)},
            'limits': [{'kind': 'session', 'percent': five, 'resets_at': iso(five_reset)},
                       {'kind': 'weekly_all', 'percent': week, 'resets_at': iso(week_reset)}]}


class Home(unittest.TestCase):
    """A throwaway HOME: ~/.claude with the default login 'ali', and accounts made on request."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        environ = mock.patch.dict(os.environ)          # put back as it was after each test
        environ.start()
        self.addCleanup(environ.stop)
        os.environ['HOME'] = str(self.home)
        # What claude or a claudes session around these tests may have set: claudes reads them.
        for var in ('CLAUDE_CONFIG_DIR', 'CLAUDE_CODE_CUSTOM_OAUTH_URL',
                    'CLAUDE_SECURESTORAGE_CONFIG_DIR', 'CLAUDES_RUN', 'CLAUDES_PID'):
            os.environ.pop(var, None)
        spec = importlib.util.spec_from_file_location('claudes', TOOL)
        self.c = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.c)
        # On macOS every test keeps its logins in a stand-in keychain, never the real one; on
        # Linux there is none, as for its users. TestKeychain uses the stand-in everywhere.
        (self.home / 'fake_security.py').write_text(FAKE_SECURITY)
        self.keychain_store = self.home / 'keychain.json'
        self.security = self.home / 'security'
        self.security.write_text(f'#!/bin/bash\nFAKE_KEYCHAIN={shlex.quote(str(self.keychain_store))} '
                                 f'exec {shlex.quote(sys.executable)} {self.home}/fake_security.py "$@"\n')
        self.security.chmod(0o755)
        if self.c.MACOS:
            self.c.SECURITY = str(self.security)
        self.shared = self.home / '.claude'
        for d in ('projects', 'skills', 'plugins'):
            (self.shared / d).mkdir(parents=True)
        (self.shared / 'settings.json').write_text('{}')
        (self.shared / 'history.jsonl').write_text('')
        self.server = UsageServer()
        self.c.USAGE_URL, self.c.PROFILE_URL = self.server.url, self.server.profile_url
        self.accounts_dir = self.home / '.claude-accounts'
        self.accounts_dir.mkdir()
        (self.accounts_dir / 'ali').symlink_to(self.shared)
        self.login(self.shared, 'tok-ali')
        self.write_config(self.home / '.claude.json', 'ali@example.com', {'/w': {'hasTrustDialogAccepted': True}})
        bin_dir = self.home / '.local' / 'bin'
        bin_dir.mkdir(parents=True)
        (self.home / 'fake_claude.py').write_text(FAKE_CLAUDE)
        (self.home / 'runner.py').write_text(RUNNER)
        self.fake = bin_dir / 'claude'
        self.fake.write_text(f'#!/bin/bash\nexec -a claude {shlex.quote(python_named_claude())} '
                             f'{self.home}/fake_claude.py "$@"\n')
        self.fake.chmod(0o755)
        self.log = self.home / 'fake.log'
        hook_runner = self.home / 'hook_runner.sh'
        hook_runner.write_text(f'#!/bin/bash\nexec {sys.executable} {self.home}/runner.py hook\n')
        hook_runner.chmod(0o755)
        self.env = {**os.environ, 'HOME': str(self.home), 'FAKE_LOG': str(self.log),
                    'FAKE_BIN': str(self.fake), 'HOOK_RUNNER': str(self.home / 'runner.py'),
                    'CLAUDES_TOOL': str(TOOL), 'FAKE_USAGE_URL': self.server.url,
                    'FAKE_PROFILE_URL': self.server.profile_url,
                    'FAKE_SECURITY': str(self.security),
                    'XDG_RUNTIME_DIR': str(self.home / 'run'), 'PY': sys.executable,
                    'PATH': f"{bin_dir}:{os.environ.get('PATH', '')}"}

    def tearDown(self):
        self.server.close()
        self.tmp.cleanup()

    def login(self, folder, token, expires_in=3600):
        (folder / '.credentials.json').write_text(json.dumps({'claudeAiOauth': {
            'accessToken': token, 'expiresAt': (time.time() + expires_in) * 1000}}))

    def write_config(self, path, email, projects, servers=None):
        cfg = {'oauthAccount': {'emailAddress': email}, 'projects': projects, 'numStartups': 1}
        if servers is not None:
            cfg['mcpServers'] = servers
        path.write_text(json.dumps(cfg))

    def add_account(self, name, token, email=None):
        d = self.accounts_dir / name
        d.mkdir()
        self.login(d, token)
        self.write_config(d / '.claude.json', email or f'{name}@example.com', {})
        return d

    def account(self, name):
        return next(a for a in self.c.accounts() if a.name == name)

    def keychain(self, field='password'):
        """{service: password, or another field} of the stand-in keychain."""
        if not self.keychain_store.exists():
            return {}
        return {x['service']: x[field] for x in json.loads(self.keychain_store.read_text())}

    def put(self, service, password, mdat='20260101000000', keychain='/k/login.keychain-db'):
        """File an item in the stand-in keychain, as Claude Code would have."""
        items = json.loads(self.keychain_store.read_text()) if self.keychain_store.exists() else []
        items = [x for x in items if x['service'] != service] + [{
            'service': service, 'account': self.c.keychain_user(), 'password': password,
            'keychain': keychain, 'mdat': mdat}]
        self.keychain_store.write_text(json.dumps(items))

    def keychain_login(self, folder, token, mdat='20260101000000'):
        """A login for config folder (None: ~/.claude) in the keychain, as Claude Code saves it."""
        self.put(self.c.keychain_items(folder)[0], json.dumps({'claudeAiOauth': {
            'accessToken': token, 'expiresAt': (time.time() + 3600) * 1000}}), mdat)

    def runs(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def ls_row(self, name):
        """The line `claudes ls` shows for account name."""
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.c.cmd_ls([])
        return next(line for line in out.getvalue().splitlines() if line.startswith(name + ' '))

    def started_on(self, *argv, session=True):
        """The account `claudes ARGV` starts on, the arguments claude gets, whether the account
        was named, and what claudes said; claude itself never runs. With session, at a terminal,
        where claude's session is one claudes runs (opens_session); else claudes hands it over."""
        with mock.patch.object(self.c, 'launch', return_value=0) as launch, \
                mock.patch.object(self.c, 'opens_session', return_value=session), \
                redirect_stderr(io.StringIO()) as err:
            self.c.cmd_run(list(argv))
        acc, args, named = launch.call_args[0]
        self.said = err.getvalue()
        return acc.name, args, named


class TestSharing(Home):
    def test_a_folder_shares_everything_but_its_login_and_locks(self):
        d = self.add_account('bob', 'tok-bob')
        (d / 'policy-limits.json').write_text('{}')
        (d / '.oauth_refresh.lock').mkdir()
        (self.shared / '.update.lock').mkdir()
        self.c.reconcile(self.account('bob'))
        for name in ('projects', 'skills', 'plugins', 'settings.json', 'history.jsonl'):
            self.assertTrue((d / name).is_symlink(), name)
            self.assertEqual((d / name).resolve(), (self.shared / name).resolve())
        for name in ('.credentials.json', '.claude.json', 'policy-limits.json', '.oauth_refresh.lock'):
            self.assertFalse((d / name).is_symlink(), name)
        self.assertFalse(os.path.lexists(d / '.update.lock'))
        self.assertFalse((self.shared / '.claude.json').exists())

    def test_a_logins_own_files_stay_its_own_and_a_link_an_older_claudes_made_to_one_goes(self):
        # Claude Code reads its org's consent records only from a file, never through a link, and
        # prefers a .config.json to .claude.json: shared, one would be every login's config.
        for name in ('remote-settings-consent.json', 'remote-settings-helper-consent',
                     'policy-limits.json.stamp.json', '.config.json', '.config.json.backup', 'backups'):
            self.assertEqual(self.c.entry_kind(name), 'private', name)
        d = self.add_account('bob', 'tok-bob')
        (self.shared / 'remote-settings-consent.json').write_text('{}')
        (self.shared / '.config.json').write_text('{}')
        (self.shared / 'backups').mkdir()
        for name in ('remote-settings-consent.json', '.config.json', 'backups'):
            (d / name).symlink_to(self.shared / name)
        (d / 'remote-settings.json').write_text('{}')
        self.c.reconcile(self.account('bob'))
        for name in ('remote-settings-consent.json', '.config.json', 'backups'):
            self.assertFalse(os.path.lexists(d / name), name)
            self.assertTrue(os.path.lexists(self.shared / name), name)      # the default's own
        self.assertFalse((d / 'remote-settings.json').is_symlink())

    def test_what_an_account_made_alone_moves_into_the_shared_folder(self):
        d = self.add_account('bob', 'tok-bob')
        (d / 'state').mkdir()
        (d / 'state' / 'tips.json').write_text('bob')
        self.c.reconcile(self.account('bob'))
        self.assertTrue((d / 'state').is_symlink())
        self.assertEqual((self.shared / 'state' / 'tips.json').read_text(), 'bob')

    def test_of_two_clashing_files_the_newer_stays_and_the_other_is_kept_aside(self):
        d = self.add_account('bob', 'tok-bob')
        (self.shared / 'stats-cache.json').write_text('old')
        os.utime(self.shared / 'stats-cache.json', (1, 1))
        (d / 'stats-cache.json').write_text('new')
        (d / 'projects').mkdir()
        (d / 'projects' / 'only-bob.jsonl').write_text('b')
        notes = self.c.reconcile(self.account('bob'))
        self.assertEqual((self.shared / 'stats-cache.json').read_text(), 'new')
        self.assertTrue((self.shared / 'projects' / 'only-bob.jsonl').exists())
        aside = list((self.accounts_dir / '.state' / 'attic' / 'bob').rglob('stats-cache.json'))
        self.assertEqual([p.read_text() for p in aside], ['old'])
        self.assertTrue(any('stats-cache.json' in n for n in notes))

    def test_a_link_to_an_entry_removed_from_the_shared_folder_goes_too(self):
        d = self.add_account('bob', 'tok-bob')
        self.c.reconcile(self.account('bob'))
        (self.shared / 'history.jsonl').unlink()
        self.c.reconcile(self.account('bob'))
        self.assertFalse(os.path.lexists(d / 'history.jsonl'))

    def test_a_busy_account_folder_is_left_alone(self):
        d = self.add_account('bob', 'tok-bob')
        (d / 'state').mkdir()
        procs = {4242: (1, d.resolve())}
        self.c.tidy(self.c.accounts(), procs)
        self.assertFalse((d / 'state').is_symlink())


class TestSharedConfig(Home):
    def setUp(self):
        super().setUp()
        self.bob = self.add_account('bob', 'tok-bob')
        self.sync()

    def sync(self):
        self.c.sync_config(self.c.accounts())

    def path(self, who):
        return (self.home / '.claude.json') if who == 'ali' else self.accounts_dir / who / '.claude.json'

    def cfg(self, who):
        return json.loads(self.path(who).read_text())

    def edit(self, who, fn, when=None):
        """Change who's config as Claude Code would; when, its time as written (an epoch)."""
        cfg = json.loads(self.path(who).read_text())
        fn(cfg)
        self.path(who).write_text(json.dumps(cfg))
        if when is not None:
            os.utime(self.path(who), (when, when))

    def test_the_answers_given_on_one_account_reach_every_other(self):
        # What made a session moved to another account stop at Claude Code's prompts again.
        def answer(c):
            c['projects']['/new'] = {'hasTrustDialogAccepted': True}       # "Yes, I trust this folder"
            c.update(hasSeenAutoModeOutsideReadPrompt=True, hasSeenAutoModeEntryWarning=True,
                     workflowSizeGuideline='unrestricted', lastReleaseNotesSeen='2.1.337')
        self.edit('ali', answer)
        self.sync()
        bob = self.cfg('bob')
        self.assertTrue(bob['projects']['/new']['hasTrustDialogAccepted'])
        self.assertTrue(bob['hasSeenAutoModeOutsideReadPrompt'])
        self.assertTrue(bob['hasSeenAutoModeEntryWarning'])
        self.assertEqual(bob['workflowSizeGuideline'], 'unrestricted')
        self.assertEqual(bob['lastReleaseNotesSeen'], '2.1.337')
        self.assertEqual(bob['oauthAccount']['emailAddress'], 'bob@example.com')

    def test_a_new_login_whose_config_has_no_projects_gets_the_shared_part_and_removes_nothing(self):
        # As Claude Code writes it on a login's first start: no projects until a folder is trusted.
        self.edit('ali', lambda c: c.update(hasSeenAutoModeOutsideReadPrompt=True))
        self.sync()
        self.path('bob').write_text(json.dumps({'oauthAccount': {'emailAddress': 'bob@example.com'},
                                                'firstStartTime': '2026-12-07T16:52:23.619Z',
                                                'hasCompletedOnboarding': True}))
        self.sync()
        self.assertEqual(self.cfg('ali')['projects'], {'/w': {'hasTrustDialogAccepted': True}})
        self.assertTrue(self.cfg('ali')['hasSeenAutoModeOutsideReadPrompt'])
        bob = self.cfg('bob')
        self.assertEqual(bob['projects'], {'/w': {'hasTrustDialogAccepted': True}})
        self.assertTrue(bob['hasSeenAutoModeOutsideReadPrompt'])
        self.assertEqual(bob['firstStartTime'], '2026-12-07T16:52:23.619Z')     # its own

    def test_a_config_made_anew_removes_nothing_though_a_folder_was_trusted_in_it_since(self):
        self.edit('ali', lambda c: c.update(mcpServers={'gh': {'command': 'gh-mcp'}}, theme='light'))
        self.sync()
        # bob's .claude.json deleted, made again by Claude Code's next start there, one folder
        # trusted before claudes saw it: not a removal of everything else.
        self.path('bob').write_text(json.dumps({
            'oauthAccount': {'emailAddress': 'bob@example.com'}, 'firstStartTime': '2026-12-08T09:00:00Z',
            'projects': {'/b': {'hasTrustDialogAccepted': True}}}))
        self.sync()
        for who in ('ali', 'bob'):
            cfg = self.cfg(who)
            self.assertEqual(set(cfg['projects']), {'/w', '/b'}, who)
            self.assertEqual(cfg['mcpServers'], {'gh': {'command': 'gh-mcp'}}, who)
            self.assertEqual(cfg['theme'], 'light', who)
        self.edit('bob', lambda c: c.pop('theme'))         # set back to its default: a removal now
        self.sync()
        self.assertNotIn('theme', self.cfg('ali'))

    def test_what_belongs_to_a_login_or_its_file_stays_with_it(self):
        # What the server said for the login or its org among them: shared, accounts in two orgs
        # would each act on the other's (fast mode's availability, say, wiping the shared setting).
        own = {k: f'ali-{k}' for k in (*self.c.LOGIN_KEYS, *self.c.FILE_KEYS) if k != self.c.SYNC_MARK}
        own.update(cachedGrowthBookFeatures={'f': 1}, cachedUsageUtilization={'five_hour': 99},
                   metricsStatusCacheByPrincipal={'acct:a': 1}, opusProMigrationComplete=True,
                   oauthAccount={'emailAddress': 'ali@example.com'}, penguinModeOrgEnabled=True,
                   fullscreenBootPending={'4242': {'startedAt': 1}})
        self.edit('ali', lambda c: c.update(own))
        self.edit('bob', lambda c: c.update(migrationVersion=15, machineID='bob-machine',
                                            penguinModeOrgEnabled=False))
        self.sync()
        bob = self.cfg('bob')
        self.assertEqual(bob['oauthAccount'], {'emailAddress': 'bob@example.com'})
        self.assertEqual((bob['migrationVersion'], bob['machineID'], bob['penguinModeOrgEnabled']),
                         (15, 'bob-machine', False))
        self.assertEqual(set(own) & set(bob), {'oauthAccount', 'migrationVersion', 'machineID',
                                               'penguinModeOrgEnabled'})
        self.assertEqual({k: v for k, v in self.cfg('ali').items() if k in own}, own)
        self.assertNotEqual(bob[self.c.SYNC_MARK], self.cfg('ali')[self.c.SYNC_MARK])

    def test_the_install_id_is_one_for_every_account(self):
        # Claude Code proves the records in the shared plugins folder with it.
        self.edit('ali', lambda c: c.update(userID='a' * 64))
        self.sync()
        self.assertEqual(self.cfg('bob')['userID'], 'a' * 64)

    def test_a_refused_api_key_stays_refused_on_every_account_and_one_agreed_to_bills_its_own(self):
        # Else each account would stop at "Do you want to use this API key?" for a key refused.
        self.edit('ali', lambda c: c.update(customApiKeyResponses={'approved': ['ali-key'], 'rejected': ['env-key']}))
        self.sync()
        self.assertEqual(self.cfg('bob')['customApiKeyResponses'], {'rejected': ['env-key']})
        self.edit('bob', lambda c: c['customApiKeyResponses'].update(approved=['bob-key'],
                                                                     rejected=['env-key', 'other-key']))
        self.sync()
        self.assertEqual(self.cfg('ali')['customApiKeyResponses'],
                         {'approved': ['ali-key'], 'rejected': ['env-key', 'other-key']})
        self.assertEqual(self.cfg('bob')['customApiKeyResponses'],
                         {'approved': ['bob-key'], 'rejected': ['env-key', 'other-key']})

    def test_a_logout_resets_its_own_config_alone_and_what_was_answered_before_it_still_counts(self):
        seen = {'n': 1, 'subscription-switch': 3}
        self.edit('ali', lambda c: c.update(hasCompletedOnboarding=True, seenNotifications=dict(seen)))
        self.sync()

        def trust_then_logout(c):       # a folder trusted, then what Claude Code's /logout does
            c['projects']['/b'] = {'hasTrustDialogAccepted': True}
            del c['oauthAccount']
            c.update(hasCompletedOnboarding=False, subscriptionNoticeCount=0, hasAvailableSubscription=False)
            del c['seenNotifications']['subscription-switch']
        self.edit('bob', trust_then_logout)
        self.sync()
        ali = self.cfg('ali')
        self.assertTrue(ali['hasCompletedOnboarding'])
        self.assertEqual(ali['seenNotifications'], seen)
        self.assertTrue(ali['projects']['/b']['hasTrustDialogAccepted'])
        bob = self.cfg('bob')
        self.assertFalse(bob['hasCompletedOnboarding'])     # its next start walks through the login
        self.assertEqual(bob['seenNotifications'], {'n': 1})
        self.edit('ali', lambda c: c.update(theme='light'))
        self.sync()
        self.assertEqual(self.cfg('bob')['theme'], 'light')                 # the rest it gets
        self.assertFalse(self.cfg('bob')['hasCompletedOnboarding'])
        self.edit('bob', lambda c: c.update(oauthAccount={'emailAddress': 'bob@example.com'},
                                            hasCompletedOnboarding=True))   # logged in again
        self.sync()
        self.assertTrue(self.cfg('ali')['hasCompletedOnboarding'])
        self.assertEqual(self.cfg('bob')['seenNotifications'], seen)

    def test_two_accounts_changes_to_one_map_both_survive(self):
        self.edit('ali', lambda c: c.update(skillUsage={'docs': {'usageCount': 3}}))
        self.edit('bob', lambda c: c.update(skillUsage={'pdf': {'usageCount': 1}}))
        self.sync()
        both = {'docs': {'usageCount': 3}, 'pdf': {'usageCount': 1}}
        self.assertEqual((self.cfg('ali')['skillUsage'], self.cfg('bob')['skillUsage']), (both, both))

    def test_of_two_changes_to_one_setting_the_newer_wins(self):
        now = time.time()
        self.edit('bob', lambda c: c.update(theme='dark-daltonized'), when=now - 60)
        self.edit('ali', lambda c: c.update(theme='light'), when=now - 30)
        self.sync()
        self.assertEqual((self.cfg('ali')['theme'], self.cfg('bob')['theme']), ('light', 'light'))

    def test_a_map_on_one_account_and_a_value_on_another_settle_as_the_map(self):
        self.edit('ali', lambda c: c.update(feedbackSurveyState=None))
        self.edit('bob', lambda c: c.update(feedbackSurveyState={'lastShownTime': 5}))
        self.sync()
        self.assertEqual(self.cfg('ali')['feedbackSurveyState'], {'lastShownTime': 5})
        self.assertEqual(self.cfg('bob')['feedbackSurveyState'], {'lastShownTime': 5})

    def before_claudes_write_to(self, who, fn):
        """Patch Claude Code's lock so that fn runs once, as claudes is about to write who's config."""
        lock, done = self.c.config_lock, []

        @contextlib.contextmanager
        def first(path):
            if Path(path).resolve() == self.path(who).resolve() and not done:
                done.append(path)
                fn()
            with lock(path) as held:
                yield held
        return mock.patch.object(self.c, 'config_lock', first)

    def test_a_change_claude_code_saves_while_claudes_merges_is_kept(self):
        self.edit('ali', lambda c: c.update(theme='light'))
        save = lambda: self.edit('bob', lambda c: c['projects'].update({'/late': {'hasTrustDialogAccepted': True}}))
        with self.before_claudes_write_to('bob', save):    # its save, under its lock, just before
            self.sync()
        self.assertIn('/late', self.cfg('bob')['projects'])
        self.assertEqual(self.cfg('bob')['theme'], 'light')
        self.sync()
        self.assertIn('/late', self.cfg('ali')['projects'])

    def test_a_config_made_anew_while_claudes_merges_removes_nothing(self):
        def made_anew():                # deleted, and made again by Claude Code's next start there
            self.path('bob').unlink()
            self.path('bob').write_text(json.dumps({
                'oauthAccount': {'emailAddress': 'bob@example.com'}, 'firstStartTime': '2026-12-08T09:00:00Z',
                'projects': {'/b': {'hasTrustDialogAccepted': True}}}))
        self.edit('ali', lambda c: c.update(theme='light'))
        with self.before_claudes_write_to('bob', made_anew):
            self.sync()
        bob = self.cfg('bob')
        self.assertEqual(set(bob['projects']), {'/w', '/b'})
        self.assertEqual(bob['theme'], 'light')
        self.sync()
        self.assertEqual(set(self.cfg('ali')['projects']), {'/w', '/b'})

    def test_a_session_that_saves_over_claudes_write_from_what_it_read_before_loses_nothing(self):
        # Claude Code reloads its config within a second of another write, and may save first.
        stale = self.cfg('bob')                         # what a session open on bob had read
        self.edit('ali', lambda c: c.update(theme='light'))
        self.sync()
        del stale['projects']['/w']                     # its own changes since
        stale['projects']['/c'] = {'hasTrustDialogAccepted': True}
        self.path('bob').write_text(json.dumps(stale))
        self.sync()
        for who in ('ali', 'bob'):
            cfg = self.cfg(who)
            self.assertEqual(cfg['theme'], 'light', who)
            self.assertEqual(set(cfg['projects']), {'/c'}, who)

    def test_a_sync_with_nothing_new_writes_nothing(self):
        state = self.accounts_dir / '.state' / 'shared-config.json'
        files = (self.path('ali'), self.path('bob'), state)
        before = [f.stat().st_mtime_ns for f in files]
        self.sync()
        self.assertEqual([f.stat().st_mtime_ns for f in files], before)

    def test_an_account_in_use_is_written_too(self):
        # Claude Code re-reads its config under its lock before each save of its own, and reloads
        # it when another process writes it: a session open on bob keeps nothing from bob.
        self.edit('ali', lambda c: c['projects']['/w'].update(allowedTools=['Bash']))
        (self.bob / 'state').mkdir()
        self.c.tidy(self.c.accounts(), {4242: (1, self.bob.resolve())})
        self.assertEqual(self.cfg('bob')['projects']['/w']['allowedTools'], ['Bash'])
        self.assertFalse((self.bob / 'state').is_symlink())             # its folder left as it is

    def test_what_each_account_changed_since_an_older_claudes_last_synced_it_counts(self):
        # That claudes kept a merge base per account (seen) of its MCP servers and projects alone,
        # and marked no write: each base is what that account's config held after its last sync.
        gh = {'command': 'gh-mcp'}
        leaves = {json.dumps(['projects', '/w', 'hasTrustDialogAccepted']): True,
                  json.dumps(['mcpServers', 'gh']): gh}

        def as_it_left_it(c):
            del c[self.c.SYNC_MARK]
            c['mcpServers'] = {'gh': gh}
        for who in ('ali', 'bob'):
            self.edit(who, as_it_left_it)
        state = self.accounts_dir / '.state' / 'shared-config.json'
        state.write_text(json.dumps({'canonical': leaves, 'seen': {'': leaves, 'bob': leaves}}))

        def since(c):
            del c['projects']['/w']
            c['mcpServers']['fs'] = {'command': 'fs-mcp'}
        self.edit('ali', lambda c: c.update(hasSeenAutoModeOutsideReadPrompt=True))
        self.edit('bob', since)
        self.sync()
        for who in ('ali', 'bob'):
            cfg = self.cfg(who)
            self.assertEqual(cfg['projects'], {}, who)                  # bob's removal counts
            self.assertEqual(set(cfg['mcpServers']), {'gh', 'fs'}, who)
            self.assertTrue(cfg['hasSeenAutoModeOutsideReadPrompt'], who)
        self.assertEqual(set(json.loads(state.read_text())), {'canonical', 'accounts'})

    def test_first_sync_gives_every_account_the_projects_the_others_had(self):
        self.assertEqual(self.cfg('bob')['projects'], {'/w': {'hasTrustDialogAccepted': True}})
        self.assertEqual(self.cfg('bob')['oauthAccount']['emailAddress'], 'bob@example.com')

    def test_an_mcp_server_added_on_one_account_reaches_the_others_and_so_does_its_removal(self):
        self.edit('bob', lambda c: c.setdefault('mcpServers', {}).update(gh={'command': 'gh-mcp'}))
        self.sync()
        self.assertEqual(self.cfg('ali')['mcpServers'], {'gh': {'command': 'gh-mcp'}})
        self.edit('ali', lambda c: c['mcpServers'].pop('gh'))
        self.sync()
        self.assertEqual(self.cfg('bob')['mcpServers'], {})

    def test_the_defaults_changes_reach_the_others_though_the_name_it_goes_by_changes(self):
        (self.accounts_dir / 'ali').unlink()               # it goes by its email till setup links it
        self.edit('ali', lambda c: c.update(mcpServers={'keep': {}, 'gone': {}}))
        self.sync()
        self.assertEqual(set(self.cfg('bob')['mcpServers']), {'keep', 'gone'})

        def remove_then_login_as_zed(c):
            c['mcpServers'].pop('gone')
            c['oauthAccount'] = {'emailAddress': 'zed@example.com'}
        self.edit('ali', remove_then_login_as_zed)
        self.sync()
        self.assertEqual(set(self.cfg('bob')['mcpServers']), {'keep'})
        self.assertEqual(set(self.cfg('ali')['mcpServers']), {'keep'})

    def test_what_changed_while_plain_claude_was_logged_out_counts_once_it_logs_in(self):
        (self.accounts_dir / 'ali').unlink()               # unlinked, it is no account while logged out
        self.edit('ali', lambda c: c.update(mcpServers={'keep': {}, 'gone': {}}))
        self.sync()
        login = (self.shared / '.credentials.json').read_text()
        (self.shared / '.credentials.json').unlink()       # `claude auth logout`
        self.assertEqual([a.name for a in self.c.accounts()], ['bob'])
        self.sync()
        self.edit('ali', lambda c: c['mcpServers'].pop('gone'))     # `claude mcp remove gone`
        (self.shared / '.credentials.json').write_text(login)       # and a login again
        self.sync()
        self.assertEqual(set(self.cfg('bob')['mcpServers']), {'keep'})
        self.assertEqual(set(self.cfg('ali')['mcpServers']), {'keep'})

    def test_a_config_claude_code_holds_locked_is_not_written(self):
        self.edit('ali', lambda c: c['projects']['/w'].update(allowedTools=['Bash']))
        lock = self.bob / '.claude.json.lock'
        lock.mkdir()
        with mock.patch.object(self.c, 'LOCK_WAITS', ()):
            self.sync()
        self.assertNotIn('allowedTools', self.cfg('bob')['projects']['/w'])
        lock.rmdir()
        self.sync()
        self.assertEqual(self.cfg('bob')['projects']['/w']['allowedTools'], ['Bash'])

    def test_a_config_claude_code_locks_for_a_moment_is_written_once_it_lets_go(self):
        self.edit('ali', lambda c: c.update(theme='light'))
        lock = self.bob / '.claude.json.lock'
        lock.mkdir()
        waits = []

        def its_save_ends(seconds):     # while claudes waits
            waits.append(seconds)
            lock.rmdir()
        with mock.patch.object(self.c.time, 'sleep', its_save_ends):
            self.sync()
        self.assertEqual(self.cfg('bob')['theme'], 'light')
        self.assertEqual(waits, [self.c.LOCK_WAITS[0]])
        self.assertFalse(lock.exists())                 # claudes' own, taken away after

    def test_a_lock_left_by_a_claude_code_that_died_is_broken(self):
        self.edit('ali', lambda c: c.update(theme='light'))
        lock = self.bob / '.claude.json.lock'
        lock.mkdir()
        old = time.time() - self.c.LOCK_STALE - 1
        os.utime(lock, (old, old))
        with mock.patch.object(self.c.time, 'sleep') as sleep:
            self.sync()
        self.assertEqual(self.cfg('bob')['theme'], 'light')
        sleep.assert_not_called()
        self.assertFalse(lock.exists())

    def test_a_lock_whose_holder_dies_while_claudes_waits_is_broken_then(self):
        self.edit('ali', lambda c: c.update(theme='light'))
        lock = self.bob / '.claude.json.lock'
        lock.mkdir()
        waits = []

        def wait(seconds):              # its holder renews it no more: by the last wait, stale
            waits.append(seconds)
            if len(waits) == len(self.c.LOCK_WAITS):
                old = time.time() - self.c.LOCK_STALE - 1
                os.utime(lock, (old, old))
        with mock.patch.object(self.c.time, 'sleep', wait):
            self.sync()
        self.assertEqual(self.cfg('bob')['theme'], 'light')
        self.assertEqual(waits, list(self.c.LOCK_WAITS))

    def test_only_the_account_about_to_start_is_told_it_could_not_be_brought_up_to_date(self):
        self.edit('ali', lambda c: c.update(theme='light'))
        (self.bob / '.claude.json.lock').mkdir()
        with mock.patch.object(self.c, 'LOCK_WAITS', ()):
            _, notes = self.c.sync_config(self.c.accounts(), self.account('ali'))
            self.assertEqual(notes, [])                 # its next start brings bob up to date
            _, notes = self.c.sync_config(self.c.accounts(), self.account('bob'))
        self.assertEqual(len(notes), 1, notes)
        self.assertIn("couldn't bring bob up to date with the other accounts", notes[0])

    def test_a_sync_that_cannot_write_says_so_and_claude_code_starts_all_the_same(self):
        self.edit('ali', lambda c: c.update(theme='light'))
        full = OSError(28, 'No space left on device')
        with mock.patch.object(self.c, 'stage_json', side_effect=full), \
                redirect_stderr(io.StringIO()) as err:
            self.c.share(self.account('bob'))
        said = err.getvalue()
        self.assertIn("couldn't bring bob up to date with the other accounts", said)
        self.assertIn("couldn't save what the accounts share", said)
        self.assertNotIn('theme', self.cfg('bob'))
        with mock.patch.object(self.c, 'tidy', side_effect=full), redirect_stderr(io.StringIO()) as err:
            self.c.share(self.account('bob'))
        self.assertIn('starting anyway', err.getvalue())

    def test_a_config_kept_elsewhere_through_a_link_is_written_there_and_stays_linked(self):
        # As a dotfiles manager keeps it; Claude Code writes through the link as well.
        real = self.home / 'dotfiles' / 'bob.claude.json'
        real.parent.mkdir()
        os.replace(self.path('bob'), real)
        self.path('bob').symlink_to(real)
        self.edit('ali', lambda c: c.update(theme='light'))
        self.sync()
        self.assertTrue(self.path('bob').is_symlink())
        self.assertEqual(json.loads(real.read_text())['theme'], 'light')

    def test_a_config_claude_code_keeps_under_its_older_name_is_the_one_shared(self):
        # Claude Code reads .config.json in place of .claude.json while it holds anything.
        legacy = self.bob / '.config.json'
        legacy.write_text(json.dumps({'oauthAccount': {'emailAddress': 'bob@example.com'}, 'projects': {}}))
        self.assertEqual(self.account('bob').global_config, legacy.resolve())
        self.edit('ali', lambda c: c.update(theme='light'))
        self.sync()
        self.assertEqual(json.loads(legacy.read_text())['theme'], 'light')
        self.assertNotIn('theme', self.cfg('bob'))
        legacy.write_text('')
        self.assertEqual(self.account('bob').global_config, (self.bob / '.claude.json').resolve())

    def test_two_accounts_changes_to_one_list_both_survive_a_removal_too(self):
        def tools(*names):
            return lambda c: c['projects']['/w'].update(allowedTools=list(names))
        self.edit('ali', tools('Bash'))
        self.edit('bob', tools('Read'))
        self.sync()
        self.assertEqual(self.cfg('ali')['projects']['/w']['allowedTools'], ['Bash', 'Read'])
        self.edit('ali', tools('Read'))
        self.edit('bob', tools('Bash', 'Read', 'Write'))
        self.sync()
        for who in ('ali', 'bob'):
            self.assertEqual(self.cfg(who)['projects']['/w']['allowedTools'], ['Read', 'Write'], who)

    def test_a_folder_trusted_on_one_account_stays_trusted_though_another_wrote_it_untrusted(self):
        # Claude Code may write a folder's entry from its defaults, untrusted, before claudes
        # brings it the trust given on another account: older or newer, that is no answer.
        now = time.time()
        for folder, trusted, untrusted in (('/n1', now - 60, now - 30), ('/n2', now - 30, now - 60)):
            with self.subTest(folder=folder):
                def entry(value):
                    return lambda c: c['projects'].update({folder: {'hasTrustDialogAccepted': value}})
                self.edit('ali', entry(True), when=trusted)
                self.edit('bob', entry(False), when=untrusted)
                self.sync()
                for who in ('ali', 'bob'):
                    self.assertTrue(self.cfg(who)['projects'][folder]['hasTrustDialogAccepted'], who)
        self.edit('bob', lambda c: c['projects']['/n1'].update(hasTrustDialogAccepted=False))
        self.sync()                                     # taken back where it was seen: that counts
        self.assertFalse(self.cfg('ali')['projects']['/n1']['hasTrustDialogAccepted'])

    def test_of_two_configs_claudes_has_no_record_of_the_newers_setting_wins(self):
        # As on claudes' first run, or once its state is lost.
        (self.accounts_dir / '.state' / 'shared-config.json').unlink()
        now = time.time()
        self.edit('bob', lambda c: c.update(theme='dark'), when=now - 60)
        self.edit('ali', lambda c: c.update(theme='light'), when=now - 30)
        self.sync()
        self.assertEqual((self.cfg('ali')['theme'], self.cfg('bob')['theme']), ('light', 'light'))

    def test_what_a_new_accounts_first_session_changes_counts(self):
        # Claude Code stamps firstStartTime on the config claudes seeded at its first start there:
        # that is no config made anew.
        self.edit('ali', lambda c: c.update(theme='light'))
        cara = self.accounts_dir / 'cara'
        cara.mkdir()
        self.c.seed_config(self.c.Account('cara', cara.resolve(), False), self.c.accounts())
        self.login(cara, 'tok-cara')                                    # `claude auth login`
        self.edit('cara', lambda c: c.update(oauthAccount={'emailAddress': 'cara@example.com'}))
        self.sync()                                                     # as its first session starts
        self.edit('cara', lambda c: c.update(firstStartTime='2026-12-07T18:00:00Z', theme='dark'))
        self.sync()
        self.assertEqual(self.cfg('ali')['theme'], 'dark')


class TestPick(Home):
    def setUp(self):
        super().setUp()
        self.add_account('bob', 'tok-bob')
        self.add_account('cat', 'tok-cat')
        self.now = time.time()

    def rec(self, five, week, week_reset, five_reset=None, **kw):
        return {'at': self.now, 'source': 'live',
                'five_hour': {'pct': five, 'resets_at': five_reset or self.now + 3600},
                'seven_day': {'pct': week, 'resets_at': week_reset}, **kw}

    def pick(self, recs, **kw):
        a = self.c.pick(self.c.accounts(), recs, now=self.now, **kw)
        return a and a.name

    def test_of_the_accounts_with_room_the_one_whose_week_resets_first_goes_first(self):
        recs = {'ali': self.rec(10, 20, self.now + 5 * 86400), 'bob': self.rec(60, 70, self.now + 86400),
                'cat': self.rec(0, 5, self.now + 3 * 86400)}
        self.assertEqual(self.pick(recs), 'bob')

    def test_an_account_near_or_at_a_limit_is_passed_over(self):
        recs = {'ali': self.rec(96, 20, self.now + 86400), 'bob': self.rec(10, 100, self.now + 2 * 86400),
                'cat': self.rec(30, 30, self.now + 6 * 86400)}
        self.assertEqual(self.pick(recs), 'cat')

    def test_a_blocked_account_is_passed_over_until_its_block_ends(self):
        recs = {'ali': self.rec(10, 10, self.now + 86400, blocked_until=self.now + 600),
                'bob': self.rec(10, 10, self.now + 2 * 86400), 'cat': self.rec(10, 10, self.now + 3 * 86400)}
        self.assertEqual(self.pick(recs), 'bob')
        recs['ali']['blocked_until'] = self.now - 1
        self.assertEqual(self.pick(recs), 'ali')

    def test_a_window_whose_reset_has_passed_counts_as_empty(self):
        recs = {'ali': self.rec(100, 100, self.now - 10, five_reset=self.now - 10),
                'bob': self.rec(99, 99, self.now + 86400), 'cat': self.rec(99, 99, self.now + 86400)}
        self.assertEqual(self.pick(recs), 'ali')

    def test_an_account_without_a_reading_comes_after_those_with_room(self):
        recs = {'ali': self.rec(97, 10, self.now + 86400), 'bob': self.rec(20, 20, self.now + 86400)}
        self.assertEqual(self.pick(recs), 'bob')
        recs['bob'] = self.rec(97, 10, self.now + 86400)
        self.assertEqual(self.pick(recs), 'cat')

    def test_when_every_account_is_near_its_limit_the_one_furthest_from_it_goes(self):
        recs = {'ali': self.rec(99, 10, self.now + 86400), 'bob': self.rec(96, 10, self.now + 86400),
                'cat': self.rec(100, 10, self.now + 86400)}
        self.assertEqual(self.pick(recs), 'bob')
        recs = {k: self.rec(100, 10, self.now + 86400, five_reset=self.now + 60 * (i + 1))
                for i, k in enumerate(('ali', 'bob', 'cat'))}
        self.assertIsNone(self.pick(recs))
        self.assertEqual(self.c.frees_up(self.c.accounts(), recs, now=self.now)[1], 'ali')

    def test_a_refused_account_is_passed_over_whatever_its_usage_until_its_refusal_ends(self):
        recs = {'ali': self.rec(0, 0, self.now + 3600, refused={'kind': 'seat', 'since': self.now}),
                'bob': self.rec(60, 70, self.now + 86400),
                'cat': self.rec(100, 10, self.now + 86400, five_reset=self.now + 900)}
        self.assertEqual(self.pick(recs), 'bob')
        recs['bob']['refused'] = {'kind': 'billing', 'since': self.now, 'until': self.now + 600}
        self.assertIsNone(self.pick(recs))
        # One whose refusal ends by a time has room again then; one without, at no time known.
        self.assertEqual(self.c.frees_up(self.c.accounts(), recs, now=self.now), (self.now + 600, 'bob'))
        self.assertEqual(self.c.pick(self.c.accounts(), recs, now=self.now + 601).name, 'bob')

    def test_an_account_with_no_login_is_never_picked(self):
        (self.accounts_dir / 'bob' / '.credentials.json').unlink()
        recs = {'ali': self.rec(97, 10, self.now + 86400), 'cat': self.rec(97, 10, self.now + 86400)}
        self.assertEqual(self.pick(recs), 'ali')

    def test_a_record_left_by_a_block_or_a_refusal_that_ended_says_nothing_of_room(self):
        recs = {'ali': self.rec(97, 10, self.now + 86400),
                'bob': {'at': 0, 'source': 'none', 'blocked_until': self.now - 1},
                'cat': {'at': 0, 'source': 'none', 'refused': {'kind': 'billing', 'since': self.now - 600,
                                                               'until': self.now - 1}}}
        self.assertIsNone(self.pick(recs, room_only=True))
        self.assertEqual(self.pick(recs), 'bob')       # unread: after room, before one near its limit

    def test_a_start_at_every_limit_goes_where_a_limit_ends_first_never_to_a_refusal(self):
        recs = {'ali': self.rec(10, 10, self.now + 86400, refused={
                    'kind': 'billing', 'since': self.now, 'until': self.now + 600}),
                'bob': self.rec(100, 10, self.now + 86400, five_reset=self.now + 1800),
                'cat': self.rec(100, 10, self.now + 86400, five_reset=self.now + 900)}
        accts = self.c.accounts()
        self.assertEqual(self.c.soonest(accts, recs), (self.account('cat'), self.now + 900))
        for r in recs.values():         # no reset known: the first that can take a turn at all
            r['five_hour']['resets_at'] = None
        self.assertEqual(self.c.soonest(accts, recs), (self.account('bob'), None))
        recs['bob']['refused'] = recs['cat']['refused'] = {'kind': 'org', 'since': self.now}
        self.assertEqual(self.c.soonest(accts, recs), (None, None))


class TestUsage(Home):
    def test_a_live_reading_is_cached_and_an_expired_token_is_never_used(self):
        self.server.bodies['tok-ali'] = usage_body(41, 22, time.time() + 3600, time.time() + 86400)
        recs = self.c.readings(self.c.accounts())
        self.assertEqual(recs['ali']['five_hour']['pct'], 41)
        self.login(self.shared, 'tok-ali', expires_in=-60)
        self.server.bodies['tok-ali'] = usage_body(90, 90)
        recs = self.c.readings(self.c.accounts(), fresh=0)
        self.assertEqual(recs['ali']['five_hour']['pct'], 41)       # the cached one, not a call

    def test_threads_saving_one_file_at_once_do_not_trip_on_each_other(self):
        path, errors, start = self.c.STATE / 'usage' / 'x.json', [], threading.Barrier(4)

        def save():
            start.wait()
            try:
                for i in range(50):
                    self.c.write_json(path, {'i': i})
            except OSError as e:
                errors.append(e)
        threads = [threading.Thread(target=save) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(self.c.read_json(path), {'i': 49})

    def test_only_a_reading_with_no_limit_hit_lifts_a_block(self):
        self.c.block('ali', time.time() + 600, 'weekly Fable limit')
        self.c.save_usage('ali', {'at': time.time(), 'source': 'statusline', 'five_hour': {'pct': 5, 'resets_at': None}})
        self.assertIn('blocked_until', self.c.load_usage('ali'))
        scoped = usage_body(5, 5)
        scoped['limits'].append({'kind': 'weekly_scoped', 'percent': 100, 'scope': {'model': {'display_name': 'Fable'}}})
        self.server.bodies['tok-ali'] = scoped
        self.c.save_usage('ali', self.c.fetch_live(self.account('ali'))[0])
        self.assertIn('blocked_until', self.c.load_usage('ali'))
        self.server.bodies['tok-ali'] = usage_body(5, 5)
        self.c.save_usage('ali', self.c.fetch_live(self.account('ali'))[0])
        self.assertNotIn('blocked_until', self.c.load_usage('ali'))

    def test_a_reading_keeps_a_refusal_but_a_live_one_ends_a_refused_login(self):
        for kind, ends in (('seat', False), ('org', False), ('hold', False), ('login', True)):
            self.c.refuse('ali', kind)
            self.c.save_usage('ali', {'at': time.time(), 'source': 'statusline'})
            self.assertEqual(self.c.refusal(self.c.load_usage('ali')), kind, kind)
            self.c.save_usage('ali', {'at': time.time(), 'source': 'live', 'limits': []})
            self.assertEqual(self.c.refusal(self.c.load_usage('ali')), None if ends else kind, kind)
            self.c.unrefuse('ali')

    def interleave(self, first, path, then):
        """Run first, paused between its read of path and its write, while then runs as far as it
        can: to its end, or to a lock first holds, where it waits. Return once both are done."""
        read, go, stopped = threading.Event(), threading.Event(), threading.Event()
        real_read, real_flock = self.c.read_json, self.c.fcntl.flock

        def read_json(p):
            got = real_read(p)
            if threading.current_thread() is a and p == path and not read.is_set():
                read.set()
                go.wait(10)
            return got

        def flock(f, op):
            if threading.current_thread() is b:
                try:
                    return real_flock(f, op | self.c.fcntl.LOCK_NB)
                except BlockingIOError:     # first holds it
                    stopped.set()
            return real_flock(f, op)

        def run_then():
            then()
            stopped.set()
        a, b = threading.Thread(target=first), threading.Thread(target=run_then)
        with mock.patch.object(self.c, 'read_json', read_json), \
                mock.patch.object(self.c.fcntl, 'flock', flock):
            a.start()
            self.assertTrue(read.wait(10))
            b.start()
            self.assertTrue(stopped.wait(10))
            go.set()
            a.join()
            b.join()

    def test_a_block_written_while_a_reading_is_saved_is_kept(self):
        self.interleave(lambda: self.c.save_usage('ali', {'at': time.time(), 'source': 'statusline'}),
                        self.c.usage_path('ali'), lambda: self.c.block('ali', time.time() + 600, 'usage limit'))
        self.assertIn('blocked_until', self.c.load_usage('ali'))

    def test_a_refusal_written_while_another_is_ended_is_kept(self):
        self.c.refuse('ali', 'seat')
        self.interleave(lambda: self.c.unrefuse('ali', 'seat'), self.c.refusal_path('ali'),
                        lambda: self.c.refuse('ali', 'billing', time.time() + 600))
        self.assertEqual(self.c.refusal(self.c.load_usage('ali')), 'billing')

    def test_the_profile_ends_a_refused_login_it_takes_and_explains_another_refusal_by_a_lost_seat(self):
        self.server.bodies['tok-ali'] = usage_body(10, 10)
        self.server.statuses['tok-ali'] = 429           # no reading, to end anything itself
        self.c.refuse('ali', 'login')
        self.c.readings(self.c.accounts(), fresh=0)     # the profile takes its login
        self.assertIsNone(self.c.refusal(self.c.load_usage('ali')))
        self.server.seatless.add('tok-ali')
        for kind in ('org', 'billing'):                 # recorded while the profile couldn't be read
            self.c.refuse('ali', kind, time.time() + 600 if kind == 'billing' else None)
            self.c.readings(self.c.accounts(), fresh=0)
            self.assertEqual(self.c.refusal(self.c.load_usage('ali')), 'seat', kind)

    def test_ls_says_what_holds_back_an_account_of_every_kind_of_refusal_and_what_ends_it(self):
        self.login(self.shared, 'tok-ali', expires_in=-60)      # no reading, to end or replace one
        now = time.time()
        clock = mock.Mock(wraps=time)           # claudes' clock stands still: no minute turns meanwhile
        clock.time.return_value = now
        since, until = self.c.fmt_time(now), self.c.fmt_time(now + 600)
        notes = {
            'seat': f'no seat in its organization since {since}: `claudes ali` tries it again',
            'org': f'refused Claude Code by its organization since {since}: `claudes ali` tries it again',
            'hold': f'on hold since {since}: once that ends, `claudes ali` tries it again',
            'verify': f'asked to verify since {since}: once that is done, `claudes ali` tries it again',
            'login': f'its login was refused at {since}: log it in again (`claudes ali`, then /login)',
            'a-newer-kind': f'refused since {since}: `claudes ali` tries it again',
            'billing': f'met a billing error at {since}: tried again at {until}'}
        with mock.patch.object(self.c, 'time', clock):
            for kind, note in notes.items():
                self.c.refuse('ali', kind, now + 600 if kind == 'billing' else None)
                self.assertIn(note, self.ls_row('ali').split(' · '), kind)       # one note, whole

    def test_ls_shows_an_account_never_read_as_unread_though_a_block_left_it_a_record(self):
        name = 'bob@example.com'
        self.add_account(name, 'tok-bob', email=name)          # the usage endpoint gives it no reading
        until = time.time() + 600
        self.c.block(name, until, 'usage limit')               # a limit no reading confirmed

        def notes():        # all its row shows past its AUTOSWITCH: no usage cells, no 'as of' a reading
            return ' '.join(self.ls_row(name).split()[2:])
        self.assertEqual(notes(), f'stopped by its usage limit until {self.c.fmt_time(until)} · no reading '
                                  'yet: the usage endpoint gave none')
        self.c.block(name, time.time() - 1, 'usage limit')                 # the block ended,
        self.login(self.accounts_dir / name, 'tok-bob', expires_in=-60)   # and its login expired
        self.assertEqual(notes(), 'no reading yet: its login has expired, and its next session renews it')

    def test_ls_keeps_each_column_under_its_header_and_starts_every_rows_notes_at_one_column(self):
        now, long = time.time(), 'dan-whose-account-name-runs-long'
        for name in ('bob', 'cat', long):       # none goes by its email yet: every row has a note
            self.add_account(name, f'tok-{name}')
        ali, bob = (now + 7200, now + 6.5 * 86400), (now + 3 * 3600, now + 2 * 86400)
        while time.localtime(ali[1]).tm_mday < 10:     # '↻ 15 Dec 04:41', the widest, on any date
            ali = (ali[0], ali[1] + 86400)
        self.server.bodies['tok-ali'] = usage_body(10, 20, *ali)       # resets at a time, and on a date
        self.server.bodies['tok-bob'] = usage_body(50, 30, *bob)       # at a time, and on a weekday
        self.c.refuse('cat', 'org')             # no cells, as for dan, which has no reading
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.c.cmd_ls([])
        header, *lines = out.getvalue().splitlines()
        rows = {line.split()[0]: line for line in lines}
        switch, five, week = header.index('AUTOSWITCH'), header.index('5-HOUR'), header.index('WEEKLY')
        notes = {name: row.index('logged in as') for name, row in rows.items()}
        self.assertEqual(len(set(notes.values())), 1, notes)
        fmt = self.c.fmt_time
        cells = {'ali': (f'  10%  █░░░░░░░░░  ↻ {fmt(ali[0])}', f'  20%  ██░░░░░░░░  ↻ {fmt(ali[1])}'),
                 'bob': (f'  50%  █████░░░░░  ↻ {fmt(bob[0])}', f'  30%  ███░░░░░░░  ↻ {fmt(bob[1])}'),
                 'cat': ('', ''), long: ('', '')}
        for name, want in cells.items():        # each cell from its header's column, then only blanks
            row = rows[name]
            self.assertEqual((row[:switch].rstrip(), row[switch:five].rstrip()), (name, 'on'), name)
            self.assertEqual((row[five:week].rstrip(), row[week:notes[name]].rstrip()), want, name)

    def test_the_usage_endpoints_refusal_is_explained_by_the_profile_and_one_unread_records_nothing(self):
        self.server.bodies['tok-ali'] = usage_body(10, 10)
        cases = (                       # the usage endpoint's status, its seat gone, the profile's
            (429, False, None, None),   # throttled: it has its seat
            (429, True, None, 'seat'),
            (403, True, None, 'seat'),
            (429, True, 500, None),     # a profile that can't be read says nothing
        )
        for status, seatless, profile, kind in cases:
            with self.subTest(status=status, seatless=seatless, profile=profile):
                self.c.unrefuse('ali')
                self.server.statuses['tok-ali'] = status
                (self.server.seatless.add if seatless else self.server.seatless.discard)('tok-ali')
                self.server.profile_statuses.pop('tok-ali', None)
                if profile:
                    self.server.profile_statuses['tok-ali'] = profile
                self.c.readings(self.c.accounts(), fresh=0)
                self.assertEqual(self.c.refusal(self.c.load_usage('ali')), kind)
        self.c.refuse('ali', 'seat')            # read again at any answer
        with socket.socket() as s:      # a port nothing answers on, held so that nothing else does
            s.bind(('127.0.0.1', 0))
            self.c.USAGE_URL = f'http://127.0.0.1:{s.getsockname()[1]}/api/oauth/usage'
            del self.server.asked[:]
            self.c.readings(self.c.accounts(), fresh=0)
        self.assertEqual(self.c.refusal(self.c.load_usage('ali')), 'seat')
        self.assertEqual(self.server.asked, [])         # nor the profile, which would keep it waiting

    def test_a_refusal_a_person_must_see_to_is_not_replaced_by_what_the_profile_says(self):
        self.server.bodies['tok-ali'] = usage_body(10, 10)
        self.server.statuses['tok-ali'] = 429
        self.server.seatless.add('tok-ali')
        for kind in ('hold', 'verify', 'a-newer-claudes-kind'):
            self.c.refuse('ali', kind)
            self.c.readings(self.c.accounts(), fresh=0)
            self.assertEqual(self.c.refusal(self.c.load_usage('ali')), kind)

    def test_a_login_both_endpoints_refuse_with_time_left_on_its_token_is_a_revoked_login(self):
        self.server.bodies['tok-ali'] = usage_body(10, 10)
        self.server.statuses['tok-ali'] = 401               # the usage endpoint refuses its login
        self.server.profile_statuses['tok-ali'] = 200       # and the profile takes it: not its login
        self.c.readings(self.c.accounts(), fresh=0)
        self.assertIsNone(self.c.refusal(self.c.load_usage('ali')))
        self.server.profile_statuses.pop('tok-ali')         # both refuse it
        self.login(self.shared, 'tok-ali', expires_in=self.c.LOGIN_SKEW - 60)  # maybe expired, by their clock
        self.c.readings(self.c.accounts(), fresh=0)
        self.assertIsNone(self.c.refusal(self.c.load_usage('ali')))
        self.login(self.shared, 'tok-ali')
        self.c.readings(self.c.accounts(), fresh=0)
        self.assertEqual(self.c.refusal(self.c.load_usage('ali')), 'login')

    def test_a_refused_login_or_seat_is_read_again_however_fresh_its_record(self):
        self.server.bodies['tok-ali'] = usage_body(10, 10)      # taken again, with a seat
        for kind in ('login', 'seat'):
            self.c.refuse('ali', kind)
            self.c.save_usage('ali', {'at': time.time(), 'source': 'statusline'})   # a session's, just now
            self.c.readings(self.c.accounts())
            self.assertIsNone(self.c.refusal(self.c.load_usage('ali')), kind)

    def test_ending_one_kind_of_refusal_leaves_another_kind_alone(self):
        self.c.refuse('ali', 'billing', time.time() + 600)      # recorded since the caller read 'seat'
        self.assertEqual(self.c.refusal(self.c.unrefuse('ali', 'seat')), 'billing')
        self.assertIsNone(self.c.refusal(self.c.unrefuse('ali')))

    def test_a_refusal_met_again_keeps_the_time_it_began_and_another_kind_starts_anew(self):
        since = self.c.refuse('ali', 'org')['refused']['since']
        clock = mock.Mock(wraps=time)
        clock.time.return_value = since + 600
        with mock.patch.object(self.c, 'time', clock):
            self.assertEqual(self.c.refuse('ali', 'org')['refused']['since'], since)
            self.assertEqual(self.c.refuse('ali', 'seat')['refused']['since'], since + 600)

    def test_a_usage_record_an_older_claudes_writes_anew_keeps_the_refusal(self):
        self.c.refuse('ali', 'seat')
        self.c.write_json(self.c.usage_path('ali'), {'at': time.time(), 'source': 'live'})
        self.assertEqual(self.c.refusal(self.c.load_usage('ali')), 'seat')

    def test_a_time_is_shown_with_as_much_of_its_date_as_tells_it_apart(self):
        now = time.mktime((2026, 12, 8, 12, 0, 0, 0, 0, -1))       # a Tuesday, at noon
        cases = ((now + 3600, '13:00'), (now - 3600, '11:00'),     # within the day, either way
                 (now + 2 * 86400, 'Thu 12:00'), (now - 2 * 86400, 'Sun 12:00'),
                 (now - 5.9 * 86400, 'Wed 14:24'),
                 (now + 6.5 * 86400, '15 Dec 00:00'),     # a weekly reset, on today's weekday
                 (now - 6.5 * 86400, '2 Dec 00:00'), (now - 8 * 86400, '30 Nov 12:00'))
        for t, shown in cases:
            self.assertEqual(self.c.fmt_time(t, now), shown)

    def test_the_status_line_names_the_account_and_records_its_usage(self):
        bob = self.add_account('bob', 'tok-bob')
        os.environ['CLAUDE_CONFIG_DIR'] = str(bob)
        try:
            sys_stdin = sys.stdin
            sys.stdin = io.StringIO(json.dumps({'rate_limits': {
                'five_hour': {'used_percentage': 41, 'resets_at': time.time() + 3600},
                'seven_day': {'used_percentage': 22, 'resets_at': time.time() + 86400}}}))
            out = io.StringIO()
            with redirect_stdout(out):
                self.c.cmd_statusline([])
        finally:
            sys.stdin = sys_stdin
            os.environ.pop('CLAUDE_CONFIG_DIR')
        self.assertTrue(out.getvalue().startswith('bob · 5h '))
        self.assertIn('41%', out.getvalue())
        self.assertEqual(self.c.load_usage('bob')['seven_day']['pct'], 22)

    def test_the_status_line_of_a_claude_given_a_relative_config_folder_records_that_folders_account(self):
        self.add_account('bob', 'tok-bob')
        claude = subprocess.Popen(['sleep', '60'], cwd=self.home)      # its Claude Code, run from HOME
        here = os.getcwd()
        os.chdir(tempfile.mkdtemp(dir=self.home))        # where the status line runs: elsewhere
        os.environ['CLAUDE_CONFIG_DIR'] = '.claude-accounts/bob'
        line = json.dumps({'rate_limits': {'five_hour': {'used_percentage': 41,
                                                         'resets_at': time.time() + 3600}}})
        try:
            for ancestor, recorded in ((None, None), (claude.pid, 41)):   # no Claude Code: no account
                with self.subTest(ancestor=ancestor), \
                        mock.patch.object(self.c, 'claude_ancestor', return_value=ancestor), \
                        mock.patch.object(sys, 'stdin', io.StringIO(line)), redirect_stdout(io.StringIO()):
                    self.c.cmd_statusline([])
                    rec = self.c.load_usage('bob')
                    self.assertEqual(rec and rec['five_hour']['pct'], recorded)
        finally:
            os.chdir(here)
            claude.kill()
            claude.wait()

    def test_a_request_that_cannot_be_made_is_no_answer_rather_than_a_crash(self):
        self.server.bodies['tok-ali'] = usage_body(10, 10)     # a reading, had a request got through
        typo = 'http:/proxy.example.com:8080'                  # one slash: urllib can't parse it
        huge = 'http://127.0.0.1:99999999999999999999'          # a port no C long holds
        cases = (({'http_proxy': typo, 'https_proxy': typo}, 'tok-ali'),
                 ({'http_proxy': huge, 'https_proxy': huge}, 'tok-ali'),
                 ({}, 'tok-ali\nx'), ({}, 'tok-ali€'))         # tokens no header can carry
        for env, token in cases:
            # urlopen keeps the opener it built first, with the proxies of that moment.
            with self.subTest(env=env, token=token), mock.patch.dict(os.environ, env), \
                    mock.patch.object(self.c.urllib.request, '_opener', None):
                for var in ('no_proxy', 'NO_PROXY'):           # nothing goes around the proxy
                    os.environ.pop(var, None)
                self.login(self.shared, token)
                self.assertEqual(self.c.readings(self.c.accounts(), fresh=0), {'ali': None})
        # A login whose expiry no float holds is none to send.
        self.shared.joinpath('.credentials.json').write_text(
            '{"claudeAiOauth": {"accessToken": "tok-ali", "expiresAt": 1%s}}' % ('0' * 400))
        self.assertEqual(self.c.readings(self.c.accounts(), fresh=0), {'ali': None})
        self.assertIsNone(self.c.load_usage('ali'))            # no reading, and no refusal
        self.assertEqual(self.server.asked, [])

    def test_a_profile_that_cannot_be_read_is_told_from_one_that_lacks_nothing(self):
        self.server.bodies['tok-ali'] = usage_body(10, 10)
        ali, answer = self.account('ali'), ('profile', 'tok-ali')
        cases = ((500, None, None), (503, None, None), (429, None, None), (403, None, None),
                 (200, b'not json', None), (200, b'[]', None), (200, b'"x"', None), (200, b'[{}]', None),
                 (200, None, ''),                                       # its seat
                 (200, b'{"organization": null}', ''),                  # no organization: no seat to lose
                 (200, b'{"organization": "x"}', ''))
        for status, raw, lacks in cases:
            with self.subTest(status=status, raw=raw):
                self.server.profile_statuses['tok-ali'] = status
                self.server.raw.pop(answer, None)
                if raw:
                    self.server.raw[answer] = raw
                self.assertEqual(self.c.profile(ali), lacks)

    def test_a_lost_seat_or_login_stands_until_a_profile_read_says_nothing_lacks(self):
        self.server.bodies['tok-ali'] = usage_body(10, 10)
        self.c.save_usage('ali', {'at': time.time() - 7200, 'source': 'statusline',
                                  'five_hour': {'pct': 10.0, 'resets_at': None}})
        cases = [(kind, usage, profile) for kind in (None, 'seat', 'login') for usage in (401, 429)
                 for profile in (500, 503, 200)]        # 200: a profile with its seat
        for kind, usage, profile in cases:
            with self.subTest(kind=kind, usage=usage, profile=profile):
                self.c.unrefuse('ali')
                if kind:
                    self.c.refuse('ali', kind)
                self.server.statuses['tok-ali'] = usage
                self.server.profile_statuses['tok-ali'] = profile
                rec = self.c.readings(self.c.accounts(), fresh=0)['ali']
                read = profile == 200
                self.assertEqual(self.c.refusal(self.c.load_usage('ali')), None if read else kind)
                # Unread, its last reading may be from before its seat went (spare).
                self.assertEqual(rec.get('unverified', False), not read)

    def test_a_lost_seat_and_a_revoked_login_each_replace_the_other_as_the_profile_says(self):
        self.server.bodies['tok-ali'] = usage_body(10, 10)
        cases = (('login', 429, True, 'seat'),      # logged in again, where its seat has gone
                 ('seat', 401, False, 'login'))     # revoked since: both endpoints refuse it
        for was, usage, seatless, now in cases:
            with self.subTest(was=was):
                self.c.refuse('ali', was)
                self.server.statuses['tok-ali'] = usage
                (self.server.seatless.add if seatless else self.server.seatless.discard)('tok-ali')
                self.c.readings(self.c.accounts(), fresh=0)
                self.assertEqual(self.c.refusal(self.c.load_usage('ali')), now)

    def test_an_organizations_refusal_is_read_again_through_the_profile_though_its_usage_is_read(self):
        self.server.bodies['tok-ali'] = usage_body(10, 10)      # a 200, which says nothing of a seat
        self.server.seatless.add('tok-ali')
        self.c.refuse('ali', 'org')
        self.c.readings(self.c.accounts(), fresh=0)
        self.assertEqual(self.c.refusal(self.c.load_usage('ali')), 'seat')     # which a seat back ends

    def test_a_token_expired_by_the_endpoints_clock_is_no_revoked_login_though_ours_runs_behind(self):
        self.server.bodies['tok-ali'] = usage_body(10, 10)
        self.server.statuses['tok-ali'] = 401               # both endpoints refuse it
        left = self.c.LOGIN_SKEW + 100                      # by this machine's clock
        self.login(self.shared, 'tok-ali', expires_in=left)
        handler = self.server.httpd.RequestHandlerClass
        dated = handler.date_time_string

        def form(fmt):          # the endpoint's clock in another form an HTTP date takes: all GMT
            def date(*_):
                t = time.gmtime(time.time() + self.server.skew)
                return time.strftime(fmt.replace('%e', '%2d' % t.tm_mday), t)
            return date
        forms = (dated, form('%a %b %e %H:%M:%S %Y'), form('%A, %d-%b-%y %H:%M:%S GMT'),
                 form('%a, %d %b %Y %H:%M:%S'), form('%a, %d %b %Y %H:%M:%S -0000'))
        cases = [(left + 200, date, None) for date in forms]       # theirs: past its expiry
        cases += [(0, date, 'login') for date in forms]            # as ours
        cases += [(200, dated, None),                              # within LOGIN_SKEW of it
                  # A Date it can't read, or whose year or zone no C int holds: by ours.
                  (0, lambda *a: 'not a date', 'login'),
                  (0, lambda *a: 'Tue, 08 Dec 99999999999999999999 16:00:00 GMT', 'login'),
                  (0, lambda *a: 'Tue, 08 Dec 2026 16:00:00 +99999999999999999999', 'login')]
        zone = os.environ.get('TZ')
        try:
            for tz in ('UTC0', 'JST-9', 'PST8'):        # this machine's: GMT, east of it, west of it
                os.environ['TZ'] = tz
                time.tzset()
                for skew, date, kind in cases:
                    with self.subTest(tz=tz, skew=skew, date=date), \
                            mock.patch.object(handler, 'date_time_string', date):
                        self.c.unrefuse('ali')
                        self.server.skew = skew
                        self.assertEqual(self.c.profile(self.account('ali')), kind)
                        self.c.readings(self.c.accounts(), fresh=0)
                        self.assertEqual(self.c.refusal(self.c.load_usage('ali')), kind)
        finally:
            if zone is None:
                os.environ.pop('TZ', None)
            else:
                os.environ['TZ'] = zone
            time.tzset()

    def test_a_login_another_oauth_server_issued_is_never_sent_here_nor_taken_for_a_revoked_one(self):
        self.server.bodies['tok-ali'] = usage_body(10, 10)
        self.server.statuses['tok-ali'] = 401       # as both would answer a token they didn't issue
        self.c.save_usage('ali', {'at': time.time() - 600, 'source': 'statusline',
                                  'five_hour': {'pct': 30.0, 'resets_at': None}})
        before = self.c.load_usage('ali')
        os.environ['CLAUDE_CODE_CUSTOM_OAUTH_URL'] = 'https://claude.example.com'
        self.c.readings(self.c.accounts(), fresh=0)
        self.assertEqual(self.started_on()[0], 'ali')
        self.assertIsNone(self.c.profile(self.account('ali')))     # as the hook reads it, at a refusal
        self.assertEqual(self.c.load_usage('ali'), before)      # no reading, and no refusal
        self.assertEqual(self.server.asked, [])
        del os.environ['CLAUDE_CODE_CUSTOM_OAUTH_URL']      # a login these endpoints issued: revoked
        self.c.readings(self.c.accounts(), fresh=0)
        self.assertEqual(self.c.refusal(self.c.load_usage('ali')), 'login')

    def test_a_hold_or_a_refusal_claudes_does_not_know_recorded_while_the_profile_is_read_stands(self):
        ali = self.account('ali')
        # A hold the hook records as check_access reads the refusal waits for its write, and stands.
        self.interleave(lambda: self.c.check_access(ali, 'seat'), self.c.refusal_path('ali'),
                        lambda: self.c.refuse('ali', 'hold'))
        self.assertEqual(self.c.refusal(self.c.load_usage('ali')), 'hold')
        for kind in ('hold', 'verify', 'xyz'):  # recorded after its caller read the account's record
            for lacks in ('seat', ''):          # whatever the profile said
                self.c.refuse('ali', kind)
                self.assertEqual(self.c.refusal(self.c.check_access(ali, lacks)), kind, (kind, lacks))
        self.c.unrefuse('ali')
        self.server.bodies['tok-ali'] = usage_body(10, 10)
        self.server.statuses['tok-ali'] = 429
        self.server.seatless.add('tok-ali')
        real = self.c.profile

        def profile(a):                         # the hook records a hold while the profile is read
            lacks = real(a)
            self.c.refuse('ali', 'hold')
            return lacks
        with mock.patch.object(self.c, 'profile', profile):
            self.c.readings(self.c.accounts(), fresh=0)
        self.assertEqual(self.c.refusal(self.c.load_usage('ali')), 'hold')

    def test_a_manual_account_with_no_reading_this_pass_is_offered_only_once_its_profile_explains_it(self):
        self.add_account('cat', 'tok-cat')
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'cat'])
        then = time.time() - 7200           # read with room, maybe before its seat went
        self.c.save_usage('cat', {'at': then, 'source': 'live',
                                  'five_hour': {'pct': 10.0, 'resets_at': None},
                                  'seven_day': {'pct': 20.0, 'resets_at': None}})
        self.server.bodies['tok-cat'] = usage_body(10, 20)
        with socket.socket() as s:      # a port nothing listens on: no answer at all
            s.bind(('127.0.0.1', 0))
            nowhere = f'http://127.0.0.1:{s.getsockname()[1]}/api/oauth/usage'
        for usage, url, profile, offered in (
                (429, self.c.USAGE_URL, 503, None),     # refused, and its profile unread
                (429, self.c.USAGE_URL, 200, 'cat'),    # refused, its profile showing its seat
                (503, self.c.USAGE_URL, 200, None),     # no reading, its profile never asked
                (200, nowhere, 200, None)):
            with self.subTest(usage=usage, url=url, profile=profile), \
                    mock.patch.object(self.c, 'USAGE_URL', url):
                self.server.statuses['tok-cat'] = usage
                self.server.profile_statuses['tok-cat'] = profile
                other = self.c.spare([self.account('cat')], self.c.readings(self.c.accounts(), fresh=0))
                self.assertEqual(other and other.name, offered)

    def test_an_answer_is_read_as_far_as_it_can_be_and_else_the_last_record_stands(self):
        now = time.time()
        last = {'at': now - 600, 'source': 'live', 'limits': [], 'seven_day': None,
                'five_hour': {'pct': 41.0, 'resets_at': None}}
        self.server.bodies['tok-ali'] = body = usage_body(77, 22)
        numbered = {**body, 'five_hour': {'utilization': 77, 'resets_at': now + 3600}}
        usage, profile = ('usage', 'tok-ali'), ('profile', 'tok-ali')
        cases = (       # the usage endpoint's status, what it or the profile sends: the 5-hour use kept
            (200, {usage: b'[]'}, (), 41), (200, {usage: b'"x"'}, (), 41),
            (200, {usage: b'not json'}, (), 41), (200, {}, {usage}, 41),       # cut short
            (200, {usage: json.dumps(numbered).encode()}, (), 77),              # a reset as a number
            (200, {usage: json.dumps({**body, 'limits': [None]}).encode()}, (), 77),  # a null limit
            # A use read from anything but a number would be a guess, and 0% is room: no reading.
            (200, {usage: json.dumps({**body, 'five_hour': 'x'}).encode()}, (), 41),
            (200, {usage: json.dumps({**body, 'five_hour': {'utilization': 'x'}}).encode()}, (), 41),
            (200, {usage: json.dumps({**body, 'five_hour': {'utilization': True}}).encode()}, (), 41),
            (200, {usage: b'{"five_hour": {"utilization": 1%s}}' % (b'0' * 400)}, (), 41),     # no float
            (200, {usage: b'{"five_hour": {"utilization": 1e400}}'}, (), 41),                  # nor these
            (200, {usage: b'{"five_hour": {"utilization": Infinity}}'}, (), 41),
            (200, {usage: b'{"five_hour": {"utilization": NaN}}'}, (), 41),
            (200, {usage: b'[' * 10 ** 6 + b']' * 10 ** 6}, (), 41),     # nested past what json reads
            (200, {usage: json.dumps({**body, 'limits': 5}).encode()}, (), 41),
            (200, {usage: json.dumps({**body, 'limits': ['x']}).encode()}, (), 41),
            (200, {usage: json.dumps({**body, 'limits': [{'kind': 'session', 'percent': 'x'}]}).encode()},
             (), 41),
            (200, {usage: json.dumps({**body, 'limits': [{'kind': ['session'], 'percent': 5}]}).encode()},
             (), 41),
            # A model it can't read is only unknown.
            (200, {usage: json.dumps({**body, 'limits': [{'kind': 'weekly_scoped', 'percent': 5,
                                                          'scope': 'x'}]}).encode()}, (), 77),
            (429, {}, {profile}, 41),                                           # its profile cut short
            (429, {profile: b'{"organization": null}'}, (), 41))
        for status, raw, cut, kept in cases:
            with self.subTest(status=status, raw=raw, cut=cut):
                self.c.write_json(self.c.usage_path('ali'), last)
                self.server.statuses['tok-ali'] = status
                self.server.raw.clear()
                self.server.raw.update(raw)
                self.server.cut.clear()
                self.server.cut.update(cut)
                self.c.readings(self.c.accounts(), fresh=0)
                self.assertEqual(self.c.load_usage('ali')['five_hour']['pct'], kept)

    def test_ls_draws_any_use_a_reading_keeps_and_leaves_unknown_a_reset_its_clock_cant_show(self):
        self.server.bodies['tok-ali'] = usage_body(0, 0)        # answered, by the bytes below
        for use, reset, pct, bar in (
                (-1e300, None, -1e300, '░' * 10), (250.0, None, 250.0, '█' * 10),
                (100, '9999-12-31T23:59:59-23:59', 100.0, '█' * 10)):     # past 9999 in any zone
            with self.subTest(use=use, reset=reset):
                self.server.raw.clear()
                self.server.raw[('usage', 'tok-ali')] = json.dumps({
                    'five_hour': {'utilization': use, 'resets_at': reset},
                    'seven_day': {'utilization': 10, 'resets_at': None}}).encode()
                self.c.readings(self.c.accounts(), fresh=0)
                self.assertEqual(self.c.load_usage('ali')['five_hour'], {'pct': pct, 'resets_at': None})
                self.assertIn(bar, self.ls_row('ali'))

    def hook_in_session(self, data, wrapper):
        """cmd_hook given data, as the Claude Code of a session whose claudes wrote wrapper.json
        calls it: (its exit code, the switch it asked for, whether it signalled that claudes)."""
        run, signalled = Path(tempfile.mkdtemp(dir=self.home)), []
        (run / 'child').write_text('4242')
        self.c.write_json(run / 'wrapper.json', wrapper)
        os.environ.update(CLAUDES_RUN=str(run), CLAUDES_PID=str(os.getpid()))
        handler = signal.signal(signal.SIGUSR1, lambda *_: signalled.append(True))
        try:        # run by that session's Claude Code, process 4242
            with mock.patch.object(self.c, 'claude_ancestor', return_value=4242), \
                    mock.patch.object(sys, 'stdin', io.StringIO(data)):
                code = self.c.cmd_hook([])
        finally:
            signal.signal(signal.SIGUSR1, handler)
        return code, self.c.read_json(run / 'switch.json'), bool(signalled)

    def test_a_hook_input_that_is_no_object_does_nothing_though_a_session_sent_it(self):
        self.server.bodies['tok-ali'] = usage_body(10, 10)
        for data in ('[]', 'null', '"StopFailure"', 'not json'):
            with self.subTest(data=data):
                self.assertEqual(self.hook_in_session(data, {'switches': 2}), (0, None, False))
        self.assertIsNone(self.c.load_usage('ali'))
        self.assertEqual(self.server.asked, [])

    def test_an_account_named_for_a_session_in_a_form_the_hook_cannot_read_counts_as_none_named(self):
        self.add_account('bob', 'tok-bob')
        for token in ('tok-ali', 'tok-bob'):
            self.server.bodies[token] = usage_body(10, 10)
        stop = json.dumps({'hook_event_name': 'StopFailure', 'error': 'oauth_org_not_allowed',
                           'session_id': 'S1'})
        for bob, moves in ((None, True), ('org', False)):      # bob takes it, or nothing ever will
            with self.subTest(bob=bob):
                if bob:
                    self.c.refuse('bob', bob)
                code, switch, signalled = self.hook_in_session(stop, {'switches': 2, 'named': 'x'})
                self.assertEqual(code, 0)
                self.assertEqual((bool(switch), signalled), (moves, moves))
                self.assertEqual(self.c.refusal(self.c.load_usage('ali')), 'org')

    def test_a_limit_ends_the_refusal_its_account_held_as_the_turn_stopped_not_one_recorded_since(self):
        now = time.time()
        self.server.bodies['tok-ali'] = usage_body(100, 40, now + 3600, now + 3 * 86400)
        stop = json.dumps({'hook_event_name': 'StopFailure', 'error': 'rate_limit', 'session_id': 'S1'})
        real = self.c.fetch_live
        for before, during, after in (      # held as the turn stopped, recorded as the hook reads usage
                (None, 'hold', 'hold'), ('org', 'hold', 'hold'), ('org', None, None), ('hold', None, None)):
            with self.subTest(before=before, during=during):
                self.c.unrefuse('ali')
                if before:
                    self.c.refuse('ali', before)

                def fetch_live(acc):            # another session's hook records its refusal meanwhile
                    got = real(acc)
                    if during:
                        self.c.refuse('ali', during)
                    return got
                with mock.patch.object(self.c, 'fetch_live', fetch_live):
                    self.assertTrue(self.hook_in_session(stop, {'switches': 2})[2])
                self.assertEqual(self.c.refusal(self.c.load_usage('ali')), after)

    def test_an_older_claudes_is_signalled_at_a_limit_as_the_account_it_was_started_on_allows(self):
        for name in ('bob', 'cat'):
            self.add_account(name, f'tok-{name}')
        now = time.time()
        self.server.bodies['tok-ali'] = usage_body(100, 40, now + 3600, now + 3 * 86400)
        self.server.bodies['tok-bob'] = usage_body(100, 40, now + 1800, now + 3 * 86400)
        self.server.bodies['tok-cat'] = usage_body(10, 10)      # read with room before its seat went
        self.c.readings([self.account('cat')], fresh=0)
        self.server.statuses['tok-cat'] = 429
        self.server.seatless.add('tok-cat')
        self.c.refuse('cat', 'seat')
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'cat'])
        stop = json.dumps({'hook_event_name': 'StopFailure', 'error': 'rate_limit', 'session_id': 'S1'})
        # Started on no account by name, it never goes to cat, whose seat is gone: it waits for bob.
        for named, signalled in (('', True), ('bob', True), ('cat', False), (None, False)):
            at = self.account(named) if named else None if named == '' else self.c.MISSING
            with self.subTest(named=named), \
                    mock.patch.object(self.c, 'named_at_start', return_value=at) as named_at_start:
                self.assertEqual(self.hook_in_session(stop, {})[2], signalled)
            named_at_start.assert_called_once_with(os.getpid(), self.c.accounts())

    def test_ls_says_an_account_is_unread_through_another_oauth_server_till_a_session_on_it_reads_it(self):
        self.add_account('bob', 'tok-bob')
        self.server.bodies['tok-bob'] = usage_body(10, 10)     # what the endpoint would say, if asked
        os.environ['CLAUDE_CODE_CUSTOM_OAUTH_URL'] = 'https://claude.example.com'
        for expires_in in (3600, -60):                          # its token valid, or expired
            with self.subTest(expires_in=expires_in):
                self.login(self.accounts_dir / 'bob', 'tok-bob', expires_in=expires_in)
                self.assertIn('no reading yet: with CLAUDE_CODE_CUSTOM_OAUTH_URL set, only a session '
                              'on it reads its usage', self.ls_row('bob'))
        self.assertEqual(self.server.asked, [])


class TestArguments(Home):
    def setUp(self):
        super().setUp()
        self.fake.write_text(f'#!/bin/bash\ncat <<\'EOF\'\n{HELP}EOF\n')
        self.spec = self.c.claude_cli()

    def test_help_parses_into_options_and_commands(self):
        o = self.spec['options']
        self.assertEqual(o['-r'], ['--resume', 'optional'])
        self.assertEqual(o['--add-dir'], ['--add-dir', 'variadic'])
        self.assertEqual(o['--bg'], ['--background', 'flag'])
        self.assertEqual(o['--allowedTools'], ['--allowed-tools', 'variadic'])
        self.assertEqual(o['--model'], ['--model', 'required'])
        self.assertEqual(set(self.spec['commands']), {'auth', 'mcp', 'plugin', 'plugins', 'stop', 'kill'})
        self.assertEqual(self.spec['choices'], {'--permission-mode': ['acceptEdits', 'auto', 'manual', 'plan']})
        self.assertEqual(self.spec['paths'], ['--add-dir', '--mcp-config', '--settings'])
        self.assertEqual(self.spec['json'], ['--mcp-config', '--settings'])

    def test_json_is_left_as_it_is_only_for_an_option_that_takes_json(self):
        given = self.c.scan(['--add-dir', '[old]', '{{slug}}', '--settings', '{"a": 1}',
                             '--mcp-config', '[1]', '--', 'go'], self.spec)[3]
        self.assertEqual(given, ['--add-dir', os.path.abspath('[old]'), os.path.abspath('{{slug}}'),
                                 '--settings', '{"a": 1}', '--mcp-config', '[1]', '--', 'go'])

    def scan(self, *args):
        interactive, kept, _, _ = self.c.scan(list(args), self.spec)
        return interactive, [t for _, taken in kept for t in taken]

    def test_a_restart_keeps_the_options_but_not_the_prompt_or_the_conversation_choice(self):
        a, b = os.path.abspath('a'), os.path.abspath('b')
        cases = [
            (['-c', '--model', 'opus', 'fix it'], ['--model', 'opus']),
            (['-r', '--model=opus'], ['--model=opus']),
            (['-r', 'abc', 'fix it', '-d'], ['-d']),
            (['--session-id', 'u1', '--fork-session', '-w', 'tree', 'go'], []),
            (['--add-dir', 'a', 'b', '--model', 'x'], ['--add-dir', a, b, '--model', 'x']),
            (['-cd'], ['-d']),               # -cd is -c -d; -dc would be -d with the value c
            (['-cdhooks'], ['-dhooks']),     # -c, then -d with the value hooks
            (['--model', 'opus', '--', '-not-an-option'], ['--model', 'opus']),
        ]
        for args, kept in cases:
            self.assertEqual(self.scan(*args), (True, kept), args)

    def test_a_group_of_short_flags_hands_the_rest_to_the_last_as_its_value(self):
        sid = TestResume.SID
        self.assertEqual(self.c.scan([f'-cr{sid}'], self.spec)[2], {'--continue': None, '--resume': sid})
        interactive, kept, chosen, _ = self.c.scan([f'-pr{sid}', 'hi'], self.spec)
        self.assertEqual((interactive, kept, chosen), (False, [['--print', ['-p']]], {'--resume': sid}))

    def test_what_claude_reads_as_json_or_trims_is_left_as_it_is(self):
        for value in (' {"model": "opus"}', '\t{"a": 1}', chr(0xFEFF) + '{"a": 1}', ' m.json', '-',
                      '~/s.json', '{"a": 1}', '[1]', ''):
            self.assertEqual(self.c.scan(['--settings', value, '--', 'go'], self.spec)[3][1], value, repr(value))

    def test_a_path_that_only_starts_like_json_is_made_absolute(self):
        for option in ('--settings', '--mcp-config'):
            for value in ('[x].json', '{env}.json', '{"a": 1}x'):
                self.assertEqual(self.c.scan([option, value, '--', 'go'], self.spec)[3][1],
                                 os.path.abspath(value), (option, value))
            self.assertEqual(self.c.scan([option, '{"a": 1}\n', '--', 'go'], self.spec)[3][1], '{"a": 1}\n')

    def test_in_a_folder_that_is_gone_paths_are_left_as_they_are(self):
        here, gone = os.getcwd(), Path(tempfile.mkdtemp())
        os.chdir(gone)
        try:
            gone.rmdir()
            self.assertEqual(self.c.scan(['--settings', 's.json'], self.spec)[3], ['--settings', 's.json'])
        finally:
            os.chdir(here)

    def test_relative_paths_given_to_options_become_absolute_and_nothing_else_changes(self):
        args = ['--add-dir', '../lib', '/abs', '--settings', '{"x": 1}', '--mcp-config=./m.json',
                f'-cr{TestResume.SID}', '--model', 'opus', '--settings', '~/s.json', 'fix ./this']
        _, kept, _, given = self.c.scan(args, self.spec)
        want = list(args)
        want[1], want[5] = os.path.abspath('../lib'), '--mcp-config=' + os.path.abspath('m.json')
        self.assertEqual(given, want)
        self.assertEqual(kept[0], ['--add-dir', ['--add-dir', want[1], '/abs']])
        self.assertIn(['--mcp-config', [want[5]]], kept)

    def test_a_session_is_told_which_conversation_it_resumes(self):
        got = []

        class Session:
            def __init__(self, kept, choices, named=None):
                pass

            def run(self, acc, args, cwd=None, sid=None):
                got.append(sid)
                return 0
        terminal, sid = mock.Mock(isatty=lambda: True), TestResume.SID
        with mock.patch.object(self.c, 'Session', Session), mock.patch.object(self.c.sys, 'stdin', terminal), \
                mock.patch.object(self.c.sys, 'stdout', terminal), redirect_stderr(io.StringIO()):
            for args in (['go'], ['--resume', sid], ['-r'], ['-c'], ['--from-pr', '7'], ['--session-id', sid, 'go']):
                self.c.launch(self.account('ali'), args)
            self.assertEqual(got, [None, sid, '', '', '', None])    # new; that one; claude's pick, thrice; new
            got.clear()
            with mock.patch.object(self.c, 'claude_cli', return_value=None):     # its options unread
                for args in (['--resume', sid], ['-r', 'a-name'], ['-c'], ['go'], []):
                    self.c.launch(self.account('ali'), args)
        self.assertEqual(got, ['', '', '', '', None])         # any of them, for all claudes knows; new

    def test_print_mode_background_and_commands_open_no_session_to_move(self):
        for args in (['-p', 'hi'], ['--bg'], ['mcp', 'list'], ['plugins'], ['--model', 'x', 'auth']):
            self.assertFalse(self.scan(*args)[0], args)
        self.assertTrue(self.scan('fix', 'mcp')[0])         # a prompt that mentions a command

    def test_claudes_runs_the_session_only_of_a_claude_open_in_this_terminal(self):
        tty, pipe = mock.Mock(isatty=lambda: True), mock.Mock(isatty=lambda: False)
        cases = ((['go'], tty, tty, True), (['-p', 'go'], tty, tty, False), (['--bg'], tty, tty, False),
                 (['mcp', 'list'], tty, tty, False), (['go'], pipe, tty, False), (['go'], tty, pipe, False))
        for args, stdin, stdout, opens in cases:
            with mock.patch.object(self.c.sys, 'stdin', stdin), mock.patch.object(self.c.sys, 'stdout', stdout):
                self.assertEqual(self.c.opens_session(args), opens, (args, stdin is tty, stdout is tty))


class TestHelp(Home):
    def setUp(self):
        super().setUp()
        self.fake.write_text(f"#!/bin/bash\necho \"$*\" >> {self.log}\ncat <<'EOF'\n{HELP}EOF\n")

    def claudes(self, *args, **env):
        return subprocess.run([sys.executable, str(self.home / 'runner.py'), 'main', *args],
                              env={**self.env, **env}, capture_output=True, text=True, timeout=60)

    def test_help_shows_claudes_commands_then_those_of_claude(self):
        for flag in ('--help', '-h', 'help'):
            r = self.claudes(flag)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(r.stdout.startswith('claudes: run Claude Code on several accounts'), flag)
            ours, _, theirs = r.stdout.partition('whose own help follows.')
            self.assertIn('claudes add --from DIR', ours)
            self.assertTrue(theirs.strip().startswith('Usage: claude [options] [command] [prompt]'))

    def test_help_given_after_an_account_or_an_option_is_for_claude_alone(self):
        for args in (('ali', '--help'), ('-c', '--help'), ('--model', 'opus', '-h')):
            r = self.claudes(*args)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(r.stdout.startswith('Usage: claude [options]'), args)
            self.assertNotIn('claudes', r.stdout)
            self.assertEqual(self.log.read_text().splitlines()[-1], ' '.join(args[1:] if args[0] == 'ali' else args))

    def test_a_command_asked_for_help_shows_it_and_does_nothing_else(self):
        for args in (('setup', '--help'), ('add', 'x', '-h'), ('rm', '--help'), ('ls', '-h')):
            r = self.claudes(*args)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn('claudes setup --remove', r.stdout, args)
            self.assertNotIn('Usage: claude', r.stdout)
        self.assertEqual(json.loads((self.shared / 'settings.json').read_text()), {})
        self.assertEqual(sorted(p.name for p in self.accounts_dir.iterdir()), ['ali'])

    def test_help_without_claude_installed_says_where_its_help_is(self):
        self.fake.unlink()
        r = self.claudes('--help', PATH='/usr/bin:/bin')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('claudes ls', r.stdout)
        self.assertIn('`claude --help` lists them', r.stdout)


class Sessions(Home):
    """A session claudes runs, through the real hook, with a fake Claude Code: ali at its 5-hour
    limit, bob with room."""

    def fake_help(self):
        self.saved_fake = self.fake.read_text()
        self.fake.write_text(f"#!/bin/bash\ncat <<'EOF'\n{HELP}EOF\n")

    def real_fake(self):
        self.fake.write_text(self.saved_fake)

    def setUp(self):
        super().setUp()
        self.bob = self.add_account('bob', 'tok-bob')
        soon = time.time() + 3600
        self.server.bodies['tok-ali'] = usage_body(100, 40, soon, time.time() + 3 * 86400)
        self.server.bodies['tok-bob'] = usage_body(10, 20, soon, time.time() + 2 * 86400)

    def session(self, start, args, mode, cwd=None, popen=False, **env):
        """Run a session on account start, as claudes does at a terminal, in folder cwd (HOME by
        default); with popen, return it running. An env value of None takes that variable away."""
        self.fake_help()
        interactive, kept, _, _ = self.c.scan(args, self.c.claude_cli())
        self.real_fake()
        env = {k: v for k, v in {**self.env, 'FAKE_MODE': mode, **env}.items() if v is not None}
        choices = {'--permission-mode': ['acceptEdits', 'auto', 'manual', 'plan']}
        argv = [sys.executable, str(self.home / 'runner.py'), 'session', start,
                json.dumps(kept), json.dumps(choices), *args]
        if popen:
            return subprocess.Popen(argv, env=env, cwd=cwd or self.home, stderr=subprocess.PIPE, text=True)
        return subprocess.run(argv, env=env, cwd=cwd or self.home, capture_output=True, text=True, timeout=60)

    def next_account(self, start, nap=None, session=None, code=130, named=None, refused=None):
        """Session._next for a session on account start (a name or an Account) that a limit (or
        with refused, a refusal of that kind) stopped, started on account named by name: (the
        account it goes on with, what claudes said). Each nap it takes runs nap; without one, the
        first nap is a Ctrl-C, and the account None. Each nap moves claudes' clock on as far."""
        napped = [0]

        def sleep(secs):
            napped[0] += secs
            if not nap or napped[0] > 8 * 86400:    # past every weekly reset: it waits for nothing
                raise KeyboardInterrupt
            nap(secs)
        acc = self.account(start) if isinstance(start, str) else start
        session = session or self.c.Session([], {}, self.account(named) if named else None)
        handler = signal.getsignal(signal.SIGINT)        # _next leaves its own behind
        clock = mock.Mock(wraps=time)       # claudes' clock alone: subprocess waits with time.sleep
        clock.time.side_effect = lambda: time.time() + napped[0]
        clock.sleep.side_effect = sleep
        try:
            with mock.patch.object(self.c, 'time', clock), redirect_stderr(io.StringIO()) as err:
                try:
                    sw = {'session_id': 'S1', **({'refused': refused} if refused else {})}
                    return session._next(acc, sw), err.getvalue()
                except SystemExit as e:
                    self.assertEqual(e.code, code)
                    return None, err.getvalue()
        finally:
            signal.signal(signal.SIGINT, handler)


class TestSwitch(Sessions):
    """Moving a session to the next account at a limit."""

    def test_a_limit_moves_the_session_to_the_next_account_and_continues_it(self):
        r = self.session('ali', ['--add-dir', 'x', '--model', 'opus', 'fix it'], 'limit')
        self.assertEqual(r.returncode, 0, r.stderr)
        runs = self.runs()
        self.assertEqual(len(runs), 2, runs)
        self.assertIsNone(runs[0]['config'])
        self.assertEqual(runs[1]['config'], str(self.bob.resolve()))
        # In the permission mode and model it was in, not the ones it started with or the defaults.
        x = os.path.abspath('x')                   # as given where the session started
        self.assertEqual(runs[0]['args'], ['--add-dir', 'x', '--model', 'opus', 'fix it'])
        self.assertEqual(runs[1]['args'], ['--add-dir', x, '--permission-mode', 'auto', '--model', 'claude-x',
                                           '--resume', 'S1', self.c.CONTINUE_PROMPT])
        self.assertIn('ali hit its 5-hour limit', r.stderr)
        rec = self.c.load_usage('ali')
        self.assertGreater(rec['blocked_until'], time.time())
        self.assertEqual(rec['blocked_reason'], '5-hour limit')

    def test_what_was_answered_before_a_limit_is_answered_on_the_next_account(self):
        # Else the moved session waits at Claude Code's trust dialog, or its outside-read prompt.
        work = self.home / 'work'
        work.mkdir()
        r = self.session('ali', ['go'], 'limit', cwd=work, FAKE_ANSWER='1')
        self.assertEqual(r.returncode, 0, r.stderr)
        runs = self.runs()
        self.assertEqual(runs[1]['config'], str(self.bob.resolve()))
        self.assertEqual([(x['answered'], x['trusted']) for x in runs], [(None, None), (True, True)])

    def test_the_next_account_has_the_answers_though_a_session_is_open_on_it(self):
        other = subprocess.Popen([str(self.fake)], env={**self.env, 'FAKE_MODE': 'sleep',
                                                         'CLAUDE_CONFIG_DIR': str(self.bob)})
        try:
            deadline = time.time() + 10
            while other.pid not in self.c.claude_processes() and time.time() < deadline:
                time.sleep(0.1)
            self.assertIn(other.pid, self.c.claude_processes())
            work = self.home / 'work'
            work.mkdir()
            r = self.session('ali', ['go'], 'limit', cwd=work, FAKE_ANSWER='1')
            self.assertEqual(r.returncode, 0, r.stderr)
        finally:
            other.kill()
            other.wait()
        runs = [x for x in self.runs() if x['run']]         # the session's, not the one open on bob
        self.assertEqual(runs[1]['config'], str(self.bob.resolve()))
        self.assertEqual((runs[1]['answered'], runs[1]['trusted']), (True, True))

    def test_in_the_home_folder_the_next_claude_is_handed_the_trust_the_session_had(self):
        # Claude Code never saves a home folder's trust: it holds for the session that answered,
        # and for a restart of it that this variable names. One claudes was started with is not
        # the session's.
        r = self.session('ali', ['go'], 'limit', CLAUDE_CODE_RELAUNCH_HOME_TRUST='1:2')
        self.assertEqual(r.returncode, 0, r.stderr)
        runs = self.runs()
        self.assertEqual(len(runs), 2, runs)
        self.assertIsNone(runs[0]['home_trust'])
        self.assertEqual(runs[1]['home_trust'], runs[1]['me'])
        self.assertEqual(runs[1]['args'][-2:], ['S1', self.c.CONTINUE_PROMPT])

    def test_elsewhere_no_trust_is_handed_over(self):
        work = self.home / 'work'
        work.mkdir()
        r = self.session('ali', ['go'], 'limit', cwd=work)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([x['home_trust'] for x in self.runs()], [None, None])

    def test_claude_code_never_stops_to_ask_whether_the_session_may_change_accounts(self):
        r = self.session('ali', ['go'], 'limit')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([x['account_dialog_off'] for x in self.runs()], ['1', '1'])

    def test_claude_starts_though_the_accounts_could_not_be_brought_up_to_date(self):
        r = self.session('ali', ['go'], 'exit', FAKE_NO_SPACE='1')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.runs()), 1)
        self.assertIn("couldn't bring ali up to date with the other accounts", r.stderr)
        self.assertIn('No space left on device', r.stderr)

    def transcript(self, *entries):
        """A conversation's transcript, as Claude Code keeps it, with these entries."""
        project = self.shared / 'projects' / '-proj'
        project.mkdir(exist_ok=True)
        lines = [json.dumps({**e, 'sessionId': TestResume.SID}) + '\n' for e in entries]
        (project / f'{TestResume.SID}.jsonl').write_text(''.join(lines))

    def test_the_session_resumes_in_its_own_folder_not_where_its_shell_went(self):
        proj = self.home / 'proj'
        proj.mkdir()
        self.transcript({'type': 'user', 'cwd': str(proj.resolve())})
        r = self.session('ali', ['go'], 'limit', FAKE_SESSION=TestResume.SID)  # its hook: cwd home
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([x['cwd'] for x in self.runs()], [str(self.home.resolve()), str(proj.resolve())])

    def test_a_session_moved_with_cd_resumes_where_it_was_moved(self):
        proj, there = self.home / 'proj', self.home / 'there'
        proj.mkdir()
        there.mkdir()
        self.transcript({'type': 'user', 'cwd': str(proj.resolve())},
                        {'type': 'relocated', 'relocatedCwd': str(there.resolve())},
                        {'type': 'user', 'cwd': str(proj.resolve())})   # resumed in proj since
        r = self.session('ali', ['go'], 'limit', FAKE_SESSION=TestResume.SID)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.runs()[1]['cwd'], str(there.resolve()))

    def test_a_limit_never_moves_the_session_to_a_manual_account(self):
        cat = self.add_account('cat', 'tok-cat')
        self.server.bodies['tok-cat'] = usage_body(40, 40, time.time() + 3600, time.time() + 6 * 86400)
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'bob'])                     # bob has more room, and resets sooner
        r = self.session('ali', ['go'], 'limit')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.runs()[1]['config'], str(cat.resolve()))

    def test_a_session_started_on_a_manual_account_goes_on_there_once_it_has_room(self):
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'bob'])
        now = time.time()
        self.server.bodies['tok-ali'] = usage_body(10, 100, now + 3600, now + 3 * 86400)
        self.server.bodies['tok-bob'] = usage_body(100, 20, now + 1800, now + 2 * 86400)
        nxt, err = self.next_account('bob', named='bob')     # waits for bob, which resets first
        self.assertIsNone(nxt)
        self.assertIn(f'every account is at a limit; bob has room again at {self.c.fmt_time(now + 1800)}', err)
        self.assertIn('Resume with: claudes bob --resume S1', err)         # only by name
        self.server.bodies['tok-bob'] = usage_body(0, 20, None, now + 2 * 86400)    # its reset came
        self.assertEqual(self.next_account('bob', named='bob')[0].name, 'bob')

    def test_while_every_automatic_account_is_at_a_limit_a_manual_one_with_room_is_named(self):
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'bob'])
        nxt, err = self.next_account('ali')
        self.assertIsNone(nxt)
        self.assertIn('every account this session can use is at a limit; ali has room again at', err)
        self.assertIn('or `claudes bob --resume S1` now: bob has room, with its autoswitch off', err)
        self.login(self.bob, 'tok-bob', expires_in=-60)    # nor one claudes can't check now
        self.assertNotIn('bob has room', self.next_account('ali')[1])
        self.login(self.bob, 'tok-bob')
        self.server.bodies.pop('tok-bob')                  # no reading says nothing of its room
        self.c.usage_path('bob').unlink()
        self.assertNotIn('bob has room', self.next_account('ali')[1])

    def test_an_account_made_automatic_while_a_pass_reads_usage_is_not_missed(self):
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'bob'])
        readings, calls = self.c.readings, []

        def readings_then_auto(accts, fresh):              # claudes autoswitch on bob, as it reads
            if not calls:
                with redirect_stdout(io.StringIO()):
                    self.c.cmd_autoswitch(['on', 'bob'])
            calls.append(fresh)
            return readings(accts, fresh)
        with mock.patch.object(self.c, 'readings', side_effect=readings_then_auto):
            nxt, _ = self.next_account('ali')               # no nap: a nap would be a Ctrl-C
        self.assertEqual(nxt.name, 'bob')

    def test_a_session_goes_on_on_its_own_manual_account_once_setup_names_it_after_its_email(self):
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'bob'])
        now = time.time()
        self.server.bodies['tok-ali'] = usage_body(10, 100, now + 3600, now + 3 * 86400)
        self.server.bodies['tok-bob'] = usage_body(100, 20, now + 1800, now + 2 * 86400)

        def nap(secs):                     # meanwhile `claudes setup` names it, and it frees up
            self.c.rename_account(self.account('bob'), 'bob@example.com')
            self.server.bodies['tok-bob'] = usage_body(0, 20, None, now + 2 * 86400)
        nxt, _ = self.next_account('bob', nap, named='bob')
        self.assertEqual(nxt.name, 'bob@example.com')

    def test_an_account_whose_autoswitch_goes_off_is_gone_back_to_only_if_named(self):
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'ali'])          # the session's, by claudes' own pick
        now = time.time()
        self.server.bodies['tok-ali'] = usage_body(0, 10, None, now + 86400)        # room again
        self.server.bodies['tok-bob'] = usage_body(100, 20, now + 3600, now + 2 * 86400)
        self.assertIsNone(self.next_account('ali')[0])               # it waits for bob
        self.assertEqual(self.next_account('ali', named='ali')[0].name, 'ali')

    def test_a_session_goes_back_to_the_account_named_for_it_whose_autoswitch_is_off(self):
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'bob'])          # `claudes bob`, then a limit moved it
        now = time.time()
        self.server.bodies['tok-ali'] = usage_body(100, 10, now + 3600, now + 86400)
        self.server.bodies['tok-bob'] = usage_body(0, 20, None, now + 2 * 86400)
        self.assertEqual(self.next_account('ali', named='bob')[0].name, 'bob')
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'ali'])
        nxt, err = self.next_account('ali')                  # named for none: it can go nowhere
        self.assertIsNone(nxt)
        self.assertIn('autoswitch is off for every account', err)
        self.assertIn('`claudes ali --resume S1` resumes later', err)

    def test_a_signal_to_end_claudes_ends_a_wait_for_room(self):
        self.server.bodies['tok-bob'] = usage_body(100, 20, time.time() + 3600, time.time() + 86400)
        p = self.session('ali', ['go'], 'limit', popen=True)
        watchdog = threading.Timer(60, p.kill)      # a wait never announced fails, not hangs
        watchdog.start()
        try:
            said = ''
            while 'Waiting' not in said:
                line = p.stderr.readline()
                self.assertTrue(line, said)
                said += line
            watchdog.cancel()
            p.send_signal(signal.SIGTERM)                    # as when the terminal closes, say
            self.assertEqual(p.wait(timeout=20), 128 + signal.SIGTERM)
            self.assertIn('stopped. Resume with: claudes --resume S1', said + p.stderr.read())
        finally:
            watchdog.cancel()
            p.kill()
            p.wait()
            p.stderr.close()
        self.assertEqual(len(self.runs()), 1)                # and claude was not started again

    def test_a_session_whose_folder_is_gone_stops_rather_than_go_on_elsewhere(self):
        work = self.home / 'work'
        work.mkdir()
        r = self.session('ali', ['go'], 'limit', cwd=work, FAKE_RMDIR=str(work))
        self.assertIn(f"{work} is gone, so the session can't go on there", r.stderr)
        self.assertEqual(len(self.runs()), 1)

    def test_a_folder_gone_while_the_session_waits_stops_it_there(self):
        work = self.home / 'work'
        work.mkdir()
        r = self.session('ali', ['go'], 'limit', cwd=work, FAKE_AT_NEXT=str(work))
        self.assertIn(f"{work} is gone, so the session can't go on there", r.stderr)
        self.assertNotIn('Traceback', r.stderr)
        self.assertEqual(len(self.runs()), 1)

    def test_a_signal_to_end_claudes_as_the_wait_ends_starts_no_claude(self):
        r = self.session('ali', ['go'], 'limit', FAKE_AT_NEXT=str(int(signal.SIGTERM)))
        self.assertEqual(r.returncode, 128 + signal.SIGTERM, r.stderr)
        self.assertIn('stopped. Resume with: claudes --resume S1', r.stderr)
        self.assertEqual(len(self.runs()), 1)

    def test_a_signal_to_end_claudes_before_the_wait_ends_it_at_once(self):
        session = self.c.Session([], {})
        session.ending = signal.SIGTERM                    # came while there was no claude to take it
        with mock.patch.object(self.c, 'readings', side_effect=AssertionError('read usage')):
            nxt, err = self.next_account('ali', session=session, code=128 + signal.SIGTERM)
        self.assertIsNone(nxt)
        self.assertIn('stopped. Resume with: claudes --resume S1', err)

    def test_a_signal_that_came_before_claude_started_reaches_it(self):
        session = self.c.Session([], {})
        session.run_dir = Path(tempfile.mkdtemp(dir=self.home))
        session.ending = signal.SIGTERM
        start = time.time()
        with mock.patch.dict(os.environ, {**self.env, 'FAKE_MODE': 'sleep'}):     # it sleeps 30 s
            code = session._once(self.account('bob'), ['go'], str(self.home))
        self.assertEqual(code, 128 + signal.SIGTERM)
        self.assertLess(time.time() - start, 20)

    def test_the_named_account_with_room_comes_before_one_near_its_limit(self):
        self.add_account('cat', 'tok-cat')
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'cat'])          # `claudes cat`, then limits moved it
        now = time.time()
        self.server.bodies['tok-cat'] = usage_body(0, 10, None, now + 86400)
        for bob, goes_to in ((97, 'cat'), (50, 'bob')):    # nearly at its limit, or with room
            self.server.bodies['tok-bob'] = usage_body(bob, 20, now + 3600, now + 2 * 86400)
            self.assertEqual(self.next_account('ali', named='cat')[0].name, goes_to, bob)

    def test_with_every_account_off_a_stop_before_any_reading_names_the_account(self):
        with redirect_stdout(io.StringIO()):
            for name in ('ali', 'bob'):
                self.c.cmd_autoswitch(['off', name])
        with mock.patch.object(self.c, 'readings', side_effect=KeyboardInterrupt):   # Ctrl-C meanwhile
            _, err = self.next_account('ali', named='ali')
        self.assertIn('Resume with: claudes ali --resume S1', err)
        work = self.home / 'work'
        work.mkdir()
        r = self.session('ali', ['go'], 'limit', cwd=work, FAKE_RMDIR=str(work))
        self.assertIn('Resume it in a folder that exists: claudes ali --resume S1', r.stderr)

    def test_a_folder_cd_moved_the_session_to_that_is_deleted_before_its_limit_stops_it(self):
        proj, there = self.home / 'proj', self.home / 'there'
        proj.mkdir()
        there.mkdir()
        self.transcript({'type': 'user', 'cwd': str(proj.resolve())},
                        {'type': 'relocated', 'relocatedCwd': str(there.resolve())})   # /cd there
        r = self.session('ali', ['go'], 'limit', cwd=proj, FAKE_SESSION=TestResume.SID,
                         FAKE_RMDIR=str(there))                        # deleted as claude ran
        self.assertIn(f"{there.resolve()} is gone, so the session can't go on there", r.stderr)
        self.assertEqual(len(self.runs()), 1)

    def test_a_folder_cd_moved_it_to_as_any_claude_ran_that_is_deleted_before_its_limit_stops_it(self):
        proj, there, p, d = (self.home / x for x in ('proj', 'there', 'p', 'd'))
        proj.mkdir()
        d.mkdir()
        self.add_account('cat', 'tok-cat')                 # room for a third claude, were there one
        self.server.bodies['tok-cat'] = usage_body(50, 20, time.time() + 3600, time.time() + 86400)
        self.server.bodies['tok-full'] = usage_body(100, 30, time.time() + 3600, time.time() + 86400)
        cd = {'FAKE_CD': str(there), 'FAKE_RMDIR': str(there)}
        # Started in proj by `claudes --resume SID`, `claudes -c` (claude picks it: ''), or as a new
        # one, /cd there in its first claude or the one its first limit restarted; or by
        # `claudes -c` in d, which goes on with a conversation of p, gone (/add-dir d named d for it).
        for sid, began, cwd, how in ((TestResume.SID, proj, proj, cd), ('', proj, proj, cd),
                                     ('', p, d, {**cd, 'FAKE_WORKS': '1'}),
                                     (TestResume.SID, proj, proj, {'FAKE_AGAIN': str(there)}),
                                     ('', proj, proj, {'FAKE_AGAIN': str(there)}),
                                     (None, proj, proj, {'FAKE_AGAIN': str(there)})):
            with self.subTest(sid=sid, began=began.name, how=sorted(how)):
                there.mkdir()
                self.log.unlink(missing_ok=True)
                (self.home / 'again').unlink(missing_ok=True)
                for name in ('ali', 'bob', 'cat'):         # as before the last subtest
                    if name != 'ali':
                        self.login(self.accounts_dir / name, f'tok-{name}')
                    self.c.usage_path(name).unlink(missing_ok=True)
                self.transcript({'type': 'user', 'cwd': str(began.resolve())})
                r = self.session('ali', ['go'], 'limit', cwd=cwd, FAKE_SESSION=TestResume.SID, FAKE_SID=sid, **how)
                self.assertIn(f"{there} is gone, so the session can't go on there", r.stderr)
                self.assertEqual(len(self.runs()), 2 if 'FAKE_AGAIN' in how else 1, r.stderr)

    def test_a_session_resumed_elsewhere_after_its_folder_went_goes_on_there(self):
        proj, there, here = self.home / 'proj', self.home / 'there', self.home / 'here'
        here.mkdir()                                       # proj and there are gone already
        # claudes --resume SID (or NAME), from here; or claudes -c, which claude goes on with as
        # /add-dir here left it to
        for moved, sid, works in (((), TestResume.SID, None),
                                  (({'type': 'relocated', 'relocatedCwd': str(there)},), TestResume.SID, None),
                                  ((), 'my-name', None), ((), '', '1'),
                                  (({'type': 'relocated', 'relocatedCwd': str(there)},), '', '1')):
            with self.subTest(moved=bool(moved), sid=sid):
                self.log.unlink(missing_ok=True)
                self.transcript({'type': 'user', 'cwd': str(proj)}, *moved)
                r = self.session('ali', ['go'], 'limit', cwd=here, FAKE_SESSION=TestResume.SID,
                                 FAKE_SID=sid, FAKE_WORKS=works)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual([x['cwd'] for x in self.runs()], [str(here.resolve())] * 2)
        there.mkdir()                                      # then /cd there in it, deleted meanwhile
        self.log.unlink(missing_ok=True)
        self.transcript({'type': 'user', 'cwd': str(proj)})
        r = self.session('ali', ['go'], 'limit', cwd=here, FAKE_SESSION=TestResume.SID,
                         FAKE_SID=TestResume.SID, FAKE_CD=str(there), FAKE_RMDIR=str(there))
        self.assertIn(f"{there} is gone, so the session can't go on there", r.stderr)
        self.assertEqual(len(self.runs()), 1)

    def test_a_stop_as_the_wait_ends_names_the_account_with_its_autoswitch_off_it_was_to_go_to(self):
        self.add_account('cat', 'tok-cat')
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'cat'])          # `claudes cat`, then a limit moved it
        now = time.time()
        self.server.bodies['tok-bob'] = usage_body(100, 20, now + 3600, now + 86400)
        self.server.bodies['tok-cat'] = usage_body(0, 10, None, now + 86400)
        r = self.session('ali', ['go'], 'limit', FAKE_NAMED='cat', FAKE_AT_NEXT=str(int(signal.SIGTERM)))
        self.assertEqual(r.returncode, 128 + signal.SIGTERM, r.stderr)
        self.assertIn('stopped. Resume with: claudes cat --resume S1', r.stderr)
        work = self.home / 'work'                          # or its folder goes as the wait ends
        work.mkdir()
        r = self.session('ali', ['go'], 'limit', cwd=work, FAKE_NAMED='cat', FAKE_AT_NEXT=str(work))
        self.assertIn('Resume it in a folder that exists: claudes cat --resume S1', r.stderr)

    def test_with_every_account_off_the_way_to_resume_names_the_account_it_was_named_for(self):
        with redirect_stdout(io.StringIO()):
            for name in ('ali', 'bob'):
                self.c.cmd_autoswitch(['off', name])
        with mock.patch.object(self.c, 'readings', side_effect=KeyboardInterrupt):   # Ctrl-C meanwhile
            _, err = self.next_account('ali', named='bob')  # `claudes bob`, then moved to ali
        self.assertIn('Resume with: claudes bob --resume S1', err)

    def test_with_every_account_manual_the_way_to_resume_names_the_account(self):
        with redirect_stdout(io.StringIO()):
            for name in ('ali', 'bob'):
                self.c.cmd_autoswitch(['off', name])
        nxt, err = self.next_account('ali', named='ali')     # all off: only so could it start
        self.assertIsNone(nxt)
        self.assertIn('ali is at a limit until', err)
        self.assertIn('autoswitch is off for every other account', err)
        self.assertIn('`claudes ali --resume S1` resumes later', err)
        self.assertIn('Resume with: claudes ali --resume S1', err)

    def test_an_account_made_automatic_while_the_session_waits_takes_it_at_once(self):
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'bob'])
        naps = []

        def nap(secs):                                 # meanwhile: claudes autoswitch on bob
            naps.append(secs)
            with redirect_stdout(io.StringIO()):
                self.c.cmd_autoswitch(['on', 'bob'])
        nxt, _ = self.next_account('ali', nap)
        self.assertEqual((nxt.name, naps), ('bob', [60]))

    def test_a_default_renamed_while_a_session_runs_stays_manual(self):
        cat = self.add_account('cat', 'tok-cat')
        now = time.time()
        self.server.bodies['tok-ali'] = usage_body(10, 10, now + 3600, now + 86400)   # the most room
        self.server.bodies['tok-cat'] = usage_body(10, 10, now + 3600, now + 5 * 86400)
        self.server.bodies['tok-bob'] = usage_body(100, 10, now + 3600, now + 5 * 86400)
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'ali'])
            bob, session = self.account('bob'), self.c.Session([], {})       # the session starts
            self.c.rename_account(self.account('ali'), 'work@example.com')   # it knew it as ali
        self.assertEqual(self.next_account(bob, session=session)[0].dir, cat.resolve())
        self.assertIsNone(self.c.load_usage('ali'))

    def test_without_a_usable_runtime_folder_the_session_keeps_its_own_in_the_temp_folder(self):
        tmp, file = self.home / 'tmp', self.home / 'file'
        tmp.mkdir()
        file.write_text('')                     # no one can make a folder in a file, root included
        for runtime in (None, str(file / 'run'), 'relative'):
            self.log.unlink(missing_ok=True)
            r = self.session('ali', ['go'], 'limit', XDG_RUNTIME_DIR=runtime, TMPDIR=str(tmp))
            self.assertEqual(r.returncode, 0, (runtime, r.stderr))
            self.assertEqual(self.runs()[1]['config'], str(self.bob.resolve()), runtime)
            self.assertTrue(self.runs()[0]['run'].startswith(str(tmp) + os.sep), (runtime, self.runs()[0]))
            self.assertEqual(list(tmp.iterdir()), [], runtime)
        self.assertFalse((self.home / 'relative').exists())

    def test_a_throttle_below_every_limit_does_not_switch(self):
        self.server.bodies['tok-ali'] = usage_body(50, 40, time.time() + 3600, time.time() + 86400)
        r = self.session('ali', ['go'], 'limit')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.runs()), 1)
        self.assertNotIn('blocked_until', self.c.load_usage('ali'))

    def test_a_limit_that_cannot_be_confirmed_still_switches_and_blocks_for_a_while(self):
        self.login(self.shared, 'tok-ali', expires_in=-60)
        r = self.session('ali', ['go'], 'limit')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.runs()[1]['config'], str(self.bob.resolve()))
        until = self.c.load_usage('ali')['blocked_until']
        self.assertAlmostEqual(until, time.time() + self.c.UNVERIFIED_BLOCK, delta=60)

    def test_a_mode_claude_would_refuse_is_left_out_of_the_restart(self):
        r = self.session('ali', ['go'], 'limit', FAKE_PERMISSION_MODE='default')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.runs()[1]['args'], ['--model', 'claude-x', '--resume', 'S1', self.c.CONTINUE_PROMPT])

    def test_a_claude_the_session_started_cannot_switch_it(self):
        r = self.session('ali', ['go'], 'nested')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([x['config'] for x in self.runs()], [None, None])   # the session and its nested claude
        self.assertFalse(any('--resume' in x['args'] for x in self.runs()))

    def test_the_hook_does_nothing_outside_claudes(self):
        env = {k: v for k, v in self.env.items() if not k.startswith('CLAUDES_RUN')}
        r = subprocess.run([sys.executable, str(self.home / 'runner.py'), 'hook'], env=env,
                           input=json.dumps({'hook_event_name': 'StopFailure', 'error': 'rate_limit',
                                             'session_id': 'S1'}), text=True, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIsNone(self.c.load_usage('ali'))

    def test_a_session_going_back_to_the_account_it_stopped_on_says_so_not_why_it_stopped(self):
        now = time.time()                               # bob has no room
        self.server.bodies['tok-bob'] = usage_body(100, 20, now + 3600, now + 2 * 86400)
        for stop, use, env, prompt in (
                # its limit, whose reset passed as the hook ran
                ('limit', 100, {}, self.c.CONTINUE_PROMPT),
                # its organization's refusal, which `claudes ali` elsewhere ended as the wait began
                ('refusal', 10, {'FAKE_ERROR': 'oauth_org_not_allowed', 'FAKE_BEFORE_NEXT': 'ali'},
                 self.c.CONTINUE_AFTER_ERROR)):
            with self.subTest(stop=stop):
                self.log.unlink(missing_ok=True)
                self.server.bodies['tok-ali'] = usage_body(use, 40, now - 60, now + 3 * 86400)
                r = self.session('ali', ['go'], 'limit', **env)     # the claude it resumes exits at once
                self.assertEqual(r.returncode, 0, r.stderr)
                runs = self.runs()
                self.assertEqual([x['config'] for x in runs], [None, None])
                self.assertEqual(runs[1]['args'][-3:], ['--resume', 'S1', prompt])
                self.assertEqual(r.stderr, 'claudes: ali can take the session again. Continuing there.\n')


class TestRefusal(Sessions):
    """An account refused whatever its usage: its seat taken away, Claude Code turned off for it,
    on hold, its login revoked, its billing failed."""

    def setUp(self):
        super().setUp()
        now = time.time()           # ali has room: no limit explains its turn's stop
        self.server.bodies['tok-ali'] = usage_body(10, 40, now + 3600, now + 3 * 86400)

    def test_a_seat_taken_away_moves_the_session_on_and_keeps_the_account_out_until_it_has_one_again(self):
        self.server.seatless.add('tok-ali')
        self.server.statuses['tok-ali'] = 429          # as the usage endpoint answers it
        r = self.session('ali', ['go'], 'limit', FAKE_ERROR='oauth_org_not_allowed')
        self.assertEqual(r.returncode, 0, r.stderr)
        runs = self.runs()
        self.assertEqual([x['config'] for x in runs], [None, str(self.bob.resolve())])
        self.assertEqual(runs[1]['args'][-2:], ['S1', self.c.CONTINUE_AFTER_ERROR])
        self.assertIn('ali has no seat in its organization. Continuing on bob.', r.stderr)
        self.server.statuses.pop('tok-ali')            # the most room, and no seat all the same
        self.server.bodies['tok-ali'] = usage_body(0, 0, None, time.time() + 86400)
        self.assertEqual(self.started_on()[0], 'bob')
        self.assertIn('no seat in its organization since', self.ls_row('ali'))
        self.server.seatless.discard('tok-ali')        # its organization gives it one again
        self.c.readings(self.c.accounts(), fresh=0)
        self.assertIsNone(self.c.refusal(self.c.load_usage('ali')))
        self.assertEqual(self.started_on()[0], 'ali')

    def test_a_manual_account_whose_seat_went_is_not_said_to_have_room_by_its_last_reading(self):
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'bob'])
        then = time.time() - 7200          # read before its seat went; both windows reset since
        self.c.save_usage('bob', {'at': then, 'source': 'live',
                                  'five_hour': {'pct': 100.0, 'resets_at': then + 600},
                                  'seven_day': {'pct': 98.0, 'resets_at': then + 600}})
        self.server.bodies['tok-ali'] = usage_body(100, 40, time.time() + 3600, time.time() + 3 * 86400)
        self.server.statuses['tok-bob'] = 429
        self.server.seatless.add('tok-bob')
        self.started_on('--resume', 'S1')
        self.assertNotIn('bob has room', self.said)
        self.assertIn('no seat in its organization since', self.ls_row('bob'))
        self.c.unrefuse('bob')             # a throttle, with its seat: its last reading stands in
        self.server.seatless.discard('tok-bob')
        self.started_on('--resume', 'S1')
        self.assertIn('bob has room, with its autoswitch off: `claudes bob --resume S1` starts there',
                      self.said)

    def test_an_organizations_refusal_its_profile_does_not_explain_lasts_until_the_account_is_named(self):
        r = self.session('ali', ['go'], 'limit', FAKE_ERROR='oauth_org_not_allowed')
        self.assertIn('ali was refused Claude Code by its organization. Continuing on bob.', r.stderr)
        self.c.readings(self.c.accounts(), fresh=0)    # its usage, and a profile with a seat
        self.assertEqual(self.c.refusal(self.c.load_usage('ali')), 'org')
        self.assertIn('`claudes ali` tries it again', self.ls_row('ali'))
        self.assertEqual(self.started_on('ali', '-p', 'go', session=False)[0], 'ali')
        self.assertIn('ali was refused Claude Code by its organization; starting there anyway', self.said)
        self.assertEqual(self.c.refusal(self.c.load_usage('ali')), 'org')   # nothing claudes sees tries it
        self.assertEqual(self.started_on('ali')[0], 'ali')
        self.assertIn('ali was refused Claude Code by its organization (seen ', self.said)
        self.assertIsNone(self.c.refusal(self.c.load_usage('ali')))

    def test_a_hold_or_a_request_to_verify_keeps_the_session_where_it_is_and_the_account_is_passed_over(self):
        for error, kind in (('account_on_hold', 'hold'), ('verification_required', 'verify')):
            self.log.unlink(missing_ok=True)
            r = self.session('ali', ['go'], 'limit', FAKE_ERROR=error)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(len(self.runs()), 1, error)       # Claude Code stays on its message
            self.assertEqual(r.stderr, '')
            self.assertEqual(self.c.refusal(self.c.load_usage('ali')), kind)
            self.assertEqual(self.started_on()[0], 'bob')
            self.c.unrefuse('ali')

    def test_a_refused_login_is_passed_over_until_the_usage_endpoint_takes_it(self):
        self.server.statuses['tok-ali'] = 401          # revoked
        r = self.session('ali', ['go'], 'limit', FAKE_ERROR='authentication_failed')
        self.assertIn('ali had its login refused. Continuing on bob.', r.stderr)
        self.assertEqual(self.c.refusal(self.c.load_usage('ali')), 'login')
        self.assertIn('its login was refused at', self.ls_row('ali'))
        self.server.statuses.pop('tok-ali')            # logged in again
        self.c.readings(self.c.accounts(), fresh=0)
        self.assertIsNone(self.c.refusal(self.c.load_usage('ali')))

    def test_an_authentication_failure_is_what_the_endpoints_say_of_the_login(self):
        cases = (       # usage status, profile status, seat gone, token expired: refusal, runs
            (200, None, False, False, None, 1),     # the endpoints take it: a switch mends nothing
            (401, 200, False, False, None, 1),
            (401, None, False, False, 'login', 2),  # both refuse it: revoked
            (401, 500, False, False, 'login', 2),   # a profile that can't be read takes nothing back
            (429, None, True, False, 'seat', 2),
            (200, None, False, True, 'login', 2),   # nothing claudes can read says otherwise
        )
        for usage, profile, seatless, expired, kind, runs in cases:
            with self.subTest(usage=usage, profile=profile, seatless=seatless, expired=expired):
                self.log.unlink(missing_ok=True)
                self.c.unrefuse('ali')
                self.server.statuses['tok-ali'] = usage
                self.server.profile_statuses.pop('tok-ali', None)
                if profile:
                    self.server.profile_statuses['tok-ali'] = profile
                (self.server.seatless.add if seatless else self.server.seatless.discard)('tok-ali')
                self.login(self.shared, 'tok-ali', expires_in=-60 if expired else 3600)
                r = self.session('ali', ['go'], 'limit', FAKE_ERROR='authentication_failed')
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(len(self.runs()), runs, r.stderr)
                self.assertEqual(r.stderr == '', runs == 1, r.stderr)
                self.assertEqual(self.c.refusal(self.c.load_usage('ali')), kind)
        # Logged in through another OAuth server, of which these endpoints can say nothing, it is a
        # lost login only once its token has expired and Claude Code could not renew it.
        self.server.statuses['tok-ali'] = 401       # as they would answer a token they didn't issue
        asked = len(self.server.asked)
        for expired, kind, runs in ((False, None, 1), (True, 'login', 2)):
            with self.subTest(custom_oauth=True, expired=expired):
                self.log.unlink(missing_ok=True)
                self.c.unrefuse('ali')
                self.login(self.shared, 'tok-ali', expires_in=-60 if expired else 3600)
                r = self.session('ali', ['go'], 'limit', FAKE_ERROR='authentication_failed',
                                 CLAUDE_CODE_CUSTOM_OAUTH_URL='https://claude.example.com')
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(len(self.runs()), runs, r.stderr)
                self.assertEqual(self.c.refusal(self.c.load_usage('ali')), kind)
        self.assertEqual(len(self.server.asked), asked)

    def test_a_billing_error_no_limit_explains_moves_the_session_on_and_holds_the_account_a_while(self):
        r = self.session('ali', ['go'], 'limit', FAKE_ERROR='billing_error')
        self.assertIn('ali met a billing error. Continuing on bob.', r.stderr)
        self.assertEqual(self.runs()[1]['args'][-1], self.c.CONTINUE_AFTER_ERROR)
        recs = self.c.readings(self.c.accounts(), fresh=0)     # usage below every limit ends nothing
        refused = recs['ali']['refused']
        self.assertEqual(refused['kind'], 'billing')
        self.assertAlmostEqual(refused['until'], time.time() + self.c.UNVERIFIED_BLOCK, delta=60)
        self.assertIsNone(self.c.view(recs['ali'], now=refused['until'] + 1)['refused'])

    def test_a_billing_error_a_limit_explains_is_that_limit(self):
        self.server.bodies['tok-ali'] = usage_body(100, 40, time.time() + 3600, time.time() + 3 * 86400)
        r = self.session('ali', ['go'], 'limit', FAKE_ERROR='billing_error')
        self.assertIn('ali hit its 5-hour limit (resets ', r.stderr)
        self.assertEqual(self.runs()[1]['args'][-1], self.c.CONTINUE_PROMPT)
        self.assertIsNone(self.c.refusal(self.c.load_usage('ali')))

    def test_a_billing_error_no_reading_can_explain_is_held_back_as_a_limit_would_be(self):
        self.login(self.shared, 'tok-ali', expires_in=-60)
        r = self.session('ali', ['go'], 'limit', FAKE_ERROR='billing_error')
        self.assertIn('ali hit its usage limit (resets ', r.stderr)
        rec = self.c.load_usage('ali')
        self.assertIsNone(self.c.refusal(rec))
        self.assertAlmostEqual(rec['blocked_until'], time.time() + self.c.UNVERIFIED_BLOCK, delta=60)

    def test_while_no_account_can_take_the_session_claudes_says_why(self):
        self.c.refuse('bob', 'org')
        self.server.bodies['tok-ali'] = usage_body(100, 40, time.time() + 3600, time.time() + 3 * 86400)
        _, err = self.next_account('ali')
        self.assertIn('every account is at a limit or unavailable (bob was refused Claude Code by its '
                      'organization); ali has room again at ', err)
        self.c.refuse('ali', 'hold')           # nothing claudes reads would end either
        _, err = self.next_account('ali', named='ali', code=1)
        self.assertIn('every account is unavailable: ali is on hold, bob was refused Claude Code by its '
                      'organization, and nothing claudes reads would end that: `claudes ACCOUNT --resume '
                      'S1` goes on there anyway', err)
        self.assertNotIn('Waiting', err)

    def test_with_no_reset_to_wait_for_claudes_looks_again_every_quarter_hour(self):
        self.c.refuse('ali', 'hold')
        self.server.seatless.add('tok-bob')     # a seat given back shows: bob's login is valid
        self.server.statuses['tok-bob'] = 429
        self.c.refuse('bob', 'seat')
        now, passes, real = [time.time()], [], self.c.readings

        def readings(accts, fresh):
            passes.append(now[0])
            if len(passes) > 2:
                raise KeyboardInterrupt
            return real(accts, fresh=fresh)

        def nap(secs):
            now[0] += secs
        clock = mock.Mock(wraps=time)
        clock.time.side_effect = lambda: now[0]
        clock.sleep.side_effect = nap
        handler = signal.getsignal(signal.SIGINT)          # _next leaves its own behind
        try:
            with mock.patch.object(self.c, 'time', clock), mock.patch.object(self.c, 'readings', readings), \
                    redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.c.Session([], {}, None)._next(self.account('ali'), {'session_id': 'S1'})
        finally:
            signal.signal(signal.SIGINT, handler)
        self.assertEqual(passes[1] - passes[0], self.c.WAIT_CHECK)

    def test_a_session_an_older_claudes_runs_moves_on_at_a_limit_alone_and_a_refusal_is_still_recorded(self):
        for error, kind in (('oauth_org_not_allowed', 'org'), ('billing_error', 'billing')):
            self.log.unlink(missing_ok=True)
            r = self.session('ali', ['go'], 'limit', FAKE_ERROR=error, FAKE_WRAPPER='')
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(len(self.runs()), 1, error)        # it would go on with ali, refused again
            self.assertEqual(self.c.refusal(self.c.load_usage('ali')), kind)
            self.c.unrefuse('ali')
        self.log.unlink()
        self.server.bodies['tok-ali'] = usage_body(100, 40, time.time() + 3600, time.time() + 3 * 86400)
        self.session('ali', ['go'], 'limit', FAKE_WRAPPER='')
        self.assertEqual([x['config'] for x in self.runs()], [None, str(self.bob.resolve())])

    def test_a_refusal_with_no_account_to_go_on_with_leaves_claude_code_on_its_message(self):
        self.c.refuse('bob', 'org')
        for error, kind in (('oauth_org_not_allowed', 'org'), ('billing_error', 'billing')):
            self.log.unlink(missing_ok=True)       # its own retry, even at a time known, is no way on
            r = self.session('ali', ['go'], 'limit', FAKE_ERROR=error)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(len(self.runs()), 1, error)
            self.assertEqual(r.stderr, '')
            self.assertEqual(self.c.refusal(self.c.load_usage('ali')), kind)
            self.c.unrefuse('ali')

    def test_a_refusal_moves_a_session_to_the_account_named_for_it_whose_autoswitch_is_off(self):
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'bob'])
        self.session('ali', ['go'], 'limit', FAKE_ERROR='oauth_org_not_allowed')
        self.assertEqual(len(self.runs()), 1)              # no account it may go on with
        self.c.unrefuse('ali')
        self.log.unlink()
        r = self.session('ali', ['go'], 'limit', FAKE_ERROR='oauth_org_not_allowed', FAKE_NAMED='bob')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([x['config'] for x in self.runs()], [None, str(self.bob.resolve())])

    def test_a_refusal_moves_a_session_on_to_an_account_that_takes_it_now_or_once_a_limit_ends(self):
        self.c.refuse('ali', 'org')                     # the refusal that stopped it
        ali, now = self.account('ali'), time.time()
        self.server.bodies['tok-bob'] = usage_body(100, 20, now + 1800, now + 2 * 86400)
        self.assertTrue(self.c.may_go_on(ali))          # bob's limit resets
        self.c.refuse('bob', 'billing', now + 600)
        self.assertTrue(self.c.may_go_on(ali))          # its billing error is tried again then
        self.c.refuse('bob', 'org')
        self.assertFalse(self.c.may_go_on(ali))         # nothing ends that by itself
        self.server.seatless.add('tok-bob')
        self.server.statuses['tok-bob'] = 429
        self.c.refuse('bob', 'seat')
        self.assertFalse(self.c.may_go_on(ali))         # nor a seat given back, at a time no one knows
        self.server.seatless.discard('tok-bob')
        self.server.statuses.pop('tok-bob')
        self.server.bodies.pop('tok-bob')
        self.c.unrefuse('bob')
        self.c.usage_path('bob').unlink()
        self.assertTrue(self.c.may_go_on(ali))          # an account unread is tried
        (self.bob / '.credentials.json').unlink()
        self.assertFalse(self.c.may_go_on(ali))

    def test_a_session_moved_off_a_refused_account_waits_for_its_retry_and_goes_back_to_it(self):
        now = time.time()
        self.server.bodies['tok-ali'] = usage_body(10, 20, now + 3600, now + 3 * 86400)
        self.c.refuse('ali', 'billing', now + 600)      # the stop: tried again in ten minutes
        self.c.refuse('bob', 'org')
        nxt, err = self.next_account('ali', lambda secs: None, refused='billing')
        self.assertIsNotNone(nxt, err)
        self.assertEqual(nxt.name, 'ali')
        self.assertIn('every account is unavailable: ali met a billing error, bob was refused Claude Code by '
                      f'its organization; ali is tried again at {self.c.fmt_time(now + 600)}. Waiting: '
                      'Ctrl-C stops, and `claudes ali --resume S1` resumes later.', err)

    def test_a_session_moved_off_a_refused_account_goes_back_once_its_refusal_ends(self):
        now = time.time()
        self.server.bodies['tok-bob'] = usage_body(100, 20, now + 7200, now + 2 * 86400)
        self.server.seatless.add('tok-ali')
        self.server.statuses['tok-ali'] = 429
        self.c.refuse('ali', 'seat')

        def nap(secs):                  # meanwhile its organization gives it a seat again
            self.server.seatless.discard('tok-ali')
            self.server.statuses.pop('tok-ali', None)
        self.assertEqual(self.next_account('ali', nap, refused='seat')[0].name, 'ali')
        self.c.refuse('ali', 'billing', now - 1)        # its hour is over: it is tried again
        self.assertEqual(self.next_account('ali', refused='billing')[0].name, 'ali')

    def test_a_session_moved_off_by_a_refusal_waits_for_another_account_and_says_which(self):
        now = time.time()           # bob's limit ends before ali's billing error is tried again
        self.server.bodies['tok-bob'] = usage_body(100, 20, now + 1800, now + 2 * 86400)
        p = self.session('ali', ['go'], 'limit', popen=True, FAKE_ERROR='billing_error')
        watchdog = threading.Timer(60, p.kill)      # a wait never announced fails, not hangs
        watchdog.start()
        try:
            said = ''
            while 'Waiting' not in said:
                line = p.stderr.readline()
                self.assertTrue(line, said)
                said += line
        finally:
            watchdog.cancel()
            p.kill()
            p.wait()
            p.stderr.close()
        self.assertIn('every account is at a limit or unavailable (ali met a billing error); bob has room '
                      f'again at {self.c.fmt_time(now + 1800)}. Waiting', said)

    def test_a_wait_after_a_refusal_says_why_the_account_it_left_cannot_take_the_session(self):
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'bob'])       # `claudes bob`, then a limit moved it to ali
        now = time.time()
        self.server.bodies['tok-bob'] = usage_body(100, 20, now + 3600, now + 2 * 86400)
        self.c.refuse('ali', 'org')
        nxt, err = self.next_account('ali', named='bob', refused='org')
        self.assertIsNone(nxt)
        self.assertIn('every account is at a limit or unavailable (ali was refused Claude Code by its '
                      f'organization); bob has room again at {self.c.fmt_time(now + 3600)}. Waiting: Ctrl-C '
                      'stops, and `claudes bob --resume S1` resumes later.', err)

    def test_a_session_stopped_once_its_wait_chose_an_account_is_resumed_there(self):
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'bob'])
        session, sw = self.c.Session([], {}, self.account('bob')), {'session_id': 'S1'}
        self.assertEqual(session._resume(self.account('ali'), sw, self.account('bob')),
                         'claudes bob --resume S1')         # by name: no start would go there
        self.assertEqual(session._resume(self.account('bob'), sw, self.account('ali')),
                         'claudes --resume S1')

    def test_a_session_stopped_before_its_wait_has_read_usage_is_told_a_way_to_resume_that_works(self):
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'bob'])
        now = time.time()
        self.c.save_usage('bob', {'at': now, 'source': 'live', 'five_hour': {'pct': 100.0, 'resets_at': now + 3600},
                                  'seven_day': {'pct': 20.0, 'resets_at': now + 86400}})
        self.c.refuse('ali', 'org')

        def readings(accts, fresh):     # Ctrl-C, as the first pass reads usage
            raise KeyboardInterrupt
        with mock.patch.object(self.c, 'readings', readings):
            _, err = self.next_account('ali', named='bob', refused='org')
        self.assertIn('stopped. Resume with: claudes bob --resume S1', err)

    def test_a_limit_moves_a_session_an_older_claudes_runs_only_where_no_refusal_awaits_it(self):
        self.add_account('cat', 'tok-cat')
        now = time.time()
        for token in ('tok-ali', 'tok-cat'):
            self.server.bodies[token] = usage_body(100, 40, now + 3600, now + 3 * 86400)
        self.c.readings(self.c.accounts(), fresh=0)     # bob's last reading: room; cat's, a limit

        def seatless(name):
            self.server.seatless.add(f'tok-{name}')
            self.server.statuses[f'tok-{name}'] = 429
            self.c.refuse(name, 'seat')
        seatless('cat')                                 # where that claudes would not go anyway
        self.session('ali', ['go'], 'limit', FAKE_WRAPPER='')
        self.assertEqual([x['config'] for x in self.runs()], [None, str(self.bob.resolve())])
        self.log.unlink()
        seatless('bob')                                 # bob's seat gone since its reading
        r = self.session('ali', ['go'], 'limit', FAKE_WRAPPER='')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.runs()), 1)           # Claude Code waits out its limit instead

    def test_an_older_claudes_is_signalled_at_a_limit_only_where_its_first_choice_is_not_refused(self):
        self.add_account('cat', 'tok-cat')
        now, ali = time.time(), self.account('ali')     # ali: the account a limit stopped
        self.server.bodies['tok-ali'] = usage_body(100, 40, now + 3600, now + 3 * 86400)
        read = {    # what each record was read from; with room, the week ending first ranks first
            'room': usage_body(50, 20, now + 3600, now + 2 * 86400),
            'room, week ends sooner': usage_body(10, 20, now + 3600, now + 86400),
            'room, week ends later': usage_body(10, 20, now + 3600, now + 4 * 86400),
            'unused': usage_body(0, 0),             # no window begun, so no reset to rank it by
            'near its limit': usage_body(96, 20, now + 3600, now + 2 * 86400),
            'at a limit': usage_body(100, 20, now + 7200, now + 4 * 86400),
            'at a limit ending first': usage_body(100, 20, now + 1200, now + 4 * 86400),
        }
        cases = (   # bob's record and refusal, cat's, cat's autoswitch off: whether it is signalled
            ('room', 'org', 'room, week ends later', None, False, False),     # it goes to bob at once
            # No room: it takes bob, unread or near its limit, or waits for bob's limit, which ends first;
            ('unread', 'seat', 'at a limit', None, False, False),
            ('near its limit', 'hold', 'at a limit', None, False, False),
            ('at a limit ending first', 'billing', 'at a limit', None, False, False),
            # or takes cat, unread: its token expired, so nothing claudes reads says it isn't refused.
            ('at a limit', 'verify', 'expired', None, False, False),
            # A block's placeholder is an empty record to it, as unused cat's is: bob comes first.
            ('block ended', 'seat', 'unused', None, False, False),
            ('at a limit', None, 'at a limit', None, False, True),           # nothing refused, anywhere
            ('room', None, 'room, week ends sooner', 'seat', True, True),    # never to a manual account
            ('room', None, 'room, week ends later', 'org', False, True),     # bob, its week ending first
            # Decided on the refusals its own read leaves: a seat gone since, or one given back.
            ('room', 'seat, unrecorded', 'room, week ends later', 'org', False, False),
            ('room', 'seat, unrecorded', 'room, week ends later', None, False, False),
            ('room', 'seat, given back', 'room, week ends later', None, False, True),
            ('at a limit', 'seat, given back', 'at a limit', None, False, True),
            # A placeholder whose block still runs is no room: it passes bob over, to cat.
            ('block running', None, 'unused', 'org', False, False),
        )

        def put(name, record, kind):
            token = f'tok-{name}'
            self.c.unrefuse(name)
            self.c.usage_path(name).unlink(missing_ok=True)
            self.server.statuses.pop(token, None)
            self.server.seatless.discard(token)
            self.login(self.accounts_dir / name, token,
                       expires_in=-60 if record in ('expired', 'block running') else 3600)
            # {}: never sent, as an account never read has no seat (a 429) or no token to send
            self.server.bodies[token] = read.get(record, {})
            if record in read:
                self.c.readings([self.account(name)], fresh=0)
            elif record in ('block ended', 'block running'):       # and no reading since
                self.c.block(name, now - 60 if record == 'block ended' else now + 600, '5-hour limit')
            if kind in ('seat', 'seat, unrecorded'):        # read before its seat went, if at all
                self.server.statuses[token] = 429
                self.server.seatless.add(token)
            if kind and kind != 'seat, unrecorded':
                self.c.refuse(name, 'seat' if kind == 'seat, given back' else kind,
                              now + 3600 if kind == 'billing' else None)
        for bob, bob_kind, cat, cat_kind, manual, signalled in cases:
            with self.subTest(bob=(bob, bob_kind), cat=(cat, cat_kind), manual=manual):
                put('bob', bob, bob_kind)
                put('cat', cat, cat_kind)
                with redirect_stdout(io.StringIO()):
                    self.c.cmd_autoswitch(['off' if manual else 'on', 'cat'])
                self.assertEqual(self.c.older_goes_clear(ali, self.c.accounts()), signalled)
        # Never back to the account it stopped on first, though its record shows room (a reset
        # since passed) and its week ends soonest: it goes to bob.
        self.server.bodies['tok-ali'] = usage_body(10, 20, now + 3600, now + 43200)
        put('bob', 'room', 'org')
        put('cat', 'at a limit', None)
        self.assertFalse(self.c.older_goes_clear(ali, self.c.accounts()))
        # An account logged out is taken nowhere, so its refusal awaits no session.
        put('bob', 'at a limit', 'org')
        (self.accounts_dir / 'bob' / '.credentials.json').unlink()
        self.assertTrue(self.c.older_goes_clear(ali, self.c.accounts()))
        # Of the accounts whose autoswitch is off, it may go only to the one it was started on by
        # name: one it can't tell counts as any of them. Nowhere to go at once, it waits for bob.
        self.server.bodies['tok-ali'] = usage_body(100, 40, now + 3600, now + 3 * 86400)
        put('bob', 'at a limit ending first', None)
        put('cat', 'room, week ends sooner', 'seat')
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'cat'])
        for named, signalled in (('', True), ('bob', True), ('cat', False), (None, False)):
            at = self.account(named) if named else None if named == '' else self.c.MISSING
            with self.subTest(named=named):
                self.assertEqual(self.c.older_goes_clear(ali, self.c.accounts(), at), signalled)
        # The refusal of the account it stopped on awaits the session whether it moves or not.
        put('cat', 'at a limit', None)
        self.c.refuse('ali', 'billing', now + 2400)
        self.assertTrue(self.c.older_goes_clear(ali, self.c.accounts()))
        self.c.refuse('bob', 'billing', now + 2400)
        self.assertFalse(self.c.older_goes_clear(ali, self.c.accounts()))
        # With no automatic account to go to at once, it goes at once to the one it was started on
        # by name, if that has room: refused bob holds nothing back then. One it can't tell can't.
        self.c.unrefuse('ali')
        put('bob', 'at a limit', 'org')
        put('cat', 'room, week ends sooner', None)
        for named, signalled in ((self.account('cat'), True), (self.c.MISSING, False)):
            with self.subTest(named=getattr(named, 'name', named)):
                self.assertEqual(self.c.older_goes_clear(ali, self.c.accounts(), named), signalled)

    def test_an_older_claudes_counts_the_refusal_of_a_folder_that_only_goes_by_the_stopped_email(self):
        # /login took ~/.claude to carl, and the folder named carl@example.com to dan, whose
        # organization then refused it: no `claudes setup` since.
        now = time.time()
        self.write_config(self.home / '.claude.json', 'carl@example.com', {})
        self.add_account('carl@example.com', 'tok-dan', email='dan@example.com')
        self.server.bodies['tok-ali'] = usage_body(100, 40, now + 3600, now + 3 * 86400)
        self.server.bodies['tok-dan'] = usage_body(10, 20, now + 3600, now + 2 * 86400)
        self.server.bodies['tok-bob'] = usage_body(100, 20, now + 1200, now + 4 * 86400)
        self.c.readings(self.c.accounts(), fresh=0)
        self.c.refuse('carl@example.com', 'org')
        ali = self.account('ali')
        for named in (None, self.c.MISSING):
            with self.subTest(named=named):
                self.assertFalse(self.c.older_goes_clear(ali, self.c.accounts(), named))

    def test_a_turn_stopped_by_a_usage_limit_ends_every_refusal_a_served_turn_disproves(self):
        now = time.time()
        self.server.bodies['tok-ali'] = usage_body(100, 40, now + 3600, now + 3 * 86400)
        # The API answers an account refused so with that refusal: a turn a limit stops was served,
        # whether or not a reading confirms the limit. Not a billing error, which a limit leaves
        # open, nor a kind only a newer claudes knows.
        for kind in ('seat', 'org', 'hold', 'verify', 'login', 'billing', 'a-newer-kind'):
            for confirmed in (True, False):         # by its reading, or by none: its token expired
                with self.subTest(kind=kind, confirmed=confirmed):
                    self.login(self.shared, 'tok-ali', expires_in=3600 if confirmed else -60)
                    self.c.refuse('ali', kind, now + 3600 if kind == 'billing' else None)
                    r = self.session('ali', ['go'], 'limit')
                    self.assertIn('ali hit its ', r.stderr)
                    stays = kind in ('billing', 'a-newer-kind')
                    self.assertEqual(self.c.refusal(self.c.load_usage('ali')), kind if stays else None)
                    self.c.unrefuse('ali')
        # Whatever claudes runs the session, and whichever way a limit stops it.
        self.login(self.shared, 'tok-ali')
        at_limit, room = self.server.bodies['tok-ali'], usage_body(10, 40, now + 3600, now + 3 * 86400)
        for path, body, env in (('a throttle: no plan limit reached', room, {}),
                                ('an older claudes', at_limit, {'FAKE_WRAPPER': ''}),
                                ('a billing error a limit explains', at_limit,
                                 {'FAKE_ERROR': 'billing_error'})):
            for kind in ('verify', 'billing'):
                with self.subTest(path=path, kind=kind):
                    self.server.bodies['tok-ali'] = body
                    self.c.refuse('ali', kind, now + 3600 if kind == 'billing' else None)
                    r = self.session('ali', ['go'], 'limit', **env)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    stays = kind == 'billing'
                    self.assertEqual(self.c.refusal(self.c.load_usage('ali')), kind if stays else None)
                    self.c.unrefuse('ali')

    def test_a_session_that_stayed_through_a_request_to_verify_waits_out_its_next_limit_there(self):
        self.c.refuse('bob', 'org')
        r = self.session('ali', ['go'], 'limit', FAKE_ERROR='verification_required')
        self.assertEqual(len(self.runs()), 1, r.stderr)        # Claude Code stays on its message
        self.assertEqual(self.c.refusal(self.c.load_usage('ali')), 'verify')
        now = time.time()           # verified, the session goes on there until ali's 5-hour limit
        self.server.bodies['tok-ali'] = usage_body(100, 40, now + 3600, now + 3 * 86400)
        p = self.session('ali', ['go'], 'limit', popen=True)
        watchdog = threading.Timer(60, p.kill)      # a wait never announced fails, not hangs
        watchdog.start()
        try:
            said = ''
            while 'Waiting' not in said:
                line = p.stderr.readline()
                self.assertTrue(line, said)
                said += line
        finally:
            watchdog.cancel()
            p.kill()
            p.wait()
            p.stderr.close()
        # For ali's reset: still refused, ali would leave it nothing to wait for, and it would end.
        self.assertIn('every account is at a limit or unavailable (bob was refused Claude Code by its '
                      f'organization); ali has room again at {self.c.fmt_time(now + 3600)}. Waiting', said)

    def test_a_session_waits_for_an_account_whose_refusal_ends_at_a_time_and_says_when(self):
        now = time.time()
        self.c.refuse('ali', 'billing', now + 600)
        self.server.bodies['tok-bob'] = usage_body(100, 20, now + 3600, now + 2 * 86400)
        nxt, err = self.next_account('bob')
        self.assertIsNone(nxt)
        self.assertIn('every account is at a limit or unavailable (ali met a billing error); ali is tried '
                      f'again at {self.c.fmt_time(now + 600)}. Waiting', err)

    def test_a_seat_given_back_is_waited_for_only_where_claudes_would_see_it(self):
        self.c.refuse('ali', 'hold')
        self.server.seatless.add('tok-bob')
        self.server.statuses['tok-bob'] = 429
        self.c.refuse('bob', 'seat')
        self.login(self.bob, 'tok-bob', expires_in=-60)    # its profile can't be read
        _, err = self.next_account('ali', code=1)
        self.assertIn('every account is unavailable: ali is on hold, bob has no seat in its organization, '
                      'and nothing claudes reads would end that', err)
        self.assertIn('`claudes bob` tries it again', self.ls_row('bob'))
        self.login(self.bob, 'tok-bob')
        nxt, err = self.next_account('ali')
        self.assertIsNone(nxt)
        self.assertIn('Waiting: Ctrl-C stops, and `claudes bob --resume S1` resumes later', err)

    def test_naming_a_refused_account_tries_it_again_only_when_that_opens_a_session(self):
        for kind, status in (('seat', 429), ('login', 401)):
            self.server.statuses['tok-ali'] = status        # still refused, as far as claudes reads
            self.server.seatless.add('tok-ali')
            self.c.refuse('ali', kind)
            self.assertEqual(self.started_on('ali', '-p', 'go', session=False)[0], 'ali')
            self.assertIn(f'ali {self.c.REFUSED[kind][0]}; starting there anyway, as you named it', self.said)
            self.assertEqual(self.c.refusal(self.c.load_usage('ali')), kind)
            self.started_on('ali')
            self.assertIn(f'ali {self.c.REFUSED[kind][0]} (seen ', self.said)
            self.assertIsNone(self.c.refusal(self.c.load_usage('ali')), kind)

    def test_a_session_waits_for_the_account_named_for_it_and_says_what_holds_it(self):
        with redirect_stdout(io.StringIO()):
            for name in ('ali', 'bob'):
                self.c.cmd_autoswitch(['off', name])
        until = time.time() + 600
        self.c.refuse('ali', 'billing', until)
        nxt, err = self.next_account('ali', named='ali')
        self.assertIsNone(nxt)
        self.assertIn(f'ali met a billing error, tried again at {self.c.fmt_time(until)}, and autoswitch is '
                      'off for every other account', err)
        self.assertIn('Waiting: Ctrl-C stops, and `claudes ali --resume S1` resumes later', err)

    def test_a_wait_after_a_seat_refusal_waits_for_that_seat_and_goes_back_once_it_shows(self):
        self.server.seatless.add('tok-ali')             # the stop; its login is valid, so claudes
        self.server.statuses['tok-ali'] = 429           # reads its profile every pass
        self.c.refuse('ali', 'seat')
        self.c.refuse('bob', 'org')                     # nothing ends that by itself

        def nap(secs):                  # meanwhile its organization gives it a seat again
            self.server.seatless.discard('tok-ali')
            self.server.statuses.pop('tok-ali', None)
        nxt, err = self.next_account('ali', nap, refused='seat')
        self.assertIsNotNone(nxt, err)
        self.assertEqual(nxt.name, 'ali')
        self.assertIn('every account is unavailable: ali has no seat in its organization, bob was refused '
                      'Claude Code by its organization. Waiting: Ctrl-C stops, and `claudes ali --resume S1` '
                      'resumes later.', err)
        self.assertNotIn('nothing claudes reads would end that', err)

    def test_once_the_refusal_that_stopped_a_session_ends_its_wait_goes_by_that_accounts_limit(self):
        now = time.time()
        self.server.bodies['tok-bob'] = usage_body(100, 20, now + 1800, now + 2 * 86400)
        self.c.refuse('ali', 'org')                     # the stop: the wait is for bob's reset

        def nap(secs):      # meanwhile `claudes ali` elsewhere tries ali again and meets its 5-hour
            self.c.unrefuse('ali')                      # limit, and bob is refused
            self.server.bodies['tok-ali'] = usage_body(100, 40, now + 3600, now + 3 * 86400)
            self.c.refuse('bob', 'org')
        nxt, err = self.next_account('ali', nap, refused='org')
        self.assertIsNotNone(nxt, err)
        self.assertEqual(nxt.name, 'ali')
        self.assertIn('every account is at a limit or unavailable (bob was refused Claude Code by its '
                      f'organization); ali has room again at {self.c.fmt_time(now + 3600)}. Waiting', err)
        self.assertNotIn('nothing claudes reads would end that', err)

    def test_a_wait_that_stops_names_a_manual_account_with_room_only_by_a_reading_it_can_trust(self):
        cat = self.add_account('cat', 'tok-cat')
        with redirect_stdout(io.StringIO()):
            self.c.cmd_autoswitch(['off', 'cat'])
        now = time.time()
        self.server.bodies['tok-cat'] = usage_body(10, 10, now + 3600, now + 86400)
        self.c.refuse('ali', 'org')                     # the stop
        self.c.refuse('bob', 'org')
        stop = 'goes on there anyway (`claudes ls` says what each account needs)'
        _, err = self.next_account('ali', refused='org', code=1)
        self.assertTrue(err.endswith(f'{stop}, or `claudes cat --resume S1` now: cat has room, with its '
                                     'autoswitch off\n'), err)
        self.login(cat, 'tok-cat', expires_in=-60)      # its seat may have gone since that reading
        _, err = self.next_account('ali', refused='org', code=1)
        self.assertTrue(err.endswith(f'{stop}\n'), err)
        self.login(cat, 'tok-cat')
        self.server.statuses['tok-cat'] = 429           # refused this pass, and its profile can't
        self.server.profile_statuses['tok-cat'] = 503   # say why
        _, err = self.next_account('ali', refused='org', code=1)
        self.assertTrue(err.endswith(f'{stop}\n'), err)

    def test_an_account_at_a_limit_and_near_another_has_room_again_once_the_one_it_is_at_resets(self):
        now = time.time()           # ali's weekly window is near its limit, bob's is at it
        self.server.bodies['tok-ali'] = usage_body(100, 96, now + 600, now + 4 * 86400)
        self.server.bodies['tok-bob'] = usage_body(10, 100, now + 3600, now + 3 * 86400)
        self.assertEqual(self.started_on()[0], 'ali')
        self.assertIn('every account is at a limit: starting on ali, which has room again at '
                      f'{self.c.fmt_time(now + 600)}; a turn its limit stops waits for room', self.said)
        self.assertIn('← next', self.ls_row('ali'))
        nxt, err = self.next_account('bob', lambda secs: None)     # a session bob's limit stopped
        self.assertEqual(nxt.name, 'ali')
        self.assertIn(f'every account is at a limit; ali has room again at {self.c.fmt_time(now + 600)}. '
                      'Waiting', err)


class TestProcesses(Home):
    def test_sessions_are_counted_per_account_and_a_claude_they_start_is_not_one(self):
        bob = self.add_account('bob', 'tok-bob')
        env = {**self.env, 'FAKE_MODE': 'sleep', 'FAKE_CHILD': '1', 'CLAUDE_CONFIG_DIR': str(bob)}
        p = subprocess.Popen([str(self.fake)], env=env)
        try:
            deadline = time.time() + 10
            while time.time() < deadline:
                procs = self.c.claude_processes()
                if sum(1 for _, d in procs.values() if d == bob.resolve()) == 2:
                    break
                time.sleep(0.1)
            self.assertEqual(self.c.sessions(procs).get(bob.resolve()), 1)
        finally:
            for pid, (_, d) in self.c.claude_processes().items():
                if d == bob.resolve():
                    os.kill(pid, 9)
            p.wait()

    def test_a_claude_is_told_by_its_name_and_found_with_its_parent(self):
        p = subprocess.Popen([str(self.fake)], env={**self.env, 'FAKE_MODE': 'sleep'})
        try:
            deadline = time.time() + 10
            while p.pid not in self.c.claude_processes() and time.time() < deadline:
                time.sleep(0.1)
            self.assertEqual(self.c.claude_processes()[p.pid], (os.getpid(), self.shared.resolve()))
            self.assertTrue(self.c.is_claude(p.pid))
            self.assertEqual(self.c.parent_of(p.pid), os.getpid())
            self.assertFalse(self.c.is_claude(os.getpid()))
        finally:
            p.kill()
            p.wait()

    def test_a_claude_another_home_runs_is_a_session_on_that_homes_folder_not_this_ones(self):
        other = Path(tempfile.mkdtemp(dir=self.home))      # another user's HOME, or another test's
        p = subprocess.Popen([str(self.fake)], env={**self.env, 'FAKE_MODE': 'sleep', 'HOME': str(other)})
        try:
            deadline = time.time() + 10
            while p.pid not in self.c.claude_processes() and time.time() < deadline:
                time.sleep(0.1)
            self.assertEqual(self.c.claude_processes()[p.pid], (os.getpid(), (other / '.claude').resolve()))
        finally:
            p.kill()
            p.wait()

    def test_a_claude_given_a_relative_config_folder_works_on_it_from_its_own_working_folder(self):
        bob = self.add_account('bob', 'tok-bob')
        elsewhere = tempfile.mkdtemp(dir=self.home)            # where claudes runs
        for env, cwd, folder in (({'CLAUDE_CONFIG_DIR': '.claude-accounts/bob'}, self.home, bob),
                                 ({'CLAUDE_CONFIG_DIR': 'bob'}, self.accounts_dir, bob),
                                 ({'HOME': '.'}, self.home, self.shared)):
            with self.subTest(env=env):
                p = subprocess.Popen([str(self.fake)], env={**self.env, 'FAKE_MODE': 'sleep', **env},
                                     cwd=cwd)
                here = os.getcwd()
                os.chdir(elsewhere)
                try:
                    deadline = time.time() + 10
                    while p.pid not in self.c.claude_processes() and time.time() < deadline:
                        time.sleep(0.1)
                    self.assertEqual(self.c.claude_processes()[p.pid], (os.getpid(), folder.resolve()))
                    if folder == bob:           # so rm leaves alone the folder it works on
                        with redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
                            self.c.cmd_rm(['bob'])
                        self.assertIn('bob has sessions open; close them first', err.getvalue())
                        self.assertTrue((bob / '.credentials.json').exists())
                finally:
                    os.chdir(here)
                    p.kill()
                    p.wait()

    def test_on_macos_a_working_folder_the_kernel_names_no_path_for_cant_be_told(self):
        import ctypes

        def proc_pidinfo(path):
            def fill(pid, flavor, arg, info, size):         # as XNU does: the whole struct, zeroed
                ctypes.memmove(ctypes.addressof(info) + 152, path, len(path))
                return 2352
            return mock.Mock(proc_pidinfo=mock.Mock(side_effect=fill))
        with mock.patch.object(self.c, 'MACOS', True), \
                mock.patch.object(self.c, 'ctypes', ctypes, create=True):
            with mock.patch.object(self.c, '_libc', proc_pidinfo(b'/w/x\0'), create=True):
                self.assertEqual(self.c.cwd_of(4242), Path('/w/x'))
            with mock.patch.object(self.c, '_libc', proc_pidinfo(b''), create=True):
                with self.assertRaises(OSError):
                    self.c.cwd_of(4242)
                with self.assertRaises(OSError):        # not this process's folder, then
                    self.c.config_folder('.claude-accounts/bob', None, lambda: self.c.cwd_of(4242))

    def test_links_that_loop_are_no_account_and_a_claude_working_through_one_stops_nothing(self):
        loop = self.home / 'loop'
        loop.symlink_to(loop)
        (self.accounts_dir / 'loop').symlink_to(self.accounts_dir / 'loop')
        self.assertEqual([a.name for a in self.c.accounts()], ['ali'])
        p = subprocess.Popen([str(self.fake)], env={**self.env, 'FAKE_MODE': 'sleep',
                                                     'CLAUDE_CONFIG_DIR': str(loop)})
        try:
            deadline = time.time() + 10
            while p.pid not in self.c.claude_processes() and time.time() < deadline:
                time.sleep(0.1)
            self.assertEqual(self.c.claude_processes()[p.pid], (os.getpid(), Path(os.path.realpath(loop))))
            self.assertIn('ali ', self.ls_row('ali'))
        finally:
            p.kill()
            p.wait()

    def test_the_account_a_claudes_was_started_on_by_name_is_read_from_its_command_line(self):
        for name in ('bob', 'alice', 'rc-team'):
            self.add_account(name, f'tok-{name}')
        opt = self.home / 'opt'
        opt.mkdir()
        script, other = opt / 'claudes', opt / 'runner.py'
        for path in (script, other):        # once running, it says so: a framework Python execs twice
            path.write_text("import os, time\nopen(os.environ['READY'], 'w').close()\ntime.sleep(60)\n")
        missing = self.c.MISSING
        cases = (       # how the interpreter ran it, then its arguments: the account named
            ([script], ['bob', '--resume', 'S1'], 'bob'),
            ([script], ['bo'], 'bob'),                      # a unique start of it
            (['-I', script], ['bob'], 'bob'),               # after the interpreter's own options
            ([script], [], None), ([script], ['--resume', 'S1'], None), ([script], ['-c'], None),
            ([script], ['rc'], None),                       # claude's remote-control, as cmd_run takes it
            ([script], ['rc-team'], 'rc-team'),
            ([script], ['fix the failing tests'], None),    # a prompt: no email holds a space
            ([script], ['al'], missing),                    # ali or alice
            ([script], ['nobody'], missing),                # no account now, if one then
            ([other], ['bob'], missing),                    # no claudes
            (['-X', 'utf8', script], ['bob'], missing))     # an option's value it takes for the script
        for i, (run, args, named) in enumerate(cases):
            with self.subTest(run=run, args=args):
                ready = self.home / f'ready-{i}'
                p = subprocess.Popen([sys.executable, *map(str, run), *args],
                                     env={**os.environ, 'READY': str(ready)})
                try:
                    deadline = time.time() + 10
                    while not ready.exists() and time.time() < deadline:
                        time.sleep(0.05)
                    got = self.c.named_at_start(p.pid, self.c.accounts())
                finally:
                    p.kill()
                    p.wait()
                self.assertEqual(getattr(got, 'name', got), named)
        self.assertIs(self.c.named_at_start(p.pid, self.c.accounts()), missing)     # gone

    def test_a_stopped_process_is_seen_stopped_until_it_continues(self):
        p = subprocess.Popen(['sleep', '30'])
        try:
            for sig, want in ((signal.SIGSTOP, True), (signal.SIGCONT, False)):
                os.kill(p.pid, sig)
                deadline = time.time() + 10
                while self.c.stopped(p.pid) != want and time.time() < deadline:
                    time.sleep(0.05)
                self.assertEqual(self.c.stopped(p.pid), want)
        finally:
            p.kill()
            p.wait()
        self.assertFalse(self.c.stopped(p.pid))         # gone: not stopped
        with self.assertRaises(OSError):
            self.c.parent_of(p.pid)

    def test_the_arguments_and_environment_macos_gives_are_read(self):
        # KERN_PROCARGS2: argc, the executable's path and padding, argv, then the environment.
        argc = (3).to_bytes(4, sys.byteorder)
        plain = argc + b'/bin/x\0\0\0\0claude\0-c\0hi\0HOME=/h\0CLAUDE_CONFIG_DIR=/a\0\0other\0'
        self.assertEqual(self.c.parse_procargs(plain),
                         ([b'claude', b'-c', b'hi'], [b'HOME=/h', b'CLAUDE_CONFIG_DIR=/a']))
        # Node writes its title over argv and zeroes the rest of the space argv had.
        retitled = argc + b'/bin/node\0\0\0claude' + b'\0' * 40 + b'HOME=/h\0CLAUDE_CONFIG_DIR=/a\0'
        self.assertEqual(self.c.parse_procargs(retitled)[0][0], b'claude')
        self.assertEqual(self.c.parse_procargs(retitled)[1], [b'HOME=/h', b'CLAUDE_CONFIG_DIR=/a'])
        # macOS shows no environment for some processes (its own, as /bin/sleep).
        two = (2).to_bytes(4, sys.byteorder)
        self.assertEqual(self.c.parse_procargs(two + b'/bin/sleep\0\0\0claude\0' + b'30\0'),
                         ([b'claude', b'30'], []))

    @unittest.skipUnless(sys.platform == 'darwin', 'macOS lists processes through libproc')
    def test_a_process_list_refused_is_an_error_not_an_empty_one(self):
        # An empty one would let rm, rename and add --from go ahead past open sessions.
        with mock.patch.object(self.c._libc, 'proc_listpids', return_value=0):
            self.assertRaises(OSError, self.c.pids)
        self.assertIn(os.getpid(), self.c.pids())


class TestKeychain(Home):
    """Logins in the keychain, where Claude Code keeps them on macOS (here a stand-in for it)."""

    def setUp(self):
        super().setUp()
        self.c.SECURITY = str(self.security)
        self.bob = self.add_account('bob', 'tok-bob')
        (self.bob / '.credentials.json').unlink()
        self.keychain_login(self.bob.resolve(), 'tok-bob')

    def items(self, folder):
        return self.c.keychain_items(folder)

    def rename(self, old, new, **env):
        """Rename account old to new, as `claudes setup` renames one after its email."""
        with mock.patch.dict(os.environ, env), redirect_stdout(io.StringIO()), \
                redirect_stderr(io.StringIO()) as err:
            try:
                self.c.rename_account(self.account(old), new)
            except SystemExit as e:
                return e.code, err.getvalue()
        return 0, err.getvalue()

    def test_items_follow_a_custom_oauth_server(self):
        with mock.patch.dict(os.environ, CLAUDE_CODE_CUSTOM_OAUTH_URL='https://claude.fedstart.com'):
            self.assertEqual(self.items('/Users/ali/.claude-accounts/work')[::3], (
                'Claude Code-custom-oauth-credentials-540a1845', 'Claude Code-custom-oauth-540a1845'))

    def test_a_rename_in_case_only_keeps_its_login(self):
        self.assertEqual(self.rename('bob', 'BOB')[0], 0)        # one folder, on macOS
        self.assertTrue(self.account('BOB').logged_in())
        self.assertEqual(list(self.keychain()), [self.items(self.accounts_dir.resolve() / 'BOB')[0]])

    def test_a_name_that_differs_only_in_unicode_normalization_is_taken(self):
        nfc, nfd = 'caf\u00e9', 'cafe\u0301'        # as typed, and as a macOS file name may give it
        for existing, typed in ((nfc, nfd), (nfd, nfc)):
            d = self.add_account(existing, 'tok-cafe')
            with self.assertRaises(SystemExit, msg=ascii(existing)), redirect_stderr(io.StringIO()):
                self.c.check_name(typed, self.c.accounts())
            shutil.rmtree(d)

    def test_renaming_to_another_unicode_spelling_of_its_name_keeps_its_login(self):
        # Both spellings file the login under one name: there is nothing to move, nor to delete.
        cafe = self.add_account('caf\u00e9', 'tok-cafe')
        (cafe / '.credentials.json').unlink()
        self.keychain_login(cafe.resolve(), 'tok-cafe')
        self.assertEqual(self.rename('caf\u00e9', 'cafe\u0301')[0], 0)
        [acc] = [a for a in self.c.accounts() if a.name not in ('ali', 'bob')]
        self.assertTrue(acc.logged_in())
        self.assertEqual(acc.login()['claudeAiOauth']['accessToken'], 'tok-cafe')

    def test_a_link_in_the_way_stops_a_rename_and_the_login_stays(self):
        (self.accounts_dir / 'robert').symlink_to(self.bob)        # even one to the folder itself
        before = self.keychain()
        code, err = self.rename('bob', 'robert')
        self.assertNotEqual(code, 0)
        self.assertIn('already exists, so bob keeps its name', err)
        self.assertEqual(self.keychain(), before)
        self.assertTrue(self.account('bob').logged_in())

    def test_a_folder_taken_meanwhile_is_not_overwritten(self):
        robert = self.add_account('robert', 'tok-robert')
        (robert / '.credentials.json').unlink()
        self.keychain_login(robert.resolve(), 'tok-robert')
        before = self.keychain()
        with mock.patch.object(self.c, 'check_name'):     # as if robert came after the checks
            code, err = self.rename('bob', 'robert')
        self.assertNotEqual(code, 0)
        self.assertIn('already exists, so bob keeps its name', err)
        self.assertEqual(self.keychain(), before)
        self.assertTrue(self.bob.is_dir())

    def test_items_are_named_as_claude_code_names_them(self):
        # As Claude Code 2.1.337 named them: by a hash of CLAUDE_CONFIG_DIR as written, in NFC.
        self.assertEqual(self.items(None)[::3], ('Claude Code-credentials', 'Claude Code'))
        self.assertEqual(self.items('/Users/ali/.claude-accounts/work'), (
            'Claude Code-credentials-540a1845', 'Claude Code-credentials-540a1845-overflow-a',
            'Claude Code-credentials-540a1845-overflow-b', 'Claude Code-540a1845'))
        self.assertEqual(self.items('/Users/ali/.claude-accounts/work/')[0],
                         'Claude Code-credentials-ad2dca3c')
        self.assertEqual(self.items('/Users/ali/.claude-accounts/cafe\u0301')[0],
                         'Claude Code-credentials-1dab2189')
        with mock.patch.dict(os.environ, USER='not a name'):
            self.assertEqual(self.c.keychain_user(), 'claude-code-user')

    def test_an_account_with_its_login_in_the_keychain_is_logged_in(self):
        self.assertTrue(self.account('bob').logged_in())
        (self.shared / '.credentials.json').unlink()
        (self.accounts_dir / 'ali').unlink()            # the login in ~/.claude, not named yet
        self.assertEqual([a.name for a in self.c.accounts()], ['bob'])
        self.keychain_login(None, 'tok-ali')
        self.assertEqual([a.name for a in self.c.accounts()], ['ali@example.com', 'bob'])  # its email

    def test_the_keychain_login_is_read_before_the_file(self):
        self.login(self.bob, 'tok-old', expires_in=-60)     # a .credentials.json left behind
        self.server.bodies['tok-bob'] = usage_body(33, 44)
        self.assertEqual(self.c.fetch_live(self.account('bob'))[0]['five_hour']['pct'], 33)

    # A locked keychain still finds items but won't give out a password; one that can't be
    # searched (security failing, or timing out on an unanswered prompt) does neither.
    UNREADABLE = ({'FAKE_SECURITY_LOCKED': '1'}, {'FAKE_SECURITY_FAIL': 'find'})

    def test_a_locked_keychain_leaves_the_file_to_go_by(self):
        self.login(self.bob, 'tok-file')
        self.server.bodies['tok-file'] = usage_body(12, 34)
        for keychain in self.UNREADABLE:
            with mock.patch.dict(os.environ, keychain):
                self.assertTrue(self.account('bob').logged_in(), keychain)
                self.assertEqual(self.c.fetch_live(self.account('bob'))[0]['five_hour']['pct'], 12, keychain)

    def test_a_keychain_that_wont_answer_is_not_taken_for_a_missing_login(self):
        for keychain in self.UNREADABLE:
            with mock.patch.dict(os.environ, keychain):
                self.assertTrue(self.account('bob').logged_in(), keychain)   # there, or can't tell
                out = io.StringIO()
                with redirect_stdout(out), redirect_stderr(io.StringIO()):
                    self.c.cmd_ls([])
            bob = next(line for line in out.getvalue().splitlines() if line.startswith('bob '))
            self.assertIn("the keychain won't give its login", bob, keychain)
            self.assertNotIn('not logged in', bob, keychain)

    def test_a_login_missing_from_the_keychain_is_not_taken_for_a_locked_one(self):
        self.login(self.bob, 'tok-file', expires_in=-60)     # an expired .credentials.json ...
        self.keychain_store.unlink()                         # ... and nothing in the keychain
        self.assertTrue(self.account('bob').logged_in())
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.c.cmd_ls([])
        bob = next(line for line in out.getvalue().splitlines() if line.startswith('bob '))
        self.assertIn('no reading yet', bob)
        self.assertNotIn("the keychain won't give its login", bob)

    def test_rename_takes_the_login_along_and_leaves_no_copy(self):
        old, new = self.items(self.bob.resolve()), self.items(self.bob.resolve().parent / 'robert')
        self.put(old[1], 'sealed sections', keychain='/k/other.keychain-db')
        self.put(old[3], 'sk-ant-api-key')
        self.put(new[2], 'stale')                       # left by an earlier folder of that name
        log = self.home / 'security.log'
        self.assertEqual(self.rename('bob', 'robert', FAKE_SECURITY_LOG=str(log))[0], 0)
        moved = self.keychain()
        self.assertEqual([moved.get(s) is not None for s in new], [True, True, False, True])
        self.assertEqual(moved[new[1]], 'sealed sections')
        self.assertEqual(self.keychain('keychain')[new[1]], '/k/other.keychain-db')   # stays there
        self.assertTrue(json.loads(moved[new[0]])['claudeAiOauth'])
        self.assertFalse(any(s in moved for s in old))
        self.assertTrue(self.account('robert').logged_in())
        # The passwords go to security on stdin, never where the process list shows them.
        self.assertNotIn(b'sk-ant-api-key'.hex(), log.read_text())

    def test_a_login_that_cannot_move_stops_the_rename(self):
        old = self.items(self.bob.resolve())
        code, err = self.rename('bob', 'robert', FAKE_SECURITY_FAIL='add')
        self.assertNotEqual(code, 0)
        self.assertIn('so bob keeps its name', err)
        self.assertTrue(self.bob.is_dir())
        self.assertEqual(list(self.keychain()), [old[0]])

    def test_a_keychain_that_wont_give_out_the_login_stops_the_rename(self):
        before = self.keychain()
        for keychain in self.UNREADABLE:
            code, err = self.rename('bob', 'robert', **keychain)
            self.assertNotEqual(code, 0, keychain)
            self.assertIn('so bob keeps its name. If the keychain is locked, unlock it', err)
            self.assertTrue(self.bob.is_dir(), keychain)
            self.assertEqual(self.keychain(), before, keychain)

    def test_a_copy_the_keychain_did_not_keep_stops_the_rename(self):
        old = self.items(self.bob.resolve())
        with mock.patch.object(self.c, 'keychain_write', return_value=True):   # said done, kept nothing
            code, err = self.rename('bob', 'robert')
        self.assertNotEqual(code, 0)
        self.assertIn("didn't keep what was written", err)
        self.assertTrue(self.bob.is_dir())
        self.assertEqual(list(self.keychain()), [old[0]])
        self.assertTrue(self.account('bob').logged_in())

    def test_a_stale_item_that_cannot_be_deleted_stops_the_rename(self):
        self.put(self.items(self.bob.resolve().parent / 'robert')[2], 'stale')
        code, err = self.rename('bob', 'robert', FAKE_SECURITY_FAIL='delete')
        self.assertNotEqual(code, 0)
        self.assertIn("couldn't delete the stale", err)
        self.assertTrue(self.bob.is_dir())

    def test_a_folder_that_moved_before_an_interrupt_keeps_its_login_with_it(self):
        rename = os.rename

        def rename_then_interrupt(a, b):
            rename(a, b)
            raise KeyboardInterrupt
        # The second in case only, which is one folder on macOS: its name tells whether it moved.
        with mock.patch.object(self.c.os, 'rename', side_effect=rename_then_interrupt):
            for old, new in (('bob', 'robert'), ('robert', 'ROBERT')):
                with self.assertRaises(KeyboardInterrupt), redirect_stdout(io.StringIO()):
                    self.c.rename_account(self.account(old), new)
                self.assertEqual(list(self.keychain()), [self.items(self.accounts_dir.resolve() / new)[0]], new)
                self.assertTrue(self.account(new).logged_in(), new)

    def test_a_move_that_fails_partway_takes_back_what_it_copied(self):
        old, new = self.items(self.bob.resolve()), self.items(self.bob.resolve().parent / 'robert')
        self.put(old[1], 'sealed sections')
        write = self.c.keychain_write
        with mock.patch.object(self.c, 'keychain_write',
                               side_effect=lambda s, *a: s != new[1] and write(s, *a)):
            self.assertNotEqual(self.rename('bob', 'robert')[0], 0)
        self.assertEqual(sorted(self.keychain()), sorted(old[:2]))

    def test_a_folder_that_cannot_move_keeps_its_login_where_it_was(self):
        old = self.items(self.bob.resolve())
        with mock.patch.object(self.c.os, 'rename', side_effect=OSError('busy')):
            with self.assertRaises(OSError), redirect_stdout(io.StringIO()):
                self.c.rename_account(self.account('bob'), 'robert')
        self.assertEqual(list(self.keychain()), [old[0]])

    def written_with(self, log):
        """How each add reached security: 'stdin', or 'argv' (its process list shows it)."""
        calls = [json.loads(line) for line in log.read_text().splitlines()]
        return ['stdin' if c == ['-i'] else 'argv' for c in calls
                if c == ['-i'] or c[:1] == ['add-generic-password']]

    def test_a_login_too_long_for_stdin_goes_on_the_command_line(self):
        big = json.dumps({'claudeAiOauth': {'accessToken': 'tok-bob'}, 'mcpOAuth': {'x': 'y' * 3000}})
        self.put(self.items(self.bob.resolve())[0], big, keychain='/k/other.keychain-db')
        log = self.home / 'security.log'
        self.assertEqual(self.rename('bob', 'robert', FAKE_SECURITY_LOG=str(log))[0], 0)
        new = self.items(self.bob.resolve().parent / 'robert')[0]
        self.assertEqual(self.keychain()[new], big)
        self.assertEqual(self.keychain('keychain')[new], '/k/other.keychain-db')      # stays there
        self.assertEqual(self.written_with(log), ['argv'])

    @mock.patch.dict(os.environ, USER='claude')   # a name of even length: the line comes to 4032
    def test_a_login_that_fits_stdin_only_without_its_keychain_file_goes_on_stdin(self):
        # Claude Code sends this one on stdin; the keychain file's name would make it too long.
        new = self.items(self.bob.resolve().parent / 'robert')[0]
        fixed = len(f'add-generic-password -U -a "{self.c.keychain_user()}" -s "{new}" -X ""\n')
        login = 'x' * ((4032 - fixed) // 2)
        self.put(self.items(self.bob.resolve())[0], login)
        log = self.home / 'security.log'
        self.assertEqual(self.rename('bob', 'robert', FAKE_SECURITY_LOG=str(log))[0], 0)
        self.assertEqual(self.keychain()[new], login)
        self.assertEqual(self.written_with(log), ['stdin'])

    def fake_env(self, **extra):
        return {'FAKE_LOG': str(self.log), 'FAKE_SECURITY': str(self.security), **extra}

    def test_add_files_the_new_login_under_the_accounts_folder(self):
        with mock.patch.dict(os.environ, self.fake_env(FAKE_LOGIN='cat@example.com')):
            with redirect_stdout(io.StringIO()):
                self.c.cmd_add([])
        cat = self.account('cat@example.com')                  # named after its email
        self.assertEqual(cat.login()['claudeAiOauth']['accessToken'], 'tok-new')
        self.assertEqual(set(self.keychain()), {self.items(self.bob.resolve())[0], cat.keychain[0]})

    def test_a_login_that_did_not_finish_leaves_nothing_behind(self):
        with mock.patch.dict(os.environ, self.fake_env(FAKE_LOGIN='')), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                self.c.cmd_add([])
        self.assertEqual(list(self.keychain()), [self.items(self.bob.resolve())[0]])
        self.assertEqual(sorted(p.name for p in self.accounts_dir.iterdir()), ['.state', 'ali', 'bob'])

    def test_a_new_account_starts_automatic_whatever_an_old_one_of_its_name_left(self):
        self.c.write_json(self.c.STATE / 'manual.json', ['cat@example.com'])   # its folder deleted by hand
        with mock.patch.dict(os.environ, self.fake_env(FAKE_LOGIN='cat@example.com')), \
                redirect_stdout(io.StringIO()):
            self.c.cmd_add([])
        self.assertEqual(self.c.manual_accounts(), set())

    def test_a_login_already_in_use_is_logged_out(self):
        with mock.patch.dict(os.environ, self.fake_env(FAKE_LOGIN='bob@example.com')):
            with redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
                self.c.cmd_add([])
        self.assertIn('bob@example.com is already an account (bob)', err.getvalue())
        self.assertEqual(list(self.keychain()), [self.items(self.bob.resolve())[0]])
        logout = [r for r in self.runs() if r['args'] == ['auth', 'logout']]
        self.assertEqual(len(logout), 1)
        self.assertTrue(Path(logout[0]['config']).name.startswith('.adding-'))

    def test_a_login_whose_name_a_folder_holds_is_logged_out_with_a_way_out(self):
        self.add_account('dan@example.com', 'tok-dan', email='erin@example.com')   # /login moved it
        (self.accounts_dir / 'fay@example.com').mkdir()                          # no login at all
        (self.accounts_dir / 'fay@example.com' / '.claude.json').write_text('{}')
        for login, says in (('dan@example.com', 'dan@example.com is logged in as erin@example.com now: '
                                                'run `claudes setup`, which names it so'),
                            ('fay@example.com', 'with no login: remove it with `claudes rm fay@example.com`')):
            self.log.unlink(missing_ok=True)
            with mock.patch.dict(os.environ, self.fake_env(FAKE_LOGIN=login)), \
                    redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
                self.c.cmd_add([])
            self.assertIn(says, err.getvalue())
            self.assertEqual([r['args'] for r in self.runs()], [['auth', 'login'], ['auth', 'logout']], login)
            self.assertEqual(list(self.keychain()), [self.items(self.bob.resolve())[0]])

    def test_a_login_whose_name_a_copy_of_another_accounts_login_holds_is_told_the_ways_out(self):
        self.add_account('fay@example.com', 'tok-f', email='bob@example.com')   # /login made it bob's
        # or a login no folder can be named after, the only one of it here
        self.add_account('gil@example.com', 'tok-g', email='a/b@example.com')
        for login, holds, why in (('fay@example.com', 'bob@example.com', 'there is already an account named '
                                   'bob@example.com'),
                                  ('gil@example.com', 'a/b@example.com', "'a/b@example.com' can't name")):
            self.log.unlink(missing_ok=True)
            with mock.patch.dict(os.environ, self.fake_env(FAKE_LOGIN=login)), \
                    redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
                self.c.cmd_add([])
            self.assertIn(f'{login} is logged in as {holds} now, and keeps its name: {why}', err.getvalue())
            self.assertIn(f'. Log it in to {login} again (`claudes {login}`, then /login), or remove it with '
                          f'`claudes rm {login}`', err.getvalue())
            self.assertNotIn('claudes setup', err.getvalue())             # it can't help here
            self.assertEqual([r['args'] for r in self.runs()], [['auth', 'login'], ['auth', 'logout']])

    def test_a_login_whose_name_the_only_copy_of_another_login_holds_is_told_to_clear_its_way(self):
        self.add_account('fay@example.com', 'tok-f', email='gus@example.com')   # /login made it gus's
        self.add_account('hal@example.com', 'tok-h', email='ivy@example.com')   # and this ivy's, whose
        self.add_account('ivy@example.com', 'tok-i', email='jay@example.com')   # folder is jay's, and
        for name in ('gus@example.com', 'jay@example.com'):                    # these are in the way
            (self.accounts_dir / name).write_text('')
        for login, holds, why in (('fay@example.com', 'gus@example.com', '~/.claude-accounts/gus@example.com is '
                                   'in the way'),
                                  ('hal@example.com', 'ivy@example.com', 'there is already an account named '
                                   'ivy@example.com')):
            self.log.unlink(missing_ok=True)
            with mock.patch.dict(os.environ, self.fake_env(FAKE_LOGIN=login)), \
                    redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
                self.c.cmd_add([])
            self.assertIn(f'{login} is logged in as {holds} now, the only account that is, and keeps its '
                          f'name: {why}. Once that is cleared up (`claudes ls` says why each account keeps '
                          'its name), `claudes setup` names it so', err.getvalue())
            self.assertNotIn('claudes rm', err.getvalue())             # that would log out the only copy
            self.assertEqual([r['args'] for r in self.runs()], [['auth', 'login'], ['auth', 'logout']])
        # As it says: what is in the way goes, setup names each folder after its login, and the new
        # login comes in; every login is kept.
        for name in ('gus@example.com', 'jay@example.com'):
            (self.accounts_dir / name).unlink()
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(self.c.cmd_setup([]), 0)
        with mock.patch.dict(os.environ, self.fake_env(FAKE_LOGIN='fay@example.com')), redirect_stdout(io.StringIO()):
            self.assertEqual(self.c.cmd_add([]), 0)
        accts = {a.name: a for a in self.c.accounts()}
        for name, token in (('gus@example.com', 'tok-f'), ('ivy@example.com', 'tok-h'), ('jay@example.com', 'tok-i')):
            self.assertEqual(json.loads((accts[name].dir / '.credentials.json').read_text())
                             ['claudeAiOauth']['accessToken'], token, name)
        self.assertEqual(accts['fay@example.com'].email(), 'fay@example.com')

    def test_the_link_of_a_logged_out_default_is_removed_to_add_its_login_as_a_folder(self):
        self.c.rename_account(self.account('ali'), 'ali@example.com')    # as setup named it
        (self.shared / '.credentials.json').unlink()                     # `claude auth logout`
        (self.home / '.claude.json').write_text(json.dumps({'projects': {}}))
        env = self.fake_env(FAKE_LOGIN='ali@example.com')
        with mock.patch.dict(os.environ, env), redirect_stderr(io.StringIO()) as err, \
                self.assertRaises(SystemExit):
            self.c.cmd_add([])
        self.assertIn('with no login: remove it with `claudes rm ali@example.com`', err.getvalue())
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.c.cmd_rm(['ali@example.com']), 0)
        self.assertIn('removed ali@example.com, the link to ~/.claude', out.getvalue())
        self.assertFalse(os.path.lexists(self.accounts_dir / 'ali@example.com'))
        self.assertTrue((self.shared / 'settings.json').exists())          # ~/.claude stays
        with mock.patch.dict(os.environ, env), redirect_stdout(io.StringIO()):
            self.assertEqual(self.c.cmd_add([]), 0)
        self.assertFalse(self.account('ali@example.com').default)

    def test_the_login_in_the_shared_folder_is_not_removed_while_logged_in(self):
        with redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
            self.c.cmd_rm(['ali'])
        self.assertIn('log it out with `claude auth logout`', err.getvalue())
        self.assertTrue((self.accounts_dir / 'ali').is_symlink())

    def test_setup_names_what_it_can_and_says_which_login_the_keychain_wont_give_out(self):
        self.add_account('cat', 'tok-cat')                 # its login in a file: nothing to move
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, FAKE_SECURITY_LOCKED='1'), redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(self.c.cmd_setup([]), 0)
        self.assertIn('✓ status line and hooks in', out.getvalue())
        self.assertIn('ali is now ali@example.com', out.getvalue())
        self.assertIn('cat is now cat@example.com', out.getvalue())
        self.assertIn("bob is logged in as bob@example.com, but the keychain won't give out its login: "
                      'unlock it', err.getvalue())
        self.assertEqual([a.name for a in self.c.accounts()], ['ali@example.com', 'bob', 'cat@example.com'])
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.c.cmd_setup([]), 0)       # unlocked
        self.assertIn('bob is now bob@example.com', out.getvalue())
        self.assertEqual(self.account('bob@example.com').login()['claudeAiOauth']['accessToken'], 'tok-bob')

    def test_setup_goes_on_past_a_login_that_cannot_move(self):
        self.add_account('cat', 'tok-cat')
        with mock.patch.dict(os.environ, FAKE_SECURITY_FAIL='add'), redirect_stdout(io.StringIO()) as out, \
                redirect_stderr(io.StringIO()) as err:
            self.assertEqual(self.c.cmd_setup([]), 1)
        self.assertEqual(err.getvalue().count('so bob keeps its name'), 1)     # tried once, not each pass
        self.assertIn('cat is now cat@example.com', out.getvalue())
        self.assertEqual([a.name for a in self.c.accounts()], ['ali@example.com', 'bob', 'cat@example.com'])

    def test_a_login_another_claudes_added_meanwhile_is_logged_out(self):
        real, dup = self.fake.with_name('claude-real'), self.accounts_dir / 'dup'
        self.fake.rename(real)
        self.fake.write_text(                          # as the login runs, the account dup appears
            '#!/bin/bash\n'
            f'if [ "$1 $2" = "auth login" ]; then mkdir -p {shlex.quote(str(dup))} && '
            '  printf \'{"oauthAccount": {"emailAddress": "%s"}}\' "$FAKE_LOGIN" > '
            f'{shlex.quote(str(dup / ".claude.json"))}; fi\n'
            f'exec {shlex.quote(str(real))} "$@"\n')
        self.fake.chmod(0o755)
        with mock.patch.dict(os.environ, self.fake_env(FAKE_LOGIN='cat@example.com')):
            with redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
                self.c.cmd_add([])
        self.assertIn('cat@example.com is already an account (dup)', err.getvalue())
        self.assertEqual(list(self.keychain()), [self.items(self.bob.resolve())[0]])

    def import_with_logins(self, *spellings, given=None):
        """A folder used with CLAUDE_CONFIG_DIR, logged in under each (spelling, token, mdat),
        brought in by the path given (by default its own)."""
        d = self.home / 'old'
        (d / 'projects').mkdir(parents=True)
        self.write_config(d / '.claude.json', 'old@example.com', {})
        for spelling, token, mdat in spellings:
            self.keychain_login(spelling(d), token, mdat=mdat)
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.c.cmd_add(['--from', str(given or d)])
        return self.account('old@example.com').login()['claudeAiOauth']['accessToken']

    def test_import_brings_the_newest_login_however_its_path_was_written(self):
        with_slash, plain = (lambda d: f'{d}/'), (lambda d: str(d))
        self.assertEqual(self.import_with_logins((plain, 'tok-older', '20250101000000'),
                                                 (with_slash, 'tok-newer', '20260101000000')), 'tok-newer')

    def test_import_brings_the_newest_login_whichever_spelling_comes_first(self):
        with_slash, plain = (lambda d: f'{d}/'), (lambda d: str(d))
        self.assertEqual(self.import_with_logins((plain, 'tok-newer', '20260101000000'),
                                                 (with_slash, 'tok-older', '20250101000000')), 'tok-newer')

    def test_import_finds_a_login_filed_under_the_folders_real_path(self):
        (self.home / 'lnk').symlink_to(self.home)         # the folder is given through a link
        token = self.import_with_logins((lambda d: str(d.resolve()), 'tok-real', '20260101000000'),
                                        given=self.home / 'lnk' / 'old')
        self.assertEqual(token, 'tok-real')

    def old_folder(self, token='tok-old'):
        """A folder used with CLAUDE_CONFIG_DIR, its login in the keychain."""
        d = self.home / 'old'
        (d / 'projects').mkdir(parents=True)
        self.write_config(d / '.claude.json', 'old@example.com', {})
        if token:
            self.keychain_login(d, token)
        return d

    def test_a_keychain_that_wont_give_out_the_login_stops_an_import(self):
        d = self.old_folder()
        before = self.keychain()
        for keychain, says in ((self.UNREADABLE[0], "couldn't move the login of"),
                               (self.UNREADABLE[1], "couldn't look in the keychain for the login of")):
            with mock.patch.dict(os.environ, keychain), self.assertRaises(SystemExit), \
                    redirect_stderr(io.StringIO()) as err:
                self.c.cmd_add(['--from', str(d)])
            self.assertIn(says, err.getvalue())
            self.assertIn('so nothing was moved. If the keychain is locked, unlock it', err.getvalue())
            self.assertTrue(d.is_dir(), keychain)
            self.assertEqual(self.keychain(), before, keychain)

    def test_a_stale_login_that_cannot_be_deleted_stops_an_import(self):
        d = self.old_folder(token=None)
        self.login(d, 'tok-file')                       # its login in .credentials.json, and one
        self.keychain_login(self.accounts_dir.resolve() / 'old@example.com', 'tok-stale')  # that'd shadow it
        with mock.patch.dict(os.environ, FAKE_SECURITY_FAIL='delete'), self.assertRaises(SystemExit), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            self.c.cmd_add(['--from', str(d)])
        self.assertIn("couldn't delete the stale", err.getvalue())
        self.assertTrue(d.is_dir())

    def across_volumes(self, d):
        """os.rename refusing to move d, as when it is on another volume."""
        rename, d = os.rename, d.resolve()

        def refuse(a, b):
            if Path(a) == d:
                raise OSError(errno.EXDEV, os.strerror(errno.EXDEV))
            return rename(a, b)
        return mock.patch.object(self.c.os, 'rename', side_effect=refuse)

    def test_a_folder_on_another_volume_is_copied_in_login_and_all(self):
        d = self.old_folder()
        with self.across_volumes(d), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.c.cmd_add(['--from', str(d)])
        self.assertFalse(d.exists())
        self.assertEqual(self.account('old@example.com').login()['claudeAiOauth']['accessToken'], 'tok-old')
        self.assertNotIn(self.items(d)[0], self.keychain())

    def test_a_copy_that_fails_partway_is_taken_back_and_the_login_stays(self):
        d = self.old_folder()
        before, copytree = self.keychain(), shutil.copytree

        def run_out_of_room(src, dst, *args, **kw):     # copytree calls itself for subfolders
            copytree(src, dst, *args, **kw)
            if Path(src) == d.resolve():
                raise shutil.Error([(str(src), str(dst), 'No space left on device')])
        with self.across_volumes(d), mock.patch.object(self.c.shutil, 'copytree', side_effect=run_out_of_room), \
                self.assertRaises(SystemExit), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            self.c.cmd_add(['--from', str(d)])
        self.assertIn('so nothing was moved', err.getvalue())
        self.assertEqual(self.keychain(), before)
        self.assertTrue(d.is_dir())
        self.assertFalse((self.accounts_dir / 'old@example.com').exists())

    def test_a_copied_folder_that_cannot_all_be_deleted_is_left_to_delete(self):
        d = self.old_folder()
        rmtree, src = shutil.rmtree, d.resolve()

        def busy(path, *a, **kw):
            if Path(path) == src:
                raise OSError(errno.EBUSY, 'busy')
            return rmtree(path, *a, **kw)
        with self.across_volumes(d), mock.patch.object(self.c.shutil, 'rmtree', side_effect=busy), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            self.c.cmd_add(['--from', str(d)])
        self.assertIn("couldn't all be deleted", err.getvalue())
        self.assertTrue(self.account('old@example.com').logged_in())
        self.assertNotIn(self.items(d)[0], self.keychain())

    def test_a_folder_with_no_login_anywhere_is_refused(self):
        d = self.home / 'empty'
        d.mkdir()
        with redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
            self.c.cmd_add(['--from', str(d)])
        self.assertIn('holds no login', err.getvalue())

    def rm(self, name, **env):
        sys_stdin, sys.stdin = sys.stdin, io.StringIO()      # not a terminal: no question asked
        try:
            with mock.patch.dict(os.environ, env), redirect_stdout(io.StringIO()), \
                    redirect_stderr(io.StringIO()) as err:
                try:
                    self.c.cmd_rm([name])
                except SystemExit as e:
                    return e.code, err.getvalue()
        finally:
            sys.stdin = sys_stdin
        return 0, err.getvalue()

    def test_rm_takes_the_login_out_of_the_keychain(self):
        for i, item in enumerate(self.items(self.bob.resolve())[1:], 1):
            self.put(item, f'item {i}')
        self.fake.write_text('#!/bin/bash\nexit 0\n')        # a logout that leaves the keychain be
        self.assertEqual(self.rm('bob')[0], 0)
        self.assertEqual(self.keychain(), {})
        self.assertFalse(self.bob.exists())

    def test_rm_logs_the_account_out_first(self):
        self.assertEqual(self.rm('bob', **self.fake_env())[0], 0)
        logout = [r for r in self.runs() if r['args'] == ['auth', 'logout']]
        self.assertEqual([r['config'] for r in logout], [str(self.bob.resolve())])
        self.assertEqual(self.keychain(), {})
        self.assertFalse(self.bob.exists())

    def test_rm_removes_nothing_while_the_keychain_holds_on_to_the_login(self):
        for keychain in (*self.UNREADABLE, {'FAKE_SECURITY_FAIL': 'delete'}):
            code, err = self.rm('bob', **self.fake_env(**keychain))
            self.assertNotEqual(code, 0, keychain)
            self.assertIn('so nothing was removed', err)
            self.assertTrue(self.bob.is_dir(), keychain)
            self.assertIn(self.items(self.bob.resolve())[0], self.keychain())
        # A logout that can't read the login can't revoke it: rm stops before it, unless only the
        # deletes fail (the last).
        self.assertEqual([r['args'] for r in self.runs()], [['auth', 'logout']])

    def test_claude_runs_with_the_login_of_its_own_folder(self):
        with mock.patch.dict(os.environ, CLAUDE_SECURESTORAGE_CONFIG_DIR=str(self.shared)):
            env = self.account('bob').env()
        self.assertNotIn('CLAUDE_SECURESTORAGE_CONFIG_DIR', env)
        self.assertEqual(env['CLAUDE_CONFIG_DIR'], str(self.bob.resolve()))


class TestNoKeychain(Home):
    """As on Linux, on every system: no keychain tool, the login in .credentials.json."""

    def setUp(self):
        super().setUp()
        self.c.SECURITY = None
        self.bob = self.add_account('bob', 'tok-bob')

    def test_add_setup_and_rm_keep_the_login_in_its_folder(self):
        with mock.patch.dict(os.environ, FAKE_LOG=str(self.log), FAKE_LOGIN='cat@example.com'), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.c.cmd_add([])
            self.c.cmd_setup([])                 # names bob, and the login in ~/.claude, by email
        self.assertTrue((self.accounts_dir / 'cat@example.com' / '.credentials.json').exists())
        self.assertTrue(self.account('cat@example.com').logged_in())
        bob = self.account('bob@example.com')
        self.assertTrue(bob.logged_in())
        self.assertEqual(bob.login()['claudeAiOauth']['accessToken'], 'tok-bob')
        sys_stdin, sys.stdin = sys.stdin, io.StringIO()
        try:
            with mock.patch.dict(os.environ, FAKE_LOG=str(self.log)), redirect_stdout(io.StringIO()):
                self.c.cmd_rm(['bob@'])
        finally:
            sys.stdin = sys_stdin
        self.assertFalse(bob.dir.exists())
        self.assertFalse(self.keychain_store.exists())          # nothing reached for a keychain
        self.assertEqual([r['config'] for r in self.runs() if r['args'] == ['auth', 'logout']],
                         [str(bob.dir)])

    def test_rm_shows_what_claude_says_of_the_logout(self):
        says = "Logged out on this computer, but Anthropic didn't confirm the login was revoked"
        r = subprocess.run([sys.executable, str(self.home / 'runner.py'), 'main', 'rm', 'bob'],
                           env={**self.env, 'FAKE_LOGOUT_SAYS': says}, stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(says, r.stdout)
        self.assertFalse(self.bob.exists())

    def test_nothing_moves_onto_an_entry_that_is_no_account(self):
        elsewhere = self.home / 'elsewhere'
        elsewhere.mkdir()
        (self.accounts_dir / 'old@example.com').symlink_to(elsewhere)      # accounts() passes it over
        old = self.home / 'old'
        (old / 'projects').mkdir(parents=True)
        self.login(old, 'tok-old')
        self.write_config(old / '.claude.json', 'old@example.com', {})
        for move, undone in ((lambda: self.c.main(['add', '--from', str(old)]), 'nothing was moved'),
                             (lambda: self.c.rename_account(self.account('bob'), 'old@example.com'),
                              'bob keeps its name')):
            with redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit, msg=undone):
                move()
            self.assertIn(f'already exists, so {undone}', err.getvalue())
        self.assertTrue((old / '.credentials.json').exists())
        self.assertTrue((self.bob / '.credentials.json').exists())
        self.assertEqual(list(elsewhere.iterdir()), [])


class TestResume(Home):
    """A conversation opens in the folder it belongs to, wherever claudes is started."""
    SID = '8f1d2c3b-4a5e-4f60-8a7b-9c0d1e2f3a4b'

    def setUp(self):
        super().setUp()
        self.proj = self.home / 'proj'
        self.proj.mkdir()
        project = self.shared / 'projects' / '-proj'
        project.mkdir()
        lines = [{'type': 'mode', 'sessionId': self.SID},
                 {'type': 'user', 'cwd': str(self.proj.resolve()), 'sessionId': self.SID},
                 {'type': 'user', 'cwd': str(self.home), 'sessionId': self.SID}]  # its shell moved
        self.transcript = project / f'{self.SID}.jsonl'
        self.transcript.write_text(''.join(json.dumps(x) + '\n' for x in lines))
        # Logs where it runs, its arguments, and its run folder: a session's, or none when exec'd.
        self.fake.write_text(f"#!/bin/bash\nif [ \"$1\" = --help ]; then cat <<'EOF'\n{HELP}EOF\n"
                             f'exit 0; fi\nprintf "%s|%s|%s\\n" "$(pwd -P)" "$*" "${{CLAUDES_RUN:-exec}}" '
                             f'>> {self.log}\n')

    def claudes(self, *args, cwd=None):
        r = subprocess.run([sys.executable, str(self.home / 'runner.py'), 'main', *args], env=self.env,
                           cwd=cwd or self.home, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return self.log.read_text().splitlines()[-1].split('|')[0], r.stderr

    def test_a_conversation_opens_in_its_own_folder(self):
        for args in (('--resume', self.SID), ('-r', self.SID), (f'--resume={self.SID}',),
                     ('--model', 'opus', '--resume', self.SID, 'go on'), (f'-cr{self.SID}',),
                     (f'-pr{self.SID}', 'hi')):
            cwd, err = self.claudes(*args)
            self.assertEqual(cwd, str(self.proj.resolve()), args)
            self.assertIn('opening it there', err)
        self.assertNotIn('opening it there', self.claudes('--resume', self.SID, cwd=self.proj)[1])

    def test_a_conversation_moved_with_cd_opens_where_it_was_moved(self):
        there = self.home / 'there'
        there.mkdir()
        with self.transcript.open('a') as f:
            f.write(json.dumps({'type': 'relocated', 'relocatedCwd': str(there.resolve()),
                                'sessionId': self.SID}) + '\n')
        self.assertEqual(self.claudes('--resume', self.SID)[0], str(there.resolve()))
        self.assertNotIn('opening it there', self.claudes('--resume', self.SID, cwd=there)[1])

    def test_otherwise_claude_starts_where_claudes_was_started(self):
        for args in (('--resume', 'a-name'), ('--resume',), ('--continue',), ('--session-id', self.SID)):
            self.assertEqual(self.claudes(*args)[0], str(self.home.resolve()), args)
        self.proj.rmdir()                                  # a conversation whose folder is gone
        self.assertEqual(self.claudes('--resume', self.SID)[0], str(self.home.resolve()))

    def test_paths_given_to_claude_still_count_from_where_claudes_was_started(self):
        self.claudes('--resume', self.SID, '--mcp-config', './m.json', '--add-dir', '..', 'lib', '--', 'go')
        cwd, args, _ = self.log.read_text().splitlines()[-1].split('|')
        self.assertEqual(cwd, str(self.proj.resolve()))
        home = os.path.realpath(self.home)
        self.assertEqual(args, f'--resume {self.SID} --mcp-config {home}/m.json --add-dir '
                               f'{os.path.dirname(home)} {home}/lib -- go')

    def test_at_a_terminal_too_a_conversation_opens_in_its_own_folder(self):
        # There claudes keeps a session it can move at a limit, rather than exec claude.
        primary, terminal = os.openpty()
        try:
            r = subprocess.run([sys.executable, str(self.home / 'runner.py'), 'main', '--resume', self.SID],
                               env=self.env, cwd=self.home, stdin=terminal, stdout=terminal,
                               stderr=subprocess.PIPE, text=True, timeout=60)
        finally:
            os.close(terminal)
            os.close(primary)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('opening it there', r.stderr)
        cwd, args, run = self.log.read_text().splitlines()[-1].split('|')
        self.assertEqual((cwd, args), (str(self.proj.resolve()), f'--resume {self.SID}'))
        self.assertTrue(run.startswith(str(self.home / 'run')), run)

    def test_in_its_own_folder_claude_gets_the_arguments_as_typed(self):
        # So claude still says when it took a prompt for an option's value.
        self.claudes('--add-dir', '../lib', 'fix it')
        self.assertEqual(self.log.read_text().splitlines()[-1].split('|')[1], '--add-dir ../lib fix it')

    def test_at_a_terminal_a_deleted_folder_is_refused_with_a_reason(self):
        gone = self.home / 'gone'
        gone.mkdir()
        primary, terminal = os.openpty()
        try:
            r = subprocess.run(['/bin/sh', '-c', 'cd "$1" && rmdir "$1" && shift && exec "$@"', 'sh', str(gone),
                                sys.executable, str(self.home / 'runner.py'), 'main'],
                               env=self.env, stdin=terminal, stdout=terminal, stderr=subprocess.PIPE,
                               text=True, timeout=60)
        finally:
            os.close(terminal)
            os.close(primary)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn('the folder this runs in is gone', r.stderr)
        self.assertNotIn('Traceback', r.stderr)

    def test_a_conversation_opens_in_its_own_folder_even_from_a_deleted_one(self):
        gone = self.home / 'gone'
        gone.mkdir()
        r = subprocess.run(['/bin/sh', '-c', 'cd "$1" && rmdir "$1" && shift && exec "$@"', 'sh', str(gone),
                            sys.executable, str(self.home / 'runner.py'), 'main', '--resume', self.SID],
                           env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.log.read_text().splitlines()[-1].split('|')[0], str(self.proj.resolve()))


class TestAutoswitch(Home):
    """Accounts whose autoswitch is off: claudes never picks one by itself; used when named."""

    def setUp(self):
        super().setUp()
        self.add_account('bob', 'tok-bob')
        self.add_account('cat', 'tok-cat')
        now = time.time()
        for token, week_reset in (('tok-ali', 3), ('tok-bob', 1), ('tok-cat', 2)):
            self.server.bodies[token] = usage_body(10, 10, now + 3600, now + week_reset * 86400)

    def run_main(self, *argv):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.c.main(list(argv))
        return out.getvalue()

    def picked(self):
        accts = self.c.accounts()
        return self.c.pick(self.c.automatic(accts), self.c.readings(accts)).name

    def test_a_manual_account_is_left_out_until_it_is_automatic_again(self):
        self.assertEqual(self.picked(), 'bob')             # its week resets first
        self.assertIn('autoswitch off for bob', self.run_main('autoswitch', 'off', 'bo'))
        self.assertEqual(self.picked(), 'cat')
        bob = next(line for line in self.run_main('ls').splitlines() if line.startswith('bob '))
        self.assertEqual(bob.split()[1], 'off')             # its AUTOSWITCH column
        self.assertNotIn('next', bob)
        self.assertIn('autoswitch on for bob', self.run_main('autoswitch', 'on', 'bob'))
        self.assertEqual(self.picked(), 'bob')

    def test_being_manual_or_refused_follows_an_account_named_after_its_email_and_goes_with_it(self):
        self.run_main('autoswitch', 'off', 'bob')
        self.c.refuse('bob', 'org')
        self.run_main('setup')                       # bob goes by bob@example.com now
        self.assertEqual(self.c.manual_accounts(), {'bob@example.com'})
        self.assertEqual(self.c.refusal(self.c.load_usage('bob@example.com')), 'org')
        self.assertFalse(self.c.refusal_path('bob').exists())
        self.fake.write_text('#!/bin/bash\nexit 0\n')
        sys_stdin, sys.stdin = sys.stdin, io.StringIO()
        try:
            self.run_main('rm', 'bob@')
        finally:
            sys.stdin = sys_stdin
        self.assertEqual(self.c.manual_accounts(), set())
        self.assertFalse(self.c.refusal_path('bob@example.com').exists())

    def refused(self, *argv):
        """What claudes says when `claudes ARGV` starts nothing."""
        with mock.patch.object(self.c, 'launch', side_effect=AssertionError('launched')), \
                redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
            self.c.cmd_run(list(argv))
        return err.getvalue()

    def test_a_session_starts_on_an_automatic_account_unless_a_manual_one_is_named(self):
        self.run_main('autoswitch', 'off', 'bob')
        self.assertEqual(self.started_on('-c'), ('cat', ['-c'], False))
        self.assertEqual(self.started_on('bob', '-c'), ('bob', ['-c'], True))

    def test_a_session_started_by_name_knows_the_account_it_was_named_for(self):
        made = []

        class Session:
            def __init__(self, kept, choices, named=None):
                made.append(named)

            def run(self, acc, args, cwd=None, sid=None):
                return 0
        terminal = mock.Mock(isatty=lambda: True)          # so claudes keeps a session
        with mock.patch.object(self.c, 'Session', Session), mock.patch.object(self.c, 'claude_cli'), \
                mock.patch.object(self.c.sys, 'stdin', terminal), mock.patch.object(self.c.sys, 'stdout', terminal):
            self.c.claude_cli.return_value = None
            for named in (True, False):
                self.c.launch(self.account('bob'), ['go'], named)
        self.assertEqual([n and n.name for n in made], ['bob', None])

    def test_with_every_account_manual_claudes_asks_for_one_by_name(self):
        for name in ('ali', 'bob', 'cat'):
            self.run_main('autoswitch', 'off', name)
        self.assertIn('autoswitch is off for every account', self.refused())

    def test_at_a_limit_claudes_names_a_manual_account_with_room(self):
        self.run_main('autoswitch', 'off', 'bob')
        now = time.time()
        for token in ('tok-ali', 'tok-cat'):
            self.server.bodies[token] = usage_body(100, 10, now + 3600, now + 86400)
        self.started_on('--resume', 'S1')
        self.assertIn('every account with autoswitch on is at a limit: starting on ', self.said)
        self.assertIn('bob has room, with its autoswitch off: `claudes bob --resume S1` starts there',
                      self.said)
        self.server.bodies['tok-bob'] = usage_body(100, 10, now + 3600, now + 86400)
        self.c.usage_path('bob').unlink()                  # not the reading of a moment ago
        self.started_on()
        self.assertNotIn('has room, with its autoswitch off', self.said)
        self.server.bodies.pop('tok-bob')                  # no reading says nothing of its room
        self.c.usage_path('bob').unlink()
        self.started_on()
        self.assertNotIn('has room, with its autoswitch off', self.said)
        for end in (lambda: self.c.block('bob', time.time() - 1, 'usage limit'),
                    lambda: self.c.refuse('bob', 'billing', time.time() - 1)):
            end()                                          # nor does what one that ended left
            self.started_on()
            self.assertNotIn('has room, with its autoswitch off', self.said)
            self.c.usage_path('bob').unlink(missing_ok=True)
            self.c.unrefuse('bob')

    def test_with_every_automatic_account_at_a_limit_a_session_starts_on_the_one_with_room_first(self):
        now = time.time()
        for token, five_reset in (('tok-ali', 3600), ('tok-bob', 600), ('tok-cat', 1800)):
            self.server.bodies[token] = usage_body(100, 10, now + five_reset, now + 86400)
        self.assertEqual(self.started_on('--resume', 'S1'), ('bob', ['--resume', 'S1'], False))
        self.assertIn(f'every account is at a limit: starting on bob, which has room again at '
                      f'{self.c.fmt_time(now + 600)}; a turn its limit stops waits for room', self.said)
        self.assertIn('← next', self.ls_row('bob'))            # where `ls` says the next one starts
        self.started_on('-p', 'go', session=False)             # claude alone, which ends at the limit
        self.assertIn(f'starting on bob, which has room again at {self.c.fmt_time(now + 600)}', self.said)
        self.assertNotIn('waits', self.said)

    def test_a_session_started_by_name_at_a_limit_is_told_what_a_stop_there_does(self):
        self.server.bodies['tok-ali'] = usage_body(100, 10, time.time() + 3600, time.time() + 86400)
        self.started_on('ali')
        self.assertIn('ali is at a limit; starting there anyway; a turn its limit stops goes on where there is '
                      'room, or waits for it', self.said)
        self.started_on('ali', '-p', 'go', session=False)
        self.assertNotIn('a turn its limit stops', self.said)

    def test_a_manual_account_whose_login_expired_is_not_said_to_have_room_by_its_last_reading(self):
        self.run_main('autoswitch', 'off', 'bob')
        now = time.time()
        for token in ('tok-ali', 'tok-cat'):
            self.server.bodies[token] = usage_body(100, 10, now + 3600, now + 86400)
        self.started_on('--resume', 'S1')
        self.assertIn('bob has room, with its autoswitch off', self.said)
        self.login(self.accounts_dir / 'bob', 'tok-bob', expires_in=-60)    # its seat may have gone since
        self.started_on('--resume', 'S1')
        self.assertNotIn('bob has room', self.said)

    def test_with_no_reset_known_a_session_starts_on_the_first_account(self):
        for token in ('tok-ali', 'tok-bob', 'tok-cat'):
            self.server.bodies[token] = usage_body(100, 10, None, time.time() + 86400)
        self.assertEqual(self.started_on()[0], 'ali')
        self.assertIn('every account is at a limit: starting on ali; a turn its limit stops waits', self.said)

    def test_with_every_automatic_account_unavailable_nothing_starts_and_claudes_says_why(self):
        self.run_main('autoswitch', 'off', 'cat')
        now = time.time()
        self.server.bodies['tok-ali'] = usage_body(100, 10, now + 3600, now + 86400)
        self.server.seatless.add('tok-bob')                 # its organization took its seat away
        self.server.statuses['tok-bob'] = 429
        self.assertEqual(self.started_on()[0], 'ali')       # at a limit, but there is one to wait for
        self.assertIn('every account with autoswitch on is at a limit or unavailable (bob has no seat '
                      'in its organization): starting on ali', self.said)
        self.c.refuse('ali', 'billing', time.time() + 600)     # no turn there before it is tried again
        self.assertIn('every account with autoswitch on is unavailable: ali met a billing error, bob has no '
                      'seat in its organization. `claudes ACCOUNT` starts on one anyway', self.refused())
        (self.shared / '.credentials.json').unlink()
        err = self.refused()
        self.assertIn('every account with autoswitch on is unavailable: ali is not logged in, bob has no '
                      'seat in its organization. `claudes ACCOUNT` starts on one anyway (`claudes ls` says '
                      'what each account needs). cat has room, with its autoswitch off', err)

    def test_a_name_left_manual_by_an_account_long_gone_does_not_stick_to_a_new_one(self):
        self.c.write_json(self.c.STATE / 'manual.json', ['bob@example.com'])   # its folder deleted by hand
        self.run_main('setup')                       # bob, automatic, goes by bob@example.com now
        self.assertEqual(self.c.manual_accounts(), set())

    def test_commands_are_not_account_names(self):
        for name in ('autoswitch', 'ls', 'hook'):
            with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                self.c.check_name(name, [])


@unittest.skipUnless(sys.platform == 'darwin' and os.environ.get('CLAUDES_TEST_KEYCHAIN'),
                     'macOS, with CLAUDES_TEST_KEYCHAIN=1 to use its real keychain')
class TestRealKeychain(unittest.TestCase):
    """macOS's own security, on throwaway items in the default keychain."""

    def setUp(self):
        spec = importlib.util.spec_from_file_location('claudes', TOOL)
        self.c = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.c)
        self.names = [f'claudes test {os.getpid()} {n}' for n in ('short', 'long', 'moved')]

    def tearDown(self):
        for name in self.names:
            self.c.keychain_delete(name)

    def test_an_item_is_written_found_read_and_deleted(self):
        c = self.c
        for name, password in zip(self.names, (b'{"claudeAiOauth": {}}', b'{"x": "%s"}' % (b'y' * 3000))):
            self.assertIsNone(c.keychain_find(name))
            self.assertTrue(c.keychain_write(name, password))      # -i on stdin, then argv
            found = c.keychain_find(name)
            self.assertIsNotNone(found)
            self.assertTrue(c.keychain_file(found).startswith('/'), found)
            self.assertRegex(found, r'"mdat"<timedate>=\S+ +"\d{14}Z')     # what an import reads
            self.assertEqual(c.keychain_read(name), password)
            self.assertTrue(c.keychain_write(name, password + b' '))    # -U replaces it
            self.assertEqual(c.keychain_read(name), password + b' ')
            self.assertTrue(c.keychain_write(self.names[2], password, c.keychain_file(found)))
            self.assertEqual(c.keychain_read(self.names[2]), password)
            self.assertTrue(c.keychain_delete(name))
            self.assertIsNone(c.keychain_find(name))
            self.assertIsNone(c.keychain_read(name))
            self.assertTrue(c.keychain_delete(name))                 # already gone is gone


class TestAccounts(Home):
    def test_names_and_unique_prefixes_find_accounts(self):
        self.add_account('ai-agent@example.com', 'tok-x')
        accts = self.c.accounts()
        self.assertEqual([a.name for a in accts], ['ali', 'ai-agent@example.com'])
        self.assertTrue(accts[0].default)
        self.assertEqual(self.c.one_account(accts, 'ai-').name, 'ai-agent@example.com')
        self.assertEqual(self.c.one_account(accts, 'ALI').name, 'ali')
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            self.c.one_account(accts, 'a')

    def test_a_name_that_would_be_read_as_something_else_is_refused(self):
        for bad in ('ls', '-x', '.hidden', 'a/b', ' padded', 'ALI'):
            with self.assertRaises(SystemExit, msg=bad), redirect_stderr(io.StringIO()):
                self.c.check_name(bad, self.c.accounts())
        self.c.check_name('dana', self.c.accounts())

    def test_an_account_goes_by_its_email_and_takes_no_name(self):
        self.add_account('bob', 'tok-bob')                  # not named after its email yet
        self.server.bodies['tok-bob'] = usage_body(10, 20)  # with a reading, as most have
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.c.cmd_ls([])
        header, ali, bob = out.getvalue().splitlines()
        self.assertEqual(header.split(), ['ACCOUNT', 'AUTOSWITCH', '5-HOUR', 'WEEKLY'])
        self.assertIn('logged in as bob@example.com: `claudes setup` names it so', bob)
        self.assertIn('10%', bob)
        for argv, says in ((['add', 'bob'], 'takes no name'), (['setup', 'bob'], 'takes no name'),
                           (['autoswitch', 'bob'], 'usage: claudes autoswitch on|off ACCOUNT')):
            with redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit, msg=argv):
                self.c.main(argv)
            self.assertIn(says, err.getvalue())

    def test_setup_names_every_account_after_its_email_its_usage_along(self):
        self.add_account('bob', 'tok-bob')                  # not named after its email yet
        self.add_account('cat', 'tok-cat', email='ali@example.com')      # the same login twice
        self.c.save_usage('bob', {'at': 1, 'source': 'live'})
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.c.cmd_setup([])
        self.assertEqual([a.name for a in self.c.accounts()], ['ali@example.com', 'bob@example.com', 'cat'])
        self.assertTrue(self.c.accounts()[0].default)
        self.assertIn('ali is now ali@example.com', out.getvalue())
        self.assertIn('bob is now bob@example.com', out.getvalue())
        self.assertIn('cat keeps its name: there is already an account named ali@example.com', err.getvalue())
        self.assertIsNotNone(self.c.load_usage('bob@example.com'))
        self.assertIsNone(self.c.load_usage('bob'))
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.c.cmd_ls([])
        cat = next(line for line in out.getvalue().splitlines() if line.startswith('cat '))
        self.assertIn('logged in as ali@example.com, but keeps its name', cat)
        self.assertNotIn('claudes setup', cat)

    def test_setup_names_a_chain_of_accounts_in_one_run(self):
        self.add_account('old', 'tok-old', email='x@example.com')
        self.add_account('x@example.com', 'tok-x', email='y@example.com')     # /login took it to y
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            self.assertEqual(self.c.cmd_setup([]), 0)
        self.assertEqual([a.name for a in self.c.accounts()], ['ali@example.com', 'x@example.com', 'y@example.com'])
        self.assertEqual(self.account('x@example.com').login()['claudeAiOauth']['accessToken'], 'tok-old')
        self.assertEqual(self.account('y@example.com').login()['claudeAiOauth']['accessToken'], 'tok-x')
        self.assertEqual(err.getvalue(), '')

    def test_logins_swapped_keep_their_names_and_ls_says_why(self):
        self.add_account('a@example.com', 'tok-a', email='b@example.com')
        self.add_account('b@example.com', 'tok-b', email='a@example.com')
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            self.c.cmd_setup([])
        self.assertIn('a@example.com keeps its name: there is already an account named b@example.com', err.getvalue())
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.c.cmd_ls([])
        a = next(line for line in out.getvalue().splitlines() if line.startswith('a@example.com '))
        self.assertIn('logged in as b@example.com, but keeps its name: there is already an account named '
                      'b@example.com', a)
        self.assertNotIn('claudes setup', a)

    def test_plain_claude_logged_in_to_an_added_account_is_told_apart_from_it(self):
        (self.accounts_dir / 'ali').unlink()               # setup ran before plain claude logged in
        self.add_account('ali@example.com', 'tok-ali2', email='ali@example.com')
        for token in ('tok-ali', 'tok-ali2'):
            self.server.bodies[token] = usage_body(10, 20)
        accts = self.c.accounts()
        self.assertEqual([(a.name, a.default) for a in accts], [('default', True), ('ali@example.com', False)])
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.c.cmd_ls([])
        default = next(line for line in out.getvalue().splitlines() if line.startswith('default '))
        self.assertIn('logged in as ali@example.com, but keeps its name: there is already an account '
                      'named ali@example.com', default)
        self.assertFalse(self.c.one_account(accts, 'ali@example.com').default)
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            self.c.cmd_setup([])
        self.assertIn('default keeps its name: there is already an account named ali@example.com', err.getvalue())

    def test_an_account_not_yet_named_after_its_email_is_found_by_it(self):
        self.add_account('work', 'tok-work', email='w@example.com')          # not named after its email yet
        for word in ('w@example.com', 'w@example.c', 'work'):
            self.assertEqual(self.started_on(word, '-c'), ('work', ['-c'], True), word)
        self.add_account('w@example.com.au', 'tok-au', email='w@example.com.au')
        self.assertEqual(self.started_on('w@example.com', '-c')[0], 'work')   # in full, before a start

    def test_a_claude_command_goes_to_claude_though_an_email_starts_with_it(self):
        self.add_account('mcpherson@example.com', 'tok-m', email='mcpherson@example.com')
        self.add_account('rchen@example.com', 'tok-r', email='rchen@example.com')
        self.fake.write_text(f"#!/bin/bash\ncat <<'EOF'\n{HELP}EOF\n")
        self.assertEqual(self.started_on('mcp', 'list')[1:], (['mcp', 'list'], False))
        self.assertEqual(self.started_on('rc')[1:], (['rc'], False))     # remote-control, unlisted
        self.assertEqual(self.started_on('mcph', 'list'), ('mcpherson@example.com', ['list'], True))

    def test_an_email_a_login_replaced_finds_no_account(self):
        self.add_account('x@example.com', 'tok-x', email='y@example.com')     # /login made it y
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.c.cmd_setup([])
        self.fake.write_text('#!/bin/bash\nexit 0\n')
        for argv in (['rm', 'x@example.com'], ['autoswitch', 'off', 'x@example.com']):
            with redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit, msg=argv):
                self.c.main(argv)
            self.assertIn("'x@example.com' is no account", err.getvalue())
        self.assertTrue((self.accounts_dir / 'y@example.com').is_dir())
        self.assertEqual(self.c.manual_accounts(), set())
        # Plain claude logged in to another login: its link takes that name.
        self.write_config(self.home / '.claude.json', 'zed@example.com', {})
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.c.cmd_setup([])
        self.assertEqual(self.c.matching(self.c.accounts(), 'ali@example.com'), ([], 'start'))
        self.assertTrue((self.accounts_dir / 'zed@example.com').is_symlink())

    def test_ls_says_what_setup_does_with_each_name(self):
        self.add_account('old', 'tok-old', email='x@example.com')
        self.add_account('x@example.com', 'tok-x', email='y@example.com')     # a chain: x frees for old
        self.add_account('bob', 'tok-bob')
        self.add_account('bob2', 'tok-bob2', email='bob@example.com')        # one login twice
        self.add_account('carl', 'tok-carl')
        (self.accounts_dir / 'carl@example.com').write_text('')              # something in the way
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.c.cmd_ls([])
        rows = {line.split()[0]: line for line in out.getvalue().splitlines()[1:]}
        for name in ('ali', 'old', 'x@example.com', 'bob'):
            self.assertIn('`claudes setup` names it so', rows[name], name)
        self.assertIn('logged in as bob@example.com, but keeps its name: there is already an account '
                      'named bob@example.com', rows['bob2'])
        self.assertIn('logged in as carl@example.com, but keeps its name: ~/.claude-accounts/'
                      'carl@example.com is in the way', rows['carl'])
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            self.c.cmd_setup([])
        self.assertEqual(sorted(a.name for a in self.c.accounts()),
                         ['ali@example.com', 'bob2', 'bob@example.com', 'carl', 'x@example.com', 'y@example.com'])
        self.assertIn('bob2 keeps its name: there is already an account named bob@example.com', err.getvalue())
        self.assertIn('carl keeps its name: ~/.claude-accounts/carl@example.com is in the way', err.getvalue())

    def test_an_empty_word_names_no_account_by_a_missing_email(self):
        self.add_account('bob@example.com', 'tok-b', email='bob@example.com')
        (self.accounts_dir / 'nologin@example.com').mkdir()
        (self.accounts_dir / 'nologin@example.com' / '.claude.json').write_text('{}')
        self.assertEqual(self.c.matching(self.c.accounts(), '')[1], 'start')

    def test_rm_asks_by_the_accounts_email_once(self):
        self.add_account('bob@example.com', 'tok-bob', email='bob@example.com')
        self.add_account('work', 'tok-w', email='w@example.com')
        asked = []
        with mock.patch.object(self.c.sys, 'stdin', mock.Mock(isatty=lambda: True)), \
                mock.patch('builtins.input', side_effect=lambda q: asked.append(q) or 'n'):
            for name in ('bob@', 'work'):
                with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                    self.c.cmd_rm([name])
        self.assertEqual(asked, ['Log out bob@example.com and delete its folder? [y/N] ',
                                 'Log out work (w@example.com) and delete its folder? [y/N] '])

    def test_setup_leaves_an_account_with_sessions_open_as_it_is(self):
        d = self.add_account('bob', 'tok-bob')
        p = subprocess.Popen([str(self.fake)], env={**self.env, 'FAKE_MODE': 'sleep', 'CLAUDE_CONFIG_DIR': str(d)})
        try:
            deadline = time.time() + 10
            while d.resolve() not in {x for _, x in self.c.claude_processes().values()} and time.time() < deadline:
                time.sleep(0.1)
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
                self.c.cmd_setup([])
        finally:
            p.kill()
            p.wait()
        self.assertIn('bob is logged in as bob@example.com, but has sessions open', err.getvalue())
        self.assertTrue(d.is_dir())

    def test_an_account_left_as_it_is_whose_name_another_took_meanwhile_is_told_that(self):
        bob = self.add_account('bob', 'tok-bob')                         # with sessions open
        self.add_account('bob2', 'tok-bob2', email='bob@example.com')    # one login twice
        with mock.patch.object(self.c, 'claude_processes', return_value={7: (1, bob.resolve())}), \
                redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            self.assertEqual(self.c.cmd_setup([]), 0)
        self.assertIn('bob2 is now bob@example.com', out.getvalue())
        self.assertIn('bob keeps its name: there is already an account named bob@example.com', err.getvalue())
        self.assertNotIn('has sessions open', err.getvalue())           # closing them would not help

    def test_the_default_account_cannot_be_removed(self):
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            self.c.cmd_rm(['ali'])
        self.assertTrue((self.shared / '.credentials.json').exists())

    def test_removing_an_account_leaves_what_its_links_point_to(self):
        d = self.add_account('bob', 'tok-bob')
        self.c.reconcile(self.account('bob'))
        self.fake.write_text('#!/bin/bash\nexit 0\n')
        sys_stdin, sys.stdin = sys.stdin, io.StringIO()      # not a terminal: no question asked
        try:
            with redirect_stdout(io.StringIO()):
                self.c.cmd_rm(['bob'])
        finally:
            sys.stdin = sys_stdin
        self.assertFalse(d.exists())
        self.assertTrue((self.shared / 'projects').is_dir())
        self.assertTrue((self.shared / 'settings.json').exists())

    def test_a_new_account_starts_from_the_shared_settings_without_another_login(self):
        acc = self.c.Account('new', (self.accounts_dir / 'new').resolve(), False)
        (self.accounts_dir / 'new').mkdir()
        cfg = json.loads((self.home / '.claude.json').read_text())
        cfg.update(cachedGrowthBookFeatures={'x': 1}, primaryApiKey='sk-ant-...', hasCompletedOnboarding=True)
        (self.home / '.claude.json').write_text(json.dumps(cfg))
        self.c.seed_config(acc, self.c.accounts())
        seeded = json.loads((self.accounts_dir / 'new' / '.claude.json').read_text())
        self.assertNotIn('oauthAccount', seeded)
        self.assertNotIn('primaryApiKey', seeded)
        self.assertNotIn('cachedGrowthBookFeatures', seeded)
        self.assertTrue(seeded['hasCompletedOnboarding'])
        self.assertEqual(seeded['projects'], {'/w': {'hasTrustDialogAccepted': True}})

    def test_a_renamed_account_takes_its_own_refusal_and_usage_and_none_left_under_its_new_name(self):
        for gone in ('bob@example.com', 'cat@example.com', 'dan@example.com'):     # refused, read, deleted
            self.add_account(gone, f'tok-{gone}', email=gone)
            self.c.refuse(gone, 'org')
            self.c.save_usage(gone, {'at': time.time(), 'source': 'live', 'limits': []})
            shutil.rmtree(self.accounts_dir / gone)
        self.add_account('bob', 'tok-bob')                      # the same logins, in folders named otherwise
        self.add_account('cat', 'tok-cat')
        self.add_account('dan', 'tok-dan')
        dans = self.c.save_usage('dan', {'at': 2.0, 'source': 'live', 'limits': []})     # read, never refused
        own = self.c.refuse('cat', 'verify')['refused']
        reading = {'at': 1.0, 'source': 'live', 'five_hour': {'pct': 30.0, 'resets_at': None}}
        self.c.save_usage('cat', reading)
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.c.cmd_setup([])                                # names each after its email
        self.assertEqual([a.name for a in self.c.accounts()],
                         ['ali@example.com', 'bob@example.com', 'cat@example.com', 'dan@example.com'])
        self.assertIsNone(self.c.load_usage('bob@example.com'))
        self.assertEqual(self.c.load_usage('cat@example.com'), {**reading, 'refused': own})
        self.assertEqual(self.c.load_usage('dan@example.com'), dans)
        self.assertEqual([self.c.load_usage(name) for name in ('bob', 'cat', 'dan')], [None, None, None])

    def test_a_refusal_ends_once_its_folder_holds_another_login_than_the_one_it_names(self):
        bob = self.add_account('bob', 'tok-bob')
        now = time.time()
        self.server.bodies['tok-ali'] = usage_body(100, 10, now + 3600, now + 86400)   # at its limit
        self.server.bodies['tok-bob'] = usage_body(10, 10, now + 3600, now + 86400)
        team = {'emailAddress': 'bob@example.com', 'accountUuid': 'u-bob', 'organizationUuid': 'o-team'}
        carl = {'emailAddress': 'carl@example.com', 'accountUuid': 'u-carl', 'organizationUuid': 'o-team'}
        cases = (       # the login refused (None: by a claudes before this), the login now, whether it holds
            ({'emailAddress': 'bob@example.com'}, {'emailAddress': 'carl@example.com'}, False),
            (team, {**team, 'organizationUuid': 'o-own'}, False),      # its email, in another organization
            (team, carl, False),                                      # another account, in its organization
            (team, None, True),                                       # no login named: none other
            (team, {**team, 'displayName': 'Bob'}, True),              # the same login, its profile updated
            (None, {'emailAddress': 'carl@example.com'}, True))
        for refused, now_in, holds in cases:
            with self.subTest(refused=refused, now_in=now_in):
                (bob / '.claude.json').write_text(json.dumps({'oauthAccount': refused or team}))
                rec = self.c.refuse('bob', 'hold')['refused']
                if refused is None:
                    self.c.write_json(self.c.refusal_path('bob'), {k: rec[k] for k in ('kind', 'since')})
                (bob / '.claude.json').write_text(json.dumps({'oauthAccount': now_in}))
                self.assertEqual(self.started_on()[0], 'ali' if holds else 'bob')    # bob's reading has room
                self.assertEqual(self.c.refusal_path('bob').exists(), holds)
                self.c.unrefuse('bob')

    def test_a_refusal_the_login_now_in_its_folder_meets_stands_as_readings_ends_the_one_before(self):
        bob = self.add_account('bob', 'tok-bob')
        self.server.bodies['tok-bob'] = usage_body(10, 10)
        team = {'emailAddress': 'bob@example.com', 'accountUuid': 'u-bob', 'organizationUuid': 'o-team'}
        carl = {'emailAddress': 'carl@example.com', 'accountUuid': 'u-carl', 'organizationUuid': 'o-team'}
        (bob / '.claude.json').write_text(json.dumps({'oauthAccount': team}))
        self.c.refuse('bob', 'org')
        (bob / '.claude.json').write_text(json.dumps({'oauthAccount': carl}))      # /login
        real = self.c.drop_refusal

        def drop_refusal(name, was):        # carl's session meets a hold as readings ends bob's refusal
            self.c.refuse(name, 'hold')
            return real(name, was)
        with mock.patch.object(self.c, 'drop_refusal', drop_refusal):
            self.c.readings(self.c.accounts(), fresh=0)
        held = self.c.load_usage('bob')['refused']
        self.assertEqual((held['kind'], held['login']), ('hold', 'u-carl/o-team'))
        # It ends a refusal only as the account holds it still.
        self.assertEqual(self.c.refusal(self.c.drop_refusal('bob', {**held, 'kind': 'org'})), 'hold')
        self.assertIsNone(self.c.refusal(self.c.drop_refusal('bob', held)))

    def test_a_refusal_begins_when_the_login_in_its_folder_meets_it_not_when_another_one_did(self):
        bob = self.add_account('bob', 'tok-bob')
        team = {'emailAddress': 'bob@example.com', 'accountUuid': 'u-bob', 'organizationUuid': 'o-team'}
        carl = {'emailAddress': 'carl@example.com', 'accountUuid': 'u-carl', 'organizationUuid': 'o-team'}
        (bob / '.claude.json').write_text(json.dumps({'oauthAccount': team}))
        clock = mock.Mock(wraps=time)
        clock.time.return_value = 1000.0
        with mock.patch.object(self.c, 'time', clock):
            self.c.refuse('bob', 'org')
            clock.time.return_value = 5000.0
            self.assertEqual(self.c.refuse('bob', 'org')['refused']['since'], 1000.0)    # met again
            (bob / '.claude.json').write_text(json.dumps({'oauthAccount': carl}))      # /login
            r = self.c.refuse('bob', 'org')['refused']
        self.assertEqual((r['since'], r['login']), (5000.0, 'u-carl/o-team'))

    def test_a_rename_keeps_a_refusal_only_while_the_folder_holds_the_login_it_was_recorded_for(self):
        self.add_account('bob', 'tok-bob')
        now = time.time()
        self.server.bodies['tok-ali'] = usage_body(100, 10, now + 3600, now + 86400)   # at its limit
        self.server.bodies['tok-bob'] = usage_body(10, 10, now + 3600, now + 86400)
        self.c.refuse('bob', 'hold')
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.c.cmd_setup([])                        # bob goes by the email of the login it holds
        self.assertEqual(self.started_on()[0], 'ali@example.com')
        self.write_config(self.accounts_dir / 'bob@example.com' / '.claude.json', 'carl@example.com', {})
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.c.cmd_setup([])                        # /login took it to carl, after whom it goes now
        self.assertEqual(self.started_on()[0], 'carl@example.com')


class TestSetup(Home):
    def settings(self):
        return json.loads((self.shared / 'settings.json').read_text())

    def setup_(self, *args):
        """What `claudes setup ARGS` prints; what it says on stderr goes in self.said."""
        out, err = io.StringIO(), io.StringIO()
        try:
            with redirect_stdout(out), redirect_stderr(err):
                self.c.cmd_setup(list(args))
        finally:
            self.said = err.getvalue()
        return out.getvalue()

    def test_setup_adds_the_status_line_and_hooks_once_however_often_it_runs(self):
        self.setup_()
        self.setup_()
        s = self.settings()
        self.assertRegex(s['statusLine']['command'], r'claudes(\.py)? statusline$')
        self.assertEqual([e['matcher'] for e in s['hooks']['StopFailure']],
                         ['rate_limit|billing_error|oauth_org_not_allowed|account_on_hold|'
                          'verification_required|authentication_failed'])
        self.assertEqual(len(s['hooks']['UserPromptSubmit']), 1)
        self.assertRegex(s['hooks']['UserPromptSubmit'][0]['hooks'][0]['command'], r'claudes(\.py)? hook$')

    def test_an_upgrade_brings_the_hooks_setup_put_in_up_to_date_at_the_next_start(self):
        self.setup_()
        s = self.settings()
        s['hooks']['StopFailure'][0]['matcher'] = 'rate_limit|billing_error'      # an older claudes'
        s['hooks']['PreToolUse'] = [{'matcher': 'Bash', 'hooks': [{'type': 'command', 'command': 'x'}]}]
        (self.shared / 'settings.json').write_text(json.dumps(s))
        self.started_on()
        now = self.settings()
        self.assertEqual([e['matcher'] for e in now['hooks']['StopFailure']], [self.c.SETTINGS_HOOKS[0][1]])
        self.assertEqual(now['hooks']['StopFailure'][0]['hooks'], s['hooks']['StopFailure'][0]['hooks'])
        self.assertEqual(now['hooks']['PreToolUse'], s['hooks']['PreToolUse'])
        self.assertEqual(now['hooks']['UserPromptSubmit'], s['hooks']['UserPromptSubmit'])

    def test_an_upgrade_keeps_the_command_setup_gave_the_hooks_and_leaves_hooks_up_to_date_alone(self):
        self.setup_()
        s = self.settings()
        for entries in s['hooks'].values():                 # set up by a claudes installed elsewhere
            entries[0]['hooks'][0]['command'] = '/opt/claudes/bin/claudes hook'
        s['hooks']['StopFailure'][0]['matcher'] = 'rate_limit|billing_error'
        (self.shared / 'settings.json').write_text(json.dumps(s))
        self.started_on()
        hooks = self.settings()['hooks']
        self.assertEqual(hooks['StopFailure'][0]['matcher'], self.c.SETTINGS_HOOKS[0][1])
        self.assertEqual({e[0]['hooks'][0]['command'] for e in hooks.values()},
                         {'/opt/claudes/bin/claudes hook'})
        before = (self.shared / 'settings.json').stat()
        self.started_on()
        after = (self.shared / 'settings.json').stat()
        self.assertEqual((after.st_ino, after.st_mtime_ns), (before.st_ino, before.st_mtime_ns))

    def test_hooks_setup_never_put_in_or_took_out_stay_out(self):
        self.started_on()
        self.assertEqual(self.settings(), {})
        self.setup_()
        self.setup_('--remove')
        removed = self.settings()
        self.started_on()
        self.assertEqual(self.settings(), removed)

    def test_setup_keeps_what_others_put_in_settings_and_remove_takes_out_only_its_own(self):
        theirs = {'type': 'command', 'command': 'my-status'}
        other = {'matcher': '', 'hooks': [{'type': 'command', 'command': 'notify-send done'}]}
        (self.shared / 'settings.json').write_text(json.dumps(
            {'model': 'opus', 'statusLine': theirs, 'hooks': {'StopFailure': [other]}}))
        self.setup_()
        s = self.settings()
        self.assertEqual((s['statusLine'], s['model']), (theirs, 'opus'))
        self.assertEqual(len(s['hooks']['StopFailure']), 2)
        self.setup_('--remove')
        self.assertEqual(self.settings(), {'model': 'opus', 'statusLine': theirs, 'hooks': {'StopFailure': [other]}})

    def test_remove_leaves_settings_as_they_were_before_setup(self):
        self.setup_()
        self.setup_('--remove')
        self.assertEqual(self.settings(), {})

    def test_setup_names_the_login_in_the_shared_folder_after_its_email(self):
        (self.accounts_dir / 'ali').unlink()
        self.assertEqual([a.name for a in self.c.accounts()], ['ali@example.com'])   # by email till then
        self.assertIn('ali@example.com is the login in ~/.claude', self.setup_())
        self.assertTrue((self.accounts_dir / 'ali@example.com').is_symlink())
        self.assertEqual([a.name for a in self.c.accounts()], ['ali@example.com'])
        self.assertTrue(self.c.accounts()[0].default)

    def test_setup_replaces_a_dangling_link_and_says_what_else_is_in_the_way(self):
        (self.accounts_dir / 'ali').unlink()
        spot = self.accounts_dir / 'ali@example.com'
        spot.symlink_to(self.home / 'moved-away' / '.claude')      # a home folder moved, say
        self.assertIn('ali@example.com is the login in ~/.claude', self.setup_())
        self.assertEqual(spot.resolve(), self.shared.resolve())
        spot.unlink()
        spot.write_text('')
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            self.assertEqual(self.c.cmd_setup([]), 0)
        self.assertIn('ali@example.com keeps its name: ~/.claude-accounts/ali@example.com is in the way',
                      err.getvalue())

    def test_a_hook_taken_out_by_hand_stays_out_and_the_others_are_brought_up_to_date(self):
        for out in ('UserPromptSubmit', 'StopFailure'):
            with self.subTest(taken_out=out):
                self.setup_('--remove')
                self.setup_()
                want = self.settings()
                del want['hooks'][out]                  # by hand, or with Claude Code's /hooks
                s = self.settings()
                del s['hooks'][out]
                for entry in s['hooks'].get('StopFailure', []):
                    entry['matcher'] = 'rate_limit|billing_error'       # as an older claudes put it
                (self.shared / 'settings.json').write_text(json.dumps(s))
                self.started_on()
                self.assertEqual(self.settings(), want)

    def test_settings_in_a_shape_setup_would_not_write_are_left_as_they_are_and_claudes_starts(self):
        self.setup_()
        # Beside the odd part, a claudes hook out of date: a refresh that read on past it would write.
        stale = {**self.settings()['hooks']['StopFailure'][0], 'matcher': 'rate_limit|billing_error'}
        cut_off = '{"hooks": {"StopFailure": ['                             # not JSON
        shapes = [cut_off, *map(json.dumps, (
            [], 'hooks', {'hooks': ['x']},                                  # not objects
            {'hooks': {'StopFailure': [stale], 'Stop': None}},              # an event's entries not a list
            {'hooks': {'StopFailure': [stale, 'x']}},                       # an entry not an object
            {'hooks': {'StopFailure': [stale, {'hooks': 'x'}]}},            # its hooks not a list
            {'hooks': {'StopFailure': [stale, {'hooks': [{'command': 7}]}]}}))]     # a command not text
        for text in shapes:
            with self.subTest(settings=text):
                (self.shared / 'settings.json').write_text(text)
                self.started_on()
                self.assertEqual((self.shared / 'settings.json').read_text(), text)

    def test_setup_on_settings_in_a_shape_it_cannot_read_says_what_to_fix_and_changes_nothing(self):
        hooks = ({'hooks': ['x']}, {'hooks': 'x'}, {'hooks': {'Stop': None}},
                 {'hooks': {'Stop': {'matcher': '', 'hooks': []}}},        # an event's entries not a list
                 {'hooks': {'Stop': ['notify-send done']}}, {'hooks': {'Stop': [{'hooks': 'x'}]}},
                 {'hooks': {'Stop': [{'hooks': [{'type': 'command', 'command': 7}]}]}})
        path = self.shared / 'settings.json'
        for text, what in ([('{"hooks": ', 'is not valid JSON')]
                           + [(json.dumps(h), "has hooks in a shape claudes can't read") for h in hooks]):
            for args in ((), ('--remove',)):
                with self.subTest(settings=text, args=args):
                    path.write_text(text)
                    with self.assertRaises(SystemExit):
                        self.setup_(*args)
                    self.assertIn(f'{path} {what}', self.said)
                    self.assertIn(f"fix it, then run `{shlex.join(['claudes', 'setup', *args])}` again",
                                  self.said)
                    self.assertEqual(path.read_text(), text)

    def test_setup_keeps_a_hook_taken_out_out_till_remove_and_setup_put_every_one_back(self):
        for out in (['UserPromptSubmit'], ['StopFailure', 'UserPromptSubmit']):
            with self.subTest(taken_out=out):
                self.setup_('--remove')
                self.setup_()
                s = self.settings()
                for event in out:
                    del s['hooks'][event]           # by hand, or with Claude Code's /hooks
                (self.shared / 'settings.json').write_text(json.dumps(s))
                said = self.setup_()    # as `claudes ls` asks, to name an account /login took elsewhere
                it = 'them' if len(out) > 1 else 'it'
                lost = ('no session moves at a limit or a refusal' if 'StopFailure' in out else
                        'a switched session reopens in the permission mode it started in')
                self.assertIn(f"kept claudes' hook out of {' and '.join(out)}, as you took {it} out, so "
                              f'{lost}: `claudes setup --remove`, then `claudes setup`, puts {it} back',
                              self.said)
                self.assertIn({1: '✓ status line and the StopFailure hook in ', 2: '✓ status line in '}[
                    len(out)] + str(self.shared / 'settings.json') + '\n', said)
                self.started_on()
                self.setup_()       # and every time after
                self.assertEqual(set(self.settings().get('hooks', {})),
                                 {'StopFailure', 'UserPromptSubmit'} - set(out))
        self.setup_('--remove')
        self.setup_()
        self.assertEqual(set(self.settings()['hooks']), {'StopFailure', 'UserPromptSubmit'})
        self.assertNotIn("kept claudes' hook", self.said)

    def test_a_record_of_the_events_claudes_put_its_hooks_on_is_read_as_far_as_it_can_be(self):
        self.setup_()
        s = self.settings()
        del s['hooks']['UserPromptSubmit']          # taken out by hand
        (self.shared / 'settings.json').write_text(json.dumps(s))
        for record in ({'StopFailure': 1}, [['x'], 'StopFailure', 'UserPromptSubmit']):
            with self.subTest(record=record):
                self.c.write_json(self.c.HOOKS_PUT, record)
                self.setup_()
                self.assertEqual(set(self.settings()['hooks']), {'StopFailure'})

    def test_an_upgrade_puts_its_hooks_on_an_event_it_adds_but_not_on_one_they_were_taken_off(self):
        later = (*self.c.SETTINGS_HOOKS, ('SessionStart', None))        # a later claudes'
        for hooks in (self.c.SETTINGS_HOOKS, later):
            with self.subTest(events=[e for e, _ in hooks]):
                self.setup_('--remove')
                self.setup_()
                s = self.settings()
                del s['hooks']['UserPromptSubmit']          # taken out by hand
                (self.shared / 'settings.json').write_text(json.dumps(s))
                self.c.HOOKS_PUT.unlink()                   # as a claudes from before that record left it
                with mock.patch.object(self.c, 'SETTINGS_HOOKS', hooks):
                    self.started_on()           # the upgrade's first start, straight from that one
                    self.assertEqual(set(self.settings()['hooks']), {e for e, _ in hooks} - {'UserPromptSubmit'})
                    self.started_on()
                    self.setup_()
                self.assertEqual(set(self.settings()['hooks']), {e for e, _ in hooks} - {'UserPromptSubmit'})
                self.assertIn("kept claudes' hook out of UserPromptSubmit, as you took it out", self.said)

    def test_settings_reset_or_left_bare_by_an_older_claudes_get_every_hook_back_at_setup(self):
        path = self.shared / 'settings.json'
        # Reset by hand, or by `setup --remove` of a claudes from before the record, which left it.
        for bare in (None, '{}', json.dumps({'model': 'opus'})):
            with self.subTest(settings=bare):
                self.setup_('--remove')
                self.setup_()
                if bare is None:
                    path.unlink()
                else:
                    path.write_text(bare)
                said = self.setup_()
                self.assertEqual(set(self.settings()['hooks']), {'StopFailure', 'UserPromptSubmit'})
                self.assertNotIn("kept claudes' hook", self.said)
                self.assertIn(f'✓ status line and hooks in {path}\n', said)
        # A status line left, the user's own, says the hooks were taken out: they stay out.
        theirs = {'type': 'command', 'command': 'my-status'}
        self.setup_('--remove')
        path.write_text(json.dumps({'statusLine': theirs}))
        self.setup_()
        path.write_text(json.dumps({'statusLine': theirs}))
        said = self.setup_()
        self.assertEqual(self.settings(), {'statusLine': theirs})
        self.assertIn("kept claudes' hook out of StopFailure and UserPromptSubmit, as you took them out",
                      self.said)
        self.assertNotIn(f'in {path}', said)
        self.setup_('--remove')         # which leaves the user's status line
        self.setup_()
        self.assertEqual(set(self.settings()['hooks']), {'StopFailure', 'UserPromptSubmit'})

    def test_with_no_record_only_a_setup_that_ran_keeps_out_the_hooks_it_finds_taken_out(self):
        path = self.shared / 'settings.json'
        self.setup_()
        s = self.settings()
        del s['hooks']                  # both taken out by hand, under a claudes from before the record
        path.write_text(json.dumps(s))
        self.c.HOOKS_PUT.unlink()
        said = self.setup_()
        self.assertNotIn('hooks', self.settings())
        self.assertIn("kept claudes' hook out of StopFailure and UserPromptSubmit", self.said)
        self.assertIn(f'✓ status line in {path}\n', said)
        # A status line of the user's own shows no setup: the first one puts every hook in.
        theirs = {'type': 'command', 'command': 'my-status'}
        path.write_text(json.dumps({'statusLine': theirs}))
        self.c.HOOKS_PUT.unlink()
        said = self.setup_()
        self.assertEqual(set(self.settings()['hooks']), {'StopFailure', 'UserPromptSubmit'})
        self.assertNotIn("kept claudes' hook", self.said)
        self.assertIn(f'✓ hooks in {path}\n', said)

    def test_setup_records_its_hooks_so_one_taken_out_after_it_stays_out_whatever_its_event(self):
        later = (*self.c.SETTINGS_HOOKS, ('SessionStart', None))        # one no claudes before the record had
        with mock.patch.object(self.c, 'SETTINGS_HOOKS', later):
            self.setup_()
            s = self.settings()
            del s['hooks']['SessionStart']
            (self.shared / 'settings.json').write_text(json.dumps(s))
            self.started_on()
        self.assertEqual(set(self.settings()['hooks']), {'StopFailure', 'UserPromptSubmit'})

    def test_a_claudes_that_lacks_an_event_leaves_its_hook_to_the_later_claudes_that_has_it(self):
        later = (*self.c.SETTINGS_HOOKS, ('SessionStart', None))
        every = {'StopFailure', 'UserPromptSubmit', 'SessionStart'}
        with mock.patch.object(self.c, 'SETTINGS_HOOKS', later):
            self.setup_()
        self.assertEqual(set(self.settings()['hooks']), every)
        self.started_on()       # this claudes, installed at another path, or the one gone back to
        self.assertEqual(set(self.settings()['hooks']), every - {'SessionStart'})
        with mock.patch.object(self.c, 'SETTINGS_HOOKS', later):
            self.started_on()
            self.assertEqual(set(self.settings()['hooks']), every)
            self.setup_()
        self.assertNotIn("kept claudes' hook", self.said)
        # The user takes it out: it stays out, whichever starts.
        s = self.settings()
        del s['hooks']['SessionStart']
        (self.shared / 'settings.json').write_text(json.dumps(s))
        self.started_on()
        with mock.patch.object(self.c, 'SETTINGS_HOOKS', later):
            self.started_on()
            self.setup_()
        self.assertEqual(set(self.settings()['hooks']), every - {'SessionStart'})
        self.assertIn("kept claudes' hook out of SessionStart, as you took it out", self.said)

    def test_a_start_and_a_setup_remove_at_once_leave_neither_hooks_nor_their_record(self):
        self.setup_()
        s = self.settings()
        s['hooks']['StopFailure'][0]['matcher'] = 'rate_limit|billing_error'      # the start rewrites it
        (self.shared / 'settings.json').write_text(json.dumps(s))
        real_read, real_flock = self.c.read_json, fcntl.flock
        waits, done = threading.Event(), []
        remover = threading.Thread(target=lambda: done.append(self.c.cmd_setup(['--remove'])))

        def flock(f, op):
            if threading.current_thread() is remover and Path(f.name).name == 'hooks.lock':
                try:
                    return real_flock(f, op | fcntl.LOCK_NB)
                except BlockingIOError:
                    waits.set()             # held by the start: it waits its turn
            return real_flock(f, op)

        def read(path):
            if Path(path) == self.c.HOOKS_PUT and remover.ident is None:
                remover.start()             # `claudes setup --remove` as the start reads the record
                while remover.is_alive() and not waits.wait(0.01):
                    pass
            return real_read(path)

        with mock.patch.object(fcntl, 'flock', flock), mock.patch.object(self.c, 'read_json', read), \
                redirect_stdout(io.StringIO()):
            self.started_on()
            remover.join()
        self.assertEqual(done, [0])
        self.assertNotIn('hooks', self.settings())
        self.assertFalse(self.c.HOOKS_PUT.exists())

    def test_a_status_line_whose_command_is_not_text_is_the_users_and_setup_keeps_it(self):
        path = self.shared / 'settings.json'
        for command in (['my-status', '--short'], 7, True, {'run': 'my-status'}):
            with self.subTest(command=command):
                theirs = {'type': 'command', 'command': command}
                path.write_text(json.dumps({'statusLine': theirs}))
                self.setup_()
                self.assertEqual(self.settings()['statusLine'], theirs)
                self.assertEqual(set(self.settings()['hooks']), {'StopFailure', 'UserPromptSubmit'})
                self.assertIn('kept your own status line', self.said)
                self.setup_('--remove')
                self.assertEqual(self.settings(), {'statusLine': theirs})

    def test_setup_that_cannot_write_says_which_file_and_how_to_go_on(self):
        path = self.shared / 'settings.json'
        real_write, real_unlink, real_lock = self.c.write_json, Path.unlink, self.c.hooks_lock
        full = OSError(errno.ENOSPC, 'No space left on device')
        for args in ((), ('--remove',)):
            for failing in (self.c.STATE / 'hooks.lock', path, self.c.HOOKS_PUT):
                with self.subTest(args=args, failing=failing.name):
                    self.setup_('--remove')
                    self.setup_()

                    def write(p, *a, **k):
                        if Path(p) == failing:
                            raise full
                        return real_write(p, *a, **k)

                    def unlink(p, *a, **k):
                        if p == failing:
                            raise full
                        return real_unlink(p, *a, **k)

                    def lock():
                        if failing.name == 'hooks.lock':
                            raise full
                        return real_lock()

                    with mock.patch.object(self.c, 'write_json', write), \
                            mock.patch.object(type(self.c.HOOKS_PUT), 'unlink', unlink), \
                            mock.patch.object(self.c, 'hooks_lock', lock), self.assertRaises(SystemExit):
                        self.setup_(*args)
                    self.assertIn(f"couldn't write {failing} (No space left on device): run "
                                  f"`{shlex.join(['claudes', 'setup', *args])}` again once it can be "
                                  'written', self.said)

    def test_a_start_that_cannot_make_the_hooks_lock_brings_them_up_to_date_and_starts(self):
        self.setup_()
        s = self.settings()
        s['hooks']['StopFailure'][0]['matcher'] = 'rate_limit|billing_error'      # an older claudes'
        (self.shared / 'settings.json').write_text(json.dumps(s))
        with mock.patch.object(self.c, 'hooks_lock', side_effect=OSError(errno.EROFS, 'Read-only file system')):
            self.assertEqual(self.started_on()[0], 'ali@example.com')
        self.assertEqual(self.settings()['hooks']['StopFailure'][0]['matcher'], self.c.SETTINGS_HOOKS[0][1])

    def test_the_accounts_folder_is_its_owners_alone_from_the_first_thing_written_in_it(self):
        mode = lambda: oct(self.accounts_dir.stat().st_mode & 0o777)
        old = os.umask(0o022)           # macOS's, say, under a home others may enter
        try:
            for first in ('setup', 'ls', 'start'):
                with self.subTest(first=first):
                    shutil.rmtree(self.accounts_dir)
                    {'setup': self.setup_, 'ls': lambda: self.ls_row('ali@example.com'),
                     'start': self.started_on}[first]()
                    self.assertEqual(mode(), oct(0o700))
            shutil.rmtree(self.accounts_dir)
            self.fake.write_text(f"#!/bin/bash\ncat <<'EOF'\n{HELP}EOF\n")
            self.assertTrue(self.c.claude_cli())        # its parse kept in .state, before any lock
            self.assertEqual(mode(), oct(0o700))
            self.accounts_dir.chmod(0o755)          # as an older claudes made it, run before setup
            self.assertIn('· made ~/.claude-accounts yours alone', self.setup_())
            self.assertEqual(mode(), oct(0o700))
            self.assertNotIn('yours alone', self.setup_())
        finally:
            os.umask(old)

    def test_hooks_a_full_disk_keeps_out_of_date_are_left_as_they_were_and_claudes_starts(self):
        self.setup_()
        s = self.settings()
        s['hooks']['StopFailure'][0]['matcher'] = 'rate_limit|billing_error'      # an older claudes'
        text = json.dumps(s)
        (self.shared / 'settings.json').write_text(text)
        with mock.patch.object(self.c, 'stage_json', side_effect=OSError(28, 'No space left on device')):
            self.started_on()
        self.assertEqual((self.shared / 'settings.json').read_text(), text)
        self.assertIn(f"couldn't bring claudes' hooks in {self.shared / 'settings.json'} up to date (No "
                      'space left on device): run `claudes setup`', self.said)


class TestImport(Home):
    def folder(self, name, email):
        d = self.home / name
        (d / 'projects').mkdir(parents=True)
        (d / 'projects' / f'{name}.jsonl').write_text('x')
        self.login(d, f'tok-{name}')
        self.write_config(d / '.claude.json', email, {})
        return d

    def add(self, *args):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return self.c.cmd_add(list(args))

    def test_a_config_folder_moves_in_as_an_account_named_after_its_login(self):
        d = self.folder('old', 'old@example.com')
        self.add('--from', str(d))
        new = self.accounts_dir / 'old@example.com'
        self.assertFalse(d.exists())
        self.assertTrue((new / '.credentials.json').exists())
        self.assertTrue((new / 'projects').is_symlink())
        self.assertEqual((self.shared / 'projects' / 'old.jsonl').read_text(), 'x')

    def test_a_folder_moved_in_starts_automatic_whatever_an_old_one_of_its_name_left(self):
        self.c.write_json(self.c.STATE / 'manual.json', ['old@example.com'])   # its folder deleted by hand
        self.add('--from', str(self.folder('old', 'old@example.com')))
        self.assertEqual(self.c.manual_accounts(), set())

    def test_a_folder_whose_config_names_no_login_email_is_refused(self):
        d = self.folder('anon', 'anon@example.com')
        (d / '.claude.json').write_text('{}')
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()) as err:
            self.c.cmd_add(['--from', str(d)])
        self.assertIn('names no login email', err.getvalue())
        self.assertTrue((d / '.credentials.json').exists())

    def test_a_folder_whose_login_is_already_an_account_is_refused(self):
        d = self.folder('again', 'ali@example.com')
        with self.assertRaises(SystemExit):
            self.add('--from', str(d))
        self.assertTrue(d.exists())

    def test_a_folder_with_a_session_open_is_refused(self):
        d = self.folder('busy', 'busy@example.com')
        p = subprocess.Popen([str(self.fake)], env={**self.env, 'FAKE_MODE': 'sleep', 'CLAUDE_CONFIG_DIR': str(d)})
        try:
            deadline = time.time() + 10
            while d.resolve() not in {x for _, x in self.c.claude_processes().values()} and time.time() < deadline:
                time.sleep(0.1)
            with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()) as err:
                self.c.cmd_add(['--from', str(d)])
            self.assertIn('has sessions open', err.getvalue())
            self.assertTrue(d.exists())
        finally:
            p.kill()
            p.wait()


if __name__ == '__main__':
    unittest.main()
