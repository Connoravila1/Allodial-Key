"""The holder's local app: the browser's way to your keys, with no extension.

  python3 -m authority.app --software-seed "MNEMONIC" [--software-seed ... per seed] [--port 47110]      tests only
  python3 -m authority.app --device serial:/dev/ttyACM0 [--home DIR] [--store keyring|files] [--wallet N] [--port 47110]

A site sends the browser to http://127.0.0.1:47110/authorize?context=..&challenge=..&action=signin|signup|contact
&return=URL[&address=..&sequence=..] (a plain link).  This app shows what is
being asked, in words, and signs only when the person presses Approve on that
page; it then answers with a form that POSTs the protocol body (docs/PROTOCOL.md
section 8) to the return URL.  Nothing is sent anywhere else.

The return rule (return_allowed).  The context is the site's name as the
browser sees it, and the body goes only to the one address the protocol
names for it, docs/PROTOCOL.md section 9:

  https://<context>/authority/v0/return/<action>

  - the context is "host" or "host:port";
  - the scheme is http if the host is 127.0.0.1 or localhost (local demos),
    and https otherwise;
  - the netloc (host[:port], no user info) equals the context, exactly; a
    port written in one and not the other differs;
  - the path is /authority/v0/return/ and the action asked for, with no
    query, no fragment and nothing else: the app never posts a signed answer
    to any other path of the site;
  - a context that cannot be a netloc (it holds "/" or "@") matches nothing.

Anything else gets an error page and nothing is signed.

Resisting another website.  Every page carries X-Frame-Options: DENY and CSP
frame-ancestors 'none' (no clickjacking); every request must name this app in
its Host header (no DNS rebinding); the authorize GET only shows a page and
never signs; signing happens on POST /approve only, which needs the
single-use random nonce embedded in the approval page (five minutes, tied to
the exact request shown, so a page on another site that never saw it cannot
approve, and cannot change what is approved); an Origin header, when present,
must be this app's own; Sec-Fetch-Site, when present, must be same-origin.

State.  Approving sign-up, sign-in or a contact address changes nothing the
holder keeps (no chain step, no new generation) except, at sign-up, the
record of the account at that site (public keys: the account is named by the
hash-based key too, which only the device can derive), kept with --device in
the CLI's protocol-N.json in --home.  The software holder starts at
generation 0, in memory.  With --device the
generation comes from the everyday key the CLI kept (the OS keyring, or with --store files
everyday-N.json in --home), and the device is
opened for each approval and closed after.
"""

import argparse
import base64
import hashlib
import html
import json
import os
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import keys as K
from . import protocol as P
from .holder import DeviceUnavailable, HolderError, SoftwareHolder
from .message import context_valid

PORT = 47110
NONCE_TTL = 300             # seconds
NONCES_MAX = 1000
URL_MAX = 2048
BODY_MAX = 4096
ACTIONS = ('signin', 'signup', 'contact')
LOCAL_HOSTS = ('127.0.0.1', 'localhost')
RETURN_PATH = P.PATH + 'return/'     # /authority/v0/return/
AUTOSUBMIT = 'document.forms[0].submit()'
AUTOSUBMIT_HASH = "'sha256-%s'" % base64.b64encode(hashlib.sha256(AUTOSUBMIT.encode()).digest()).decode()

STYLE = ('body{font-family:sans-serif;max-width:40em;margin:3em auto;padding:0 1em}'
         'button{font-size:1.1em;margin:.5em .5em 0 0;padding:.4em 1.2em}'
         'code{background:#eee;padding:.1em .3em}')


def scheme_for(context: str) -> str:
    """http on the computer itself (local demos), https for any other site."""
    host = urllib.parse.urlsplit('//' + context).hostname
    return 'http' if host in LOCAL_HOSTS else 'https'


def return_url(context: str, action: str) -> str:
    """The only address the app answers a site's request to."""
    if not (context_valid(context) and action in ACTIONS):
        raise ValueError('no return address')
    return f'{scheme_for(context)}://{context}{RETURN_PATH}{action}'


def return_allowed(context: str, url: str, action: str) -> bool:
    """The return rule above."""
    if not (isinstance(context, str) and context_valid(context) and isinstance(url, str) and action in ACTIONS
            and len(url) <= URL_MAX and all(0x21 <= ord(c) <= 0x7E for c in url)):
        return False
    try:
        u = urllib.parse.urlsplit(url)
        host = u.hostname
        u.port
    except ValueError:
        return False
    if u.scheme not in ('http', 'https') or not host or '@' in u.netloc:
        return False
    if u.scheme != scheme_for(context) or u.netloc != context:
        return False
    return url == return_url(context, action)


def origin_of(url: str) -> str:
    u = urllib.parse.urlsplit(url)
    return f'{u.scheme}://{u.netloc}'


def security_headers(csp_extra: str = "style-src 'unsafe-inline'; form-action 'self'") -> dict:
    return {'X-Frame-Options': 'DENY',
            'Content-Security-Policy': f"default-src 'none'; {csp_extra}; frame-ancestors 'none'; base-uri 'none'",
            # same-origin, not no-referrer: under no-referrer a browser sends "Origin: null" on the
            # approval page's own POST, which the origin check (rightly) refuses
            'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin', 'Cache-Control': 'no-store'}


def page(title: str, body: str) -> bytes:
    return (f'<!doctype html><html><head><meta charset="utf-8"><title>{html.escape(title)}</title>'
            f'<style>{STYLE}</style></head><body>{body}</body></html>').encode()


class HolderApp:
    """What the handler needs: a holder per approval, and the nonce table."""

    def __init__(self, make_holder, now=time.time):
        self.make_holder = make_holder      # () -> (holder, closer)
        self.now = now
        self.lock = threading.Lock()
        self.nonces = {}                    # nonce -> (expires, request)
        self.signing = threading.Lock()

    def issue(self, request: dict) -> str:
        with self.lock:
            t = self.now()
            for n in [n for n, (exp, _) in self.nonces.items() if exp < t]:
                del self.nonces[n]
            while len(self.nonces) >= NONCES_MAX:
                del self.nonces[next(iter(self.nonces))]
            n = os.urandom(32).hex()
            self.nonces[n] = (t + NONCE_TTL, request)
            return n

    def take(self, nonce):
        """The request for a nonce, once; None if unknown, used or expired."""
        with self.lock:
            entry = self.nonces.pop(nonce, None) if isinstance(nonce, str) else None
        if entry is None or entry[0] < self.now():
            return None
        return entry[1]

    def sign(self, request: dict) -> dict:
        info = {'context': request['context'], 'challenge': request['challenge'], 'cutoff': None}
        with self.signing:
            holder, close = self.make_holder()
            try:
                if request['action'] == 'signup':
                    return holder.signup(info, request['context'])
                if request['action'] == 'signin':
                    return holder.signin(info, request['context'])
                return holder.set_contact(info, request['context'], request['address'], request['sequence'])
            finally:
                close()


def describe(request: dict) -> str:
    a = request['action']
    if a == 'signin':
        return 'sign in'
    if a == 'signup':
        return 'register your key (a new account there, or added to the account you are signed in to)'
    return f'set your contact address to {request["address"]}'


class _Handler(BaseHTTPRequestHandler):
    app = None
    port = 0

    def _send(self, status: int, body: bytes, csp: dict = None):
        self.send_response(status)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        for k, v in (csp or security_headers()).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _error(self, status: int, text: str):
        self._send(status, page('Refused', f'<h1>Refused</h1><p>{html.escape(text)}</p>'
                                           '<p>Nothing was signed.</p>'))

    def _host_ok(self) -> bool:
        return self.headers.get('Host', '').lower() in (f'127.0.0.1:{self.port}', f'localhost:{self.port}')

    def log_message(self, *a):
        pass

    # -- GET: only ever shows a page ---------------------------------------------

    def do_GET(self):
        if not self._host_ok():
            return self._error(403, 'wrong Host header')
        u = urllib.parse.urlsplit(self.path)
        if u.path == '/':
            return self._send(200, page('Holder app', '<h1>Your key</h1><p>This app signs only when a site sends '
                                                      'you here and you press Approve.</p>'))
        if u.path != '/authorize':
            return self._error(404, 'not found')
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        if any(len(v) != 1 for v in q.values()):
            return self._error(400, 'repeated parameter')
        q = {k: v[0] for k, v in q.items()}
        context, ret, action = q.get('context'), q.get('return'), q.get('action')
        if action not in ACTIONS:
            return self._error(400, 'unknown action')
        if not return_allowed(context, ret, action):
            return self._error(400, 'the return address is not the site that asked (the context)')
        try:
            P.hex_field(q.get('challenge'), P.CHALLENGE_LEN, 'challenge')
            request = {'context': context, 'challenge': q['challenge'], 'action': action, 'return': ret}
            if action == 'contact':
                if not P.address_valid(q.get('address')) or not (q.get('sequence') or '').isascii() \
                        or not (q.get('sequence') or '').isdigit():
                    raise P.ProtocolError('bad address or sequence')
                request['address'] = q['address']
                request['sequence'] = P.int_field(int(q['sequence']), 0, P.DEVICE_SEQUENCE_MAX, 'sequence')
                P.contact_statement(request['address'], request['sequence'])
        except P.ProtocolError as e:
            return self._error(400, str(e))
        nonce = self.app.issue(request)
        e = html.escape
        self._send(200, page('Approve', (
            f'<h1>{e(context)} wants you to {e(describe(request))}</h1>'
            f'<p>Your answer goes only to <code>{e(origin_of(ret))}</code>.</p>'
            f'<form method="post" action="/approve"><input type="hidden" name="nonce" value="{nonce}">'
            f'<button>Approve</button></form>'
            f'<form method="post" action="/deny"><input type="hidden" name="nonce" value="{nonce}">'
            f'<button>Deny</button></form>')))

    # -- POST: sign only from the approval page ------------------------------------

    def _form(self):
        try:
            n = int(self.headers.get('Content-Length', ''))
        except ValueError:
            n = -1
        if not 0 <= n <= BODY_MAX:
            return None
        q = urllib.parse.parse_qs(self.rfile.read(n).decode('utf-8', 'replace'))
        return {k: v[0] for k, v in q.items() if len(v) == 1}

    def do_POST(self):
        if not self._host_ok():
            return self._error(403, 'wrong Host header')
        if self.path not in ('/approve', '/deny'):
            return self._error(404, 'not found')
        origin = self.headers.get('Origin')
        if origin is not None and origin not in (f'http://127.0.0.1:{self.port}', f'http://localhost:{self.port}'):
            return self._error(403, 'the request came from another origin')
        if self.headers.get('Sec-Fetch-Site', 'same-origin') != 'same-origin':
            return self._error(403, 'the request came from another site')
        form = self._form()
        request = self.app.take(form.get('nonce') if form is not None else None)
        if request is None:
            return self._error(403, 'missing, used or expired approval: start again from the site')
        if self.path == '/deny':
            return self._send(200, page('Denied', '<h1>Denied</h1><p>Nothing was signed. You can close this tab.</p>'))
        try:
            body = self.app.sign(request)
        except DeviceUnavailable:
            return self._error(503, 'Connect your signing device to do this, then start again from the site.')
        except (HolderError, P.ProtocolError, OSError, ValueError) as e:
            return self._error(500, f'could not sign: {e}')
        e = html.escape
        csp = security_headers(f"style-src 'unsafe-inline'; script-src {AUTOSUBMIT_HASH}; "
                               f"form-action {origin_of(request['return'])}")
        self._send(200, page('Sending', (
            f'<p>Sending your answer to {e(origin_of(request["return"]))}...</p>'
            f'<form method="post" action="{e(request["return"], quote=True)}">'
            f'<input type="hidden" name="body" value="{e(json.dumps(body), quote=True)}">'
            f'<noscript><button>Continue</button></noscript></form>'
            f'<script>{AUTOSUBMIT}</script>')), csp)


def make_app_server(app: HolderApp, port: int = PORT) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer(('127.0.0.1', port), type('Handler', (_Handler,), {'app': app}))
    srv.RequestHandlerClass.port = srv.server_address[1]
    return srv


def software_app(mnemonic, wallet: int = 0, threshold: int = None) -> HolderApp:
    """`mnemonic`: one mnemonic, or a list (n seeds, m of which sign)."""
    mnemonics = [mnemonic] if isinstance(mnemonic, str) else list(mnemonic)
    holder = SoftwareHolder([K.bip39_seed(m) for m in mnemonics], wallet, 0, threshold)
    return HolderApp(lambda: (holder, lambda: None))


def device_app(spec: str, home: str, wallet: int = 0, store=None) -> HolderApp:
    """The app on a device.  `store` keeps the everyday key (default: files in `home`)."""
    from .cli import Home, connect, everyday_all
    from .holder import DeviceHolder
    from .secret_store import FileStore
    h = Home(home)
    store = store or FileStore(home)

    name = f'protocol-{wallet}.json'    # the state file of the CLI: the account at each recognizer is kept there

    def make():
        g, branches = everyday_all(store, wallet)
        wo = h.watchonly(wallet) if os.path.exists(h._file(f'watchonly-{wallet}.json')) else None
        holder = DeviceHolder(lambda: connect(spec), g, branches, wallet, wo)
        holder.known = h.load_optional(name).get('recognizers', {})

        def close():
            holder.close()
            state = h.load_optional(name)
            if state.get('recognizers', {}) != holder.known:
                h.save(name, dict(state, recognizers=holder.known))
        return holder, close
    return HolderApp(make)


def main(argv=None):
    p = argparse.ArgumentParser(prog='authority.app', description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--software-seed', metavar='MNEMONIC', action='append',
                   help='sign in software from this mnemonic (tests only); once per seed, up to 15')
    p.add_argument('--threshold', type=int, help='with several seeds, how many sign an owner action (default: a majority)')
    p.add_argument('--device', help='serial:/dev/ttyACM0, tcp:host:port or ble:ADDR (see authority.cli)')
    p.add_argument('--home', default=os.environ.get('AUTHORITY_HOME', 'authority-home'))
    p.add_argument('--store', choices=('keyring', 'files'), default=os.environ.get('AUTHORITY_STORE', 'keyring'),
                   help='where the everyday key is kept: the OS login keyring (default) or everyday-N.json '
                        'in --home (env AUTHORITY_STORE)')
    p.add_argument('--wallet', type=int, default=0)
    p.add_argument('--port', type=int, default=PORT)
    a = p.parse_args(argv)
    if bool(a.software_seed) == bool(a.device):
        raise SystemExit('give exactly one of --software-seed and --device')
    if a.software_seed:
        if not 1 <= len(a.software_seed) <= K.SLOTS_MAX:
            raise SystemExit(f'give --software-seed 1 to {K.SLOTS_MAX} times')
        if not all(K.mnemonic_valid(m) for m in a.software_seed):
            raise SystemExit('a mnemonic is not valid (words or checksum)')
        app = software_app(a.software_seed, a.wallet, a.threshold)
    else:
        from .secret_store import SecretStoreError, make_store
        try:
            store = make_store(a.store, a.home)
            store.names('everyday')     # fail now, with the reason, rather than at the first sign-in
        except SecretStoreError as e:
            raise SystemExit(f'refused: {e}')
        app = device_app(a.device, a.home, a.wallet, store)
    srv = make_app_server(app, a.port)
    print(f'holder app on http://127.0.0.1:{srv.server_address[1]}/', file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == '__main__':
    sys.exit(main())
