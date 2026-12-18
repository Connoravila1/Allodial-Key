"""The browser demo: a site (authority.web) and the holder app (authority.app) driven over HTTP the way a
browser does it: follow the link, press Approve, submit the auto-form.

  python3 -m unittest tests.test_web
"""

import html
import http.cookiejar
import json
import os
import shutil
import tempfile
import re
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request

from authority import keys as K
from authority import protocol as P
from authority.app import (AUTOSUBMIT_HASH, HolderApp, device_app, make_app_server, return_allowed, return_url,
                           software_app)
from authority.holder import SoftwareHolder
from authority.recognizer import Recognizer
from authority.web import Site, make_site_server

MNEMONIC = 'abandon ' * 11 + 'about'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Reply:
    def __init__(self, status, headers, body):
        self.status, self.headers, self.body = status, headers, body.decode()


class Browser:
    """One cookie jar, no automatic redirects; links are followed by the test."""

    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPCookieProcessor(self.jar))

    def request(self, url, data=None, headers=None):
        if isinstance(data, dict):
            data = urllib.parse.urlencode(data).encode()
        req = urllib.request.Request(url, data, headers or {})
        try:
            with self.opener.open(req, timeout=10) as r:
                return Reply(r.status, r.headers, r.read())
        except urllib.error.HTTPError as e:
            return Reply(e.code, e.headers, e.read())

    def get(self, url, **kw):
        return self.request(url, **kw)

    def post(self, url, data, headers=None):
        return self.request(url, data, headers)

    def follow(self, r, base):
        """Follow a redirect."""
        self.last = r
        assert r.status in (301, 302, 303), r.status
        return self.get(urllib.parse.urljoin(base, r.headers['Location']))


def serve(srv):
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return t


def link(page):
    m = re.search(r'href="([^"]*/authorize\?[^"]*)"', page)
    return html.unescape(m.group(1)) if m else None


def nonce(page):
    return re.search(r'name="nonce" value="([0-9a-f]+)"', page).group(1)


def autoform(page):
    action = html.unescape(re.search(r'<form method="post" action="([^"]*)"', page).group(1))
    body = html.unescape(re.search(r'name="body" value="([^"]*)"', page).group(1))
    return action, body


class WebCase(unittest.TestCase):
    def setUp(self):
        self.app = software_app(MNEMONIC)
        self.app_srv = make_app_server(self.app, 0)
        self.app_port = self.app_srv.server_address[1]
        self.app_url = f'http://127.0.0.1:{self.app_port}'
        self.site_srv, self.site = make_site_server(self.app_url, 0)
        self.site_url = f'http://{self.site.rec.context}'
        for s in (self.app_srv, self.site_srv):
            serve(s)
        self.b = Browser()

    def tearDown(self):
        for s in (self.app_srv, self.site_srv):
            s.shutdown()
            s.server_close()

    # the browser's steps -------------------------------------------------------

    def approval(self, url, browser=None):
        r = (browser or self.b).get(url)
        self.assertEqual(r.status, 200, r.body)
        return r

    def approve(self, r, browser=None, headers=None, n=None):
        h = {'Origin': self.app_url}
        h.update(headers or {})
        return (browser or self.b).post(self.app_url + '/approve', {'nonce': n or nonce(r.body)}, h)

    def submit(self, r, browser=None):
        """Submit the auto-form and follow the site's redirect to /complete; return that reply."""
        action, body = autoform(r.body)
        return self.post_back(action, body, browser)

    def post_back(self, action, body, browser=None):
        b = browser or self.b
        r = b.post(action, {'body': body}, {'Origin': self.app_url})
        if r.status == 303 and r.headers['Location'].startswith('/complete'):
            r = b.get(self.site_url + r.headers['Location'])
        return r

    def home_link(self):
        return link(self.b.get(self.site_url + '/').body)

    def signup(self):
        """Home -> sign in (unknown) -> Create an account -> approve."""
        r = self.submit(self.approve(self.approval(self.home_link())))
        self.assertEqual(r.status, 400)
        self.assertIn('unknown account', r.body)
        r = self.submit(self.approve(self.approval(link(r.body))))
        self.assertEqual(r.status, 303)
        return self.b.get(self.site_url + '/account')

    def signup_link(self):
        """The sign-up link the site offers (after a sign-in that found no account)."""
        pre = self.site_pre()
        return self.site.authorize_url('signup', pre)

    def site_pre(self):
        self.b.get(self.site_url + '/')
        return [c.value for c in self.b.jar if c.name == 'pre'][0]

    def account(self):
        return self.b.get(self.site_url + '/account')


class TestStory(WebCase):
    def test_signup_signin_contact(self):
        home = self.b.get(self.site_url + '/')
        self.assertIn('Sign in with your key', home.body)
        self.assertEqual(home.status, 200)
        # the link is a plain GET to the local app, with the site's context and a challenge
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(link(home.body)).query)
        self.assertEqual(q['context'], [self.site.rec.context])
        self.assertEqual(q['action'], ['signin'])
        self.assertEqual(q['return'], [self.site_url + '/authority/v0/return/signin'])
        acct = self.signup()
        self.assertIn('Your account', acct.body)
        self.assertIn('Contact address: none', acct.body)
        self.assertIn('generation 0', acct.body)
        (owner,) = self.site.rec.accounts
        self.assertIn(owner[:8] + '...' + owner[-8:], acct.body)
        self.assertNotIn(owner, acct.body)
        self.assertEqual(owner, self.app.make_holder()[0]._account_id(self.site.rec.context))
        cookie = [c for c in self.b.jar if c.name == 'sid'][0]
        self.assertEqual(cookie.name, 'sid')
        for c in self.b.jar:
            self.assertTrue(c.has_nonstandard_attr('HttpOnly'))
            self.assertEqual(c.get_nonstandard_attr('SameSite'), 'Lax')
        self.assertEqual(sorted(c.name for c in self.b.jar), ['pre', 'sid'])

        # sign out, then sign in
        r = self.b.post(self.site_url + '/signout', {})
        self.assertEqual(r.status, 303)
        self.assertEqual(self.account().status, 303)
        r = self.submit(self.approve(self.approval(self.home_link())))
        self.assertEqual(r.status, 303)
        self.assertIn('Your account', self.account().body)

        # contact address
        r = self.b.post(self.site_url + '/contact', {'address': 'me@example.org'})
        self.assertEqual(r.status, 303)
        page = self.approval(r.headers['Location'])
        self.assertIn('wants you to set your contact address to me@example.org', page.body)
        r = self.submit(self.approve(page))
        self.assertEqual(r.status, 303)
        self.assertIn('Contact address: me@example.org', self.account().body)
        # a second change grows the sequence
        r = self.b.post(self.site_url + '/contact', {'address': 'none'})
        self.submit(self.approve(self.approval(r.headers['Location'])))
        self.assertIn('Contact address: none', self.account().body)

    def test_signin_unknown_account_offers_signup(self):
        r = self.submit(self.approve(self.approval(self.home_link())))
        self.assertIn('Create an account', r.body)
        page = self.approval(link(r.body))
        self.assertIn('wants you to register your key', page.body)

    def test_deny(self):
        page = self.approval(self.home_link())
        self.assertIn('wants you to sign in', page.body)
        r = self.b.post(self.app_url + '/deny', {'nonce': nonce(page.body)}, {'Origin': self.app_url})
        self.assertIn('Nothing was signed', r.body)
        self.assertNotIn('name="body"', r.body)
        # the denied nonce cannot then approve
        r = self.approve(page)
        self.assertEqual(r.status, 403)
        self.assertEqual(self.site.rec.accounts, {})
        self.assertEqual(self.b.get(self.site_url + '/account').status, 303)


class TestNoDevice(WebCase):
    """Device mode opens the device only for owner actions."""

    def use_unreachable_device(self, spec, watchonly=True, known=None):
        """`known`: the account at each recognizer, as the CLI keeps it in protocol-0.json after a sign-up."""
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home, True)
        seed = K.bip39_seed(MNEMONIC)
        cc, k = K.everyday_branch(seed, 0, 0)
        with open(os.path.join(home, 'everyday-0.json'), 'w') as f:
            json.dump({'wallet': 0, 'generation': 0, 'chain_code': cc.hex(), 'privkey': k.hex()}, f)
        if watchonly:
            wcc, wpk = K.watchonly_key(seed, 0)
            with open(os.path.join(home, 'watchonly-0.json'), 'w') as f:
                json.dump({'wallet': 0, 'chain_code': wcc.hex(), 'pubkey': wpk.hex()}, f)
        if known is not None:
            with open(os.path.join(home, 'protocol-0.json'), 'w') as f:
                json.dump({'recognizers': known}, f)
        self.app.make_holder = device_app(spec, home).make_holder

    def test_signin_without_device_signup_asks_for_it(self):
        self.signup()                                   # with the software holder
        known = self.app.make_holder()[0].known         # what the CLI keeps after a sign-up
        self.b.post(self.site_url + '/signout', {})
        for spec in ('tcp:127.0.0.1:1', 'serial:/nonexistent/ttyACM9'):
            self.use_unreachable_device(spec, known=known)
            r = self.submit(self.approve(self.approval(self.home_link())))
            self.assertEqual(r.status, 303)
            self.assertIn('Your account', self.account().body)
            self.b.post(self.site_url + '/signout', {})
        # contact is an owner action: friendly message, nothing posted
        self.submit(self.approve(self.approval(self.home_link())))
        r = self.b.post(self.site_url + '/contact', {'address': 'me@example.org'})
        r = self.approve(self.approval(r.headers['Location']))
        self.assertEqual(r.status, 503)
        self.assertIn('Connect your signing device to do this', r.body)
        self.assertNotIn('Traceback', r.body)
        self.assertIn('Contact address: none', self.account().body)

    def test_signup_without_device_asks_for_it(self):
        self.use_unreachable_device('tcp:127.0.0.1:1')
        # the account is named by the hash-based key too, which only the device can derive: with no record of
        # an account here, even sign-in needs the device
        r = self.approve(self.approval(self.home_link()))
        self.assertEqual(r.status, 503)
        self.assertIn('Connect your signing device to do this', r.body)
        r = self.approve(self.approval(self.signup_link()))
        self.assertEqual(r.status, 503)
        self.assertIn('Connect your signing device to do this', r.body)
        self.assertEqual(self.site.rec.accounts, {})


class TestSecurity(WebCase):
    def test_return_origin_rule(self):
        R = '/authority/v0/return/'
        ok = [('127.0.0.1:8080', 'signin', 'http://127.0.0.1:8080' + R + 'signin'),
              ('shop.example', 'signup', 'https://shop.example' + R + 'signup'),
              ('shop.example:8443', 'contact', 'https://shop.example:8443' + R + 'contact'),
              ('localhost:9', 'signin', 'http://localhost:9' + R + 'signin')]
        bad = [('127.0.0.1:8080', 'signin', 'http://127.0.0.1:8081' + R + 'signin'),
               ('127.0.0.1:8080', 'signin', 'https://127.0.0.1:8080' + R + 'signin'),
               ('shop.example', 'signin', 'http://shop.example' + R + 'signin'),
               ('shop.example', 'signin', 'https://shop.example:443' + R + 'signin'),
               ('shop.example', 'signin', 'https://evil.example' + R + 'signin'),
               ('shop.example', 'signin', 'https://shop.example.evil.example' + R + 'signin'),
               ('shop.example', 'signin', 'https://shop.example@evil.example' + R + 'signin'),
               ('shop.example', 'signin', 'https://evil.example@shop.example' + R + 'signin'),
               ('shop.example', 'signin', 'https://shop.example:80@evil.example/'),
               ('shop.example', 'signin', 'javascript:alert(1)'), ('shop.example', 'signin', '//shop.example' + R + 'signin'),
               ('shop.example', 'signin', '/r'), ('shop.example', 'signin', 'https://shop.example' + R + ' signin'),
               ('shop.example/x', 'signin', 'https://shop.example/x' + R + 'signin'),
               ('Shop.Example', 'signin', 'https://shop.example' + R + 'signin'),
               ('Bad Context', 'signin', 'https://shop.example' + R + 'signin'), (None, 'signin', 'x'),
               # any other path of the site, or anything added to the right one
               ('shop.example', 'signin', 'https://shop.example/r'),
               ('shop.example', 'signin', 'https://shop.example/forum/new-post?board=public'),
               ('shop.example', 'signin', 'https://shop.example/anything/at/all'),
               ('shop.example', 'signin', 'https://shop.example/return/signin'),
               ('shop.example', 'signin', 'https://shop.example' + R + 'signin?state=1'),
               ('shop.example', 'signin', 'https://shop.example' + R + 'signin#x'),
               ('shop.example', 'signin', 'https://shop.example' + R + 'signin/'),
               ('shop.example', 'signin', 'https://shop.example' + R + 'signin/../signup'),
               ('shop.example', 'signin', 'https://shop.example' + R + 'signup'),     # the action asked is the path
               ('shop.example', 'signin', 'https://shop.example' + R),
               ('shop.example', 'replace', 'https://shop.example' + R + 'replace'), ('shop.example', None, 'x')]
        for c, a, u in ok:
            self.assertTrue(return_allowed(c, u, a), (c, u))
            self.assertEqual(return_url(c, a), u)
        for c, a, u in bad:
            self.assertFalse(return_allowed(c, u, a), (c, u))

    def test_app_refuses_any_other_path_of_the_site(self):
        """The reviewed attack: the app posted the signed answer to a path of the site's choosing."""
        q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(self.home_link()).query).items()}
        for ret in (self.site_url + '/forum/new-post?board=public', self.site_url + '/anything/at/all',
                    self.site_url + '/return/signin', self.site_url + '/authority/v0/return/signin?state=1',
                    self.site_url + '/authority/v0/return/signup'):
            r = self.b.get(self.app_url + '/authorize?' + urllib.parse.urlencode({**q, 'return': ret}))
            self.assertEqual(r.status, 400, ret)
            self.assertNotIn('nonce', r.body)
        self.assertEqual(self.app.nonces, {})
        r = self.b.get(self.app_url + '/authorize?' + urllib.parse.urlencode(q))
        self.assertEqual(r.status, 200)

    def test_mismatched_return_refused(self):
        good = link(self.b.get(self.site_url + '/').body)
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(good).query)
        R = '/authority/v0/return/signin'
        for ret in ('http://127.0.0.1:1' + R, 'https://evil.example' + R,
                    'http://localhost:%d%s' % (self.site_srv.server_address[1], R)):
            q2 = {k: v[0] for k, v in q.items()}
            q2['return'] = ret
            r = self.b.get(self.app_url + '/authorize?' + urllib.parse.urlencode(q2))
            self.assertEqual(r.status, 400, ret)
            self.assertNotIn('nonce', r.body)
            self.assertIn('Nothing was signed', r.body)
        self.assertEqual(self.app.nonces, {})
        # another site naming itself as the context is simply that site; a mismatch is not
        q2 = {k: v[0] for k, v in q.items()}
        q2['context'] = 'bank.example'
        self.assertEqual(self.b.get(self.app_url + '/authorize?' + urllib.parse.urlencode(q2)).status, 400)

    def test_bad_requests_refused(self):
        good = link(self.b.get(self.site_url + '/').body)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(good).query).items()}
        for change in ({'action': 'replace'}, {'challenge': 'zz'}, {'challenge': 'ab' * 15},
                       {'action': 'contact'}, {'action': 'contact', 'address': 'a b', 'sequence': '1'},
                       {'action': 'contact', 'address': 'a@b', 'sequence': '-1'}):
            r = self.b.get(self.app_url + '/authorize?' + urllib.parse.urlencode({**q, **change}))
            self.assertEqual(r.status, 400, change)
        r = self.b.get(self.app_url + '/authorize?' + urllib.parse.urlencode(q) + '&action=signup')
        self.assertEqual(r.status, 400)

    def test_authorize_get_never_signs(self):
        page = self.approval(self.home_link())
        self.assertNotIn('name="body"', page.body)
        self.assertNotIn('"sig"', page.body)
        self.assertEqual(len(self.app.nonces), 1)

    def test_missing_or_replayed_nonce_refused(self):
        page = self.approval(self.home_link())
        h = {'Origin': self.app_url}
        for data in ({}, {'nonce': ''}, {'nonce': 'ab' * 32}, {'other': nonce(page.body)}):
            self.assertEqual(self.b.post(self.app_url + '/approve', data, h).status, 403, data)
        r = self.approve(page)
        self.assertEqual(r.status, 200)
        self.assertIn('name="body"', r.body)
        r = self.approve(page)      # replay
        self.assertEqual(r.status, 403)
        self.assertNotIn('name="body"', r.body)

    def test_nonce_expires(self):
        t = [1000.0]
        self.app.now = lambda: t[0]
        page = self.approval(self.home_link())
        t[0] += 301
        self.assertEqual(self.approve(page).status, 403)
        page = self.approval(self.home_link())
        t[0] += 299
        self.assertEqual(self.approve(page).status, 200)

    def test_cross_origin_approve_refused(self):
        page = self.approval(self.home_link())
        n = nonce(page.body)
        for origin in ('https://evil.example', 'null', self.site_url, f'http://127.0.0.1:{self.app_port + 1}'):
            r = self.b.post(self.app_url + '/approve', {'nonce': n}, {'Origin': origin})
            self.assertEqual(r.status, 403, origin)
            self.assertNotIn('name="body"', r.body)
        r = self.b.post(self.app_url + '/approve', {'nonce': n}, {'Origin': self.app_url, 'Sec-Fetch-Site': 'cross-site'})
        self.assertEqual(r.status, 403)
        # refusals did not burn the nonce; the real page still works
        self.assertEqual(self.b.post(self.app_url + '/approve', {'nonce': n}, {'Origin': self.app_url}).status, 200)

    def test_another_site_cannot_approve_blind(self):
        # a page on another site cannot read the nonce (cross-origin), so it can only guess
        self.approval(self.home_link())
        r = self.b.post(self.app_url + '/approve', {'nonce': '00' * 32}, {'Origin': 'https://evil.example'})
        self.assertEqual(r.status, 403)
        self.assertEqual(len(self.app.nonces), 1)

    def test_host_header_checked(self):
        r = self.b.get(self.app_url + '/', headers={'Host': 'evil.example:%d' % self.app_port})
        self.assertEqual(r.status, 403)
        r = self.b.get(self.home_link(), headers={'Host': 'rebind.example'})
        self.assertEqual(r.status, 403)

    def test_no_framing_headers(self):
        page = self.approval(self.home_link())
        done = self.approve(page)
        errors = self.b.get(self.app_url + '/nope')
        for r in (page, done, errors, self.b.get(self.app_url + '/'), self.b.get(self.site_url + '/')):
            self.assertEqual(r.headers['X-Frame-Options'], 'DENY')
            # found in Chrome: "no-referrer" makes the approval POST carry Origin: null, refused as foreign
            self.assertEqual(r.headers['Referrer-Policy'], 'same-origin')
            self.assertIn("frame-ancestors 'none'", r.headers['Content-Security-Policy'])
        # the answer goes to the validated origin only
        self.assertIn(f"form-action {self.site_url}", done.headers['Content-Security-Policy'])
        self.assertIn(AUTOSUBMIT_HASH, done.headers['Content-Security-Policy'])
        self.assertEqual(autoform(done.body)[0], self.site_url + '/authority/v0/return/signin')

    def test_challenge_replay_refused_by_site(self):
        self.signup()
        self.b.post(self.site_url + '/signout', {})
        done = self.approve(self.approval(self.home_link()))
        action, body = autoform(done.body)
        first = self.post_back(action, body)
        self.assertEqual(first.status, 303)
        self.b.post(self.site_url + '/signout', {})
        second = self.post_back(action, body)               # the same answer, relayed again
        self.assertEqual(second.status, 400)
        self.assertNotIn('Set-Cookie', second.headers)
        self.assertEqual(self.account().status, 303)

    def test_login_csrf_refused(self):
        self.signup()
        # the attacker signs in as themselves in their own browser, and keeps the signed answer
        attacker, victim = Browser(), Browser()
        done = self.approve(self.approval(link(attacker.get(self.site_url + '/').body), attacker), attacker)
        action, body = autoform(done.body)
        # the victim's browser has been to the site (so it has its own pre cookie and challenges)
        self.assertIn('Sign in with your key', victim.get(self.site_url + '/').body)
        r = self.post_back(action, body, victim)            # pushed into the victim's browser
        self.assertEqual(r.status, 400)
        self.assertIn('not asked for by this browser', r.body)
        self.assertNotIn('sid', [c.name for c in victim.jar])
        self.assertEqual(victim.get(self.site_url + '/account').status, 303)
        # the failed push did not spend it: the attacker's own browser can still use it (as themselves)
        self.assertEqual(self.post_back(action, body, attacker).status, 303)

    def test_complete_needs_pre_cookie_and_single_use_token(self):
        self.signup()
        self.b.post(self.site_url + '/signout', {})
        action, body = autoform(self.approve(self.approval(self.home_link())).body)
        r = self.b.post(action, {'body': body})
        self.assertEqual(r.status, 303)
        loc = self.site_url + r.headers['Location']
        self.assertEqual(Browser().get(loc).status, 400)    # no pre cookie (the token is spent by trying)
        self.assertEqual(self.b.get(loc).status, 400)       # single use
        self.assertEqual(self.post_back(action, body).status, 303)   # the real browser still can: nothing was spent
        self.b.post(self.site_url + '/signout', {})
        self.assertEqual(self.post_back(action, body).status, 400)   # now the challenge is
        self.assertEqual(Browser().get(self.site_url + '/complete').status, 400)
        self.assertEqual(Browser().get(self.site_url + '/complete?token=00').status, 400)
        self.assertEqual(self.account().status, 303)

    def test_contact_return_needs_its_request(self):
        self.signup()
        r = self.b.post(self.site_url + '/contact', {'address': 'a@example.org'})
        done = self.approve(self.approval(r.headers['Location']))
        action, body = autoform(done.body)
        self.assertEqual(action, self.site_url + '/authority/v0/return/contact')     # nothing else in the address
        self.assertEqual(self.post_back(action, body, Browser()).status, 400)           # another browser
        self.assertEqual(self.post_back(action, body).status, 303)                      # the one that asked
        self.assertEqual(self.post_back(action, body).status, 400)                      # single use
        self.assertEqual(self.site.rec.accounts[next(iter(self.site.rec.accounts))]['contact'], 'a@example.org')
        # an answer for a change this browser never asked for
        body2 = json.loads(body)
        body2['sequence'] += 5
        self.assertEqual(self.post_back(action, json.dumps(body2)).status, 400)

    def test_wrong_key_for_site_refused(self):
        # a body signed for another context fails at the site (the recognizer checks the context)
        other = software_app(MNEMONIC)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(self.home_link()).query).items()}
        body = other.sign({'context': 'other.example', 'challenge': q['challenge'], 'action': 'signup'})
        r = self.post_back(self.site_url + '/authority/v0/return/signup', json.dumps(body))
        self.assertEqual(r.status, 400)
        self.assertEqual(self.site.rec.accounts, {})

    def test_no_secrets_in_site_store(self):
        self.signup()
        self.b.post(self.site_url + '/contact', {'address': 'a@example.org'})
        stored = json.dumps([self.site.rec.accounts, self.site.sessions, self.site.states, self.site.pre, self.site.bound])
        from authority import keys as K
        seed = K.bip39_seed(MNEMONIC)
        secrets = [seed, K.owner_seckey(seed, 0, self.site.rec.context)]
        secrets.append(K.everyday_seckey_from_branch(*K.everyday_branch(seed, 0, 0), self.site.rec.context))
        for s in secrets:
            self.assertNotIn(s.hex(), stored)
        for word in MNEMONIC.split()[:2]:
            self.assertNotIn(f'"{word} ', stored)
        # sessions hold the public account id, the everyday generation and nothing else
        self.assertTrue(all(set(v) == {'account', 'generation', 'expires'} for v in self.site.sessions.values()))


class TestSeveralSeeds(WebCase):
    """Sign-in, sign-up and a contact address in the browser flow, for a holder with several seeds."""

    SEEDS = [K.bip39_seed(m) for m in (MNEMONIC, 'legal winner thank year wave sausage worth useful legal winner thank yellow',
                                       'letter advice cage absurd amount doctor acoustic avoid letter advice cage above')]

    def setUp(self):
        super().setUp()
        holder = SoftwareHolder(self.SEEDS)
        self.app.make_holder = lambda: (holder, lambda: None)

    def test_signup_signin_contact(self):
        acct = self.signup()
        self.assertIn('Your account', acct.body)
        (account,) = self.site.rec.accounts
        record = self.site.rec.accounts[account]
        self.assertEqual((len(record['keys']), record['threshold']), (3, 2))
        self.assertEqual(len(record['signup']['sigs']), 2)
        self.assertEqual(account, self.app.make_holder()[0]._account_id(self.site.rec.context))
        self.b.post(self.site_url + '/signout', {})
        r = self.submit(self.approve(self.approval(self.home_link())))
        self.assertEqual(r.status, 303)
        self.assertIn('Your account', self.account().body)
        r = self.b.post(self.site_url + '/contact', {'address': 'me@example.org'})
        r = self.submit(self.approve(self.approval(r.headers['Location'])))
        self.assertEqual(r.status, 303)
        self.assertIn('Contact address: me@example.org', self.account().body)
        self.assertEqual(self.site.rec.accounts[account]['sequence'], 1)

    def test_one_seed_and_three_seeds_side_by_side(self):
        self.signup()
        other = SoftwareHolder(K.bip39_seed(MNEMONIC))          # a one-seed holder at the same site
        self.assertTrue(self.site.rec.signup(other.signup(self.site.rec.info(), self.site.rec.context))['ok'])
        self.assertEqual(sorted(len(a['keys']) for a in self.site.rec.accounts.values()), [1, 3])


class TestSessions(WebCase):
    def test_session_ends_after_replace(self):
        """After the everyday key is replaced, a session made with the old key is ended at its next request."""
        self.signup()
        self.assertEqual(self.account().status, 200)
        (owner,) = self.site.rec.accounts
        self.assertEqual([v['generation'] for v in self.site.sessions.values()], [0])
        # the owner replaces the everyday key (the device's job): generation 1
        owner_side = SoftwareHolder(K.bip39_seed(MNEMONIC))
        self.assertTrue(self.site.rec.replace(owner_side.replace(self.site.rec.info(), self.site.rec.context, 1))['ok'])
        r = self.account()
        self.assertEqual(r.status, 303)                     # sent back to sign in
        self.assertEqual(self.site.sessions, {})            # and the session is gone, not just refused
        self.assertEqual(self.b.post(self.site_url + '/contact', {'address': 'me@example.org'}).status, 303)
        self.assertEqual(self.site.rec.accounts[owner]['contact'], None)

    def test_session_checked_against_the_record(self):
        site = Site(Recognizer('127.0.0.1:1'), 'http://127.0.0.1:1', 'http://127.0.0.1:47110')
        rec, ctx = site.rec, site.rec.context
        h = SoftwareHolder(K.bip39_seed(MNEMONIC))
        self.assertTrue(rec.signup(h.signup(rec.info(), ctx))['ok'])
        owner = h._account_id(ctx)
        sid = site.new_session(owner)
        self.assertEqual(site.session(sid), owner)
        self.assertTrue(rec.replace(SoftwareHolder(K.bip39_seed(MNEMONIC)).replace(rec.info(), ctx, 1))['ok'])
        self.assertIsNone(site.session(sid))
        self.assertNotIn(sid, site.sessions)
        # a sign-in verified under the old generation does not outlive a replacement made meanwhile
        sid2 = site.new_session(owner, 0)
        self.assertIsNone(site.session(sid2))
        self.assertEqual(site.session(site.new_session(owner)), owner)      # the current generation lives


class TestCookies(unittest.TestCase):
    """Over https the cookies are __Host- ones, Secure, Path=/, no Domain; loopback http keeps the plain names."""

    def setUp(self):
        self.srv, self.site = make_site_server('http://127.0.0.1:47110', 0, context='shop.example')
        self.port = self.srv.server_address[1]
        serve(self.srv)

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def req(self, method, path, body=None, headers=None):
        import http.client
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=10)
        c.request(method, path, body, headers or {})
        r = c.getresponse()
        data = r.read().decode()
        c.close()
        return r, data

    def test_https_site_uses_host_prefixed_secure_cookies(self):
        self.assertTrue(self.site.secure)
        self.assertEqual(self.site.base, 'https://shop.example')
        r, page = self.req('GET', '/')
        cookie = r.getheader('Set-Cookie')
        self.assertTrue(cookie.startswith('__Host-pre='), cookie)
        attrs = [a.strip() for a in cookie.split(';')[1:]]
        for must in ('Secure', 'Path=/', 'HttpOnly', 'SameSite=Lax'):
            self.assertIn(must, attrs)
        self.assertFalse([a for a in attrs if a.lower().startswith('domain')], cookie)
        pre = cookie.split(';')[0].split('=', 1)[1]
        # a sign-up, answered to the protocol's return address, ends with the session cookie set the same way
        challenge = re.search(r'challenge=([0-9a-f]{32})', page).group(1)
        body = SoftwareHolder(K.bip39_seed(MNEMONIC)).signup({'context': 'shop.example', 'challenge': challenge},
                                                              'shop.example')
        r, _ = self.req('POST', '/authority/v0/return/signup', urllib.parse.urlencode({'body': json.dumps(body)}),
                        {'Content-Type': 'application/x-www-form-urlencoded'})
        self.assertEqual(r.status, 303)
        r, _ = self.req('GET', r.getheader('Location'), headers={'Cookie': f'__Host-pre={pre}'})
        self.assertEqual(r.status, 303, r.getheader('Location'))
        cookie = r.getheader('Set-Cookie')
        self.assertTrue(cookie.startswith('__Host-sid='), cookie)
        attrs = [a.strip() for a in cookie.split(';')[1:]]
        for must in ('Secure', 'Path=/', 'HttpOnly', 'SameSite=Lax'):
            self.assertIn(must, attrs)
        self.assertFalse([a for a in attrs if a.lower().startswith('domain')], cookie)
        sid = cookie.split(';')[0].split('=', 1)[1]
        self.assertEqual(self.req('GET', '/account', headers={'Cookie': f'__Host-sid={sid}'})[0].status, 200)
        # sign-out expires it with the same attributes
        r, _ = self.req('POST', '/signout', '', {'Cookie': f'__Host-sid={sid}',
                                                  'Content-Type': 'application/x-www-form-urlencoded'})
        self.assertIn('Secure', r.getheader('Set-Cookie'))
        self.assertIn('Max-Age=0', r.getheader('Set-Cookie'))

    def test_planted_plain_cookies_are_not_read(self):
        """A cookie another origin could set (no __Host- prefix) means nothing to an https site."""
        r, page = self.req('GET', '/')
        challenge = re.search(r'challenge=([0-9a-f]{32})', page).group(1)
        planted = 'ab' * 32
        body = SoftwareHolder(K.bip39_seed(MNEMONIC)).signup({'context': 'shop.example', 'challenge': challenge},
                                                              'shop.example')
        r, _ = self.req('POST', '/authority/v0/return/signup', urllib.parse.urlencode({'body': json.dumps(body)}),
                        {'Content-Type': 'application/x-www-form-urlencoded'})
        r, text = self.req('GET', r.getheader('Location'), headers={'Cookie': f'pre={planted}'})
        self.assertEqual(r.status, 400)
        self.assertEqual(self.site.rec.accounts, {})

    def test_loopback_http_keeps_plain_names(self):
        srv, site = make_site_server('http://127.0.0.1:47110', 0)
        serve(srv)
        try:
            self.assertFalse(site.secure)
            import http.client
            c = http.client.HTTPConnection('127.0.0.1', srv.server_address[1], timeout=10)
            c.request('GET', '/')
            cookie = c.getresponse().getheader('Set-Cookie')
            self.assertTrue(cookie.startswith('pre='), cookie)
            self.assertNotIn('Secure', cookie)     # a browser does not take a Secure cookie from http
            self.assertIn('Path=/', cookie)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == '__main__':
    unittest.main()
