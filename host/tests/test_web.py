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
from authority.app import (AUTOSUBMIT_HASH, HolderApp, device_app, make_app_server, return_allowed, software_app)
from authority.web import make_site_server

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
        self.assertEqual(q['return'], [self.site_url + '/return/signin'])
        acct = self.signup()
        self.assertIn('Your account', acct.body)
        self.assertIn('Contact address: none', acct.body)
        self.assertIn('generation 0', acct.body)
        (owner,) = self.site.rec.accounts
        self.assertIn(owner[:8] + '...' + owner[-8:], acct.body)
        self.assertNotIn(owner, acct.body)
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

    def use_unreachable_device(self, spec, watchonly=True):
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
        self.app.make_holder = device_app(spec, home).make_holder

    def test_signin_without_device_signup_asks_for_it(self):
        self.signup()                                   # with the software holder
        self.b.post(self.site_url + '/signout', {})
        for spec in ('tcp:127.0.0.1:1', 'serial:/nonexistent/ttyACM9'):
            self.use_unreachable_device(spec)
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
        r = self.approve(self.approval(self.home_link()))   # unknown account: the site offers signup
        self.assertEqual(r.status, 200)                      # sign-in needs no device even for the owner key
        r = self.submit(r)
        self.assertIn('unknown account', r.body)
        r = self.approve(self.approval(link(r.body)))
        self.assertEqual(r.status, 503)
        self.assertIn('Connect your signing device to do this', r.body)
        self.assertEqual(self.site.rec.accounts, {})


class TestSecurity(WebCase):
    def test_return_origin_rule(self):
        ok = [('127.0.0.1:8080', 'http://127.0.0.1:8080/return/signin'),
              ('shop.example', 'https://shop.example/r'),
              ('shop.example:8443', 'https://shop.example:8443/r'), ('localhost:9', 'http://localhost:9/r')]
        bad = [('127.0.0.1:8080', 'http://127.0.0.1:8081/r'), ('127.0.0.1:8080', 'https://127.0.0.1:8080/r'),
               ('shop.example', 'http://shop.example/r'), ('shop.example', 'https://shop.example:443/r'),
               ('shop.example', 'https://evil.example/r'), ('shop.example', 'https://shop.example.evil.example/r'),
               ('shop.example', 'https://shop.example@evil.example/r'), ('shop.example', 'https://evil.example@shop.example/r'),
               ('shop.example', 'https://shop.example:80@evil.example/'), ('shop.example', 'javascript:alert(1)'),
               ('shop.example', '//shop.example/r'), ('shop.example', '/r'), ('shop.example', 'https://shop.example/ r'),
               ('shop.example/x', 'https://shop.example/x'), ('Shop.Example', 'https://shop.example/r'), ('Bad Context', 'https://shop.example/r'), (None, 'x')]
        for c, u in ok:
            self.assertTrue(return_allowed(c, u), (c, u))
        for c, u in bad:
            self.assertFalse(return_allowed(c, u), (c, u))

    def test_mismatched_return_refused(self):
        good = link(self.b.get(self.site_url + '/').body)
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(good).query)
        for ret in ('http://127.0.0.1:1/return/signin', 'https://evil.example/return/signin',
                    'http://localhost:%d/return/signin' % self.site_srv.server_address[1]):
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
        self.assertEqual(autoform(done.body)[0], self.site_url + '/return/signin')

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

    def test_contact_return_needs_its_state(self):
        self.signup()
        r = self.b.post(self.site_url + '/contact', {'address': 'a@example.org'})
        done = self.approve(self.approval(r.headers['Location']))
        action, body = autoform(done.body)
        stateless = action.split('?')[0]
        self.assertEqual(self.post_back(stateless, body).status, 400)                   # no state
        self.assertEqual(self.post_back(action.replace('state=', 'state=0'), body).status, 400)
        self.assertEqual(self.post_back(action, body, Browser()).status, 400)           # another browser
        self.assertEqual(self.post_back(action, body).status, 303)                      # the one that asked
        self.assertEqual(self.post_back(action, body).status, 400)                      # single use
        self.assertEqual(self.site.rec.accounts[next(iter(self.site.rec.accounts))]['contact'], 'a@example.org')

    def test_wrong_key_for_site_refused(self):
        # a body signed for another context fails at the site (the recognizer checks the context)
        other = software_app(MNEMONIC)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(self.home_link()).query).items()}
        body = other.sign({'context': 'other.example', 'challenge': q['challenge'], 'action': 'signup'})
        r = self.post_back(self.site_url + '/return/signup', json.dumps(body))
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
        # sessions hold the public owner key and nothing else
        self.assertTrue(all(set(v) == {'owner', 'expires'} for v in self.site.sessions.values()))


if __name__ == '__main__':
    unittest.main()
