"""The air-gap QR transport, end to end, against the libjade emulator built with a camera.

  libjade/make_libjade.sh --camera            (or build it out of tree: cmake -DCAMERA=CAMERA)
  libjade/../build_linux/libjade/libjade_daemon --tcp 30135 &
  host/qr/build.sh
  DEVICE=tcp:127.0.0.1:30135 python3 -m unittest tests.test_qr_airgap

Every request goes to the device as an 'authority-rpc' QR shown to its camera, and every reply is read off its
screen (authority/qr.py); the buttons the user would press are sent as input events.  The QR codes are made and
read by the firmware's own C code, compiled for the host.

Needs the unattended CI build with a camera, and wipes the device's stored wallet, so it is skipped on anything
else.
"""

import json
import os
import tempfile
import time
import unittest

from authority import keys as K
from authority import hashsig as hs
from authority import qr
from authority.device import Device, DeviceError
from authority.holder import DeviceHolder
from authority.holder_store import HolderFile
from authority.message import message_hash, verify_owner_message, verify_owner_replace
from authority.recognizer import Recognizer
from authority.secp import ae_host_commit, ae_host_verify
from tests.test_device import BAD_PARAMETERS, MNEMONIC, PROTOCOL_ERROR, SEED, connect

CTX = 'bank.example'
UNKNOWN_METHOD = -32601
OWNER_PUBKEY = K.owner_pubkey(SEED, 0, CTX)
OWNER_HASH_PUBKEY = K.owner_hash_key(SEED, 0, CTX).public
ACCOUNT = K.key_set([(OWNER_PUBKEY, OWNER_HASH_PUBKEY)], 1).hex()


def top_left_is_green(screen: bytes) -> bool:
    """Whether the top left of the screen is the green button the scan and code screens have there (the home
    screen has its logo)."""
    i = (8 * qr.DISPLAY_WIDTH + 8) * 2
    v = screen[i] | (screen[i + 1] << 8)
    r, g, b = ((v >> 11) & 31) * 8, ((v >> 5) & 63) * 4, (v & 31) * 8
    return g > r + 30 and g > b + 30


class QrBase(unittest.TestCase):
    """A PIN-protected device (set over the serial path), locked, with the air-gap loop running."""

    @classmethod
    def setUpClass(cls):
        try:
            cls.ctl = connect()
            cls.ctl.version_info()
        except (OSError, TimeoutError) as e:
            raise unittest.SkipTest(f'no device: {e}')
        try:
            if 'JADE_PIN_ATTEMPTS' not in cls.ctl.version_info():
                raise unittest.SkipTest('needs a debug build')
            if os.environ.get('INTERACTIVE') == '1':
                raise unittest.SkipTest('needs the unattended CI build')
            try:
                qr._load()
            except FileNotFoundError as e:
                raise unittest.SkipTest(str(e))
            try:
                cls.ctl.call('libjade_request', {'request': 'set_camera_bytes',
                                                 'bytes': qr.camera_image()}, timeout=20)
            except (DeviceError, TimeoutError):
                raise unittest.SkipTest('needs libjade built with a camera (--camera)')
        except BaseException:
            cls.ctl.close()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.ctl.call('debug_clean_reset')
        cls.ctl.debug_set_mnemonic(MNEMONIC)  # as the other tests expect
        cls.ctl.close()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, 'holder', 'holder-secrets.json')
        self.holder = HolderFile(self.path)
        self.ctl.call('debug_clean_reset')
        self.load_seed()
        self.assertTrue(self.ctl.auth_user(holder=self.holder))  # sets the PIN
        self.ctl.call('logout')
        self.assertEqual(self.state(), 'LOCKED')
        self.assertEqual(self.attempts(), 3)
        self.link = qr.QrTransport(self.ctl)
        self.qdev = Device(self.link)
        self.in_loop = False
        self.addCleanup(self.leave)
        self.enter()

    def load_seed(self):
        self.ctl.debug_set_mnemonic(MNEMONIC)

    def state(self):
        return self.ctl.version_info()['JADE_STATE']

    def qstate(self):
        """The state as the QR source sees it (a keychain is READY only for the transport that unlocked it)."""
        return self.qdev.call('get_version_info', timeout=60)['JADE_STATE']

    def attempts(self):
        return self.ctl.version_info()['JADE_PIN_ATTEMPTS']

    def showing_code(self):
        return qr.decode_screen(self.link.screen()) is not None

    def enter(self):
        """Start the air-gap loop (a debug-build request: it does what the home screen's "Air gap (QR)" entry does,
        without depending on which entry the menu has selected) and wait for the scanner to come up."""
        for _ in range(20):  # a loop just left takes a moment to finish
            try:
                self.ctl.call('debug_airgap_start')
                break
            except DeviceError:
                time.sleep(0.3)
        else:
            self.fail('the air-gap loop would not start')
        self.in_loop = True
        time.sleep(1.0)

    def leave(self):
        """Leave the loop with the back button, first dismissing a code still on show: click until the home screen
        is back (a click while the scanner is starting up is lost)."""
        if not self.in_loop:
            return
        for _ in range(12):
            time.sleep(0.7)
            if not top_left_is_green(self.link.screen()):
                break
            self.link.press('click')
        else:
            self.fail('could not leave the air-gap loop')
        self.in_loop = False
        time.sleep(0.5)

    def rescan(self):
        """Leave and enter the loop again: a fresh scan (nothing half-read is left behind)."""
        self.leave()
        self.enter()

    def unlock(self):
        self.assertTrue(self.qdev.auth_user(holder=self.holder))
        self.assertEqual(self.qstate(), 'READY')

    def alive_over_qr(self):
        self.assertIn(self.qstate(), ('LOCKED', 'READY'))
        self.alive()

    def alive(self):
        self.assertIn('JADE_VERSION', self.ctl.version_info())


class QrTests(QrBase):
    def test_unlock_then_owner_keys(self):
        self.assertEqual(self.state(), 'LOCKED')
        self.unlock()
        self.assertEqual(self.attempts(), 3)
        self.assertEqual(self.qdev.get_pubkey(CTX), OWNER_PUBKEY)
        self.assertEqual(self.qdev.get_owner_keys(CTX), (OWNER_PUBKEY, OWNER_HASH_PUBKEY))
        self.assertEqual(self.qdev.get_watchonly(0), K.watchonly_key(SEED, 0))

    def test_owner_signup_over_qr(self):
        """Unlock, then a whole sign-up statement: BIP340 and hash signature, both checked, recognizer happy."""
        self.unlock()
        rec = Recognizer(CTX)
        h = DeviceHolder(self.qdev, 0, self.qdev.get_everyday(0))
        body = h.signup(rec.info(), CTX)
        self.assertEqual(rec.signup(body), {'ok': True, 'account': ACCOUNT})
        acct = rec.accounts[ACCOUNT]
        self.assertEqual(acct['keys'][0]['hash'], OWNER_HASH_PUBKEY.hex())
        self.assertEqual(acct['everyday'], K.everyday_pubkey(SEED, 0, 0, CTX).hex())
        self.assertEqual(len(bytes.fromhex(body['sigs'][0]['hash_sig'])), hs.SIG_LEN)
        self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])

    def test_signature_reply_carries_the_whole_hash_signature(self):
        self.unlock()
        statement = 'sign me up'
        mh = message_hash(CTX, statement)
        rho = os.urandom(32)
        hc = ae_host_commit(rho)
        reply = self.qdev.call('authority_sign', {'network': 'mainnet', 'context': CTX, 'message': statement,
                                                  'ae_host_commitment': hc})
        self.assertEqual(reply['id'], mh)
        r = self.qdev.call('authority_signature', {'ae_host_entropy': rho})
        self.assertEqual(sorted(r), ['hash_signature', 'hash_signature_parts', 'signature'])
        self.assertEqual(r['hash_signature_parts'], 5)
        self.assertEqual(len(r['hash_signature']), 9536)
        self.assertTrue(ae_host_verify(mh, OWNER_PUBKEY, r['signature'], rho, reply['signer_commitment']))
        self.assertEqual(r['hash_signature'][:hs.N], hs.randomizer(reply['hash_rdev'], rho))
        self.assertTrue(hs.verify(OWNER_HASH_PUBKEY, mh, r['hash_signature']))
        self.assertTrue(verify_owner_message(OWNER_PUBKEY, OWNER_HASH_PUBKEY, CTX, statement, r['signature'],
                                             r['hash_signature']))
        self.alive_over_qr()

    def test_replace_and_contact_over_qr(self):
        self.unlock()
        rec = Recognizer(CTX)
        h = DeviceHolder(self.qdev, 0, self.qdev.get_everyday(0))
        self.assertTrue(rec.signup(h.signup(rec.info(), CTX))['ok'])
        self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'me@example.org', 1))['ok'])
        body = h.replace(rec.info(), CTX, 1)
        self.assertTrue(rec.replace(body)['ok'])
        new = K.everyday_pubkey(SEED, 0, 1, CTX)
        self.assertEqual(bytes.fromhex(body['everyday']), new)
        self.assertTrue(verify_owner_replace(OWNER_PUBKEY, OWNER_HASH_PUBKEY, CTX, 1, new,
                                             bytes.fromhex(body['sigs'][0]['sig']),
                                             bytes.fromhex(body['sigs'][0]['hash_sig'])))
        self.assertEqual(rec.accounts[ACCOUNT]['everyday'], new.hex())
        self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])

    def test_wrong_holder_secret_refused_and_costs_no_attempt(self):
        (hid,) = self.holder.ids()
        r = self.qdev.call('auth_user', {'network': 'mainnet', 'epoch': 1700000000})
        self.assertEqual(r['holder_get']['ids'], [hid])
        for _ in range(3):
            with self.assertRaises(DeviceError) as cm:
                self.qdev.call('authority_holder', {'id': hid, 'secret': os.urandom(32)})
            self.assertEqual(cm.exception.code, BAD_PARAMETERS)
            self.assertEqual(self.state(), 'LOCKED')
            self.assertEqual(self.attempts(), 3)
            r = self.qdev.call('auth_user', {'network': 'mainnet', 'epoch': 1700000000})
            self.assertEqual(list(r), ['holder_get'])
        with open(self.path, 'w') as f:  # as a hostile computer's file would
            json.dump({hid.hex(): os.urandom(32).hex()}, f)
        with self.assertRaises(DeviceError):
            self.qdev.auth_user(holder=self.holder)
        self.assertEqual(self.attempts(), 3)

    def test_locked_device_refuses_over_qr(self):
        for method in ('authority_get_pubkey', 'authority_list_holders'):
            with self.assertRaises(DeviceError):
                self.qdev.call(method, {'context': CTX} if method == 'authority_get_pubkey' else None)
        self.alive_over_qr()

    def test_usb_cannot_use_a_qr_unlock(self):
        """The keychain stays with the transport that unlocked it."""
        self.unlock()
        with self.assertRaises(DeviceError):
            self.ctl.get_pubkey(CTX)
        self.assertEqual(self.qdev.get_pubkey(CTX), OWNER_PUBKEY)

    def test_leaving_the_loop_locks_the_device(self):
        self.unlock()
        self.leave()
        self.enter()
        self.assertEqual(self.qstate(), 'LOCKED')
        with self.assertRaises(DeviceError):
            self.qdev.get_pubkey(CTX)

    def test_usb_replies_unchanged(self):
        """Over USB the hash signature still goes in parts: the whole one is for the QR source only."""
        self.leave()
        self.assertTrue(self.ctl.auth_user(holder=self.holder))
        rho = os.urandom(32)
        self.ctl.call('authority_sign', {'network': 'mainnet', 'context': CTX, 'message': 'hello',
                                         'ae_host_commitment': ae_host_commit(rho)})
        r = self.ctl.call('authority_signature', {'ae_host_entropy': rho})
        self.assertEqual(sorted(r), ['hash_signature_parts', 'signature'])
        parts = [self.ctl.call('authority_hash_signature', {'part': i}) for i in range(r['hash_signature_parts'])]
        self.assertEqual(len(b''.join(parts)), 9536)
        self.ctl.call('logout')


class ExchangeSources(QrBase):
    """An exchange belongs to the source (USB here, the camera there) that started it: a message from the
    other source is refused with an error to it, and the exchange goes on, costing no PIN attempt."""

    def test_signature_exchange_started_over_usb(self):
        self.leave()                                   # the loop's end locks anything it unlocked: start clean
        self.assertTrue(self.ctl.auth_user(holder=self.holder))
        self.enter()
        mh = message_hash(CTX, 'hello there')
        rho = os.urandom(32)
        reply = self.ctl.call('authority_sign', {'context': CTX, 'message': 'hello there',
                                                 'ae_host_commitment': ae_host_commit(rho)})
        self.assertEqual(reply['id'], mh)
        # the camera tries to finish it, and to start something of its own
        for method, params in (('authority_signature', {'ae_host_entropy': os.urandom(32)}),
                               ('authority_hash_signature', {'part': 0}), ('get_version_info', None),
                               ('cancel', None)):
            with self.subTest(method=method):
                with self.assertRaises(DeviceError) as cm:
                    self.qdev.call(method, params)
                self.assertEqual(cm.exception.code, PROTOCOL_ERROR)
                self.assertIn('another connection', cm.exception.message)
        # the exchange is still there for USB, and finishes
        r = self.ctl.call('authority_signature', {'ae_host_entropy': rho})
        self.assertTrue(ae_host_verify(mh, OWNER_PUBKEY, r['signature'], rho, reply['signer_commitment']))
        parts = [self.ctl.call('authority_hash_signature', {'part': i}) for i in range(r['hash_signature_parts'])]
        self.assertTrue(hs.verify(OWNER_HASH_PUBKEY, mh, b''.join(parts)))
        self.ctl.call('logout')

    def test_signature_exchange_started_over_qr(self):
        self.unlock()
        mh = message_hash(CTX, 'hello there')
        rho = os.urandom(32)
        reply = self.qdev.call('authority_sign', {'context': CTX, 'message': 'hello there',
                                                  'ae_host_commitment': ae_host_commit(rho)})
        self.assertEqual(reply['id'], mh)
        with self.assertRaises(DeviceError) as cm:     # USB cannot finish a signature the camera began
            self.ctl.call('authority_signature', {'ae_host_entropy': rho})
        self.assertEqual(cm.exception.code, PROTOCOL_ERROR)
        r = self.qdev.call('authority_signature', {'ae_host_entropy': rho})
        self.assertTrue(ae_host_verify(mh, OWNER_PUBKEY, r['signature'], rho, reply['signer_commitment']))
        self.assertTrue(hs.verify(OWNER_HASH_PUBKEY, mh, r['hash_signature']))

    def test_holder_exchange_belongs_to_its_source(self):
        (hid,) = self.holder.ids()
        secret = self.holder.get(hid)
        r = self.ctl.call('auth_user', {'network': 'mainnet', 'epoch': 1700000000})
        self.assertEqual(r['holder_get']['ids'], [hid])
        # the right answer, from the other source: refused, and no attempt is counted
        for params in ({'id': hid, 'secret': secret}, {'id': hid, 'secret': os.urandom(32)}):
            with self.assertRaises(DeviceError) as cm:
                self.qdev.call('authority_holder', params)
            self.assertEqual(cm.exception.code, PROTOCOL_ERROR)
        # (a question to USB would itself end the exchange: it is checked after) the exchange was not ended,
        # and USB still answers it; the keychain is USB's, not the camera's
        self.assertTrue(self.ctl.call('authority_holder', {'id': hid, 'secret': secret}))
        self.assertEqual(self.state(), 'READY')
        self.assertEqual(self.attempts(), 3)
        self.assertEqual(self.ctl.get_pubkey(CTX), OWNER_PUBKEY)
        with self.assertRaises(DeviceError):
            self.qdev.get_pubkey(CTX)
        self.ctl.call('logout')

    def test_foreign_messages_cost_no_pin_attempt(self):
        (hid,) = self.holder.ids()
        self.ctl.call('auth_user', {'network': 'mainnet', 'epoch': 1700000000})
        with self.assertRaises(DeviceError):
            self.qdev.call('authority_holder', {'id': hid, 'secret': os.urandom(32)})
        self.ctl._cancel_holder()                      # USB gives up: the exchange ends, with no reply
        self.assertEqual(self.attempts(), 3)
        self.assertEqual(self.state(), 'LOCKED')


class QrRefusals(QrBase):
    def test_debug_methods_refused_over_qr(self):
        self.unlock()
        for method, params in (('debug_set_mnemonic', {'mnemonic': 'zoo ' * 11 + 'wrong', 'temporary_wallet': False}),
                               ('debug_clean_reset', None), ('debug_selfcheck', None), ('debug_reboot', None)):
            with self.subTest(method=method):
                with self.assertRaises(DeviceError) as cm:
                    self.qdev.call(method, params)
                self.assertEqual(cm.exception.code, UNKNOWN_METHOD)
        # nothing happened: still this wallet, still unlocked
        self.assertEqual(self.qstate(), 'READY')
        self.assertEqual(self.qdev.get_pubkey(CTX), OWNER_PUBKEY)

    def test_other_methods_not_on_the_list_refused(self):
        self.unlock()
        for method, params in (('logout', None), ('add_entropy', {'entropy': os.urandom(32)}),
                               ('set_epoch', {'epoch': 1}), ('get_xpub', {'network': 'mainnet', 'path': [0]})):
            with self.subTest(method=method):
                with self.assertRaises(DeviceError) as cm:
                    self.qdev.call(method, params)
                self.assertEqual(cm.exception.code, UNKNOWN_METHOD)
        self.assertEqual(self.qstate(), 'READY')

    def test_wrong_ur_type_ignored(self):
        self.push_ur(qr.encode(self.request(), ur_type='crypto-psbt'))
        self.back_to_normal()

    def test_plain_text_qr_ignored(self):
        """A QR that is not a UR at all (a URL, say)."""
        for text in ('https://example.org/help', 'ur-not-quite', 'UR:'):
            with self.subTest(text=text):
                self.push_ur([qr.encode_text(text)])
                self.back_to_normal()

    def test_garbage_payloads(self):
        for payload in (b'\x00' * 8, b'not cbor at all', b'\xa1\x01\x02' + b'\x00' * 6, b'\xa2' + b'\x00' * 40, b'\xff' * 60,
                        self.request() + b'\x00',  # a whole request with a byte left over
                        self.request()[:-3]):  # and one cut short
            with self.subTest(payload=payload[:12]):
                self.push_ur(qr.encode(payload))
                self.back_to_normal()

    def test_oversized_payload_not_executed(self):
        self.push_ur(qr.encode(b'\xa0' * 3000))
        self.back_to_normal()

    def test_truncated_multi_part_input(self):
        """Half a long message is read, then the loop is left and entered again: nothing is left over."""
        from authority import cbor
        big = cbor.encode({'id': '9', 'method': 'authority_sign', 'params': {'context': CTX, 'message': 'x' * 300}})
        frames = qr.encode(big)
        self.assertGreater(len(frames), 3)
        self.push_ur(frames[:len(frames) // 2 - 1][:2])  # fewer parts than the message needs
        self.rescan()
        self.alive_over_qr()

    def test_noise_frames(self):
        for seed in (1, 2, 3):
            self.link.push_camera(qr.camera_image(noise=seed))
            time.sleep(0.3)
        for shade in (0, 120, 250):
            self.link.push_camera(bytes([shade]) * (qr.CAMERA_WIDTH * qr.CAMERA_HEIGHT))
            time.sleep(0.3)
        self.link.push_camera(qr.camera_image(qr.encode(self.request())[0], shade=200))  # a lone, dim fragment
        time.sleep(0.3)
        self.back_to_normal()

    # -- helpers -----------------------------------------------------------

    def request(self):
        from authority import cbor
        return cbor.encode({'id': 'q1', 'method': 'get_version_info'})

    def push_ur(self, frames):
        """Show a set of frames to the camera one after another, as a person holding up a screen would."""
        for f in frames:
            self.link.push_camera(qr.camera_image(f))
            time.sleep(0.25)

    def back_to_normal(self):
        """The device did not crash or leave the loop: a good request still gets its reply, and so does USB."""
        self.link.push_camera(qr.camera_image())
        time.sleep(0.3)
        self.alive()
        self.rescan()  # clear any half-read message the bad input left in the scanner
        self.alive_over_qr()


class QrKeySetTests(QrBase):
    """A 2 of 3 device (the key set stored under the PIN, loaded again at each unlock), over QR: the list shape
    of the exchange, the hash signatures asked for one signer after the other."""

    WORDS = ['abandon ' * 11 + 'about',
             'legal winner thank year wave sausage worth useful legal winner thank yellow',
             'letter advice cage absurd amount doctor acoustic avoid letter advice cage above']
    SEEDS = [K.bip39_seed(m) for m in WORDS]

    def load_seed(self):
        self.ctl.debug_set_mnemonic(self.WORDS[0], mnemonics=self.WORDS[1:], threshold=2, device_only=[3])

    def pairs(self, context=CTX):
        return [(K.owner_pubkey(s, 0, context), K.owner_hash_key(s, 0, context).public) for s in self.SEEDS]

    def test_the_key_set_survives_the_pin(self):
        """setUp set the PIN and logged out, which wiped the key set from memory: this unlock read it from storage."""
        self.unlock()
        self.assertEqual(self.qdev.key_set_info(), (3, 2, [3], []))
        self.assertEqual(self.qdev.get_owner_keys(CTX, 0, 1), self.pairs()[0])
        self.assertEqual(self.qdev.get_owner_keys(CTX, 0, 3), self.pairs()[2])
        self.assertEqual(self.qdev.get_everyday_branches(0), [K.everyday_branch(s, 0, 0) for s in self.SEEDS])

    def test_account_over_qr_with_two_of_three(self):
        self.unlock()
        rec = Recognizer(CTX)
        h = DeviceHolder(self.qdev, 0, self.qdev.get_everyday_branches(0))
        self.assertTrue(rec.signup(h.signup(rec.info(), CTX))['ok'])
        ks = K.key_set(self.pairs(), 2).hex()
        self.assertEqual(rec.accounts[ks]['everyday'], K.everyday_pubkey_from_seeds(self.SEEDS, 0, 0, CTX).hex())
        self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])
        self.assertTrue(rec.contact(h.set_contact(rec.info(), CTX, 'me@example.org', 1))['ok'])
        self.assertTrue(rec.replace(h.replace(rec.info(), CTX, 1))['ok'])
        self.assertTrue(rec.signin(h.signin(rec.info(), CTX))['ok'])


if __name__ == '__main__':
    unittest.main()
