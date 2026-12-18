"""Setting up, restoring and changing the seeds of a key set, on the device's own screens.

Needs an emulator built without the unattended mode and told its screen size:
  libjade/make_libjade.sh Debug --camera --no-ci --display v1
  libjade/../build_linux/libjade/libjade_daemon --tcp 30122 &
  UI_DEVICE=localhost:30122 python3 -m unittest tests.test_device_setup_ui
(--display v1 is the T-Display's 240x135 screen; UI_SIZE=320x170 for the other.)  Every test starts from a
wiped device and drives the wheel and the button.  The words of each seed are fixed by the emulator in place of
the screens that show or take them (it cannot read words off its display or type): seed i is the entropy
17*i + 1, 17*i + 2 ... and a replacement for slot i is seed 15 + i.  SCREENSHOTS=dir saves a picture of each screen.
Run against another device nothing is touched: the tests skip unless UI_DEVICE is set."""
import os
import tempfile
import time
import unittest

from authority import keys as K
from authority.holder_store import HolderFile
from tests.ui_driver import Screens

CTX = 'shop.example'


def words(index: int) -> str:
    return ' '.join(K._entropy_to_words(bytes((index * 17 + i + 1) & 0xff for i in range(16))))


def owner_key(index: int) -> bytes:
    return K.owner_pubkey(K.bip39_seed(words(index)), 0, CTX)


class SetupUi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        target = os.environ.get('UI_DEVICE')
        if not target:
            raise unittest.SkipTest('UI_DEVICE (host:port of an emulator built with --no-ci) is not set')
        host, _, port = target.rpartition(':')
        size = os.environ.get('UI_SIZE', '240x135').split('x')
        try:
            cls.ui = Screens(host or 'localhost', int(port), int(size[0]), int(size[1]), os.environ.get('SCREENSHOTS'))
            cls.ui.call('get_version_info', timeout=10)
        except (OSError, TimeoutError) as e:
            raise unittest.SkipTest(f'no device: {e}')
        rid = cls.ui.send('debug_clean_reset')
        time.sleep(1.5)
        try:
            cls.ui.wait(rid, timeout=0.5)
            raise unittest.SkipTest('the emulator is built in unattended mode: build it with --no-ci')
        except TimeoutError:
            pass
        cls.ui.press()
        cls.ui.wait(rid)

    @classmethod
    def tearDownClass(cls):
        cls.ui.close()

    def setUp(self):
        self.ui.reset()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.holder = HolderFile(os.path.join(self.tmp.name, 'holder', 'holder-secrets.json'))
        self.pin = None
        self.wait_pause = 0.8

    def tearDown(self):
        # leave nothing pending: a wiped device again
        try:
            self.ui.call('logout', timeout=3)
        except (TimeoutError, RuntimeError):
            pass

    # -- helpers -----------------------------------------------------------

    def step(self, event='click', times=1, name=None):
        self.ui.press(event, times)
        time.sleep(self.wait_pause)
        if name:
            self.ui.shot(name)

    def begin(self):
        """auth_user on the wiped device, to the screen that asks how many seeds."""
        self.auth = self.ui.send('auth_user', {'network': 'mainnet', 'epoch': int(time.time())})
        time.sleep(2)
        self.ui.shot('01-welcome')
        self.step(name='02-how-many-seeds')

    def choose_two_of_three(self, restore=False):
        """2 of 3, then New seeds (or Restore seeds)."""
        self.step('right')
        self.ui.shot('03-two-of-three-selected')
        self.step(name='04-new-or-restore')
        if restore:
            self.step('right', name='04-restore-selected')
        self.step()

    def set_pin(self):
        self.ui.shot('pin-1-enter')
        self.pin = self.ui.pin()
        time.sleep(1)
        self.ui.shot('pin-2-confirm')
        self.ui.pin(self.pin)
        res = self.ui.wait(self.auth, timeout=60)
        self.assertTrue(self.ui.dev._holder_exchange(res, self.holder, 60))
        time.sleep(1)

    def unlock(self):
        rid = self.ui.send('auth_user', {'network': 'mainnet', 'epoch': int(time.time())})
        time.sleep(2)
        self.ui.pin(self.pin)
        res = self.ui.wait(rid, timeout=60)
        self.assertTrue(self.ui.dev._holder_exchange(res, self.holder, 60))

    def logout_and_unlock(self):
        self.ui.call('logout')
        self.unlock()

    def keyset(self):
        r = self.ui.call('authority_get_keyset', timeout=10)
        return r['slots'], r['threshold'], r['device_only']

    def slot_key(self, slot):
        rid = self.ui.send('authority_get_pubkey', {'wallet': 0, 'context': CTX, 'slot': slot})
        return self.ui.accept(rid)['pubkey']

    def to_options(self):
        """From the dashboard (Session, Air gap, Options) to the Options menu, on its last entry."""
        self.step('right', 2)
        self.step(name='options-menu')
        self.step('right', 3, name='options-replace-seed')   # back arrow, Device, Duress PIN, Replace seed

    def leave_options(self):
        """The dashboard answers requests again: out of the Options menu (the back arrow follows its last entry)."""
        self.step('right')
        self.step(name='back-on-the-dashboard')

    # -- tests -------------------------------------------------------------

    def test_new_two_of_three_with_a_device_only_seed(self):
        self.begin()
        self.choose_two_of_three()
        self.step(name='05-seed1-how')                      # seed 1: write the words down
        self.step('right', name='06-seed2-device-only')
        self.step()                                          # seed 2: device only
        self.step(name='07-seed3-how')                       # seed 3: write down
        for k in range(4):                                   # seed 1 words, seed 2 note, seed 3 words, summary
            self.ui.shot(f'08-summary-{k}')
            self.step()
        self.set_pin()
        self.assertEqual(self.keyset(), (3, 2, [2]))
        self.assertEqual(self.slot_key(1), owner_key(0))
        self.assertEqual(self.slot_key(3), owner_key(2))
        # a seed made on the device and never shown: some seed, not any of the fixed ones
        self.assertNotIn(self.slot_key(2), [owner_key(i) for i in range(30)])
        # lock and unlock: the key set is read back from storage under the PIN
        self.logout_and_unlock()
        self.assertEqual(self.keyset(), (3, 2, [2]))
        self.assertEqual(self.slot_key(3), owner_key(2))

    def test_too_few_written_down_is_refused(self):
        self.begin()
        self.choose_two_of_three()
        self.step()                                          # seed 1 written
        self.step('right')
        self.step()                                          # seed 2 device only
        self.step('right')
        self.step(name='refused')                            # seed 3 device only: one written, two needed
        self.step()                                          # the refusal's Continue: the seeds are asked again
        self.ui.shot('refused-asked-again')
        self.step()                                          # seed 1 written
        self.step()                                          # seed 2 written
        self.step()                                          # seed 3 written
        for k in range(4):
            self.step()
        self.set_pin()
        self.assertEqual(self.keyset(), (3, 2, []))

    def test_other_picks_the_seeds_and_the_threshold(self):
        self.begin()
        self.step('right', 2)                                # Other
        self.step(name='other-how-many')
        self.step('right')                                   # 4 seeds
        self.step(name='other-how-many-4')
        self.ui.shot('other-needed')
        self.step('right')                                   # 3 of 4 (the carousel starts on 2 of 4)
        self.step(name='other-needed-3of4')
        self.step()                                          # new seeds
        for k in range(4):                                   # each of 4 seeds: written
            self.step()
        for k in range(5):                                   # 4 word screens and the summary
            self.step()
        self.set_pin()
        self.assertEqual(self.keyset(), (4, 3, []))
        self.assertEqual(self.slot_key(4), owner_key(3))

    def test_restore_gives_new_seeds_to_the_slots_not_entered(self):
        self.begin()
        self.choose_two_of_three(restore=True)
        self.ui.shot('restore-pick')
        self.step(name='restore-slot1-entered')              # slot 1 (the emulator gives its fixed words)
        self.step('right', 2)                                # Seed 3
        self.step(name='restore-slot3-entered')              # two are set, two are needed: Done is offered, selected
        self.step()                                          # Done
        self.ui.shot('restore-slot2-how')
        self.step('right')
        self.step()                                          # the one not entered (slot 2): device only
        self.step(name='restore-new-seed-note')
        self.step(name='restore-summary')
        self.step(name='restore-new-seeds-swap')
        self.set_pin()
        self.assertEqual(self.keyset(), (3, 2, [2]))
        self.assertEqual(self.slot_key(1), owner_key(0))
        self.assertEqual(self.slot_key(3), owner_key(2))
        self.assertNotIn(self.slot_key(2), [owner_key(i) for i in range(30)])

    def test_replace_a_seed(self):
        self.begin()
        self.choose_two_of_three()
        for k in range(3):                                   # seeds 1 to 3: written down
            self.step()
        for k in range(4):
            self.step()
        self.set_pin()
        self.assertEqual(self.slot_key(2), owner_key(1))
        self.to_options()
        self.step(name='replace-which')
        self.step('right')                                   # Seed 2
        self.step(name='replace-confirm')
        self.step('right')                                   # Yes
        self.step(name='replace-how')                        # new written / new device only / enter words
        self.step('right', 2)                                # Enter words: the emulator gives seed 15 + 2 - 1
        self.step(name='replace-done')
        self.step()
        self.leave_options()
        self.assertEqual(self.keyset(), (3, 2, []))
        self.assertEqual(self.slot_key(2), owner_key(16))
        self.assertEqual(self.slot_key(1), owner_key(0))
        # and it is the seed stored: after a lock and unlock
        self.logout_and_unlock()
        self.assertEqual(self.slot_key(2), owner_key(16))
        self.assertEqual(self.slot_key(3), owner_key(2))

    def test_replace_is_refused_when_every_seed_must_sign(self):
        """2 of 2: the replaced seed would have to sign its own swap, and it would be gone."""
        self.begin()
        self.step('right', 2)                                # Other
        self.step()
        self.step('left')                                    # 2 seeds
        self.step()
        self.step()                                          # 2 of 2
        self.step()                                          # new seeds
        for k in range(2):                                   # both written down
            self.step()
        for k in range(3):                                   # 2 word screens and the summary
            self.step()
        self.set_pin()
        self.assertEqual(self.keyset(), (2, 2, []))
        self.to_options()
        self.step(name='replace-refused-every-seed-signs')
        self.step()                                          # Continue
        self.leave_options()
        self.assertEqual(self.keyset(), (2, 2, []))
        self.assertEqual(self.slot_key(1), owner_key(0))
        self.assertEqual(self.slot_key(2), owner_key(1))

    def test_replace_the_first_seed_and_keep_it_device_only(self):
        self.begin()
        self.choose_two_of_three()
        for k in range(3):
            self.step()
        for k in range(4):
            self.step()
        self.set_pin()
        self.to_options()
        self.step()                                          # Replace seed: which (Seed 1)
        self.step()                                          # Seed 1: the confirmation
        self.step('right')                                   # Yes
        self.step()
        self.step('right')                                   # New, device only
        self.step()                                          # (the note: kept on the device only)
        self.step(name='replace-first-note')
        self.step(name='replace-first-done')                 # (replaced)
        self.leave_options()
        self.assertEqual(self.keyset(), (3, 2, [1]))
        self.assertNotIn(self.slot_key(1), [owner_key(i) for i in range(30)])
        self.assertEqual(self.slot_key(2), owner_key(1))
        self.logout_and_unlock()
        self.assertEqual(self.keyset(), (3, 2, [1]))
        self.assertEqual(self.slot_key(3), owner_key(2))


if __name__ == '__main__':
    unittest.main()
