"""Setting up, restoring and changing the seeds of a key set, on the device's own screens.

Needs an emulator built without the unattended mode and told its screen size:
  libjade/make_libjade.sh Debug --camera --no-ci --display v1
  libjade/../build_linux/libjade/libjade_daemon --tcp 30122 &
  UI_DEVICE=localhost:30122 python3 -m unittest tests.test_device_setup_ui
(--display v1 is the T-Display's 240x135 screen; UI_SIZE=320x170 for the other.)  Every test starts from a
wiped device and drives the wheel and the button.  The words of each seed are fixed by the emulator in place of
the screens that show or take them (it cannot read words off its display or type): seed i is the entropy
17*i + 1, 17*i + 2 ... and a replacement for slot i is seed 15 + i.  A passphrase it cannot type either: the
passphrase of the seed in slot i is "pass<i>", wherever it is asked for.  SCREENSHOTS=dir saves a picture of each
screen.
Run against another device nothing is touched: the tests skip unless UI_DEVICE is set."""
import os
import tempfile
import time
import unittest

from authority import keys as K
from authority.holder_store import HolderFile
from tests.ui_driver import Screens, nvs_build, nvs_parse

CTX = 'shop.example'


def words(index: int) -> str:
    return ' '.join(K._entropy_to_words(bytes((index * 17 + i + 1) & 0xff for i in range(16))))


def owner_key(index: int, passphrase: str = '') -> bytes:
    return K.owner_pubkey(K.bip39_seed(words(index), passphrase), 0, CTX)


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
        self.back_on_options = False    # the dashboard keeps its last selection, the Options entry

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
        self.back_on_options = False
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
        return r['slots'], r['threshold'], r['device_only'], r['old']

    def slot_key(self, slot, old=False):
        rid = self.ui.send('authority_get_pubkey', dict({'wallet': 0, 'context': CTX, 'slot': slot},
                                                        **({'old': True} if old else {})))
        return self.ui.accept(rid)['pubkey']

    def passphrase(self, how='none'):
        """The "Passphrase, seed i" screen: None, Ask at unlock or Keep on device"""
        self.step('right', {'none': 0, 'ask': 1, 'keep': 2}[how], name=f'passphrase-{how}')
        self.step()

    def one_seed_wallet(self):
        """A wallet of one seed, which is seed 0, with a PIN (the plain flow shows random words: the debug setter
        gives the same wallet)"""
        rid = self.ui.send('debug_set_mnemonic', {'mnemonic': words(0), 'temporary_wallet': False})
        time.sleep(1.5)
        self.step(name='debug-wallet-warning')
        self.ui.wait(rid, timeout=10)
        self.auth = self.ui.send('auth_user', {'network': 'mainnet', 'epoch': int(time.time())})
        time.sleep(2)
        self.set_pin()

    def to_options(self):
        """From the dashboard (Session, Air gap, Options) to the Options menu, on its last entry."""
        if not self.back_on_options:
            self.step('right', 2)
        self.step(name='options-menu')
        self.step('right', 3, name='options-replace-seed')   # back arrow, Device, Duress PIN, Replace seed

    def leave_options(self, after_action=False):
        """The dashboard answers requests again: out of the Options menu.  Its back arrow follows its last entry,
        or, when the menu was made again (after replacing or removing a seed), is the first thing selected."""
        if not after_action:
            self.step('right')
        self.step(name='back-on-the-dashboard')
        self.back_on_options = True

    # -- tests -------------------------------------------------------------

    def test_new_two_of_three_with_a_device_only_seed(self):
        self.begin()
        self.choose_two_of_three()
        self.step(name='05-seed1-how')                      # seed 1: write the words down
        self.step('right', name='06-seed2-device-only')
        self.step()                                          # seed 2: device only
        self.step(name='07-seed3-how')                       # seed 3: write down
        for k in range(6):             # seed 1 words and passphrase, seed 2 note, seed 3 words and passphrase, summary
            self.ui.shot(f'08-summary-{k}')
            self.step()
        self.set_pin()
        self.assertEqual(self.keyset(), (3, 2, [2], []))
        self.assertEqual(self.slot_key(1), owner_key(0))
        self.assertEqual(self.slot_key(3), owner_key(2))
        # a seed made on the device and never shown: some seed, not any of the fixed ones
        self.assertNotIn(self.slot_key(2), [owner_key(i) for i in range(30)])
        # lock and unlock: the key set is read back from storage under the PIN
        self.logout_and_unlock()
        self.assertEqual(self.keyset(), (3, 2, [2], []))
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
        for k in range(7):                                   # three words and passphrases, the summary
            self.step()
        self.set_pin()
        self.assertEqual(self.keyset(), (3, 2, [], []))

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
        for k in range(9):                                   # 4 word screens, 4 passphrases and the summary
            self.step()
        self.set_pin()
        self.assertEqual(self.keyset(), (4, 3, [], []))
        self.assertEqual(self.slot_key(4), owner_key(3))

    def test_restore_gives_new_seeds_to_the_slots_not_entered(self):
        self.begin()
        self.choose_two_of_three(restore=True)
        self.ui.shot('restore-pick')
        self.step(name='restore-slot1-entered')              # slot 1 (the emulator gives its fixed words)
        self.step()                                          # its passphrase: none
        self.step('right', 2)                                # Seed 3
        self.step(name='restore-slot3-entered')
        self.step()                                          # its passphrase: none; two are set, two are needed:
        self.step()                                          # Done is offered, and selected: Done
        self.ui.shot('restore-slot2-how')
        self.step('right')
        self.step()                                          # the one not entered (slot 2): device only
        self.step(name='restore-new-seed-note')
        self.step(name='restore-summary')
        self.step(name='restore-new-seeds-swap')
        self.set_pin()
        self.assertEqual(self.keyset(), (3, 2, [2], []))
        self.assertEqual(self.slot_key(1), owner_key(0))
        self.assertEqual(self.slot_key(3), owner_key(2))
        self.assertNotIn(self.slot_key(2), [owner_key(i) for i in range(30)])

    def set_up_two_of_three(self, passes=('none', 'none', 'none')):
        self.begin()
        self.choose_two_of_three()
        for k in range(3):                                   # seeds 1 to 3: written down
            self.step()
        for how in passes:                                   # the words, then the passphrase of each seed
            self.step()
            self.passphrase(how)
        self.step()                                          # the summary
        self.set_pin()

    def set_up_two_of_two(self):
        self.begin()
        self.step('right', 2)                                # Other
        self.step()
        self.step('left')                                    # 2 seeds
        self.step()
        self.step()                                          # 2 of 2
        self.step()                                          # new seeds
        for k in range(2):                                   # both written down
            self.step()
        for k in range(2):                                   # the words and the passphrase of each
            self.step()
            self.step()
        self.step()                                          # the summary
        self.set_pin()

    def replace(self, slot=None, how='words', passphrase='none', confirm=True):
        """Options, Replace seed: the slot (None for one seed: no choice), Yes, how the new seed is made, and its
        passphrase.  Ends on the 'replaced' message, or just before it if refused."""
        self.to_options()
        self.step(name='replace-which')
        if slot is not None:
            self.step('right', slot - 1)
            self.step(name='replace-confirm')
        self.ui.shot('replace-confirm-or-refused')
        if not confirm:
            return
        self.step('right')                                   # Yes
        self.step(name='replace-how')                        # new / new device only / enter words
        self.step('right', {'device': 1, 'words': 2}[how])
        self.step(name='replace-words')                      # the choice made
        if how != 'device':
            self.passphrase(passphrase)
        self.ui.shot('replaced')

    def finish_replace(self):
        self.step(name='replace-done')

    def test_replace_a_seed(self):
        self.set_up_two_of_three()
        self.assertEqual(self.slot_key(2), owner_key(1))
        self.replace(2)
        self.finish_replace()
        self.leave_options(after_action=True)
        # the old seed is kept beside the new one
        self.assertEqual(self.keyset(), (3, 2, [], [2]))
        self.assertEqual(self.slot_key(2), owner_key(16))
        self.assertEqual(self.slot_key(2, old=True), owner_key(1))
        self.assertEqual(self.slot_key(1), owner_key(0))
        # and both are stored: after a lock and unlock
        self.logout_and_unlock()
        self.assertEqual(self.keyset(), (3, 2, [], [2]))
        self.assertEqual(self.slot_key(2), owner_key(16))
        self.assertEqual(self.slot_key(2, old=True), owner_key(1))
        self.assertEqual(self.slot_key(3), owner_key(2))

    def test_replace_a_second_time_is_refused_until_the_old_seed_is_removed(self):
        self.set_up_two_of_three()
        self.replace(2)
        self.finish_replace()
        self.leave_options(after_action=True)
        # slot 2 has an old seed: replacing it again would lose it
        self.to_options()
        self.step(name='replace-again-which')
        self.step('right')
        self.step(name='replace-again-refused')
        self.step()                                          # Continue
        self.leave_options(after_action=True)
        self.assertEqual(self.keyset(), (3, 2, [], [2]))
        self.assertEqual(self.slot_key(2), owner_key(16))
        self.assertEqual(self.slot_key(2, old=True), owner_key(1))

    def test_remove_the_old_seed(self):
        self.set_up_two_of_three()
        self.replace(1)
        self.finish_replace()
        self.leave_options(after_action=True)
        self.assertEqual(self.keyset(), (3, 2, [], [1]))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0))
        # Options: back, Device, Duress PIN, Replace seed, Remove old seed
        self.to_options()
        self.step('right')                                   # Remove old seed
        self.step(name='remove-which')                       # (one old seed: Old seed 1)
        self.step(name='remove-confirm')
        self.step(name='remove-declined')                    # the default is No
        self.leave_options(after_action=True)
        self.assertEqual(self.keyset(), (3, 2, [], [1]))
        self.to_options()
        self.step('right')
        self.step()
        self.step()
        self.step('right')                                   # Yes
        self.step(name='remove-yes')
        self.step(name='remove-done')
        self.leave_options(after_action=True)
        self.assertEqual(self.keyset(), (3, 2, [], []))
        self.logout_and_unlock()
        self.assertEqual(self.keyset(), (3, 2, [], []))
        self.assertEqual(self.slot_key(1), owner_key(15))

    def test_replace_in_two_of_two_keeps_the_old_seed(self):
        """2 of 2: a replaced seed used to be refused, since it would have to sign its own swap"""
        self.set_up_two_of_two()
        self.assertEqual(self.keyset(), (2, 2, [], []))
        self.replace(1)
        self.finish_replace()
        self.leave_options(after_action=True)
        self.assertEqual(self.keyset(), (2, 2, [], [1]))
        self.assertEqual(self.slot_key(1), owner_key(15))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0))
        self.assertEqual(self.slot_key(2), owner_key(1))
        self.logout_and_unlock()
        self.assertEqual(self.keyset(), (2, 2, [], [1]))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0))

    def test_replace_one_seed(self):
        self.one_seed_wallet()
        self.assertEqual(self.keyset(), (1, 1, [], []))
        self.assertEqual(self.slot_key(1), owner_key(0))
        self.replace(None)
        self.finish_replace()
        self.leave_options(after_action=True)
        self.assertEqual(self.keyset(), (1, 1, [], [1]))
        self.assertEqual(self.slot_key(1), owner_key(15))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0))
        self.logout_and_unlock()
        self.assertEqual(self.keyset(), (1, 1, [], [1]))
        self.assertEqual(self.slot_key(1), owner_key(15))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0))

    def test_replace_one_seed_with_a_passphrase_asked_at_unlock(self):
        self.one_seed_wallet()
        self.replace(None, passphrase='ask')
        self.finish_replace()
        self.leave_options(after_action=True)
        self.assertEqual(self.slot_key(1), owner_key(15, 'pass1'))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0))         # the debug wallet had none
        self.logout_and_unlock()                                           # the passphrase is asked for again
        self.assertEqual(self.slot_key(1), owner_key(15, 'pass1'))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0))

    def test_replace_the_first_seed_and_keep_it_device_only(self):
        self.set_up_two_of_three()
        self.replace(1, how='device')
        self.step(name='replace-first-note')
        self.step(name='replace-first-done')
        self.leave_options(after_action=True)
        self.assertEqual(self.keyset(), (3, 2, [1], [1]))
        self.assertNotIn(self.slot_key(1), [owner_key(i) for i in range(30)])
        self.assertEqual(self.slot_key(1, old=True), owner_key(0))
        self.assertEqual(self.slot_key(2), owner_key(1))
        first = self.slot_key(1)
        self.logout_and_unlock()
        self.assertEqual(self.keyset(), (3, 2, [1], [1]))
        self.assertEqual(self.slot_key(1), first)
        self.assertEqual(self.slot_key(3), owner_key(2))

    def test_replacing_the_first_seed_interrupted_between_its_two_writes(self):
        """Replacing seed 1 writes the seeds blob (which now holds the old seed 1) and then the main blob.  Power
        lost between them leaves the old seed 1 as both the current and the old seed: it loads, it works, and the
        old seed can be removed."""
        self.set_up_two_of_three()
        before = nvs_parse(self.ui.libjade('get_nvs'))
        self.replace(1)
        self.finish_replace()
        self.leave_options(after_action=True)
        after = nvs_parse(self.ui.libjade('get_nvs'))
        old_main = next(v for _, k, v in before if k == 'blob')
        self.assertNotEqual(old_main, next(v for _, k, v in after if k == 'blob'))
        torn = nvs_build([(ns, k, old_main if k == 'blob' else v) for ns, k, v in after])
        self.ui.call('logout')
        self.ui.libjade('set_nvs', bytes=torn)
        self.unlock()
        self.assertEqual(self.keyset(), (3, 2, [], [1]))
        self.assertEqual(self.slot_key(1), owner_key(0))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0))
        self.assertEqual(self.slot_key(2), owner_key(1))
        self.assertEqual(self.slot_key(3), owner_key(2))
        # removable
        self.to_options()
        self.step('right')
        self.step()
        self.step()
        self.step('right')
        self.step()
        self.step()
        self.leave_options(after_action=True)
        self.assertEqual(self.keyset(), (3, 2, [], []))
        self.assertEqual(self.slot_key(1), owner_key(0))
        self.logout_and_unlock()
        self.assertEqual(self.keyset(), (3, 2, [], []))
        self.assertEqual(self.slot_key(1), owner_key(0))

    # -- a passphrase for each seed ----------------------------------------------------------------------------

    def test_passphrases_none_ask_keep_in_setup(self):
        # seed 1 asks, seed 2 is kept on the device, seed 3 has none
        self.set_up_two_of_three(('ask', 'keep', 'none'))
        self.assertEqual(self.slot_key(1), owner_key(0, 'pass1'))
        self.assertEqual(self.slot_key(2), owner_key(1, 'pass2'))
        self.assertEqual(self.slot_key(3), owner_key(2))
        self.logout_and_unlock()
        self.assertEqual(self.slot_key(1), owner_key(0, 'pass1'))
        self.assertEqual(self.slot_key(2), owner_key(1, 'pass2'))
        self.assertEqual(self.slot_key(3), owner_key(2))

    def test_restore_with_passphrases(self):
        self.begin()
        self.choose_two_of_three(restore=True)
        self.step()                                          # seed 1 (the emulator gives its fixed words)
        self.passphrase('ask')
        self.step('right', 2)                                # seed 3
        self.step()
        self.passphrase('keep')
        self.step()                                          # Done (two are set, two are needed)
        self.step('right')
        self.step()                                          # seed 2 was not entered: device only
        for k in range(3):                                   # its note, the summary, the new seeds' notice
            self.step()
        self.set_pin()
        self.assertEqual(self.keyset(), (3, 2, [2], []))
        self.assertEqual(self.slot_key(1), owner_key(0, 'pass1'))
        self.assertEqual(self.slot_key(3), owner_key(2, 'pass3'))
        self.logout_and_unlock()
        self.assertEqual(self.slot_key(1), owner_key(0, 'pass1'))
        self.assertEqual(self.slot_key(3), owner_key(2, 'pass3'))

    def test_passphrases_ask_on_the_other_seeds(self):
        self.set_up_two_of_three(('none', 'ask', 'ask'))
        self.assertEqual(self.slot_key(2), owner_key(1, 'pass2'))
        self.assertEqual(self.slot_key(3), owner_key(2, 'pass3'))
        self.logout_and_unlock()
        self.assertEqual(self.slot_key(1), owner_key(0))
        self.assertEqual(self.slot_key(2), owner_key(1, 'pass2'))
        self.assertEqual(self.slot_key(3), owner_key(2, 'pass3'))

    def test_passphrase_of_a_replacement_and_the_old_seed_keeps_its_arrangement(self):
        self.set_up_two_of_three(('none', 'ask', 'none'))
        self.replace(2, passphrase='ask')                    # the new seed asks too; the old seed 2 asked
        self.finish_replace()
        self.leave_options(after_action=True)
        self.assertEqual(self.slot_key(2), owner_key(16, 'pass2'))
        self.assertEqual(self.slot_key(2, old=True), owner_key(1, 'pass2'))
        self.logout_and_unlock()
        self.assertEqual(self.slot_key(2), owner_key(16, 'pass2'))
        self.assertEqual(self.slot_key(2, old=True), owner_key(1, 'pass2'))

    def test_the_first_seed_with_a_passphrase_is_retired_with_it(self):
        self.set_up_two_of_three(('ask', 'none', 'none'))
        self.replace(1, passphrase='keep')                   # the new first seed is kept (its key is stored)
        self.finish_replace()
        self.leave_options(after_action=True)
        self.assertEqual(self.slot_key(1), owner_key(15, 'pass1'))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0, 'pass1'))
        self.logout_and_unlock()
        self.assertEqual(self.slot_key(1), owner_key(15, 'pass1'))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0, 'pass1'))


if __name__ == '__main__':
    unittest.main()
