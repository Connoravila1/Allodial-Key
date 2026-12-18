"""The secret store: D-Bus marshalling, the file store, move-to-keyring, and (when there is a session
keyring) a round trip against the real one under the application name 'allodial-key-test' only."""

import contextlib
import io
import json
import os
import socket
import tempfile
import threading
import unittest
from unittest import mock

from authority import cli
from authority import secret_store as S
from authority.holder_store import HolderFile

HID = bytes(range(16)).hex()
SECRET = bytes(range(100, 132))
EVERYDAY = json.dumps({'wallet': 0, 'generation': 2, 'chain_code': '11' * 32, 'privkey': '22' * 32}, indent=1).encode()


class TestMarshal(unittest.TestCase):
    def test_string_pads_for_the_next_u32(self):
        self.assertEqual(S.marshal('su', ('hi', 5)), bytes.fromhex('02000000 686900 00 05000000'))

    def test_signature_and_byte_array(self):
        self.assertEqual(S.marshal('g', ('a{sv}',)), bytes.fromhex('05 617b73767d 00'))
        self.assertEqual(S.marshal('ay', (b'\1\2\3',)), bytes.fromhex('03000000 010203'))
        self.assertEqual(S.marshal('yu', (7, 9)), bytes.fromhex('07 000000 09000000'))

    def test_struct_aligns_to_eight(self):
        self.assertEqual(S.marshal('y(yu)', (1, (2, 3))), bytes.fromhex('01 00000000000000 02 000000 03000000'))

    def test_dict_with_variant(self):
        want = bytes.fromhex('10000000' '00000000' '01000000 6100' '01 75 00' '000000' '05000000')
        self.assertEqual(S.marshal('a{sv}', ({'a': ('u', 5)},)), want)

    def test_empty_array_still_pads_to_its_element(self):
        self.assertEqual(S.marshal('a(yv)', ([],)), bytes(8))
        self.assertEqual(S.marshal('a{ss}', ({},)), bytes(8))

    def test_bool_and_int(self):
        self.assertEqual(S.marshal('bi', (True, -2)), bytes.fromhex('01000000 feffffff'))

    def test_round_trips(self):
        cases = [('(oayays)', [('/a/b', b'', b'\xff' * 5, 'text/plain')]),
                 ('ao', [['/a', '/b/c', '/']]),
                 ('sbg', ['é', False, 'sa{sv}']),
                 ('a{ss}', [{'application': 'allodial-key', 'kind': 'holder'}])]
        for sig, vals in cases:
            self.assertEqual(S.unmarshal(sig, S.marshal(sig, vals)), vals, sig)
        self.assertEqual(S.unmarshal('v', S.marshal('v', [('(ys)', (3, 'q'))])), [(3, 'q')])
        # variants read back as their value alone
        v = {'x': ('s', 'text'), 'y': ('a{ss}', {'k': 'v'}), 'z': ('ay', b'\0\1')}
        self.assertEqual(S.unmarshal('a{sv}', S.marshal('a{sv}', [v])),
                         [{'x': 'text', 'y': {'k': 'v'}, 'z': b'\0\1'}])

    def test_bad_input(self):
        for sig, data in (('s', b'\5\0\0\0ab'), ('s', b'\2\0\0\0abc'), ('a{ss}', b'\xff\xff\xff\xff'), ('u', b'\1')):
            with self.assertRaises(ValueError):
                S.unmarshal(sig, data)
        with self.assertRaises(ValueError):
            S.marshal('s', ('a\0b',))
        with self.assertRaises(ValueError):
            S.split_types('a{sv')

    def test_split_types(self):
        self.assertEqual(S.split_types('sa{sv}(oayays)b'), ['s', 'a{sv}', '(oayays)', 'b'])


class TestMessage(unittest.TestCase):
    def test_header_bytes(self):
        want = bytes.fromhex(
            '6c 01 00 01' '00000000' '01000000' '1a000000'      # little-endian, call, flags, version, body, serial, fields
            '01 016f00 02000000 2f6100'                         # PATH (o) /a, ends at 27
            '0000000000'                                        # pad to 32
            '03 017300 01000000 4d00'                           # MEMBER (s) M, ends at 42
            '000000000000')                                     # pad to 48
        got = S.encode_message(S.METHOD_CALL, 1, {S.PATH: '/a', S.MEMBER: 'M'})
        self.assertEqual(got, want)
        self.assertEqual(S.message_length(got[:16]), len(got))

    def test_body_follows_header_aligned_to_eight(self):
        m = S.encode_message(S.METHOD_CALL, 7, {S.PATH: '/', S.MEMBER: 'M'}, 'u', (9,))
        self.assertEqual(m[-4:], bytes.fromhex('09000000'))
        self.assertEqual((len(m) - 4) % 8, 0)
        self.assertEqual(S.message_length(m[:16]), len(m))
        mtype, serial, fields, body = S.decode_message(m)
        self.assertEqual((mtype, serial, fields[S.PATH], fields[S.MEMBER], body), (1, 7, '/', 'M', [9]))

    def test_address(self):
        self.assertEqual(S.session_bus_socket_address('unix:path=/run/user/1000/bus'), '/run/user/1000/bus')
        self.assertEqual(S.session_bus_socket_address('unix:abstract=/tmp/dbus-x,guid=ab'), b'\0/tmp/dbus-x')
        self.assertEqual(S.session_bus_socket_address('tcp:host=x;unix:path=/a%20b,guid=1'), '/a b')
        with self.assertRaises(S.SecretStoreError):
            S.session_bus_socket_address('tcp:host=x')


class FakeBus(threading.Thread):
    """Speaks the auth line and answers Hello; then answers a call after sending a signal first."""

    def __init__(self, sock):
        super().__init__(daemon=True)
        self.sock = sock
        self.auth = b''

    def read(self, n):
        out = b''
        while len(out) < n:
            out += self.sock.recv(n - len(out))
        return out

    def message(self):
        p = self.read(16)
        return S.decode_message(p + self.read(S.message_length(p) - 16))

    def run(self):
        try:
            while not self.auth.endswith(b'BEGIN\r\n'):
                self.auth += self.sock.recv(1)
                if self.auth.endswith(b'\r\n') and b'BEGIN' not in self.auth:
                    self.sock.sendall(b'OK 00112233\r\n')
            _, serial, f, _ = self.message()                      # Hello
            self.sock.sendall(S.encode_message(S.METHOD_RETURN, 1, {S.REPLY_SERIAL: serial}, 's', (':1.9',)))
            _, serial, f, _ = self.message()                      # a call: a signal first, then an error
            self.sock.sendall(S.encode_message(S.SIGNAL, 2, {S.PATH: '/p', S.INTERFACE: 'x.P', S.MEMBER: 'Completed'},
                                               'bv', (True, ('s', 'r'))))
            self.sock.sendall(S.encode_message(S.ERROR, 3, {S.REPLY_SERIAL: serial, S.ERROR_NAME: 'x.Err'},
                                               's', ('boom',)))
        except OSError:
            pass


class TestConnection(unittest.TestCase):
    def test_auth_hello_error_reply_and_queued_signal(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'bus')
            srv = socket.socket(socket.AF_UNIX)
            srv.bind(path)
            srv.listen(1)
            self.addCleanup(srv.close)

            def accept():
                c, _ = srv.accept()
                self.addCleanup(c.close)
                self.bus = FakeBus(c)
                self.bus.start()
            t = threading.Thread(target=accept, daemon=True)
            t.start()
            c = S.Connection(f'unix:path={path}', timeout=5)
            self.addCleanup(c.close)
            t.join(5)
            with self.assertRaises(S.DBusError) as cm:
                c.call('x.D', '/o', 'x.I', 'M')
            self.assertEqual((cm.exception.name, cm.exception.text), ('x.Err', 'boom'))
            self.assertEqual(c.wait_signal('/p', 'x.P', 'Completed', 1), [True, 'r'])   # kept while waiting for the reply
            self.assertIsNone(c.wait_signal('/p', 'x.P', 'Completed', 0.1))
            self.assertTrue(self.bus.auth.startswith(b'\0AUTH EXTERNAL ' + str(os.getuid()).encode().hex().encode()))


class StubConn:
    """Stands in for Connection: a locked default collection that a prompt unlocks."""

    def __init__(self, signal):
        self.signal, self.calls, self.locked = signal, [], True

    def call(self, dest, path, iface, member, sig='', args=()):
        self.calls.append(member)
        if member == 'Get':
            return [self.locked]
        if member == 'Unlock':
            return [[], '/prompt/u1']
        if member == 'Prompt':
            return []
        raise AssertionError(member)

    def wait_signal(self, path, iface, member, timeout):
        if self.signal == ('done',):
            self.locked = False
        return None if self.signal is None else [self.signal == ('dismissed',), ('s', '')]


class TestPrompts(unittest.TestCase):
    def service(self, signal):
        svc = S.SecretService.__new__(S.SecretService)
        svc.conn, svc.prompt_timeout = StubConn(signal), 3
        return svc

    def test_unlock_follows_the_prompt(self):
        svc = self.service(('done',))
        svc._unlock([S.COLLECTION_PATH])
        self.assertEqual(svc.conn.calls, ['Get', 'Unlock', 'Prompt', 'Get'])

    def test_dismissed(self):
        with self.assertRaises(S.SecretStoreError) as cm:
            self.service(('dismissed',))._unlock([S.COLLECTION_PATH])
        self.assertIn('dismissed', str(cm.exception))

    def test_timeout(self):
        with self.assertRaises(S.SecretStoreError) as cm:
            self.service(None)._unlock([S.COLLECTION_PATH])
        self.assertIn('not answered within 3 seconds', str(cm.exception))

    def test_still_locked_after_completed(self):
        with self.assertRaises(S.SecretStoreError):
            self.service(('ok',))._unlock([S.COLLECTION_PATH])


class FileStoreBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = os.path.join(self.tmp.name, 'home')
        self.fs = S.FileStore(self.dir)


class FileStoreTests(FileStoreBase):
    def test_everyday_branches_of_several_seeds_in_files(self):
        one = S.everyday_record(0, 2, [(bytes.fromhex('11' * 32), bytes.fromhex('22' * 32))])
        self.assertEqual(json.dumps(one, indent=1).encode(), EVERYDAY)       # one seed: the record as it was
        for n in (3, 5, 15):
            branches = [(os.urandom(32), os.urandom(32)) for _ in range(n)]
            S.put_everyday(self.fs, 1, S.everyday_record(1, 7, branches))
            path = os.path.join(self.dir, 'everyday-1.json')
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            self.assertEqual(S.record_branches(S.get_everyday(self.fs, 1)), branches)
        for bad in ([], [(bytes(32), bytes(32))] * 16, [(bytes(31), bytes(32))]):
            with self.assertRaises(S.SecretStoreError):
                S.everyday_record(0, 0, bad)
        with self.assertRaises(S.SecretStoreError):
            S.record_branches({'branches': [{'chain_code': '00' * 32, 'privkey': '00' * 32}]})
        with self.assertRaises(S.SecretStoreError):
            S.record_branches({})
        # the one-seed CLI refuses a record of several, and says why
        with self.assertRaises(SystemExit):
            cli.everyday(self.fs, 1)

    def test_everyday_file_as_before(self):
        self.fs.put('everyday', '0', EVERYDAY)
        path = os.path.join(self.dir, 'everyday-0.json')
        with open(path, 'rb') as f:
            self.assertEqual(f.read(), EVERYDAY)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.dir).st_mode & 0o777, 0o700)
        self.assertEqual(self.fs.get('everyday', '0'), EVERYDAY)
        self.assertIsNone(self.fs.get('everyday', '1'))
        self.fs.put('everyday', '3', b'{}')
        self.assertEqual(self.fs.names('everyday'), ['0', '3'])
        self.fs.delete('everyday', '0')
        self.assertEqual(self.fs.names('everyday'), ['3'])

    def test_record_helpers_write_the_old_format(self):
        rec = {'wallet': 0, 'generation': 2, 'chain_code': '11' * 32, 'privkey': '22' * 32}
        S.put_everyday(self.fs, 0, rec)
        with open(os.path.join(self.dir, 'everyday-0.json')) as f:
            self.assertEqual(f.read(), json.dumps(rec, indent=1))
        self.assertEqual(S.get_everyday(self.fs, 0), rec)
        self.assertIsNone(S.get_everyday(self.fs, 1))

    def test_holder_file_is_the_holder_file(self):
        self.fs.put('holder', HID, SECRET)
        hf = HolderFile(os.path.join(self.dir, 'holder-secrets.json'))
        self.assertEqual(hf.get(bytes.fromhex(HID)), SECRET)
        self.assertEqual(hf.ids(), [bytes.fromhex(HID)])
        self.assertEqual(self.fs.get('holder', HID), SECRET)
        self.assertEqual(self.fs.names('holder'), [HID])
        self.fs.delete('holder', HID)
        self.assertEqual(self.fs.names('holder'), [])

    def test_store_holder_adapter(self):
        h = S.StoreHolder(self.fs)
        h.save(bytes.fromhex(HID), SECRET)
        self.assertEqual(h.get(bytes.fromhex(HID)), SECRET)
        self.assertEqual(h.ids(), [bytes.fromhex(HID)])
        with self.assertRaises(S.SecretStoreError):
            h.save(b'short', SECRET)

    def test_names_are_checked(self):
        for kind, name in (('everyday', '../x'), ('holder', 'zz'), ('other', '0')):
            with self.assertRaises(S.SecretStoreError):
                self.fs.get(kind, name)

    def test_missing_directory(self):
        self.assertEqual(self.fs.names('everyday'), [])
        self.assertEqual(self.fs.names('holder'), [])


class MemoryStore:
    """An in-memory keyring for the migration logic."""

    def __init__(self, fail_put_after=None, corrupt=False):
        self.d = {}
        self.puts = 0
        self.fail_put_after, self.corrupt = fail_put_after, corrupt

    def describe(self):
        return 'memory'

    def get(self, kind, name):
        return self.d.get((kind, name))

    def put(self, kind, name, data):
        if self.fail_put_after is not None and self.puts >= self.fail_put_after:
            raise S.SecretStoreError('keyring went away')
        self.puts += 1
        self.d[(kind, name)] = b'bad' if self.corrupt else bytes(data)

    def names(self, kind):
        return sorted(n for k, n in self.d if k == kind)


class MoveTests(FileStoreBase):
    def setUp(self):
        super().setUp()
        self.fs.put('everyday', '0', EVERYDAY)
        self.fs.put('everyday', '1', b'{"wallet": 1}')
        self.fs.put('holder', HID, SECRET)
        with open(os.path.join(self.dir, 'watchonly-0.json'), 'w') as f:
            f.write('{}')

    def files(self):
        return sorted(os.listdir(self.dir))

    def test_moves_everything_then_erases(self):
        kr, said = MemoryStore(), []
        n = S.move_to_keyring(self.fs, kr, said.append)
        self.assertEqual(n, 3)
        self.assertEqual(kr.d, {('everyday', '0'): EVERYDAY, ('everyday', '1'): b'{"wallet": 1}',
                                ('holder', HID): SECRET})
        self.assertEqual(self.files(), ['watchonly-0.json'])        # public data stays
        self.assertEqual(len(said), 3)

    def test_erase_overwrites_with_zeros(self):
        path = os.path.join(self.dir, 'everyday-0.json')
        held = open(path, 'rb')                                      # same inode after unlink
        S.move_to_keyring(self.fs, MemoryStore(), lambda m: None)
        self.assertEqual(held.read(), bytes(len(EVERYDAY)))
        held.close()

    def test_conflict_refuses_and_deletes_nothing(self):
        kr = MemoryStore()
        kr.d[('everyday', '1')] = b'something else'
        before = self.files()
        with self.assertRaises(S.SecretStoreError) as cm:
            S.move_to_keyring(self.fs, kr, lambda m: None)
        self.assertIn('everyday secret 1', str(cm.exception))
        self.assertEqual(self.files(), before)
        self.assertEqual(kr.puts, 0)                                 # not even a partial copy
        self.assertEqual(self.fs.get('holder', HID), SECRET)

    def test_same_value_already_there_is_fine(self):
        kr = MemoryStore()
        kr.d[('holder', HID)] = SECRET
        self.assertEqual(S.move_to_keyring(self.fs, kr, lambda m: None), 3)
        self.assertEqual(self.files(), ['watchonly-0.json'])

    def test_failure_midway_deletes_nothing(self):
        before = self.files()
        with self.assertRaises(S.SecretStoreError):
            S.move_to_keyring(self.fs, MemoryStore(fail_put_after=2), lambda m: None)
        self.assertEqual(self.files(), before)
        self.assertEqual(self.fs.get('everyday', '0'), EVERYDAY)

    def test_readback_mismatch_deletes_nothing(self):
        before = self.files()
        with self.assertRaises(S.SecretStoreError):
            S.move_to_keyring(self.fs, MemoryStore(corrupt=True), lambda m: None)
        self.assertEqual(self.files(), before)

    def test_unreadable_holder_file_deletes_nothing(self):
        with open(os.path.join(self.dir, 'holder-secrets.json'), 'w') as f:
            f.write('not json')
        before = self.files()
        with self.assertRaises(S.SecretStoreError):
            S.move_to_keyring(self.fs, MemoryStore(), lambda m: None)
        self.assertEqual(self.files(), before)

    def test_nothing_to_move(self):
        empty = S.FileStore(os.path.join(self.tmp.name, 'none'))
        self.assertEqual(S.move_to_keyring(empty, MemoryStore(), lambda m: None), 0)


class TestCliStores(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv))
        return code, out.getvalue()

    def test_sign_everyday_from_files(self):
        S.put_everyday(S.FileStore(self.tmp.name), 0, {'wallet': 0, 'generation': 4, 'chain_code': '11' * 32,
                                                       'privkey': '22' * 32})
        code, out = self.run_cli('--home', self.tmp.name, '--store', 'files', 'sign-everyday', 'shop.example', 'hi')
        self.assertEqual(code, 0)
        self.assertIn('(generation 4)', out)

    def test_missing_everyday_names_the_store(self):
        with self.assertRaises(SystemExit) as cm:
            self.run_cli('--home', self.tmp.name, '--store', 'files', 'sign-everyday', 'shop.example', 'hi')
        self.assertIn('no everyday branch of wallet 0 in files in', str(cm.exception))

    def test_no_session_bus_fails_and_names_files(self):
        env = {k: v for k, v in os.environ.items() if k != 'DBUS_SESSION_BUS_ADDRESS'}
        with mock.patch.dict(os.environ, env, clear=True):
            code, out = self.run_cli('--home', self.tmp.name, '--store', 'keyring', 'sign-everyday', 'shop.example', 'hi')
        self.assertEqual(code, 1)
        self.assertIn('--store files', out)
        self.assertEqual(os.listdir(self.tmp.name), [])          # nothing fell back to a file

    def test_unreachable_bus_names_files(self):
        ks = S.KeyringStore(address=f'unix:path={self.tmp.name}/nobus')
        with self.assertRaises(S.SecretStoreError) as cm:
            ks.names('holder')
        self.assertIn('--store files', str(cm.exception))

    def test_store_choice_comes_from_the_environment(self):
        with mock.patch.dict(os.environ, {'AUTHORITY_STORE': 'files'}):
            S.put_everyday(S.FileStore(self.tmp.name), 0, {'wallet': 0, 'generation': 0, 'chain_code': '11' * 32,
                                                           'privkey': '22' * 32})
            code, _ = self.run_cli('--home', self.tmp.name, 'sign-everyday', 'shop.example', 'hi')
        self.assertEqual(code, 0)


def _session_keyring():
    try:
        store = S.KeyringStore(application='allodial-key-test')
        store.names('holder')
        return store
    except S.SecretStoreError:
        return None


class TestRealKeyring(unittest.TestCase):
    """Against the session keyring.  Only items with application=allodial-key-test are read, made or deleted."""

    def setUp(self):
        self.store = _session_keyring()
        if self.store is None:
            self.skipTest('no session bus or Secret Service')
        self.store.created = []

    def tearDown(self):
        if self.store is None:
            return
        for kind in S.KINDS:                                      # everything under the test name, even after a failure
            for name in self.store.names(kind):
                self.store.delete(kind, name)
        for kind in S.KINDS:
            self.assertEqual(self.store.names(kind), [])

    def test_round_trip(self):
        hid = os.urandom(16).hex()
        self.assertIsNone(self.store.get('holder', hid))
        self.store.put('holder', hid, SECRET)
        self.assertEqual(self.store.get('holder', hid), SECRET)
        self.assertEqual(self.store.names('holder'), [hid])
        other = os.urandom(32)
        self.store.put('holder', hid, other)                      # replace, not a second item
        self.assertEqual(self.store.get('holder', hid), other)
        self.assertEqual(self.store.names('holder'), [hid])
        S.put_everyday(self.store, 7, {'wallet': 7, 'generation': 1, 'chain_code': '33' * 32, 'privkey': '44' * 32})
        self.assertEqual(S.get_everyday(self.store, 7)['generation'], 1)
        self.assertEqual(self.store.names('everyday'), ['7'])
        self.store.delete('holder', hid)
        self.assertIsNone(self.store.get('holder', hid))
        self.assertEqual(self.store.names('holder'), [])
        self.store.delete('holder', hid)                          # deleting nothing is fine

    def test_everyday_branches_of_several_seeds(self):
        """One secret per wallet whatever the number of seeds: three branches in the keyring, read back whole."""
        branches = [(os.urandom(32), os.urandom(32)) for _ in range(3)]
        S.put_everyday(self.store, 9, S.everyday_record(9, 4, branches))
        d = S.get_everyday(self.store, 9)
        self.assertEqual((d['wallet'], d['generation']), (9, 4))
        self.assertEqual(S.record_branches(d), branches)
        self.assertEqual(self.store.names('everyday'), ['9'])
        self.store.delete('everyday', '9')
        self.assertIsNone(S.get_everyday(self.store, 9))

    def test_put_reads_back_and_raises_on_difference(self):
        hid = os.urandom(16).hex()
        real = S.SecretService.get_secret
        with mock.patch.object(S.SecretService, 'get_secret', lambda self, item: real(self, item)[:-1] + b'X'):
            with self.assertRaises(S.SecretStoreError) as cm:
                self.store.put('holder', hid, SECRET)
        self.assertIn('read-back differs', str(cm.exception))

    def test_move_to_keyring_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            fs = S.FileStore(d)
            hid = os.urandom(16).hex()
            fs.put('holder', hid, SECRET)
            fs.put('everyday', '5', EVERYDAY)
            self.assertEqual(S.move_to_keyring(fs, self.store, lambda m: None), 2)
            self.assertEqual(os.listdir(d), [])
            self.assertEqual(self.store.get('holder', hid), SECRET)
            self.assertEqual(self.store.get('everyday', '5'), EVERYDAY)


if __name__ == '__main__':
    unittest.main()
