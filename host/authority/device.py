"""Talk to the device over USB serial, Bluetooth LE, or TCP (QEMU / libjade daemon).

The wire format is the firmware's CBOR RPC: each request is a CBOR map
{id, method, params}; each reply is {id, result} or {id, error}.  The
device may also send {log: ...} messages, which are passed to a callback.

No third-party packages: serial uses termios directly (Linux/macOS); Bluetooth
uses a kernel L2CAP socket (Linux only, authority/ble.py).
"""

import os
import select
import socket
import time
from typing import NamedTuple

from . import cbor
from .secp import ae_host_commit, ae_host_verify, is_xonly_pubkey, parse_compressed
from . import hashsig, screen
from . import protocol as P
from .holder_store import HolderFileError
from .keys import INDEX_MAX, key_set, replace_hash
from .message import MessageError, check, context_valid, message_hash


class DeviceError(Exception):
    def __init__(self, code, message, data=None):
        super().__init__(f'{message} (code {code})')
        self.code = code
        self.message = message
        self.data = data


class KeyMismatch(DeviceError):
    """The device answered an owner action with keys other than the ones expected for some signers (a seed
    replaced on the device that the recognizer has not been told about).  `signers` are the positions, in the
    list of slots asked for, of the signers whose keys differ.  Nothing was signed."""

    def __init__(self, what, signers):
        super().__init__(0, f'device used an unexpected {what} (a seed replaced here and not swapped there, or a '
                            'mistyped passphrase: a wrong one gives another valid seed, not an error)')
        self.signers = list(signers)


class SignupResult(NamedTuple):
    """What the device derived and signed for an account: the keys it named in the statement, one pair per
    slot in slot order, the threshold, the key set they make, the everyday key, and the signatures of the
    signers (in the order they were asked)."""
    keys: list
    threshold: int
    key_set: bytes
    everyday: bytes
    signatures: list

    @property
    def owner(self) -> bytes:
        return self.keys[0][0]

    @property
    def hash_owner(self) -> bytes:
        return self.keys[0][1]

    @property
    def signature(self) -> 'OwnerSignature':
        return self.signatures[0]


class OwnerSignature(NamedTuple):
    """An owner signature: BIP340 and hash-based, over the same hash.  A
    recognizer requires both (message.verify_owner)."""
    sig: bytes
    hash_sig: bytes


USER_CANCELLED = -32000
ONE_SEED = (1,)


def old_slots(old, slots) -> tuple:
    """The signers (a subset of `slots`, once each) that sign with their old seed, in ascending order."""
    ok = isinstance(old, (tuple, list)) and all(isinstance(x, int) and not isinstance(x, bool) for x in old)
    if not ok or len(set(old)) != len(old) or not set(old) <= set(slots):
        raise MessageError(f'the old seeds are some of the signers {tuple(slots)!r}, once each: {old!r}')
    return tuple(sorted(old))


def signing_slots(slots) -> tuple:
    """The slots an owner action is signed by (docs/PROTOCOL.md section 2), one signature per slot: distinct
    slots of 1 to 15.  The device checks that they are exactly its threshold and that it holds them."""
    ok = isinstance(slots, (tuple, list)) and 1 <= len(slots) <= P.SLOTS_MAX and all(
        isinstance(x, int) and not isinstance(x, bool) and 1 <= x <= P.SLOTS_MAX for x in slots)
    if not ok or len(set(slots)) != len(slots):
        raise MessageError(f'the signers are 1 to {P.SLOTS_MAX} distinct slots of 1 to {P.SLOTS_MAX}: {slots!r}')
    return tuple(slots)


class _Serial:
    def __init__(self, path: str, baud: int = 115200):
        import termios
        import tty
        self.fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        tty.setraw(self.fd)
        attrs = termios.tcgetattr(self.fd)
        speed = getattr(termios, f'B{baud}')
        attrs[4] = attrs[5] = speed
        attrs[2] |= termios.CLOCAL | termios.CREAD
        attrs[2] &= ~termios.HUPCL  # don't drop DTR (and reset the board) on close
        termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
        termios.tcflush(self.fd, termios.TCIOFLUSH)

    def write(self, data: bytes):
        view = memoryview(data)
        while view:
            select.select([], [self.fd], [], 5)
            n = os.write(self.fd, view)
            view = view[n:]

    def read(self, timeout: float) -> bytes:
        r, _, _ = select.select([self.fd], [], [], timeout)
        return os.read(self.fd, 4096) if r else b''

    def close(self):
        os.close(self.fd)


class _Tcp:
    def __init__(self, host: str, port: int):
        self.s = socket.create_connection((host, port), timeout=10)

    def write(self, data: bytes):
        self.s.sendall(data)

    def read(self, timeout: float) -> bytes:
        r, _, _ = select.select([self.s], [], [], timeout)
        if not r:
            return b''
        data = self.s.recv(4096)
        if not data:
            raise ConnectionError('device closed the connection')
        return data

    def close(self):
        self.s.close()


class Device:
    def __init__(self, transport, on_log=None, on_noise=None):
        self.t = transport
        self.buf = b''
        self.next_id = 0
        self.on_log = on_log
        self.on_noise = on_noise

    @classmethod
    def serial(cls, path: str = '/dev/ttyUSB0', **kw):
        return cls(_Serial(path), **kw)

    @classmethod
    def tcp(cls, host: str = 'localhost', port: int = 30121, **kw):
        return cls(_Tcp(host, port), **kw)

    @classmethod
    def ble(cls, address: str, address_type: str = 'random', **kw):
        """Bluetooth LE to a device already paired with BlueZ (see ble.py).
        The firmware's own address type is random."""
        from . import ble
        return cls(ble.connect(address, address_type), **kw)

    def close(self):
        self.t.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    # -- framing --------------------------------------------------------

    def _noise(self, data: bytes):
        if self.on_noise:
            self.on_noise(data)

    def _read_message(self, timeout: float):
        deadline = time.monotonic() + timeout
        while True:
            while self.buf:
                # Every message is a CBOR map.  Anything else at the front is
                # noise (boot or panic text on the same UART); skip it, or a
                # stray byte that reads as a huge length would swallow the
                # replies behind it.
                i = 0
                while i < len(self.buf) and not 0xa0 <= self.buf[i] <= 0xbb:
                    i += 1
                if i:
                    self._noise(self.buf[:i])
                    self.buf = self.buf[i:]
                    continue
                try:
                    msg, used = cbor.decode_prefix(self.buf)
                except EOFError:
                    break  # need more bytes
                except (cbor.CborError, UnicodeDecodeError, ValueError):
                    self._noise(self.buf[:1])
                    self.buf = self.buf[1:]  # resync past noise
                    continue
                self.buf = self.buf[used:]
                if isinstance(msg, dict) and 'id' in msg:
                    return msg
                if isinstance(msg, dict) and 'log' in msg and self.on_log:
                    log = msg['log']
                    self.on_log(log.decode(errors='replace') if isinstance(log, bytes) else str(log))
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError('no reply from device')
            self.buf += self.t.read(min(left, 0.5))

    def call(self, method: str, params=None, timeout: float = 600):
        self.next_id += 1
        rid = str(self.next_id)
        req = {'id': rid, 'method': method}
        if params is not None:
            req['params'] = params
        self.t.write(cbor.encode(req))
        while True:
            reply = self._read_message(timeout)
            if reply.get('id') != rid:
                continue  # stale reply to an earlier, abandoned request
            if 'error' in reply:
                e = reply['error']
                raise DeviceError(e.get('code'), e.get('message'), e.get('data'))
            return reply.get('result')

    # -- device methods -------------------------------------------------

    def version_info(self):
        return self.call('get_version_info', timeout=10)

    def add_entropy(self, entropy: bytes):
        return self.call('add_entropy', {'entropy': entropy})

    def auth_user(self, network: str = 'mainnet', epoch=None, holder=None, timeout: float = 600):
        """Unlock the device (PIN on the device), or set its PIN the first time.

        'holder' is a HolderFile: the device's second factor, a secret kept
        here.  When a PIN is set the device sends a new secret, which is saved
        to the file BEFORE the device is told it is stored; at unlock the device
        offers its holders' ids and is sent the secret of one this computer
        holds.  The device checks it
        before it counts a PIN attempt, so nothing this computer sends can use
        up the user's attempts.  Returns the final result, as the device
        replies to the last message of the exchange."""
        result = self.call('auth_user', {'network': network, 'epoch': int(time.time()) if epoch is None else epoch},
                           timeout)
        return self._holder_exchange(result, holder, timeout)

    def _holder_exchange(self, result, holder, timeout):
        """Answer the device's holder requests until it gives a final result."""
        while isinstance(result, dict) and ('holder_store' in result or 'holder_get' in result):
            if holder is None:
                self._cancel_holder()
                raise HolderFileError('the device wants its holder secret but no holder file was given')
            if 'holder_store' in result:
                req = result['holder_store']
                try:
                    hid, secret = req['id'], req['secret']
                except (TypeError, KeyError):
                    hid = secret = None
                if not (isinstance(hid, bytes) and len(hid) == 16 and isinstance(secret, bytes) and len(secret) == 32):
                    self._cancel_holder()
                    raise DeviceError(0, 'bad holder_store request')
                holder.save(hid, secret)  # on disk before the device is told
                result = self.call('authority_holder', {'id': hid, 'stored': True}, timeout)
            else:
                req = result['holder_get']
                ids = req.get('ids') if isinstance(req, dict) else None
                if not (isinstance(ids, list) and ids and all(isinstance(i, bytes) and len(i) == 16 for i in ids)):
                    self._cancel_holder()
                    raise DeviceError(0, 'bad holder_get request')
                for hid in ids:  # the first holder we hold a secret for
                    secret = holder.get(hid)
                    if secret is not None:
                        break
                else:
                    self._cancel_holder()
                    raise HolderFileError(
                        f'no secret in {holder.path} for any of this device\'s holders '
                        f'({", ".join(i.hex() for i in ids)}): this computer cannot unlock it.  Use another holder, '
                        'or restore the device from its seed words (and set a new PIN).')
                result = self.call('authority_holder', {'id': hid, 'secret': secret}, timeout)
        return result

    def add_holder(self, holder, timeout: float = 600):
        """Add a holder (this computer, or a second one): the device asks you to confirm and to enter
        the PIN on it, then sends a new secret, which is saved to 'holder' (a HolderFile) BEFORE the
        device is told it is stored.  The device must be unlocked.  Returns the new holder's id."""
        before = set(holder.ids()) if holder is not None else set()
        if not self._holder_exchange(self.call('authority_add_holder', None, timeout), holder, timeout):
            raise DeviceError(0, 'the device did not add a holder')
        (new,) = set(holder.ids()) - before
        return new

    def remove_holder(self, holder_id: bytes, timeout: float = 600):
        """Remove a holder by id (the device asks you to confirm); the last one cannot be removed."""
        return self.call('authority_remove_holder', {'id': holder_id}, timeout)

    def list_holders(self):
        """The ids of the holders that can unlock the device."""
        return self.call('authority_list_holders', timeout=10)['ids']

    def _cancel_holder(self):
        """Tell a device waiting for the holder exchange that we are giving up (it sends no reply)."""
        self.next_id += 1
        self.t.write(cbor.encode({'id': str(self.next_id), 'method': 'cancel'}))

    def debug_set_mnemonic(self, mnemonic: str, passphrase=None, temporary=False, mnemonics=None, threshold=None,
                           device_only=None, passphrases=None, old=None):
        """Debug builds only: load a test seed without PIN setup.  `mnemonics` (the words of slots 2 and up)
        with `threshold` loads a key set of n = 1 + len(mnemonics) seeds; `device_only` lists the slots kept
        on the device only; `passphrases` has a text for each of slots 2 and up ("" for none).  `old` is a list
        of (slot, words): the old seed of a slot (also with one seed)."""
        params = {'mnemonic': mnemonic, 'passphrase': passphrase, 'temporary_wallet': temporary}
        if mnemonics:
            params.update(mnemonics=list(mnemonics), threshold=threshold)
            if device_only:
                params['device_only'] = list(device_only)
            if passphrases:
                params['passphrases'] = list(passphrases)
        if old:
            params['old'] = [[slot, words] for slot, words in old]
        return self.call('debug_set_mnemonic', params)

    @staticmethod
    def _base(wallet: int) -> dict:
        if not (isinstance(wallet, int) and 0 <= wallet <= INDEX_MAX):
            raise MessageError('invalid wallet')
        return {'wallet': wallet} if wallet else {}

    def key_set_info(self):
        """(slots n, threshold m, [device-only slots], [slots with an old seed]): the key set the device holds.
        No key, so the device shows nothing for it."""
        r = self.call('authority_get_keyset', timeout=10)
        try:
            n, m, only, old = r['slots'], r['threshold'], r['device_only'], r['old']
        except (TypeError, KeyError):
            raise DeviceError(0, 'bad key set reply')
        if not (isinstance(n, int) and 1 <= n <= P.SLOTS_MAX and isinstance(m, int) and 1 <= m <= n
                and isinstance(only, list) and all(isinstance(x, int) and 1 <= x <= n for x in only)
                and isinstance(old, list) and all(isinstance(x, int) and 1 <= x <= n for x in old)
                and len(set(old)) == len(old)):
            raise DeviceError(0, 'bad key set reply')
        return n, m, only, old

    def _shown(self, slots, old) -> dict:
        """What the pages of a request depend on beyond its text: nothing without an old seed (its request is the
        same as ever); with one, the key set and who signs, so the page naming the old seeds is checked too."""
        old = old_slots(old, signing_slots(slots))
        if not old:
            return {}
        n, m = self.key_set_info()[:2]
        return dict(slots=n, threshold=m, signers=tuple(slots), old=old)

    @staticmethod
    def _slot_params(slot: int) -> dict:
        if not (isinstance(slot, int) and not isinstance(slot, bool) and 1 <= slot <= P.SLOTS_MAX):
            raise MessageError('invalid slot')
        return {'slot': slot} if slot != 1 else {}

    def get_owner_keys(self, context: str, wallet: int = 0, slot: int = 1, old: bool = False):
        """The owner key pair of the seed in a slot (default 1) for a context (the device asks first):
        (curve key, hash-based key).  A recognizer stores both.  `old`: of the slot's old seed."""
        if not context_valid(context):
            raise MessageError('invalid context')
        extra = {'old': True} if old else {}
        r = self.call('authority_get_pubkey',
                      dict(self._base(wallet), context=context, **self._slot_params(slot), **extra))
        try:
            pk, hpk = r['pubkey'], r['hash_pubkey']
        except (TypeError, KeyError):
            raise DeviceError(0, 'bad pubkey reply')
        if not (isinstance(pk, bytes) and is_xonly_pubkey(pk) and isinstance(hpk, bytes)
                and len(hpk) == hashsig.PK_LEN):
            raise DeviceError(0, 'bad pubkey reply')
        return pk, hpk

    def get_pubkey(self, context: str, wallet: int = 0, slot: int = 1, old: bool = False) -> bytes:
        """The owner's curve key for a context."""
        return self.get_owner_keys(context, wallet, slot, old)[0]

    def get_watchonly(self, wallet: int = 0, slot: int = 1):
        """The watch-only key of the seed in a slot (default 1): (chain code, 33-byte public key)."""
        r = self.call('authority_get_watchonly', dict(self._base(wallet), **self._slot_params(slot)))
        try:
            cc, pk = r['chain_code'], r['pubkey']
            parse_compressed(pk)
        except (TypeError, KeyError, ValueError):
            raise DeviceError(0, 'bad watch-only reply')
        if not isinstance(cc, bytes) or len(cc) != 32:
            raise DeviceError(0, 'bad watch-only reply')
        return cc, pk

    def get_everyday_branches(self, generation: int, wallet: int = 0):
        """The everyday branches of a generation, one per seed in slot order: [(chain code, private key)].
        The everyday key for a context needs all of them (keys.everyday_seckey_from_branches)."""
        if not (isinstance(generation, int) and 0 <= generation <= P.GENERATION_MAX):
            raise MessageError('invalid generation')
        r = self.call('authority_get_everyday', dict(self._base(wallet), generation=generation))
        try:
            if isinstance(r, dict) and 'branches' in r:
                branches = [(cc, k) for cc, k in r['branches']]
            else:
                branches = [(r['chain_code'], r['privkey'])]
        except (TypeError, KeyError, ValueError):
            raise DeviceError(0, 'bad everyday reply')
        if not (1 <= len(branches) <= P.SLOTS_MAX and all(isinstance(cc, bytes) and len(cc) == 32
                                                         and isinstance(k, bytes) and len(k) == 32
                                                         for cc, k in branches)):
            raise DeviceError(0, 'bad everyday reply')
        return branches

    def get_everyday(self, generation: int, wallet: int = 0):
        """The everyday branch of a generation for a device with one seed: (chain code, private key)."""
        branches = self.get_everyday_branches(generation, wallet)
        if len(branches) != 1:
            raise MessageError(f'this device holds {len(branches)} seeds: use get_everyday_branches')
        return branches[0]

    def _owner_signature(self, method: str, params: dict, expect_id, expect_pubkey, expect_hash_pubkey,
                         slots=ONE_SEED, listed: bool = False, old=()):
        """The anti-exfil exchange with each signer.  Returns (reply, [OwnerSignature per signer, in the order
        of `slots`]) only after checking every signature: the BIP340 one is valid, over the expected
        hash, with the nonce the device committed to before seeing our entropy; the hash-based one is
        valid, over the same hash, with the randomizer fixed by the device's part (sent before our entropy)
        and our entropy, so its every byte is determined and checked.  expect_id(reply) gives the hash the
        device must be signing.  expect_pubkey and expect_hash_pubkey are None, the key of the one signer,
        or a list with one per signer.

        With one signer on slot 1 the request and replies are the single-seed ones; with more (or `listed`,
        which a sign-up needs for the keys of every slot) the list shape described in
        main/process/authority_rpc.c.  `reply` is the device's first reply: for the list shape with the
        signers' own keys in 'pubkeys' and 'hash_pubkeys' (by signer), whatever the shape.  `old` are the signers
        whose old seed signs (the expected keys are then theirs)."""
        slots = signing_slots(slots)
        old = old_slots(old, slots)
        k = len(slots)
        listed = listed or k != 1
        rhos = [os.urandom(32) for _ in slots]
        extra = {} if slots == ONE_SEED else {'signers': list(slots)}
        if old:
            extra['old'] = list(old)
        if listed:
            req = dict(params, ae_host_commitments=[ae_host_commit(r) for r in rhos], **extra)
        else:
            req = dict(params, ae_host_commitment=ae_host_commit(rhos[0]), **extra)
        reply = self.call(method, req)
        try:
            if not isinstance(reply, dict):
                raise DeviceError(0, 'bad commitment reply')
            try:
                rid = reply['id']
                if listed:
                    signing, keys = reply['signing'], reply['keys']
                    if not (isinstance(signing, list) and len(signing) == k and isinstance(keys, list)):
                        raise TypeError
                    commitments = [c for c, _ in signing]
                    rdevs = [d for _, d in signing]
                    if 'key_set' in reply:        # a sign-up: every slot's keys, the signers' among them
                        pairs = [(a, b) for a, b in keys]
                        if not all(1 <= x <= len(pairs) for x in slots):
                            raise TypeError
                        pubkeys = [pairs[x - 1][0] for x in slots]
                        hpks = [pairs[x - 1][1] for x in slots]
                    else:
                        if len(keys) != k:
                            raise TypeError
                        pubkeys = [a for a, _ in keys]
                        hpks = [b for _, b in keys]
                else:
                    commitments, pubkeys, rdevs, hpks = ([reply['signer_commitment']], [reply['pubkey']],
                                                         [reply['hash_rdev']], [reply['hash_pubkey']])
            except (TypeError, KeyError, ValueError):
                raise DeviceError(0, 'bad commitment reply')
            reply['pubkeys'], reply['hash_pubkeys'] = pubkeys, hpks
            if rid != expect_id(reply):
                raise DeviceError(0, 'device is signing something else')
            for want, got, what in ((expect_pubkey, pubkeys, 'key'), (expect_hash_pubkey, hpks, 'hash key')):
                if want is None:
                    continue
                want = [want] if isinstance(want, (bytes, bytearray)) else list(want)
                if len(want) != k:
                    raise MessageError(f'expected {what}s for {k} signers')
                wrong = [i for i, (w, g) in enumerate(zip(want, got)) if w is not None and w != g]
                if wrong:
                    raise KeyMismatch(what, wrong)
            # Anti-exfil step 3: check the device's commitments before revealing rho
            for commitment, pubkey, rdev, hpk in zip(commitments, pubkeys, rdevs, hpks):
                try:
                    parse_compressed(commitment)
                except (TypeError, ValueError):
                    raise DeviceError(0, 'bad signer commitment: not revealing entropy')
                if not (isinstance(pubkey, bytes) and is_xonly_pubkey(pubkey)):
                    raise DeviceError(0, 'bad pubkey in reply')
                if not (isinstance(rdev, bytes) and len(rdev) == hashsig.N and isinstance(hpk, bytes)
                        and len(hpk) == hashsig.PK_LEN):
                    raise DeviceError(0, 'bad hash commitment: not revealing entropy')
            r = self.call('authority_signature', {'ae_host_entropies': rhos} if listed else {'ae_host_entropy': rhos[0]})
            try:
                sigs = list(r['signatures']) if listed else [r['signature']]
                parts = r['hash_signature_parts']
            except (TypeError, KeyError):
                raise DeviceError(0, 'bad signature reply')
            if len(sigs) != k:
                raise DeviceError(0, 'bad signature reply')
            for sig, pubkey, rho, commitment in zip(sigs, pubkeys, rhos, commitments):
                if not isinstance(sig, bytes) or not ae_host_verify(rid, pubkey, sig, rho, commitment):
                    raise DeviceError(0, 'anti-exfil check failed: signature rejected')
            if not (isinstance(parts, int) and 1 <= parts <= 16):
                raise DeviceError(0, 'bad signature reply')
            hsigs = []
            for j in range(k):
                if 'hash_signature' in r and not listed:
                    # over QR the reply carries it whole (a round trip is a code shown and a code scanned)
                    hsig = r['hash_signature']
                    if not isinstance(hsig, bytes):
                        raise DeviceError(0, 'bad hash signature')
                else:
                    hsig = b''
                    for i in range(parts):
                        chunk = self.call('authority_hash_signature', dict({'part': i}, **({'signer': j} if listed else {})))
                        if not isinstance(chunk, bytes):
                            raise DeviceError(0, 'bad hash signature part')
                        hsig += chunk
                if hsig[:hashsig.N] != hashsig.randomizer(rdevs[j], rhos[j]) or not hashsig.verify(hpks[j], rid, hsig):
                    raise DeviceError(0, 'anti-exfil check failed: hash signature rejected')
                hsigs.append(hsig)
        except BaseException:
            self._abort_exchange()      # the device waits for the next message of the exchange: end it
            raise
        return reply, [OwnerSignature(s, h) for s, h in zip(sigs, hsigs)]

    def _abort_exchange(self):
        """End an exchange the device is waiting in (its answer to a message that is not the next one is an
        error, and it is then free)."""
        try:
            self.call('cancel', timeout=10)
        except (DeviceError, OSError, TimeoutError):
            pass

    @staticmethod
    def _out(sigs):
        """One signer: its OwnerSignature; more: the list"""
        return sigs[0] if len(sigs) == 1 else sigs

    def sign(self, context: str, message: str, wallet: int = 0, expect_pubkey: bytes = None,
             expect_hash_pubkey: bytes = None, slots=ONE_SEED, old=()):
        """Have the device sign a message with the context's owner key (of each signing slot).  One signer
        gives its OwnerSignature, more a list in the order of `slots`.  `old`: the signers that sign with their
        old seed.

        Pass expect_pubkey whenever the key is known (for example from the
        watch-only key): without it the signature is checked against the key
        the device reports, which a verifier holding the real key would
        still catch."""
        check(context, message)  # don't send what the device must refuse anyway
        if P.statement_start(message):
            raise MessageError('this is a protocol statement: the device signs it only through '
                               'signup, chain, contact or swap, which build it from its own keys')
        mh = message_hash(context, message)
        if screen.pages(screen.SIGN, wallet=wallet, context=context, message=message, hash32=mh,
                        **self._shown(slots, old)) is None:
            raise MessageError('the device cannot show this message without hiding a space '
                               '(it needs a place to break each line between two non-space characters)')
        params = dict(self._base(wallet), context=context, message=message)
        return self._out(self._owner_signature('authority_sign', params, lambda r: mh, expect_pubkey,
                                               expect_hash_pubkey, slots, old=old)[1])

    def replace(self, context: str, generation: int, wallet: int = 0, expect_pubkey: bytes = None,
                expect_hash_pubkey: bytes = None, slots=ONE_SEED, old=()):
        """Have the owner key replace the context's everyday key with the one
        from 'generation'.  Returns (new everyday key, OwnerSignature or list)."""
        if not context_valid(context):
            raise MessageError('invalid context')
        if not (isinstance(generation, int) and 0 <= generation <= P.GENERATION_MAX):
            raise MessageError('invalid generation')

        def expect_id(reply):
            epk = reply.get('everyday_pubkey') if isinstance(reply, dict) else None
            if not (isinstance(epk, bytes) and is_xonly_pubkey(epk)):
                raise DeviceError(0, 'bad everyday key in reply')
            return replace_hash(context, generation, epk)

        params = dict(self._base(wallet), context=context, generation=generation)
        reply, sigs = self._owner_signature('authority_replace', params, expect_id, expect_pubkey,
                                            expect_hash_pubkey, slots, old=old)
        return reply['everyday_pubkey'], self._out(sigs)

    def signup(self, context: str, generation: int, challenge: bytes, wallet: int = 0, expect_pubkey: bytes = None,
               expect_hash_pubkey: bytes = None, slots=ONE_SEED, key_set_info=None) -> SignupResult:
        """Create an account: the device derives its own everyday key for (generation, context) and the owner
        key pair of every seed, composes the sign-up statement from them, the threshold and the challenge,
        and signs it.  The statement is rebuilt here from the keys the device reports and must hash to what
        it signed, so the host cannot name a key.  The caller checks that the everyday key is the one it
        expects (the host holding the branches for this generation derives it too).  With one seed the
        statement names the key set of its one key pair.  `key_set_info` (slots, threshold) is what the device
        holds (key_set_info()); without it the device is asked."""
        if not context_valid(context):
            raise MessageError('invalid context')
        if not (isinstance(generation, int) and 0 <= generation <= P.GENERATION_MAX):
            raise MessageError('invalid generation')
        challenge = P.bytes_field(challenge, P.CHALLENGE_LEN, 'challenge')
        n, m = (key_set_info or self.key_set_info())[:2]

        def statement(reply):
            epk = reply.get('everyday_pubkey') if isinstance(reply, dict) else None
            if not (isinstance(epk, bytes) and is_xonly_pubkey(epk)):
                raise DeviceError(0, 'bad keys in reply')
            if n > 1:
                keys = [(a, b) for a, b in reply['keys']]
                if len(keys) != n or reply.get('threshold') != m or not all(
                        isinstance(a, bytes) and is_xonly_pubkey(a) and isinstance(b, bytes) and len(b) == hashsig.PK_LEN
                        for a, b in keys):
                    raise DeviceError(0, 'bad keys in reply')
            else:
                keys = [(reply['pubkey'], reply['hash_pubkey'])]
                if not (isinstance(keys[0][0], bytes) and is_xonly_pubkey(keys[0][0]) and isinstance(keys[0][1], bytes)
                        and len(keys[0][1]) == hashsig.PK_LEN):
                    raise DeviceError(0, 'bad keys in reply')
            ks = key_set(keys, m)
            if 'key_set' in reply and reply['key_set'] != ks:
                raise DeviceError(0, 'the device\'s key set is not the one of its keys')
            reply['all_keys'], reply['the_key_set'] = keys, ks
            return P.signup_statement(ks, epk, generation, challenge)

        if screen.pages(screen.SIGNUP, wallet=wallet, generation=generation, context=context, challenge=challenge,
                        hash32=bytes(32), slots=n, threshold=m, signers=slots) is None:
            raise MessageError('the device cannot show this request')
        params = dict(self._base(wallet), context=context, generation=generation, challenge=challenge)
        reply, sigs = self._owner_signature('authority_signup', params,
                                            lambda r: message_hash(context, statement(r)),
                                            expect_pubkey, expect_hash_pubkey, slots, listed=n > 1)
        return SignupResult(reply['all_keys'], m, reply['the_key_set'], reply['everyday_pubkey'], sigs)

    def chain(self, context: str, generation: int, series: int, length: int, wallet: int = 0,
              expect_pubkey: bytes = None, expect_hash_pubkey: bytes = None, slots=ONE_SEED, old=()):
        """Register a sign-in chain: the device derives the everyday key for (generation, context), the chain
        from it (docs/PROTOCOL.md section 6) and its anchor, and signs the statement naming them.  Returns
        (anchor, OwnerSignature or list); the caller compares the anchor with the one it computes from the same key."""
        if not context_valid(context):
            raise MessageError('invalid context')
        if not (isinstance(generation, int) and 0 <= generation <= P.GENERATION_MAX):
            raise MessageError('invalid generation')
        if not (isinstance(series, int) and 0 <= series <= P.DEVICE_SEQUENCE_MAX):
            raise MessageError('invalid series')
        if not (isinstance(length, int) and 1 <= length <= P.CHAIN_LENGTH_MAX):
            raise MessageError('invalid length')

        def statement(reply):
            anchor = reply.get('anchor') if isinstance(reply, dict) else None
            if not (isinstance(anchor, bytes) and len(anchor) == 32):
                raise DeviceError(0, 'bad anchor in reply')
            return P.chain_statement(generation, series, anchor, length)

        if screen.pages(screen.CHAIN, wallet=wallet, generation=generation, context=context, series=series,
                        length=length, hash32=bytes(32), **self._shown(slots, old)) is None:
            raise MessageError('the device cannot show this request')
        params = dict(self._base(wallet), context=context, generation=generation, series=series, length=length)
        reply, sigs = self._owner_signature('authority_chain', params,
                                            lambda r: message_hash(context, statement(r)),
                                            expect_pubkey, expect_hash_pubkey, slots, old=old)
        return reply['anchor'], self._out(sigs)

    def contact(self, context: str, address: str, sequence: int, wallet: int = 0, expect_pubkey: bytes = None,
                expect_hash_pubkey: bytes = None, slots=ONE_SEED, old=()):
        """Set the contact address (P.NO_CONTACT removes it): shown on the device as an address and a number,
        and signed as `contact <address> sequence <n>`."""
        if not context_valid(context):
            raise MessageError('invalid context')
        if not (isinstance(sequence, int) and 0 <= sequence <= P.DEVICE_SEQUENCE_MAX):
            raise MessageError('invalid sequence')
        statement = P.contact_statement(address, sequence)
        mh = message_hash(context, statement)
        shown = None if address == P.NO_CONTACT else address
        if screen.pages(screen.CONTACT, wallet=wallet, context=context, address=shown, sequence=sequence,
                        hash32=mh, **self._shown(slots, old)) is None:
            raise MessageError('the device cannot show this request')
        params = dict(self._base(wallet), context=context, address=address, sequence=sequence)
        return self._out(self._owner_signature('authority_contact', params, lambda r: mh, expect_pubkey,
                                               expect_hash_pubkey, slots, old=old)[1])

    def swap(self, context: str, slot: int, curve: bytes, hash_pk: bytes, sequence: int, wallet: int = 0,
             expect_pubkey=None, expect_hash_pubkey=None, slots=ONE_SEED, old=()):
        """Tell a recognizer that the seed now in `slot` has replaced the one it knows: the device composes
        `swap slot <i> curve <c> hash <h> sequence <n>` from the keys of the seed it holds in the slot and
        signs it with `slots` (m slots, `old` of them with their old seed).  `curve` and `hash_pk` are the keys
        the caller expects for the slot's current seed (get_owner_keys): the statement is rebuilt here from them
        and must hash to what the device signed.
        Returns the OwnerSignature (or list) of the signers."""
        if not context_valid(context):
            raise MessageError('invalid context')
        if not (isinstance(sequence, int) and 0 <= sequence <= P.DEVICE_SEQUENCE_MAX):
            raise MessageError('invalid sequence')
        n, m = self.key_set_info()[:2]
        statement = P.swap_statement(slot, curve, hash_pk, sequence)
        mh = message_hash(context, statement)
        if screen.pages(screen.SWAP, wallet=wallet, context=context, sequence=sequence, hash32=mh, slots=n,
                        threshold=m, slot=slot, signers=slots, old=old) is None:
            raise MessageError('the device cannot show this request')

        def expect_id(reply):
            sk = reply.get('slot_keys') if isinstance(reply, dict) else None
            if sk != [[curve, hash_pk]]:
                raise DeviceError(0, 'the device\'s keys for the slot are not the ones expected')
            return mh

        params = dict(self._base(wallet), context=context, slot=slot, sequence=sequence)
        reply, sigs = self._owner_signature('authority_swap', params, expect_id, expect_pubkey,
                                            expect_hash_pubkey, slots, old=old)
        return self._out(sigs)
