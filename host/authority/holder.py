"""The holder's side of the recognizer protocol (docs/PROTOCOL.md).

Two backends, one interface.  Every request method takes `info` (the
recognizer's `GET info` reply, or any dict with its 'context') and the
context the caller expects, and refuses to sign anything unless that context
is valid and equal (section 2: the context is what the person approves).
Each returns the JSON request body for section 8's transport.

  SoftwareHolder(seed or n seeds)                 everything derived in software: tests only
  DeviceHolder(device, generation, everyday)      owner actions on the device, everyday work in software

With n seeds an owner action carries signatures from m different slots, the account's threshold
(PROTOCOL.md section 2), the everyday key is made from all n seeds' (keys.everyday_combine, so every seed
must be present to derive it), and `swap` replaces one seed's key pair at a recognizer.
State a holder keeps between calls: `generation` (the everyday key in use),
`chains` (context -> series, generation, position of the next value) and
`known` (context -> the account and key pairs the recognizer holds, from the
sign-up and the swaps).  The first two change when a request body is built,
before the recognizer has answered; `known` changes at sign-up and in
swap_applied.
"""

import os

from . import hashsig
from . import keys as K
from . import protocol as P
from .device import KeyMismatch
from .message import context_valid, message_hash
from .secp import schnorr_sign, xonly_pubkey


class HolderError(ValueError):
    pass


class AlreadySwapped(HolderError):
    """The recognizer already holds the keys the slot's seed has now."""


class DeviceUnavailable(HolderError):
    """An owner action needs the device and it can't be reached."""


class Holder:
    wallet = 0
    generation = 0
    slot_count = 1      # seeds held, 1 to 15 (docs/PROTOCOL.md section 2)
    threshold = 1       # slots that sign an owner action when an account is created (m of n)

    def __init__(self):
        self.chains = {}
        # context -> what that recognizer holds for this holder's account, public data only:
        #   {'account': key set at sign-up (hex), 'threshold': m, 'keys': [{'curve', 'hash'} per slot, hex],
        #    'swap_sequence': n}
        # Written at sign-up and by swap_applied; the caller keeps it between runs (the CLI does).  After a
        # seed is replaced it is how the holder knows which slots still match the keys a recognizer has.
        self.known = {}
        # generation -> [(chain code, private key)], one per seed: the everyday branches in use.  They are
        # everyday secrets, not owner secrets: replacing a seed leaves them as they were, so that sign-in keeps
        # working at every recognizer still at that generation.  A generation is dropped once no recognizer in
        # `known` is at it (and it is not the newest).  The caller keeps them in the secret store.
        self.kept = {}

    # backend ------------------------------------------------------------------
    def _slot_keys(self, context: str, slot: int):
        """(owner key, hash-based owner key) of the seed in slot 1..slot_count"""
        raise NotImplementedError

    def _owner_pubkey(self, context: str) -> bytes:
        return self._slot_keys(context, 1)[0]

    def _owner_sign(self, context: str, slots, statement: str):
        """[(slot, sig, hash_sig)], the slots' owner signatures over the statement's hash"""
        raise NotImplementedError

    def _owner_replace(self, context: str, generation: int, slots):
        """(new everyday key, [(slot, sig, hash_sig)])"""
        raise NotImplementedError

    def _everyday_branches(self, generation: int = None):
        """[(chain code, private key)] of a generation (default the newest), one per seed"""
        raise NotImplementedError

    def _gen(self, context: str) -> int:
        """The everyday generation this recognizer's record is at (the newest if the holder has no record)."""
        rec = self.known.get(context)
        return rec['generation'] if rec and 'generation' in rec else self.generation

    def _kept_is_current(self, generation: int) -> bool:
        """True if the kept branches of a generation are those the current seeds give."""
        return True

    def _prune(self):
        """Drop the kept branches of a generation no recognizer is at any more."""
        need = {self.generation} | {r['generation'] for r in self.known.values() if 'generation' in r}
        for g in [g for g in self.kept if g not in need]:
            del self.kept[g]

    # The statements of the protocol.  Here, from the holder's own keys; DeviceHolder has the device
    # compose and show them itself, so the host cannot name a key in one.
    def _all_keys(self, context: str):
        return [self._slot_keys(context, i) for i in range(1, self.slot_count + 1)]

    def _signup_signed(self, context: str, challenge: bytes, slots):
        """([(owner key, hash-based owner key)] per slot, everyday key, [(slot, sig, hash_sig)]) for an
        account at this generation"""
        everyday = xonly_pubkey(self._everyday_seckey(context))
        pairs = self._all_keys(context)
        sigs = self._owner_sign(context, slots, P.signup_statement(K.key_set(pairs, self.threshold), everyday, self._gen(context),
                                                                   challenge))
        return pairs, everyday, sigs

    def _chain_signed(self, context: str, series: int, length: int, slots):
        """(anchor, [(slot, sig, hash_sig)])"""
        anchor = P.chain_anchor(P.chain_seed(self._everyday_seckey(context), series), length)
        return anchor, self._owner_sign(context, slots, P.chain_statement(self._gen(context), series, anchor, length))

    def _contact_signed(self, context: str, address: str, sequence: int, slots):
        """[(slot, sig, hash_sig)]"""
        return self._owner_sign(context, slots, P.contact_statement(address, sequence))

    def _swap_signed(self, context: str, slot: int, curve: bytes, hash_pk: bytes, sequence: int, slots):
        """[(slot, sig, hash_sig)]"""
        return self._owner_sign(context, slots, P.swap_statement(slot, curve, hash_pk, sequence))

    # shared -------------------------------------------------------------------
    def _everyday_seckey(self, context: str) -> bytes:
        return K.everyday_seckey_from_branches(self._everyday_branches(self._gen(context)), context)

    @staticmethod
    def _check_context(info, expect: str) -> str:
        context = info.get('context') if isinstance(info, dict) else None
        if not context_valid(context):
            raise HolderError('the recognizer gave no valid context')
        if not context_valid(expect) or context != expect:
            raise HolderError(f'context {context!r} is not the expected {expect!r}: not signing')
        return context

    @staticmethod
    def _challenge(info) -> bytes:
        try:
            return P.hex_field(info.get('challenge'), P.CHALLENGE_LEN, 'challenge')
        except P.ProtocolError as e:
            raise HolderError(str(e))

    @staticmethod
    def _sigs(sigs) -> list:
        return [{'slot': n, 'sig': sig.hex(), 'hash_sig': hsig.hex()} for n, sig, hsig in sigs]

    def _account_id(self, context: str) -> str:
        """The account at this recognizer (hex): the key set it was created with, as recorded at sign-up;
        else, for a holder that never swapped a seed, the key set of the keys derived now."""
        rec = self.known.get(context)
        return rec['account'] if rec else K.key_set(self._all_keys(context), self.threshold).hex()

    def _can_sign(self, context: str, slot: int, stored) -> bool:
        """True if the seed for `slot` gives the keys the recognizer holds for it (a seed replaced here and
        not yet swapped there does not)."""
        return self._slot_keys(context, slot) == (bytes.fromhex(stored['curve']), bytes.fromhex(stored['hash']))

    def _signers(self, context: str, avoid=()) -> list:
        """The slots to sign an owner action at this recognizer: as many as its threshold, from the slots
        (but `avoid`) whose seed gives the keys the recognizer holds for that slot."""
        rec = self.known.get(context)
        need = rec['threshold'] if rec else self.threshold
        stored = rec['keys'] if rec else None
        if stored is not None and len(stored) != self.slot_count:
            raise HolderError('the record of this recognizer does not match the number of seeds held')
        usable = [i for i in range(1, self.slot_count + 1)
                  if i not in avoid and (stored is None or self._can_sign(context, i, stored[i - 1]))]
        if len(usable) < need:
            raise HolderError(f'{need} seeds that match the keys this recognizer holds are needed; '
                              f'have {len(usable)}: swap the replaced seed there first, or use the other seeds')
        return usable[:need]

    def _pick(self, context: str, prefer_not=()) -> list:
        """The signers, leaving out `prefer_not` when the others are enough"""
        try:
            return self._signers(context, prefer_not)
        except HolderError:
            if not prefer_not:
                raise
            return self._signers(context)

    def signup(self, info, expect: str) -> dict:
        context = self._check_context(info, expect)
        challenge = self._challenge(info)
        if not 0 <= self.generation <= P.SIGNUP_GENERATION_MAX:
            raise HolderError(f'a sign-up needs a generation below {P.SIGNUP_GENERATION_MAX + 1}')
        slots = list(range(1, self.threshold + 1))   # every seed is current at sign-up
        self.known.pop(context, None)
        pairs, everyday, sigs = self._signup_signed(context, challenge, slots)
        keys = [{'curve': c.hex(), 'hash': h.hex()} for c, h in pairs]
        self.known[context] = {'account': K.key_set(pairs, self.threshold).hex(), 'threshold': self.threshold, 'keys': keys,
                               'swap_sequence': 0, 'generation': self.generation}
        return {'keys': keys, 'threshold': self.threshold, 'everyday': everyday.hex(), 'generation': self.generation,
                'challenge': challenge.hex(), 'sigs': self._sigs(sigs)}

    def signin(self, info, expect: str) -> dict:
        context = self._check_context(info, expect)
        challenge = self._challenge(info)
        sig = schnorr_sign(message_hash(context, P.signin_statement(challenge)), self._everyday_seckey(context),
                           os.urandom(32))
        return {'account': self._account_id(context), 'challenge': challenge.hex(), 'sig': sig.hex()}

    def replace(self, info, expect: str, new_generation: int) -> dict:
        context = self._check_context(info, expect)
        if not 0 <= new_generation <= P.GENERATION_MAX:
            raise HolderError(f'the device signs generations up to {P.GENERATION_MAX}')
        if new_generation in self.kept and not self._kept_is_current(new_generation):
            raise HolderError(f'generation {new_generation} is still kept for a recognizer that has not had the '
                              'swap: use a higher one')
        new, sigs = self._owner_replace(context, new_generation, self._signers(context))
        body = {'account': self._account_id(context), 'generation': new_generation, 'everyday': new.hex(),
                'sigs': self._sigs(sigs)}
        self._moved_to(new_generation)
        if context in self.known:
            self.known[context]['generation'] = new_generation
        if xonly_pubkey(self._everyday_seckey(context)) != new:
            raise HolderError('the new everyday branch does not match the replacement')
        self._prune()
        self.chains.pop(context, None)   # a chain belongs to one generation
        return body

    def _moved_to(self, generation: int):
        self.generation = generation

    def set_contact(self, info, expect: str, address: str, sequence: int) -> dict:
        context = self._check_context(info, expect)
        if not 0 <= sequence <= P.DEVICE_SEQUENCE_MAX:
            raise HolderError(f'the device signs sequences up to {P.DEVICE_SEQUENCE_MAX}')
        sigs = self._contact_signed(context, address, sequence, self._signers(context))
        return {'account': self._account_id(context), 'address': address, 'sequence': sequence,
                'sigs': self._sigs(sigs)}

    def register_chain(self, info, expect: str, series: int, length: int) -> dict:
        context = self._check_context(info, expect)
        if not 0 <= series <= P.DEVICE_SEQUENCE_MAX:
            raise HolderError(f'the device signs series up to {P.DEVICE_SEQUENCE_MAX}')
        anchor, sigs = self._chain_signed(context, series, length, self._signers(context))
        self.chains[context] = {'series': series, 'generation': self._gen(context), 'position': length}
        return {'account': self._account_id(context), 'generation': self._gen(context), 'series': series,
                'anchor': anchor.hex(), 'length': length, 'sigs': self._sigs(sigs)}

    def signin_chain(self, info, expect: str) -> dict:
        context = self._check_context(info, expect)
        st = self.chains.get(context)
        if st is None or st['generation'] != self._gen(context):
            raise HolderError('no chain registered for this generation')
        if st['position'] < 1:
            raise HolderError('chain used up: register a new series')
        x0 = P.chain_seed(self._everyday_seckey(context), st['series'])
        value = P.chain_value(x0, st['position'] - 1)
        st['position'] -= 1
        return {'account': self._account_id(context), 'value': value.hex()}

    def swap(self, info, expect: str, slot: int, sequence: int = None) -> dict:
        """Tell this recognizer that the seed now in `slot` has replaced the one it knows, signed by any
        m current slots, the replaced seed's too if it is still held (PROTOCOL.md section 5).  `sequence` defaults to the next one.  Call swap_applied
        with the body once the recognizer has accepted it."""
        context = self._check_context(info, expect)
        if not isinstance(slot, int) or isinstance(slot, bool) or not 1 <= slot <= self.slot_count:
            raise HolderError(f'a slot is 1 to {self.slot_count}')
        rec = self.known.get(context)
        if rec is None:
            raise HolderError('no record of an account at this recognizer: the account is named by the keys it '
                              'was created with')
        stored = rec['swap_sequence']
        sequence = stored + 1 if sequence is None else sequence
        if not isinstance(sequence, int) or isinstance(sequence, bool) or not stored < sequence <= stored + P.SWAP_STEP:
            raise HolderError(f'the sequence must be greater than {stored} and at most {stored + P.SWAP_STEP}')
        if sequence > P.DEVICE_SEQUENCE_MAX:
            raise HolderError(f'the device signs sequences up to {P.DEVICE_SEQUENCE_MAX}')
        curve, hash_pk = self._slot_keys(context, slot)
        if (rec['keys'][slot - 1]['curve'], rec['keys'][slot - 1]['hash']) == (curve.hex(), hash_pk.hex()):
            raise AlreadySwapped(f'the recognizer already holds this seed\'s keys in slot {slot}')
        # the replaced slot signs (with its old seed) only if the others are not enough
        sigs = self._swap_signed(context, slot, curve, hash_pk, sequence, self._pick(context, (slot,)))
        return {'account': rec['account'], 'slot': slot, 'curve': curve.hex(), 'hash': hash_pk.hex(),
                'sequence': sequence, 'sigs': self._sigs(sigs)}

    def swap_applied(self, context: str, body: dict):
        """Record that the recognizer accepted a swap body made by swap."""
        rec = self.known[context]
        rec['keys'][body['slot'] - 1] = {'curve': body['curve'], 'hash': body['hash']}
        rec['swap_sequence'] = body['sequence']

    # find ----------------------------------------------------------------------
    def find_keys(self, context: str, old: bool = False):
        """The curve keys to ask a recognizer's `find` with: each slot's current key, or (`old`) the keys of the
        old seeds, which a recognizer that has not had the swap holds."""
        for i in range(1, self.slot_count + 1):
            if not old:
                yield self._slot_keys(context, i)[0]

    @staticmethod
    def _candidate(a):
        """A `find` reply entry as a checked dict, or None if it is not well formed."""
        try:
            keys = [{'curve': P.hex_field(k['curve'], 32, 'curve').hex(), 'hash': P.hex_field(k['hash'], hashsig.PK_LEN, 'hash').hex()}
                    for k in a['keys']]
            ints = [a[f] for f in ('threshold', 'generation', 'swap_sequence')]
            chain = a.get('chain')
            if chain is not None:
                chain = {f: chain[f] for f in ('generation', 'series', 'position')}
                ints += chain.values()
            if not (1 <= len(keys) <= K.SLOTS_MAX and all(isinstance(x, int) and not isinstance(x, bool) and x >= 0
                                                            for x in ints)):
                return None
            return {'account': P.hex_field(a['account'], 32, 'account').hex(), 'threshold': a['threshold'],
                    'keys': keys, 'generation': a['generation'], 'swap_sequence': a['swap_sequence'], 'chain': chain}
        except (TypeError, KeyError, ValueError, AttributeError, P.ProtocolError):
            return None

    def adopt(self, info, expect: str, accounts, account: str = None) -> dict:
        """Take, from the accounts a recognizer's `find` returned, the one that is this holder's, and keep its
        record in `known` (PROTOCOL.md section 5).  Someone else can name this holder's public key in an account of
        their own, so an account is taken by itself only if it has this holder's number of seeds and threshold and
        every slot holds a key this holder derives from its current or its old seed of that slot, and it is the only
        one.  Anything else raises HolderError listing the candidates, and the person picks one by `account` (an
        account that has the same number of seeds and threshold)."""
        context = self._check_context(info, expect)
        found = [c for c in map(self._candidate, accounts if isinstance(accounts, list) else []) if c]
        same = [c for c in found if len(c['keys']) == self.slot_count and c['threshold'] == self.threshold]
        mine = {}
        if account is not None:
            account = account.lower()
            picked = [c for c in same if c['account'] == account]
            if not picked:
                raise HolderError(f'no account {account} with {self.slot_count} seeds and threshold '
                                  f'{self.threshold} among the {len(found)} found')
            chosen = picked[0]
        else:
            for c in same:
                mine[c['account']] = all(self._can_sign(context, i, c['keys'][i - 1]) for i in range(1, self.slot_count + 1))
            ok = [c for c in same if mine[c['account']]]
            if len(ok) != 1:
                lines = [f'  {c["account"]}  ({"every slot is derived from a seed here" if mine[c["account"]] else "some slot is not"})'
                         for c in same]
                raise HolderError(('no account' if not ok else f'{len(ok)} accounts') + f' with {self.slot_count} seeds, '
                                  f'threshold {self.threshold}, every slot one of this holder\'s: '
                                  + (f'{len(found)} found, none with that many seeds and that threshold' if not same
                                     else 'choose one by its account id (--account):\n' + '\n'.join(lines)))
            chosen = ok[0]
        self._adopted(context, chosen)
        self.known[context] = {'account': chosen['account'], 'threshold': chosen['threshold'], 'keys': chosen['keys'],
                               'swap_sequence': chosen['swap_sequence'], 'generation': chosen['generation']}
        ch = chosen['chain']
        if ch:
            self.chains[context] = {'series': ch['series'], 'generation': ch['generation'], 'position': ch['position']}
        else:
            self.chains.pop(context, None)
        return self.known[context]

    def _adopted(self, context: str, chosen):
        """What a backend does with the account chosen, before it is recorded"""


class SoftwareHolder(Holder):
    """All keys derived from the BIP39 seed (or from n seeds, m of which sign) in software.  For tests and
    experiments: a seed in a computer is what the device exists to avoid."""

    def __init__(self, seed, wallet: int = 0, generation: int = 0, threshold: int = None):
        super().__init__()
        seeds = [seed] if isinstance(seed, (bytes, bytearray)) else list(seed)
        if not 1 <= len(seeds) <= K.SLOTS_MAX or not all(isinstance(x, (bytes, bytearray)) for x in seeds):
            raise HolderError(f'1 to {K.SLOTS_MAX} seeds')
        self.seeds, self.wallet, self.generation = [bytes(x) for x in seeds], wallet, generation
        self.slot_count = len(self.seeds)
        self.threshold = P.default_threshold(self.slot_count) if threshold is None else threshold
        if not isinstance(self.threshold, int) or isinstance(self.threshold, bool) \
                or not 1 <= self.threshold <= self.slot_count:
            raise HolderError('the threshold is 1 to the number of seeds')
        self.retired = {}       # slot -> the seed a replacement retired, kept only to sign that slot's swap
        self._hash_keys = {}

    @property
    def seed(self):
        return self.seeds[0]

    def set_seed(self, slot: int, seed: bytes, keep_old: bool = False):
        """Replace the seed in a slot (a seed that was lost, stolen or retired).  `keep_old` keeps the old
        seed to sign the swap of that slot with, as a retiring seed still can."""
        if not isinstance(slot, int) or not 1 <= slot <= self.slot_count:
            raise HolderError('no such slot')
        for g in {self.generation} | {r['generation'] for r in self.known.values() if 'generation' in r}:
            self._everyday_branches(g)      # the branches in use stay as they are: they are not owner secrets
        if keep_old:
            self.retired[slot] = self.seeds[slot - 1]
        self.seeds[slot - 1] = bytes(seed)

    def _hash_key_of(self, seed: bytes, context: str):
        if (seed, context) not in self._hash_keys:
            self._hash_keys[(seed, context)] = K.owner_hash_key(seed, self.wallet, context)
        return self._hash_keys[(seed, context)]

    def _hash_key(self, context: str, slot: int = 1):
        return self._hash_key_of(self.seeds[slot - 1], context)

    def _keys_of(self, seed, context):
        return K.owner_pubkey(seed, self.wallet, context), self._hash_key_of(seed, context).public

    def _slot_keys(self, context, slot):
        return self._keys_of(self.seeds[slot - 1], context)

    def _seed_to_sign(self, context: str, slot: int) -> bytes:
        """The seed that signs for a slot here: the current one, or the retired one if only that still gives
        the keys this recognizer holds for the slot."""
        rec = self.known.get(context)
        if rec and slot in self.retired:
            want = (bytes.fromhex(rec['keys'][slot - 1]['curve']), bytes.fromhex(rec['keys'][slot - 1]['hash']))
            if self._keys_of(self.seeds[slot - 1], context) != want and self._keys_of(self.retired[slot], context) == want:
                return self.retired[slot]
        return self.seeds[slot - 1]

    def _can_sign(self, context, slot, stored):
        want = (bytes.fromhex(stored['curve']), bytes.fromhex(stored['hash']))
        return self._keys_of(self.seeds[slot - 1], context) == want or (
            slot in self.retired and self._keys_of(self.retired[slot], context) == want)

    def find_keys(self, context, old=False):
        yield from super().find_keys(context, old)
        for slot in sorted(self.retired) if old else ():
            yield self._keys_of(self.retired[slot], context)[0]

    def _sign_hash(self, context: str, slots, h: bytes):
        out = []
        for slot in slots:
            seed = self._seed_to_sign(context, slot)
            sig = schnorr_sign(h, K.owner_seckey(seed, self.wallet, context), os.urandom(32))
            out.append((slot, sig, hashsig.sign(self._hash_key_of(seed, context), h, os.urandom(hashsig.N))))
        return out

    def _owner_sign(self, context, slots, statement):
        return self._sign_hash(context, slots, message_hash(context, statement))

    def _owner_replace(self, context, generation, slots):
        new = K.everyday_pubkey_from_seeds(self.seeds, self.wallet, generation, context)
        return new, self._sign_hash(context, slots, K.replace_hash(context, generation, new))

    def _kept_is_current(self, generation):
        return self.kept[generation] == [K.everyday_branch(s, self.wallet, generation) for s in self.seeds]

    def _everyday_branches(self, generation=None):
        g = self.generation if generation is None else generation
        if g not in self.kept:
            self.kept[g] = [K.everyday_branch(s, self.wallet, g) for s in self.seeds]
        return self.kept[g]


class DeviceHolder(Holder):
    """Owner actions on the device (device.Device); everyday signatures and
    chains in software from the everyday branches the device gave this computer.
    The device holds n seeds (1 to 15) and signs with m of them: `everyday` is the branch it gave for
    `generation` ((chain code, private key), or a list of them, one per seed in slot order), which also says n,
    and the threshold m is `threshold` or what the device says when it is first used.
    `device` is a Device, or a function that opens one: that is called on the
    first owner action only, so sign-in works with no device reachable if
    this holder knows the account (`known`, kept by the caller from the
    sign-up: the account is named by the hash-based keys too, which only the
    device can derive).
    `close()` closes a device this holder opened.
    `watchonly` (chain code, public key of slot 1), if given, lets an owner action
    check the owner key against the watch-only key.

    An owner action is signed by the first m slots the recognizer has no reason to doubt.  The recognizer's
    keys for the signers are expected, and a seed replaced on the device that it has not been told about
    (a KeyMismatch from the device, before anything is signed) signs with the slot's old seed if the device
    keeps one and its keys are the recognizer's; if not, the slot is set aside and the action goes to the next
    slots, if there are m left.  The old seed signs only owner actions, and only for keys the recognizer holds."""

    def __init__(self, device, generation: int, everyday, wallet: int = 0, watchonly=None, threshold: int = None):
        super().__init__()
        self._device, self.wallet, self.generation = device, wallet, generation
        branches = [everyday] if isinstance(everyday, tuple) and len(everyday) == 2 and isinstance(
            everyday[0], (bytes, bytearray)) else list(everyday)
        self.kept[generation] = [(bytes(c), bytes(k)) for c, k in branches]
        self.watchonly = watchonly
        self._n = len(branches)
        self._m = threshold
        self._keys = {}         # (context, slot) -> owner keys the device gave
        self._bad = {}          # context -> slots the recognizer's keys do not match
        self._use_old = {}      # context -> slots that sign with their old seed there (the keys it holds)

    @property
    def slot_count(self):
        return self._n

    @property
    def threshold(self):
        if self._m is None:
            n, m = self.device.key_set_info()[:2]
            if n != self._n:
                raise HolderError(f'the device holds {n} seeds but this computer has {self._n} everyday branches')
            self._m = m
        return self._m

    @property
    def everyday(self):
        b = self.kept[self.generation]
        return b[0] if len(b) == 1 else b

    @property
    def device(self):
        if callable(self._device):
            try:
                self._device = self._device()
            except (OSError, ImportError) as e:
                raise DeviceUnavailable(f'Connect your signing device to do this ({e})')
        return self._device

    def close(self):
        if self._device is not None and not callable(self._device):
            self._device.close()

    def _slot_keys(self, context, slot):
        if (context, slot) not in self._keys:
            self._keys[(context, slot)] = self.device.get_owner_keys(context, self.wallet, slot)
        return self._keys[(context, slot)]

    def _owner_pubkey(self, context):
        if (context, 1) not in self._keys and self.watchonly:
            return K.owner_pubkey_from_watchonly(*self.watchonly, context)
        return self._slot_keys(context, 1)[0]

    def _owner_sign(self, context, slots, statement):
        raise HolderError('the device signs a statement of the protocol only through its own request')

    def _old_keys(self, context, slot):
        """The owner keys of the slot's old seed on the device, or None if it has none"""
        if (context, slot, 'old') not in self._keys:
            have = slot in self.device.key_set_info()[3]
            self._keys[(context, slot, 'old')] = self.device.get_owner_keys(context, self.wallet, slot, old=True) if have else None
        return self._keys[(context, slot, 'old')]

    def _can_sign(self, context, slot, stored):
        want = (bytes.fromhex(stored['curve']), bytes.fromhex(stored['hash']))
        return self._slot_keys(context, slot) == want or self._old_keys(context, slot) == want

    def find_keys(self, context, old=False):
        yield from super().find_keys(context, old)
        for slot in range(1, self.slot_count + 1) if old else ():
            keys = self._old_keys(context, slot)
            if keys:
                yield keys[0]

    def _adopted(self, context, chosen):
        # a slot whose current seed gives other keys than the recognizer's signs with its old seed until swapped, if
        # that one gives them, and otherwise not at all
        self._bad[context], self._use_old[context] = set(), set()
        for i, k in enumerate(chosen['keys'], 1):
            want = (bytes.fromhex(k['curve']), bytes.fromhex(k['hash']))
            if self._slot_keys(context, i) != want:
                (self._use_old if self._old_keys(context, i) == want else self._bad)[context].add(i)

    def _stored(self, context, slot):
        """(curve, hash key) the recognizer holds for a slot, from the record, else (watch-only key, None)"""
        rec = self.known.get(context)
        if rec:
            k = rec['keys'][slot - 1]
            return bytes.fromhex(k['curve']), bytes.fromhex(k['hash'])
        if slot == 1 and (context, 1) not in self._keys and self.watchonly:
            return K.owner_pubkey_from_watchonly(*self.watchonly, context), None
        return self._keys.get((context, slot), (None, None))

    def _signers(self, context, avoid=()):
        rec = self.known.get(context)
        need = rec['threshold'] if rec else self.threshold
        if rec and len(rec['keys']) != self.slot_count:
            raise HolderError('the record of this recognizer does not match the number of seeds held')
        bad = self._bad.get(context, set()) | set(avoid)
        usable = [i for i in range(1, self.slot_count + 1) if i not in bad]
        if len(usable) < need:
            raise HolderError(f'{need} seeds that match the keys this recognizer holds are needed; '
                              f'have {len(usable)}: swap the replaced seed there first, or use the other seeds')
        return usable[:need]

    def _on(self, context, slots, call, prefer_not=()):
        """call(slots, expect curve keys, expect hash keys, old slots), the signers moved on when the device
        reports keys the recognizer does not hold for some of them: a slot's old seed is tried first, if the
        device has one, and then the slot is set aside."""
        while True:
            pairs = [self._stored(context, s) for s in slots]
            used = self._use_old.get(context, set())
            try:
                return call(slots, [c for c, _ in pairs], [h for _, h in pairs], tuple(s for s in slots if s in used))
            except KeyMismatch as e:
                have = None
                for s in (slots[i] for i in e.signers):
                    if s not in used and s not in self._bad.get(context, ()):
                        have = self.device.key_set_info()[3] if have is None else have
                    if s in used or s not in (have or ()):
                        used.discard(s)
                        self._bad.setdefault(context, set()).add(s)
                    else:
                        used.add(s)
                self._use_old[context] = used
                slots = self._pick(context, prefer_not)

    @staticmethod
    def _each(slots, out):
        out = out if isinstance(out, list) else [out]
        return [(s, o.sig, o.hash_sig) for s, o in zip(slots, out)]

    def swap(self, info, expect, slot, sequence=None):
        # the seed in the slot is the one on the device now, whatever this holder saw before
        self._keys.pop((expect, slot), None)
        return super().swap(info, expect, slot, sequence)

    def swap_applied(self, context, body):
        super().swap_applied(context, body)
        self._bad.get(context, set()).discard(body['slot'])
        self._use_old.get(context, set()).discard(body['slot'])

    def _swap_signed(self, context, slot, curve, hash_pk, sequence, slots):
        # (the signers are the other seeds if they are enough; the replaced slot signs with its old seed only
        # when it must: a key set that needs every seed, one seed)
        def call(sl, ec, eh, old):
            out = self.device.swap(context, slot, curve, hash_pk, sequence, self.wallet, expect_pubkey=ec,
                                   expect_hash_pubkey=eh, slots=sl, old=old)
            return self._each(sl, out)
        return self._on(context, slots, call, prefer_not=(slot,))

    def _signup_signed(self, context, challenge, slots):
        info = (self.slot_count, self.threshold)
        # a sign-up is made by the first m seeds, every one of which is current
        r = self.device.signup(context, self.generation, challenge, self.wallet, expect_pubkey=None,
                               expect_hash_pubkey=None, slots=slots, key_set_info=info)
        if r.everyday != xonly_pubkey(self._everyday_seckey(context)):
            raise HolderError('the device\'s everyday key is not the one of the branches it gave this computer')
        for i, pair in enumerate(r.keys):
            self._keys[(context, i + 1)] = pair
        return list(r.keys), r.everyday, self._each(slots, r.signatures)

    def _chain_signed(self, context, series, length, slots):
        mine = P.chain_anchor(P.chain_seed(self._everyday_seckey(context), series), length)

        def call(sl, ec, eh, old):
            anchor, s = self.device.chain(context, self._gen(context), series, length, self.wallet, expect_pubkey=ec,
                                          expect_hash_pubkey=eh, slots=sl, old=old)
            return anchor, self._each(sl, s)
        anchor, sigs = self._on(context, slots, call)
        if anchor != mine:
            raise HolderError('the device\'s chain anchor is not the one this computer derives')
        return anchor, sigs

    def _contact_signed(self, context, address, sequence, slots):
        def call(sl, ec, eh, old):
            return self._each(sl, self.device.contact(context, address, sequence, self.wallet, expect_pubkey=ec,
                                                      expect_hash_pubkey=eh, slots=sl, old=old))
        return self._on(context, slots, call)

    def _owner_replace(self, context, generation, slots):
        def call(sl, ec, eh, old):
            new, s = self.device.replace(context, generation, self.wallet, expect_pubkey=ec, expect_hash_pubkey=eh,
                                         slots=sl, old=old)
            return new, self._each(sl, s)
        return self._on(context, slots, call)

    def _moved_to(self, generation):
        # the device derives the new branches; take them, and check they make the key the device just signed for
        self.kept[generation] = self.device.get_everyday_branches(generation, self.wallet)
        if len(self.kept[generation]) != self.slot_count:
            raise HolderError('the device gave a different number of everyday branches than it holds seeds')
        self.generation = generation

    def _everyday_branches(self, generation=None):
        g = self.generation if generation is None else generation
        if g not in self.kept:
            self.kept[g] = self.device.get_everyday_branches(g, self.wallet)
        return self.kept[g]
