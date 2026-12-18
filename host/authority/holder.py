"""The holder's side of the recognizer protocol (docs/PROTOCOL.md).

Two backends, one interface.  Every request method takes `info` (the
recognizer's `GET info` reply, or any dict with its 'context') and the
context the caller expects, and refuses to sign anything unless that context
is valid and equal (section 2: the context is what the person approves).
Each returns the JSON request body for section 8's transport.

  SoftwareHolder(seed or three seeds)             everything derived in software: tests only
  DeviceHolder(device, generation, everyday)      owner actions on the device, everyday work in software

With three seeds an owner action carries signatures from two different slots (PROTOCOL.md section 2),
the everyday key is made from all three seeds' (keys.everyday_combine), and `swap` replaces one seed's
key pair at a recognizer.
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
from .message import context_valid, message_hash
from .secp import schnorr_sign, xonly_pubkey


class HolderError(ValueError):
    pass


class DeviceUnavailable(HolderError):
    """An owner action needs the device and it can't be reached."""


class Holder:
    wallet = 0
    generation = 0
    slot_count = 1      # seeds held: one, or three of which any two sign (docs/PROTOCOL.md section 2)

    def __init__(self):
        self.chains = {}
        # context -> what that recognizer holds for this holder's account, public data only:
        #   {'account': key set at sign-up (hex), 'keys': [{'curve', 'hash'} per slot, hex], 'swap_sequence': n}
        # Written at sign-up and by swap_applied; the caller keeps it between runs (the CLI does).  After a
        # seed is replaced it is how the holder knows which slots still match the keys a recognizer has.
        self.known = {}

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

    def _everyday_branches(self):
        """[(chain code, private key)] of the current generation, one per seed"""
        raise NotImplementedError

    # The statements of the protocol.  Here, from the holder's own keys; DeviceHolder has the device
    # compose and show them itself, so the host cannot name a key in one.
    def _all_keys(self, context: str):
        return [self._slot_keys(context, i) for i in range(1, self.slot_count + 1)]

    def _signup_signed(self, context: str, challenge: bytes, slots):
        """([(owner key, hash-based owner key)] per slot, everyday key, [(slot, sig, hash_sig)]) for an
        account at this generation"""
        everyday = xonly_pubkey(self._everyday_seckey(context))
        pairs = self._all_keys(context)
        sigs = self._owner_sign(context, slots, P.signup_statement(K.key_set(pairs), everyday, self.generation,
                                                                   challenge))
        return pairs, everyday, sigs

    def _chain_signed(self, context: str, series: int, length: int, slots):
        """(anchor, [(slot, sig, hash_sig)])"""
        anchor = P.chain_anchor(P.chain_seed(self._everyday_seckey(context), series), length)
        return anchor, self._owner_sign(context, slots, P.chain_statement(self.generation, series, anchor, length))

    def _contact_signed(self, context: str, address: str, sequence: int, slots):
        """[(slot, sig, hash_sig)]"""
        return self._owner_sign(context, slots, P.contact_statement(address, sequence))

    def _swap_signed(self, context: str, slot: int, curve: bytes, hash_pk: bytes, sequence: int, slots):
        """[(slot, sig, hash_sig)]"""
        return self._owner_sign(context, slots, P.swap_statement(slot, curve, hash_pk, sequence))

    # shared -------------------------------------------------------------------
    def _everyday_seckey(self, context: str) -> bytes:
        return K.everyday_seckey_from_branches(self._everyday_branches(), context)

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
        return rec['account'] if rec else K.key_set(self._all_keys(context)).hex()

    def _signers(self, context: str, exclude: int = None) -> list:
        """The slots to sign an owner action at this recognizer: as many as it requires, from the slots
        whose seed still gives the keys the recognizer holds for that slot (a seed replaced here and not
        yet swapped there is left out), and never `exclude`."""
        need = P.threshold(self.slot_count)
        rec = self.known.get(context)
        stored = rec['keys'] if rec else None
        if stored is not None and len(stored) != self.slot_count:
            raise HolderError('the record of this recognizer does not match the number of seeds held')
        usable = [i for i in range(1, self.slot_count + 1) if i != exclude and (
            stored is None or self._slot_keys(context, i) == (bytes.fromhex(stored[i - 1]['curve']),
                                                              bytes.fromhex(stored[i - 1]['hash'])))]
        if len(usable) < need:
            raise HolderError(f'{need} seeds that match the keys this recognizer holds are needed; '
                              f'have {len(usable)}: swap the replaced seed there first, or use the other seeds')
        return usable[:need]

    def signup(self, info, expect: str) -> dict:
        context = self._check_context(info, expect)
        challenge = self._challenge(info)
        if not 0 <= self.generation <= P.SIGNUP_GENERATION_MAX:
            raise HolderError(f'a sign-up needs a generation below {P.SIGNUP_GENERATION_MAX + 1}')
        slots = list(range(1, P.threshold(self.slot_count) + 1))   # every seed is current at sign-up
        pairs, everyday, sigs = self._signup_signed(context, challenge, slots)
        keys = [{'curve': c.hex(), 'hash': h.hex()} for c, h in pairs]
        self.known[context] = {'account': K.key_set(pairs).hex(), 'keys': keys, 'swap_sequence': 0}
        return {'keys': keys, 'everyday': everyday.hex(), 'generation': self.generation,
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
        new, sigs = self._owner_replace(context, new_generation, self._signers(context))
        body = {'account': self._account_id(context), 'generation': new_generation, 'everyday': new.hex(),
                'sigs': self._sigs(sigs)}
        self._moved_to(new_generation)
        if xonly_pubkey(self._everyday_seckey(context)) != new:
            raise HolderError('the new everyday branch does not match the replacement')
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
        self.chains[context] = {'series': series, 'generation': self.generation, 'position': length}
        return {'account': self._account_id(context), 'generation': self.generation, 'series': series,
                'anchor': anchor.hex(), 'length': length, 'sigs': self._sigs(sigs)}

    def signin_chain(self, info, expect: str) -> dict:
        context = self._check_context(info, expect)
        st = self.chains.get(context)
        if st is None or st['generation'] != self.generation:
            raise HolderError('no chain registered for this generation')
        if st['position'] < 1:
            raise HolderError('chain used up: register a new series')
        x0 = P.chain_seed(self._everyday_seckey(context), st['series'])
        value = P.chain_value(x0, st['position'] - 1)
        st['position'] -= 1
        return {'account': self._account_id(context), 'value': value.hex()}

    def swap(self, info, expect: str, slot: int, sequence: int = None) -> dict:
        """Tell this recognizer that the seed now in `slot` has replaced the one it knows, signed by the
        other two slots (PROTOCOL.md section 5).  `sequence` defaults to the next one.  Call swap_applied
        with the body once the recognizer has accepted it."""
        context = self._check_context(info, expect)
        if self.slot_count != 3:
            raise HolderError('only an account with three seeds can swap one')
        if not isinstance(slot, int) or isinstance(slot, bool) or not 1 <= slot <= 3:
            raise HolderError('a slot is 1, 2 or 3')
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
            raise HolderError(f'the recognizer already holds this seed\'s keys in slot {slot}')
        sigs = self._swap_signed(context, slot, curve, hash_pk, sequence, self._signers(context, exclude=slot))
        return {'account': rec['account'], 'slot': slot, 'curve': curve.hex(), 'hash': hash_pk.hex(),
                'sequence': sequence, 'sigs': self._sigs(sigs)}

    def swap_applied(self, context: str, body: dict):
        """Record that the recognizer accepted a swap body made by swap."""
        rec = self.known[context]
        rec['keys'][body['slot'] - 1] = {'curve': body['curve'], 'hash': body['hash']}
        rec['swap_sequence'] = body['sequence']


class SoftwareHolder(Holder):
    """All keys derived from the BIP39 seed (or from three seeds) in software.  For tests and
    experiments: a seed in a computer is what the device exists to avoid."""

    def __init__(self, seed, wallet: int = 0, generation: int = 0):
        super().__init__()
        seeds = [seed] if isinstance(seed, (bytes, bytearray)) else list(seed)
        if len(seeds) not in K.SLOT_COUNTS or not all(isinstance(x, (bytes, bytearray)) for x in seeds):
            raise HolderError('one seed, or three')
        self.seeds, self.wallet, self.generation = [bytes(x) for x in seeds], wallet, generation
        self.slot_count = len(self.seeds)
        self._hash_keys = {}

    @property
    def seed(self):
        return self.seeds[0]

    def set_seed(self, slot: int, seed: bytes):
        """Replace the seed in a slot (a seed that was lost, stolen or retired)."""
        if not isinstance(slot, int) or not 1 <= slot <= self.slot_count:
            raise HolderError('no such slot')
        self.seeds[slot - 1] = bytes(seed)
        self._hash_keys = {k: v for k, v in self._hash_keys.items() if k[0] != slot}

    def _hash_key(self, context: str, slot: int = 1):
        if (slot, context) not in self._hash_keys:
            self._hash_keys[(slot, context)] = K.owner_hash_key(self.seeds[slot - 1], self.wallet, context)
        return self._hash_keys[(slot, context)]

    def _slot_keys(self, context, slot):
        return K.owner_pubkey(self.seeds[slot - 1], self.wallet, context), self._hash_key(context, slot).public

    def _sign_hash(self, context: str, slots, h: bytes):
        out = []
        for slot in slots:
            sig = schnorr_sign(h, K.owner_seckey(self.seeds[slot - 1], self.wallet, context), os.urandom(32))
            out.append((slot, sig, hashsig.sign(self._hash_key(context, slot), h, os.urandom(hashsig.N))))
        return out

    def _owner_sign(self, context, slots, statement):
        return self._sign_hash(context, slots, message_hash(context, statement))

    def _owner_replace(self, context, generation, slots):
        new = K.everyday_pubkey_from_seeds(self.seeds, self.wallet, generation, context)
        return new, self._sign_hash(context, slots, K.replace_hash(context, generation, new))

    def _everyday_branches(self):
        return [K.everyday_branch(s, self.wallet, self.generation) for s in self.seeds]


class DeviceHolder(Holder):
    """Owner actions on the device (device.Device); everyday signatures and
    chains in software from the everyday branch the device gave this computer.
    The device holds one seed (slot 1), so this is a one-seed account.
    `device` is a Device, or a function that opens one: that is called on the
    first owner action only, so sign-in works with no device reachable if
    this holder knows the account (`known`, kept by the caller from the
    sign-up: the account is named by the hash-based key too, which only the
    device can derive).
    `close()` closes a device this holder opened.
    `watchonly` (chain code, public key), if given, lets an owner action
    check the owner key against the watch-only key."""

    def __init__(self, device, generation: int, everyday, wallet: int = 0, watchonly=None):
        super().__init__()
        self._device, self.wallet, self.generation = device, wallet, generation
        self.everyday = everyday
        self.watchonly = watchonly
        self._keys = {}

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

    def _owner_keys(self, context):
        if context not in self._keys:
            self._keys[context] = self.device.get_owner_keys(context, self.wallet)
        return self._keys[context]

    def _slot_keys(self, context, slot):
        return self._owner_keys(context)

    def _owner_pubkey(self, context):
        if context not in self._keys and self.watchonly:
            return K.owner_pubkey_from_watchonly(*self.watchonly, context)
        return self._owner_keys(context)[0]

    def _owner_sign(self, context, slots, statement):
        raise HolderError('the device signs a statement of the protocol only through its own request')

    def _signers(self, context, exclude=None):
        # the device is the one slot; a one-seed account is never swapped, so its keys are the recognizer's
        return [1]

    def _swap_signed(self, context, slot, curve, hash_pk, sequence, slots):
        raise HolderError('this device holds one seed')

    def _expect(self, context):
        """(owner key, hash-based owner key or None) as far as known without asking the device"""
        return self._owner_pubkey(context), self._keys.get(context, (None, None))[1]

    def _signup_signed(self, context, challenge, slots):
        pk, hpk = self._expect(context)
        r = self.device.signup(context, self.generation, challenge, self.wallet, expect_pubkey=pk,
                               expect_hash_pubkey=hpk, slots=slots)
        if r.everyday != xonly_pubkey(self._everyday_seckey(context)):
            raise HolderError('the device\'s everyday key is not the one of the branch it gave this computer')
        return [(r.owner, r.hash_owner)], r.everyday, [(slots[0], r.signature.sig, r.signature.hash_sig)]

    def _chain_signed(self, context, series, length, slots):
        pk, hpk = self._expect(context)
        mine = P.chain_anchor(P.chain_seed(self._everyday_seckey(context), series), length)
        anchor, s = self.device.chain(context, self.generation, series, length, self.wallet, expect_pubkey=pk,
                                      expect_hash_pubkey=hpk, slots=slots)
        if anchor != mine:
            raise HolderError('the device\'s chain anchor is not the one this computer derives')
        return anchor, [(slots[0], s.sig, s.hash_sig)]

    def _contact_signed(self, context, address, sequence, slots):
        pk, hpk = self._expect(context)
        s = self.device.contact(context, address, sequence, self.wallet, expect_pubkey=pk, expect_hash_pubkey=hpk,
                                slots=slots)
        return [(slots[0], s.sig, s.hash_sig)]

    def _owner_replace(self, context, generation, slots):
        pk, hpk = self._owner_keys(context)
        new, s = self.device.replace(context, generation, self.wallet, expect_pubkey=pk, expect_hash_pubkey=hpk,
                                     slots=slots)
        return new, [(slots[0], s.sig, s.hash_sig)]

    def _moved_to(self, generation):
        # the device derives the new branch; take it, and check it is the key the device just signed for
        self.everyday = self.device.get_everyday(generation, self.wallet)
        self.generation = generation

    def _everyday_branches(self):
        return [self.everyday]
