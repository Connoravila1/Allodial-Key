"""The holder's side of the recognizer protocol (docs/PROTOCOL.md).

Two backends, one interface.  Every request method takes `info` (the
recognizer's `GET info` reply, or any dict with its 'context') and the
context the caller expects, and refuses to sign anything unless that context
is valid and equal (section 2: the context is what the person approves).
Each returns the JSON request body for section 8's transport.

  SoftwareHolder(seed)                            everything derived in software: tests only
  DeviceHolder(device, generation, everyday)      owner actions on the device, everyday work in software

State a holder keeps between calls: `generation` (the everyday key in use)
and `chains` (context -> series, generation, position of the next value).
Both change when a request body is built, before the recognizer has answered.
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

    def __init__(self):
        self.chains = {}

    # backend ------------------------------------------------------------------
    def _owner_keys(self, context: str):
        """(owner key, hash-based owner key)"""
        raise NotImplementedError

    def _owner_pubkey(self, context: str) -> bytes:
        return self._owner_keys(context)[0]

    def _owner_sign(self, context: str, statement: str):
        """(sig, hash_sig) by the owner key over the statement's hash"""
        raise NotImplementedError

    def _owner_replace(self, context: str, generation: int):
        """(new everyday key, sig, hash_sig)"""
        raise NotImplementedError

    # The statements of the protocol.  Here, from the holder's own keys; DeviceHolder has the device
    # compose and show them itself, so the host cannot name a key in one.
    def _signup_signed(self, context: str, challenge: bytes):
        """(owner key, hash-based owner key, everyday key, sig, hash_sig) for an account at this generation"""
        everyday = xonly_pubkey(self._everyday_seckey(context))
        owner, hash_owner = self._owner_keys(context)
        sig, hsig = self._owner_sign(context, P.signup_statement(everyday, hash_owner, self.generation, challenge))
        return owner, hash_owner, everyday, sig, hsig

    def _chain_signed(self, context: str, series: int, length: int):
        """(anchor, sig, hash_sig)"""
        anchor = P.chain_anchor(P.chain_seed(self._everyday_seckey(context), series), length)
        sig, hsig = self._owner_sign(context, P.chain_statement(self.generation, series, anchor, length))
        return anchor, sig, hsig

    def _contact_signed(self, context: str, address: str, sequence: int):
        """(sig, hash_sig)"""
        return self._owner_sign(context, P.contact_statement(address, sequence))

    def _everyday_branch(self):
        """(chain code, private key) of the current generation"""
        raise NotImplementedError

    # shared -------------------------------------------------------------------
    def _everyday_seckey(self, context: str) -> bytes:
        return K.everyday_seckey_from_branch(*self._everyday_branch(), context)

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

    def signup(self, info, expect: str) -> dict:
        context = self._check_context(info, expect)
        challenge = self._challenge(info)
        if not 0 <= self.generation <= P.SIGNUP_GENERATION_MAX:
            raise HolderError(f'a sign-up needs a generation below {P.SIGNUP_GENERATION_MAX + 1}')
        owner, hash_owner, everyday, sig, hsig = self._signup_signed(context, challenge)
        return {'owner': owner.hex(), 'hash_owner': hash_owner.hex(), 'everyday': everyday.hex(),
                'generation': self.generation, 'challenge': challenge.hex(), 'sig': sig.hex(),
                'hash_sig': hsig.hex()}

    def signin(self, info, expect: str) -> dict:
        context = self._check_context(info, expect)
        challenge = self._challenge(info)
        sig = schnorr_sign(message_hash(context, P.signin_statement(challenge)), self._everyday_seckey(context),
                           os.urandom(32))
        return {'owner': self._owner_pubkey(context).hex(), 'challenge': challenge.hex(), 'sig': sig.hex()}

    def replace(self, info, expect: str, new_generation: int) -> dict:
        context = self._check_context(info, expect)
        if not 0 <= new_generation <= P.GENERATION_MAX:
            raise HolderError(f'the device signs generations up to {P.GENERATION_MAX}')
        new, sig, hsig = self._owner_replace(context, new_generation)
        body = {'owner': self._owner_pubkey(context).hex(), 'generation': new_generation, 'everyday': new.hex(),
                'sig': sig.hex(), 'hash_sig': hsig.hex()}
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
        sig, hsig = self._contact_signed(context, address, sequence)
        return {'owner': self._owner_pubkey(context).hex(), 'address': address, 'sequence': sequence,
                'sig': sig.hex(), 'hash_sig': hsig.hex()}

    def register_chain(self, info, expect: str, series: int, length: int) -> dict:
        context = self._check_context(info, expect)
        if not 0 <= series <= P.DEVICE_SEQUENCE_MAX:
            raise HolderError(f'the device signs series up to {P.DEVICE_SEQUENCE_MAX}')
        anchor, sig, hsig = self._chain_signed(context, series, length)
        self.chains[context] = {'series': series, 'generation': self.generation, 'position': length}
        return {'owner': self._owner_pubkey(context).hex(), 'generation': self.generation, 'series': series,
                'anchor': anchor.hex(), 'length': length, 'sig': sig.hex(), 'hash_sig': hsig.hex()}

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
        return {'owner': self._owner_pubkey(context).hex(), 'value': value.hex()}


class SoftwareHolder(Holder):
    """All keys derived from the BIP39 seed in software.  For tests and
    experiments: a seed in a computer is what the device exists to avoid."""

    def __init__(self, seed: bytes, wallet: int = 0, generation: int = 0):
        super().__init__()
        self.seed, self.wallet, self.generation = seed, wallet, generation
        self._hash_keys = {}

    def _hash_key(self, context: str):
        if context not in self._hash_keys:
            self._hash_keys[context] = K.owner_hash_key(self.seed, self.wallet, context)
        return self._hash_keys[context]

    def _owner_keys(self, context):
        return K.owner_pubkey(self.seed, self.wallet, context), self._hash_key(context).public

    def _owner_pubkey(self, context):
        return K.owner_pubkey(self.seed, self.wallet, context)

    def _sign_hash(self, context: str, h: bytes):
        sig = schnorr_sign(h, K.owner_seckey(self.seed, self.wallet, context), os.urandom(32))
        return sig, hashsig.sign(self._hash_key(context), h, os.urandom(hashsig.N))

    def _owner_sign(self, context, statement):
        return self._sign_hash(context, message_hash(context, statement))

    def _owner_replace(self, context, generation):
        new = K.everyday_pubkey(self.seed, self.wallet, generation, context)
        return (new,) + self._sign_hash(context, K.replace_hash(context, generation, new))

    def _everyday_branch(self):
        return K.everyday_branch(self.seed, self.wallet, self.generation)


class DeviceHolder(Holder):
    """Owner actions on the device (device.Device); everyday signatures and
    chains in software from the everyday branch the device gave this computer.
    `device` is a Device, or a function that opens one: that is called on the
    first owner action only, so sign-in works with no device reachable.
    `close()` closes a device this holder opened.
    `watchonly` (chain code, public key), if given, lets sign-in and the
    chain name the owner key without asking the device."""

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

    def _owner_pubkey(self, context):
        if context not in self._keys and self.watchonly:
            return K.owner_pubkey_from_watchonly(*self.watchonly, context)
        return self._owner_keys(context)[0]

    def _owner_sign(self, context, statement):
        raise HolderError('the device signs a statement of the protocol only through its own request')

    def _expect(self, context):
        """(owner key, hash-based owner key or None) as far as known without asking the device"""
        return self._owner_pubkey(context), self._keys.get(context, (None, None))[1]

    def _signup_signed(self, context, challenge):
        pk, hpk = self._expect(context)
        r = self.device.signup(context, self.generation, challenge, self.wallet, expect_pubkey=pk,
                               expect_hash_pubkey=hpk)
        if r.everyday != xonly_pubkey(self._everyday_seckey(context)):
            raise HolderError('the device\'s everyday key is not the one of the branch it gave this computer')
        return r.owner, r.hash_owner, r.everyday, r.signature.sig, r.signature.hash_sig

    def _chain_signed(self, context, series, length):
        pk, hpk = self._expect(context)
        mine = P.chain_anchor(P.chain_seed(self._everyday_seckey(context), series), length)
        anchor, s = self.device.chain(context, self.generation, series, length, self.wallet, expect_pubkey=pk,
                                      expect_hash_pubkey=hpk)
        if anchor != mine:
            raise HolderError('the device\'s chain anchor is not the one this computer derives')
        return anchor, s.sig, s.hash_sig

    def _contact_signed(self, context, address, sequence):
        pk, hpk = self._expect(context)
        s = self.device.contact(context, address, sequence, self.wallet, expect_pubkey=pk, expect_hash_pubkey=hpk)
        return s.sig, s.hash_sig

    def _owner_replace(self, context, generation):
        pk, hpk = self._owner_keys(context)
        new, s = self.device.replace(context, generation, self.wallet, expect_pubkey=pk, expect_hash_pubkey=hpk)
        return new, s.sig, s.hash_sig

    def _moved_to(self, generation):
        # the device derives the new branch; take it, and check it is the key the device just signed for
        self.everyday = self.device.get_everyday(generation, self.wallet)
        self.generation = generation

    def _everyday_branch(self):
        return self.everyday
