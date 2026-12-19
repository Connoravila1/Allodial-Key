"""Command line for Allodial Key: the computer's side of the key tree.

  python3 -m authority.cli [--device serial:/dev/ttyACM0 | tcp:localhost:30121 | ble:AA:BB:CC:DD:EE:FF[/random]] [--home DIR] [--store keyring|files] <command> ...

The device holds the seed.  This computer keeps only what the device gives it: a wallet's
watch-only key and, if you allow it, one everyday branch, plus the holder secrets that unlock the
device.  The watch-only key and the state files (public data) are files in --home (default
./authority-home).  The secrets, the everyday branch and the holder secrets, go in the OS login
keyring (the Secret Service on the session bus), or with --store files (or AUTHORITY_STORE=files)
in --home as everyday-N.json and holder-secrets.json (readable only by you).  The keyring is the
default; if it is unavailable the command stops and says so, it never falls back to files.

Device commands (each is shown on the device and needs your accept; the pages
are printed here too, for a device whose screen you cannot read):
  info                                  firmware version and state
  unlock [--network mainnet]            PIN unlock, with this computer's holder secret (from the store, see --store)
  holders                               the ids of the holders that can unlock the device (unlocked)
  add-holder [--holder-home DIR]        add a holder: its secret is kept in the store; with --holder-home it is a file
                                        in DIR (put it on other media, or another computer, for a second holder).
                                        Confirm and enter the PIN on the device
  move-to-keyring                       copy the everyday-N.json and holder-secrets.json in --home into the keyring,
                                        read each back, and only then erase the files (zeros, fsync, unlink); all or
                                        nothing, and it refuses if the keyring has a different value for one
  remove-holder ID_HEX                  remove a holder (confirm on the device); the last one cannot be removed
  test-seed                             DEBUG BUILDS ONLY: load the public test mnemonic
  watchonly                             fetch and keep the wallet's watch-only key
  everyday GENERATION                   fetch and keep the wallet's everyday branch for GENERATION
  pubkey CONTEXT                        the owner key for CONTEXT, from the device
  sign CONTEXT MESSAGE                  owner signature on MESSAGE for CONTEXT
  replace CONTEXT GENERATION            owner signature moving CONTEXT to the everyday key of GENERATION

No device needed:
  address CONTEXT                       owner key (from the watch-only key) and everyday key for CONTEXT
  sign-everyday CONTEXT MESSAGE         sign with the kept everyday branch
  verify PUBKEY CONTEXT MESSAGE SIG     check a signature
  verify-replace OWNER CONTEXT GENERATION NEWKEY SIG
                                        check a replacement

Recognizer protocol (docs/PROTOCOL.md), against a server given by --url, e.g. one
started with `python3 -m authority.server --context shop.example`.  CONTEXT is
the context you expect the server to have: the holder refuses anything else.
The owner actions need the device; or --software-seed "MNEMONIC" does it all in
software (tests only).  Chain position and (software) generation are kept in --home.
  signup CONTEXT                        create the account
  signin CONTEXT                        sign in with the everyday key
  replace CONTEXT GENERATION            (with --url) replace the everyday key on the server
  contact CONTEXT ADDRESS SEQUENCE      set the contact address ("none" removes it)
  chain CONTEXT SERIES LENGTH           register a hash chain
  signin-chain CONTEXT                  sign in with the next chain value
  swap CONTEXT SLOT                     one seed or several: the seed now in SLOT replaces the one the server knows,
                                        signed by m slots, the other seeds if they are enough, else the replaced
                                        seed too (kept on the device; in software --old-seed SLOT=MNEMONIC); then
                                        the everyday key is replaced, since it comes from all the seeds.  Give
                                        --software-seed once per seed, the new seed in its slot
  swap-all SLOT                         the same at every recognizer in the list, one by one (no --url), and a
                                        summary: each one still lacking the swap, by name, and whether the old seed
                                        can be removed on the device
  recognizers                           the list: where this holder signed up (kept in --home with the state)
  find CONTEXT [--account HEX]          a new computer: ask the server (--url) for the accounts that hold this
                                        holder's keys, and keep the one that is this holder's (same number of seeds
                                        and threshold, every slot from a current or an old seed); with several, or
                                        a slot not known, it lists them and --account takes one

Several seeds: a device that holds them needs no option here.  In software, for tests only: --software-seed
MNEMONIC once per seed, in slot order, 1 to 15, and --threshold m (default a majority).  Every owner action is then signed by m of them, and
the everyday key needs every seed.  --name keeps the state file after a seed is replaced.

  new-test-seed                         print a fresh 12-word mnemonic (TEST ONLY)

Every device command takes --wallet N (default 0).
"""

import argparse
import copy
import hashlib
import json
import os
import sys

from . import keys as K
from . import screen
from .device import Device, DeviceError
from .holder import AlreadySwapped, DeviceHolder, HolderError, SoftwareHolder
from .holder_store import HolderFileError
from .message import MessageError, check, message_hash, verify, verify_owner_message, verify_owner_replace
from .secp import schnorr_sign, xonly_pubkey
from .secret_store import FileStore, SecretStoreError, StoreHolder, get_everyday, make_store, move_to_keyring, put_everyday, \
    record_branches
from .secret_store import everyday_record as secret_everyday_record
from .server import Client

TEST_MNEMONIC = 'abandon ' * 11 + 'about'


def connect(spec: str) -> Device:
    kind, _, rest = spec.partition(':')
    if kind == 'serial':
        return Device.serial(rest, on_log=lambda m: print(f'  device: {m}', file=sys.stderr))
    if kind == 'tcp':
        host, _, port = rest.rpartition(':')
        return Device.tcp(host or 'localhost', int(port))
    if kind == 'ble':
        from .ble import parse_address
        try:
            addr, atype = parse_address(rest)
        except ValueError as e:
            raise SystemExit(str(e))
        return Device.ble(addr, atype, on_log=lambda m: print(f'  device: {m}', file=sys.stderr))
    raise SystemExit(f'bad --device {spec!r}')


def show(pages):
    print('The device shows:')
    for i, (title, body) in enumerate(pages, 1):
        print(f'  [{title} {i}/{len(pages)}] ' + body.replace('\n', ' / '))
    print('Step through every page, then accept (or press X to refuse)...')


class Home:
    def __init__(self, path: str):
        self.path = path

    def _file(self, name: str) -> str:
        return os.path.join(self.path, name)

    def save(self, name: str, data: dict, secret: bool = False):
        os.makedirs(self.path, mode=0o700, exist_ok=True)
        fd = os.open(self._file(name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if secret else 0o644)
        with os.fdopen(fd, 'w') as f:
            json.dump(data, f, indent=1)

    def save_bytes(self, name: str, data: bytes) -> str:
        os.makedirs(self.path, mode=0o700, exist_ok=True)
        fd = os.open(self._file(name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
        return self._file(name)

    def load(self, name: str) -> dict:
        try:
            with open(self._file(name)) as f:
                return json.load(f)
        except FileNotFoundError:
            raise SystemExit(f'no {name} in {self.path}: fetch it from the device first')

    def load_optional(self, name: str) -> dict:
        try:
            with open(self._file(name)) as f:
                return json.load(f)
        except FileNotFoundError:
            return {}

    def watchonly(self, wallet: int):
        d = self.load(f'watchonly-{wallet}.json')
        return bytes.fromhex(d['chain_code']), bytes.fromhex(d['pubkey'])



def everyday(store, wallet: int):
    """The kept everyday branch of a one-seed holder: (generation, chain code, private key)."""
    d = get_everyday(store, wallet)
    if d is None:
        raise SystemExit(f'no everyday branch of wallet {wallet} in {store.describe()}: fetch it from the device first')
    branches = record_branches(d)
    if len(branches) != 1:
        raise SystemExit(f'the everyday record of wallet {wallet} holds several branches; the device here holds one seed')
    return d['generation'], branches[0][0], branches[0][1]


def everyday_all(store, wallet):
    """The kept everyday branches of a holder with one seed or several: (generation, [(chain code, private key)])."""
    d = get_everyday(store, wallet)
    if d is None:
        raise SystemExit(f'no everyday branch of wallet {wallet} in {store.describe()}: fetch it from the device first')
    return d['generation'], record_branches(d)


def everyday_record(wallet: int, generation: int, cc: bytes, k: bytes) -> dict:
    return secret_everyday_record(wallet, generation, [(cc, k)])


PROTOCOL_COMMANDS = ('signup', 'signin', 'contact', 'chain', 'signin-chain', 'swap', 'swap-all', 'recognizers', 'find')
LOCAL_COMMANDS = ('swap-all', 'recognizers')      # no --url: they use the list of recognizers


def swap_at(holder, client, context: str, slot: int, target: int) -> bool:
    """Swap the seed in `slot` at one recognizer, then replace the everyday key there (it comes from all the
    seeds, so a new seed makes a new one).  True if both were accepted.  The holder is left as it was if the
    replacement is refused, so that only the swap is kept."""
    body = holder.swap(client.info(), context, slot)
    reply = client.post('swap', body)
    print(f'{context} swap {json.dumps(reply)}')
    if not reply.get('ok'):
        return False
    holder.swap_applied(context, body)
    before = (holder.generation, copy.deepcopy(holder.chains))
    reply = client.post('replace', holder.replace(client.info(), context, target))
    print(f'{context} replace {json.dumps(reply)}')
    if not reply.get('ok'):
        holder.generation, holder.chains = before
    return bool(reply.get('ok'))


def find_account(holder, client, info, context: str, account: str = None) -> dict:
    """Ask a recognizer which accounts hold this holder's keys (`find`), with each current key and then, if that
    finds nothing, each old key; then keep the one account that is this holder's (Holder.adopt)."""
    found = {}
    for old in (False, True):
        for key in holder.find_keys(context, old):
            reply = client.post('find', {'curve': key.hex()})
            if not reply.get('ok') or not isinstance(reply.get('accounts'), list):
                raise HolderError(f'the recognizer refused: {reply.get("error")}')
            for c in reply['accounts']:
                if isinstance(c, dict):
                    found.setdefault(c.get('account'), c)
        if found:
            break
    return holder.adopt(info, context, list(found.values()), account)


def print_swap_summary(holder, slot: int, lacking: dict):
    """What swap-all leaves: every recognizer in the list still without the swap, by name, and whether the old
    seed of the slot can be removed on the device.  Recognizers not in the list are not known here."""
    if lacking:
        print(f'{len(lacking)} of {len(holder.known)} recognizers in the list still lack the swap of seed {slot}:')
        for context in sorted(lacking):
            print(f'  {context}  ({lacking[context]})')
        print(f'Keep the old seed of slot {slot} on the device: it can still sign for those.')
    else:
        print(f'every recognizer in the list ({len(holder.known)}) has the swap of seed {slot}.')
        print(f'The old seed of slot {slot} can be removed on the device (Options, Remove old seed), unless some '
              'recognizer is not in this list: it is not checked here.')


def run_protocol(a, home: Home, store) -> int:
    if not a.url and a.cmd not in LOCAL_COMMANDS:
        raise SystemExit('this command needs --url')
    w = a.wallet
    holder = None
    try:
        if a.software_seed:
            if not 1 <= len(a.software_seed) <= K.SLOTS_MAX:
                raise SystemExit(f'give --software-seed 1 to {K.SLOTS_MAX} times')
            if not all(K.mnemonic_valid(m) for m in a.software_seed):
                raise SystemExit('a mnemonic is not valid (words or checksum)')
            seeds = [K.bip39_seed(m) for m in a.software_seed]
            label = a.name or hashlib.sha256(b''.join(seeds)).hexdigest()[:8]
            name = f'protocol-software-{w}-{label}.json'
            state = home.load_optional(name)
            if a.cmd != 'recognizers':
                holder = SoftwareHolder(seeds, w, state.get('generation', 0), a.threshold)
                # the everyday branches kept for the generations in use: a replaced seed leaves them as they were
                for g in state.get('kept_generations', []):
                    d = get_everyday(store(), f'{w}-{g}')
                    if d is None or d.get('holder') != label:
                        raise SystemExit(f'the kept everyday branches of generation {g} are missing from '
                                         f'{store().describe()} or belong to another holder')
                    holder.kept[g] = record_branches(d)
                for item in a.old_seed or []:
                    slot, _, m = item.partition('=')
                    if not slot.isdigit() or not K.mnemonic_valid(m):
                        raise SystemExit('--old-seed is SLOT=MNEMONIC')
                    holder.retired[int(slot)] = K.bip39_seed(m)
        else:
            name = f'protocol-{w}.json'
            state = home.load_optional(name)
            if a.cmd != 'recognizers':
                g, branches = everyday_all(store(), w)
                wo = home.watchonly(w) if os.path.exists(home._file(f'watchonly-{w}.json')) else None
                holder = DeviceHolder(lambda: connect(a.device), g, branches, w, wo)
                # the branches kept for the generations the recognizers are at (a replaced seed leaves them)
                for kg in state.get('kept_generations', []):
                    d = get_everyday(store(), f'{w}-{kg}')
                    if d is not None:
                        holder.kept[kg] = record_branches(d)
                if a.cmd not in ('signin', 'signin-chain'):
                    print('Approve on the device each page it shows.')
        if a.cmd == 'recognizers':
            for context, rec in sorted(state.get('recognizers', {}).items()):
                print(f'{context}  account {rec["account"][:16]}...  swap sequence {rec["swap_sequence"]}'
                      f'  {rec.get("url", "(no url)")}')
            return 0
        holder.chains = state.get('chains', {})
        holder.known = state.get('recognizers', {})

        def save():
            out = {'chains': holder.chains, 'recognizers': holder.known}
            if a.software_seed:
                out['generation'] = holder.generation
                for g, branches in holder.kept.items():
                    rec = dict(secret_everyday_record(w, g, branches), holder=label)
                    if get_everyday(store(), f'{w}-{g}') != rec:
                        put_everyday(store(), f'{w}-{g}', rec)
                for g in set(state.get('kept_generations', [])) - set(holder.kept):
                    store().delete('everyday', f'{w}-{g}')       # no recognizer is at it any more
                out['kept_generations'] = sorted(holder.kept)
            else:
                if a.cmd == 'replace':
                    put_everyday(store(), w, secret_everyday_record(w, holder.generation, holder.kept[holder.generation]))
                # the other generations in use, as for a software holder
                others = {g: b for g, b in holder.kept.items() if g != holder.generation}
                for g, branches in others.items():
                    rec = secret_everyday_record(w, g, branches)
                    if get_everyday(store(), f'{w}-{g}') != rec:
                        put_everyday(store(), f'{w}-{g}', rec)
                for g in set(state.get('kept_generations', [])) - set(others):
                    store().delete('everyday', f'{w}-{g}')
                if others or state.get('kept_generations'):
                    out['kept_generations'] = sorted(others)
            home.save(name, out)

        if a.cmd in ('swap', 'swap-all'):
            slot = a.slot
            # one new everyday generation for every recognizer swapped now, above the one each is at
            target = max([holder.generation] + [r.get('generation', 0) for r in holder.known.values()]) + 1
            if a.cmd == 'swap':
                todo = [(a.context, a.url)]
            else:
                todo = [(c, r['url']) for c, r in sorted(holder.known.items()) if r.get('url')]
                if not todo:
                    raise SystemExit('no recognizer with a url in the list: sign up with --url first')
            lacking = {}        # context -> why it still lacks the swap
            for context, url in todo:
                try:
                    if not swap_at(holder, Client(url), context, slot, target):
                        lacking[context] = 'refused'
                except AlreadySwapped:
                    print(f'{context} already has the swap')
                except (HolderError, ValueError, OSError) as e:
                    print(f'{context} refused: {e}')
                    lacking[context] = 'not done'
                if holder.known.get(context, {}).get('swap_sequence'):
                    save()          # keep what was accepted, whatever happens at the next one
            if a.cmd == 'swap-all':
                for context in sorted(holder.known):
                    if context not in dict(todo):
                        lacking[context] = 'not tried: no url'
                print_swap_summary(holder, slot, lacking)
            return 1 if lacking else 0
        client = Client(a.url)
        info = client.info()
        if a.cmd == 'find':
            rec = find_account(holder, client, info, a.context, a.account)
            rec['url'] = a.url
            save()
            print(f'found account {rec["account"]}: {len(rec["keys"])} seeds, {rec["threshold"]} needed, '
                  f'generation {rec["generation"]}, swap sequence {rec["swap_sequence"]}')
            print(f'If it refuses to sign you in, its everyday key is an older one: replace {a.context} '
                  f'{rec["generation"] + 1}')
            return 0
        if a.cmd == 'signup':
            req, body = 'signup', holder.signup(info, a.context)
        elif a.cmd == 'signin':
            req, body = 'signin', holder.signin(info, a.context)
        elif a.cmd == 'replace':
            req, body = 'replace', holder.replace(info, a.context, a.generation)
        elif a.cmd == 'contact':
            req, body = 'contact', holder.set_contact(info, a.context, a.address, a.sequence)
        elif a.cmd == 'chain':
            req, body = 'chain', holder.register_chain(info, a.context, a.series, a.length)
        else:
            req, body = 'signin-chain', holder.signin_chain(info, a.context)
        reply = client.post(req, body)
        print(json.dumps(reply))
        if not reply.get('ok'):
            return 1
        if req == 'signup':
            holder.known[a.context]['url'] = a.url
            if a.software_seed:
                print(f'state kept as {name} (give --name {name[len(f"protocol-software-{w}-"):-5]} '
                      'after a seed is replaced)', file=sys.stderr)
        save()
        return 0
    finally:
        if holder is not None:
            getattr(holder, 'close', lambda: None)()


def main(argv=None):
    p = argparse.ArgumentParser(prog='authority', description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--device', default=os.environ.get('DEVICE', 'serial:/dev/ttyACM0'))
    p.add_argument('--home', default=os.environ.get('AUTHORITY_HOME', 'authority-home'))
    p.add_argument('--store', choices=('keyring', 'files'), default=os.environ.get('AUTHORITY_STORE', 'keyring'),
                   help='where the everyday key and holder secrets are kept: the OS login keyring (default) or '
                        'files in --home (env AUTHORITY_STORE)')
    p.add_argument('--wallet', type=int, default=0)
    p.add_argument('--url', help='recognizer server for the protocol commands, e.g. http://127.0.0.1:8080')
    p.add_argument('--software-seed', metavar='MNEMONIC', action='append',
                   help='protocol commands in software, from this mnemonic (tests only); once per seed, '
                        'in slot order')
    p.add_argument('--threshold', type=int, help='with several seeds, how many sign (default: a majority)')
    p.add_argument('--old-seed', metavar='SLOT=MNEMONIC', action='append',
                   help='swap: the seed being replaced in SLOT, if still held, which may sign the swap')
    p.add_argument('--name', help='with --software-seed, the label of the state file in --home (default: a hash of '
                                  'the seeds; give it after a seed is replaced, since the hash then changes)')
    sub = p.add_subparsers(dest='cmd', required=True)
    sub.add_parser('info')
    sub.add_parser('unlock').add_argument('--network', default='mainnet')
    sub.add_parser('holders')
    sub.add_parser('add-holder').add_argument('--holder-home', metavar='DIR',
                                              help='where the new holder\'s secret is kept (default --home)')
    sub.add_parser('move-to-keyring')
    sub.add_parser('remove-holder').add_argument('id_hex')
    sub.add_parser('test-seed')
    sub.add_parser('watchonly').add_argument('--slot', type=int, default=1, help='the seed (default 1)')
    sub.add_parser('everyday').add_argument('generation', type=int)
    s = sub.add_parser('pubkey')
    s.add_argument('context')
    s.add_argument('--slot', type=int, default=1, help='the seed (default 1)')
    s = sub.add_parser('sign')
    s.add_argument('context')
    s.add_argument('message')
    s = sub.add_parser('replace')
    s.add_argument('context')
    s.add_argument('generation', type=int)
    sub.add_parser('new-test-seed')
    sub.add_parser('signup').add_argument('context')
    sub.add_parser('signin').add_argument('context')
    s = sub.add_parser('contact')
    s.add_argument('context')
    s.add_argument('address')
    s.add_argument('sequence', type=int)
    s = sub.add_parser('chain')
    s.add_argument('context')
    s.add_argument('series', type=int)
    s.add_argument('length', type=int)
    sub.add_parser('signin-chain').add_argument('context')
    s = sub.add_parser('swap')
    s.add_argument('context')
    s.add_argument('slot', type=int)
    sub.add_parser('swap-all').add_argument('slot', type=int)
    sub.add_parser('recognizers')
    s = sub.add_parser('find')
    s.add_argument('context')
    s.add_argument('--account', metavar='HEX', help='take this account when several (or none matching every slot) '
                                                    'are found')
    sub.add_parser('address').add_argument('context')
    s = sub.add_parser('sign-everyday')
    s.add_argument('context')
    s.add_argument('message')
    s = sub.add_parser('verify')
    for f in ('pubkey', 'context', 'message', 'sig'):
        s.add_argument(f)
    s = sub.add_parser('verify-owner')
    for f in ('owner', 'hashkey', 'context', 'message', 'sig', 'hashsig_file'):
        s.add_argument(f)
    s = sub.add_parser('verify-replace')
    for f in ('owner', 'hashkey', 'context', 'generation', 'newkey', 'sig', 'hashsig_file'):
        s.add_argument(f)
    a = p.parse_args(argv)
    home, w = Home(a.home), a.wallet
    chosen = []

    def store():
        if not chosen:
            chosen.append(make_store(a.store, a.home))
        return chosen[0]

    try:
        # -- no device ---------------------------------------------------------
        if a.cmd == 'new-test-seed':
            print('TEST ONLY: this mnemonic was printed on a screen and typed into a computer.')
            print('Never use it for anything of value; real seeds are made on the device.')
            print(K.new_mnemonic(12))
            return 0
        if a.cmd in PROTOCOL_COMMANDS or (a.cmd == 'replace' and a.url):
            return run_protocol(a, home, store)
        if a.cmd == 'verify':
            ok = verify(bytes.fromhex(a.pubkey), a.context, a.message, bytes.fromhex(a.sig))
            print('valid' if ok else 'INVALID')
            return 0 if ok else 1
        if a.cmd == 'verify-owner':
            with open(a.hashsig_file, 'rb') as f:
                hsig = f.read()
            ok = verify_owner_message(bytes.fromhex(a.owner), bytes.fromhex(a.hashkey), a.context, a.message,
                                      bytes.fromhex(a.sig), hsig)
            print('valid' if ok else 'INVALID')
            return 0 if ok else 1
        if a.cmd == 'verify-replace':
            with open(a.hashsig_file, 'rb') as f:
                hsig = f.read()
            ok = verify_owner_replace(bytes.fromhex(a.owner), bytes.fromhex(a.hashkey), a.context,
                                      int(a.generation), bytes.fromhex(a.newkey), bytes.fromhex(a.sig), hsig)
            print('valid' if ok else 'INVALID')
            return 0 if ok else 1
        if a.cmd == 'address':
            check(a.context, 'x')
            cc, pk = home.watchonly(w)
            print(f'owner     {K.owner_pubkey_from_watchonly(cc, pk, a.context).hex()}')
            try:
                g, bcc, bk = everyday(store(), w)
                print(f'everyday  {xonly_pubkey(K.everyday_seckey_from_branch(bcc, bk, a.context)).hex()}'
                      f'  (generation {g})')
            except SystemExit:
                print('everyday  (no everyday branch kept)')
            return 0
        if a.cmd == 'sign-everyday':
            g, bcc, bk = everyday(store(), w)
            sk = K.everyday_seckey_from_branch(bcc, bk, a.context)
            sig = schnorr_sign(message_hash(a.context, a.message), sk, os.urandom(32))
            print(f'everyday  {xonly_pubkey(sk).hex()}  (generation {g})')
            print(f'signature {sig.hex()}')
            return 0

        if a.cmd == 'move-to-keyring':
            n = move_to_keyring(FileStore(a.home), make_store('keyring', a.home))
            print(f'{n} secret(s) from {a.home} are in the keyring and the files are erased' if n
                  else f'no everyday-N.json or holder-secrets.json in {a.home}: nothing to move')
            return 0

        # -- device ----------------------------------------------------------
        if a.cmd in ('unlock', 'add-holder'):
            (FileStore(a.holder_home) if a.cmd == 'add-holder' and a.holder_home else store()).names('holder')
        elif a.cmd == 'everyday':
            store().names('everyday')   # fail before the device asks for an approval, not after
        with connect(a.device) as dev:
            if a.cmd == 'info':
                for k, v in sorted(dev.version_info().items()):
                    print(f'{k:24} {v}')
            elif a.cmd == 'unlock':
                print('Enter your PIN on the device...')
                holders = StoreHolder(store())
                print('unlocked' if dev.auth_user(a.network, holder=holders) else 'not unlocked')
            elif a.cmd == 'holders':
                held = set(StoreHolder(store()).ids())
                for hid in dev.list_holders():
                    print(hid.hex() + ('  (held here)' if hid in held else ''))
            elif a.cmd == 'add-holder':
                target = FileStore(a.holder_home) if a.holder_home else store()
                print('Confirm and enter your PIN on the device...')
                hid = dev.add_holder(StoreHolder(target))
                print(f'added holder {hid.hex()}, its secret is kept in {target.describe()}')
            elif a.cmd == 'remove-holder':
                try:
                    hid = bytes.fromhex(a.id_hex)
                except ValueError:
                    hid = b''
                if len(hid) != 16:
                    raise SystemExit('a holder id is 32 hex characters (see: holders)')
                print('Confirm on the device...')
                dev.remove_holder(hid)
                print(f'removed holder {hid.hex()}')
            elif a.cmd == 'test-seed':
                print('The device shows "Warning: debug wallet": press Continue...')
                dev.debug_set_mnemonic(TEST_MNEMONIC)
                print('test seed loaded (public mnemonic: never use for anything real)')
            elif a.cmd == 'watchonly':
                n, m = dev.key_set_info()[:2]
                show(screen.pages(screen.WATCHONLY, wallet=w, slots=n, slot=a.slot))
                cc, pk = dev.get_watchonly(w, a.slot)
                if a.slot == 1:
                    home.save(f'watchonly-{w}.json', {'wallet': w, 'chain_code': cc.hex(), 'pubkey': pk.hex()})
                    print(f'kept in {home.path}: watch-only key of wallet {w}')
                else:
                    print(f'seed {a.slot} of {n}: chain code {cc.hex()}  key {pk.hex()}  (only seed 1\'s is kept)')
            elif a.cmd == 'everyday':
                n, m = dev.key_set_info()[:2]
                show(screen.pages(screen.EVERYDAY, wallet=w, generation=a.generation, slots=n))
                put_everyday(store(), w, secret_everyday_record(w, a.generation,
                                                                dev.get_everyday_branches(a.generation, w)))
                print(f'kept in {store().describe()}: everyday branch of wallet {w}, generation {a.generation}')
            elif a.cmd == 'pubkey':
                n, m = dev.key_set_info()[:2]
                show(screen.pages(screen.SHARE_KEY, wallet=w, context=a.context, slots=n, slot=a.slot))
                pk, hpk = dev.get_owner_keys(a.context, w, a.slot)
                print(f'owner     {pk.hex()}')
                print(f'hash key  {hpk.hex()}')
            elif a.cmd == 'sign':
                check(a.context, a.message)
                n, m = dev.key_set_info()[:2]
                signers = tuple(range(1, m + 1))
                show(screen.pages(screen.SIGN, wallet=w, context=a.context, message=a.message,
                                  hash32=message_hash(a.context, a.message), slots=n, threshold=m,
                                  signers=signers) or [])
                expect = None
                if os.path.exists(home._file(f'watchonly-{w}.json')):
                    expect = K.owner_pubkey_from_watchonly(*home.watchonly(w), a.context)
                sigs = dev.sign(a.context, a.message, w, expect_pubkey=[expect] + [None] * (m - 1) if expect else None,
                                slots=signers)
                for slot, sig in zip(signers, sigs if isinstance(sigs, list) else [sigs]):
                    out = home.save_bytes('owner-signature.hashsig' if m == 1 else f'owner-signature-{slot}.hashsig',
                                          sig.hash_sig)
                    print(f'{f"seed {slot} " if m > 1 else ""}signature {sig.sig.hex()}  (anti-exfil checked'
                          f'{", owner key matches the watch-only key" if expect and slot == 1 else ""})')
                    print(f'hash signature ({len(sig.hash_sig)} bytes, checked) in {out}')
            elif a.cmd == 'replace':
                expect = None
                if os.path.exists(home._file(f'watchonly-{w}.json')):
                    expect = K.owner_pubkey_from_watchonly(*home.watchonly(w), a.context)
                n, m = dev.key_set_info()[:2]
                signers = tuple(range(1, m + 1))
                show(screen.pages(screen.REPLACE, wallet=w, generation=a.generation, context=a.context,
                                  hash32=b'\0' * 4, slots=n, threshold=m, signers=signers) or [])
                print('(the ID is the replacement\'s hash; the device computes it)')
                new, sigs = dev.replace(a.context, a.generation, w,
                                        expect_pubkey=[expect] + [None] * (m - 1) if expect else None, slots=signers)
                print(f'new everyday key {new.hex()}  (generation {a.generation})')
                for slot, sig in zip(signers, sigs if isinstance(sigs, list) else [sigs]):
                    out = home.save_bytes('replace-signature.hashsig' if m == 1 else f'replace-signature-{slot}.hashsig',
                                          sig.hash_sig)
                    print(f'{f"seed {slot} " if m > 1 else ""}signature {sig.sig.hex()}  (anti-exfil checked)')
                    print(f'hash signature   ({len(sig.hash_sig)} bytes, checked) in {out}')
    except (DeviceError, MessageError, HolderError, HolderFileError, SecretStoreError, ValueError, OSError) as e:
        print(f'refused: {e}')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
