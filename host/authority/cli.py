"""Command line for the authority signer.

  python3 -m authority.cli [--device serial:/dev/ttyACM0 | tcp:localhost:30121] <command> ...

Commands:
  info                          firmware version and state
  unlock [--network mainnet]    PIN unlock (talks to the PIN server via this computer)
  test-seed                     DEBUG BUILDS ONLY: load the public test mnemonic
  pubkey CONTEXT [--index N]    show the key for CONTEXT (confirm on the device)
  intent CONTEXT ACTION [label=value ...] [--expires 1h] [--out FILE]
                                sign an intent on the device
  grant CONTEXT NAME --actions a,b [--max field=N] [--eq field=text]
        [--oneof field=a|b] [--expires 1d] [--depth N] --out FILE
                                create an agent key and sign it a grant on the device;
                                FILE then holds the agent's key and grant (keep it private)
  act FILE ACTION [label=value ...]  sign an intent as the agent in FILE
  verify CONTEXT PUBKEY_HEX FILE     verify a signed intent file
  demo CONTEXT                       end-to-end: enrol, grant an agent, try in and out of limits
"""

import argparse
import json
import os
import sys
import time

from .agent import Delegate, SoftwareKey
from .device import Device, DeviceError
from .statement import CAVEAT_EQ, CAVEAT_MAX, CAVEAT_ONEOF, Caveat, Grant, Intent, parse, statement_id
from .verify import Rejected, Verifier

TEST_MNEMONIC = 'abandon ' * 11 + 'about'


def duration(s: str) -> int:
    units = {'s': 1, 'm': 60, 'h': 3600, 'd': 86400}
    return int(s[:-1]) * units[s[-1]] if s[-1] in units else int(s)


def connect(spec: str) -> Device:
    kind, _, rest = spec.partition(':')
    if kind == 'serial':
        return Device.serial(rest, on_log=lambda m: print(f'  device: {m}', file=sys.stderr))
    if kind == 'tcp':
        host, _, port = rest.rpartition(':')
        return Device.tcp(host or 'localhost', int(port))
    raise SystemExit(f'bad --device {spec!r}')


def pairs(items):
    out = []
    for it in items:
        if '=' not in it:
            raise SystemExit(f'expected label=value, got {it!r}')
        k, v = it.split('=', 1)
        out.append((k, v))
    return out


def show(data: bytes):
    st = parse(data)
    print(f'  id      {statement_id(data).hex()}  (device shows {statement_id(data)[:4].hex()})')
    print(f'  bytes   {data.hex()}')
    return st


def cmd_intent(dev, a):
    expires = int(time.time()) + duration(a.expires) if a.expires else None
    it = Intent(context=a.context, action=a.action, fields=pairs(a.fields), expires=expires,
                nonce=os.urandom(16), key_index=a.index)
    data = it.encode()
    show(data)
    print('Approve on the device...')
    sig = dev.sign(data)
    print(f'  signature {sig.hex()}  (anti-exfil checked)')
    if a.out:
        with open(a.out, 'w') as f:
            json.dump({'intent': data.hex(), 'sig': sig.hex(), 'chain': []}, f, indent=1)
        print(f'  saved to {a.out}')


def make_caveats(a):
    cavs = []
    for k, v in pairs(a.max or []):
        cavs.append(Caveat(CAVEAT_MAX, k, int(v)))
    for k, v in pairs(a.eq or []):
        cavs.append(Caveat(CAVEAT_EQ, k, v))
    for k, v in pairs(a.oneof or []):
        cavs.append(Caveat(CAVEAT_ONEOF, k, v.split('|')))
    return cavs


def cmd_grant(dev, a):
    key = SoftwareKey()
    g = Grant(context=a.context, delegate=key.pubkey, name=a.name, actions=a.actions.split(','),
              caveats=make_caveats(a), expires=int(time.time()) + duration(a.expires), depth=a.depth,
              key_index=a.index)
    data = g.encode()
    show(data)
    print(f'  agent key {key.pubkey.hex()}  <- compare with "Their key" on the device')
    print('Approve on the device...')
    sig = dev.sign(data)
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump({'agent_seckey': key.seckey.hex(), 'chain': [[data.hex(), sig.hex()]]}, f, indent=1)
    print(f'  agent saved to {a.out} (private: holds the agent key)')


def load_agent(path):
    with open(path) as f:
        j = json.load(f)
    return Delegate(SoftwareKey(bytes.fromhex(j['agent_seckey'])),
                    [(bytes.fromhex(d), bytes.fromhex(s)) for d, s in j['chain']])


def cmd_act(a):
    agent = load_agent(a.file)
    it = Intent(context=agent.grant.context, action=a.action, fields=pairs(a.fields), nonce=os.urandom(16))
    data, sig = agent.sign_intent(it)
    out = a.out or 'intent.json'
    with open(out, 'w') as f:
        json.dump({'intent': data.hex(), 'sig': sig.hex(),
                   'chain': [[d.hex(), s.hex()] for d, s in agent.chain]}, f, indent=1)
    print(f'agent signed {a.action}; saved to {out}')


def cmd_verify(a):
    with open(a.file) as f:
        j = json.load(f)
    v = Verifier(a.context)
    v.enrol(bytes.fromhex(a.pubkey))
    try:
        res = v.verify(bytes.fromhex(j['intent']), bytes.fromhex(j['sig']),
                       [(bytes.fromhex(d), bytes.fromhex(s)) for d, s in j['chain']], now=int(time.time()))
    except Rejected as e:
        print(f'REJECTED: {e}')
        return 1
    print(f'ACCEPTED: {res.summary()}  fields={res.intent.fields}')
    return 0


def cmd_demo(dev, a):
    ctx = a.context
    print(f'1. Enrol: the verifier for {ctx} asks for your key (confirm on the device)')
    pk = dev.get_pubkey(ctx)
    v = Verifier(ctx)
    v.enrol(pk)
    print(f'   key {pk.hex()}')

    print('2. You approve a payment directly (step through the screens, then accept)')
    it = Intent(context=ctx, action='pay', fields=[('amount', '25'), ('to', 'Coffee Shop')], nonce=os.urandom(16))
    data = it.encode()
    sig = dev.sign(data, expect_pubkey=pk)
    print(f'   verifier: {v.verify(data, sig, [], now=int(time.time())).summary()}')

    print('3. You grant an agent: pay up to 400, only to Acme Travel, for 1 hour')
    key = SoftwareKey()
    g = Grant(context=ctx, delegate=key.pubkey, name='travel agent', actions=['pay'],
              caveats=[Caveat(CAVEAT_MAX, 'amount', 400), Caveat(CAVEAT_EQ, 'to', 'Acme Travel')],
              expires=int(time.time()) + 3600)
    gdata = g.encode()
    print(f'   agent key {key.pubkey.hex()[:8]}... (the device shows it in full)')
    agent = Delegate(key, [(gdata, dev.sign(gdata, expect_pubkey=pk))])

    print('4. The agent acts on its own; the verifier decides')
    for amount, to in [('380', 'Acme Travel'), ('401', 'Acme Travel'), ('50', 'Someone Else')]:
        d, s = agent.sign_intent(Intent(context=ctx, action='pay', fields=[('amount', amount), ('to', to)],
                                        nonce=os.urandom(16)))
        try:
            r = v.verify(d, s, agent.chain, now=int(time.time()))
            print(f'   pay {amount} to {to}: ACCEPTED ({r.summary()})')
        except Rejected as e:
            print(f'   pay {amount} to {to}: REJECTED ({e})')

    print('5. You revoke the grant; the agent is cut off')
    v.revoke_grant(statement_id(gdata))
    d, s = agent.sign_intent(Intent(context=ctx, action='pay', fields=[('amount', '10'), ('to', 'Acme Travel')],
                                    nonce=os.urandom(16)))
    try:
        v.verify(d, s, agent.chain, now=int(time.time()))
        print('   UNEXPECTED: accepted')
    except Rejected as e:
        print(f'   pay 10 to Acme Travel: REJECTED ({e})')


def main(argv=None):
    p = argparse.ArgumentParser(prog='authority', description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--device', default=os.environ.get('DEVICE', 'serial:/dev/ttyACM0'))
    sub = p.add_subparsers(dest='cmd', required=True)
    sub.add_parser('info')
    u = sub.add_parser('unlock')
    u.add_argument('--network', default='mainnet')
    sub.add_parser('test-seed')
    s = sub.add_parser('pubkey')
    s.add_argument('context')
    s.add_argument('--index', type=int, default=0)
    s = sub.add_parser('intent')
    s.add_argument('context')
    s.add_argument('action')
    s.add_argument('fields', nargs='*')
    s.add_argument('--expires')
    s.add_argument('--index', type=int, default=0)
    s.add_argument('--out')
    s = sub.add_parser('grant')
    s.add_argument('context')
    s.add_argument('name')
    s.add_argument('--actions', required=True)
    s.add_argument('--max', action='append')
    s.add_argument('--eq', action='append')
    s.add_argument('--oneof', action='append')
    s.add_argument('--expires', default='1d')
    s.add_argument('--depth', type=int, default=0)
    s.add_argument('--index', type=int, default=0)
    s.add_argument('--out', required=True)
    s = sub.add_parser('act')
    s.add_argument('file')
    s.add_argument('action')
    s.add_argument('fields', nargs='*')
    s.add_argument('--out')
    s = sub.add_parser('verify')
    s.add_argument('context')
    s.add_argument('pubkey')
    s.add_argument('file')
    s = sub.add_parser('demo')
    s.add_argument('context', nargs='?', default='bank.example')
    a = p.parse_args(argv)

    if a.cmd == 'act':
        return cmd_act(a)
    if a.cmd == 'verify':
        return cmd_verify(a)

    with connect(a.device) as dev:
        try:
            if a.cmd == 'info':
                for k, v in sorted(dev.version_info().items()):
                    print(f'{k:24} {v}')
            elif a.cmd == 'unlock':
                print('Enter your PIN on the device...')
                print('unlocked' if dev.auth_user(a.network) else 'not unlocked')
            elif a.cmd == 'test-seed':
                dev.debug_set_mnemonic(TEST_MNEMONIC)
                print('test seed loaded (public mnemonic: never use for anything real)')
            elif a.cmd == 'pubkey':
                print('Confirm on the device...')
                print(dev.get_pubkey(a.context, a.index).hex())
            elif a.cmd == 'intent':
                cmd_intent(dev, a)
            elif a.cmd == 'grant':
                cmd_grant(dev, a)
            elif a.cmd == 'demo':
                cmd_demo(dev, a)
        except DeviceError as e:
            print(f'device refused: {e}')
            return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
