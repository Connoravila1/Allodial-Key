"""Command line for the authority signer.

  python3 -m authority.cli [--device serial:/dev/ttyACM0 | tcp:localhost:30121] <command> ...

Commands:
  info                               firmware version and state
  unlock [--network mainnet]         PIN unlock (talks to the PIN server via this computer)
  test-seed                          DEBUG BUILDS ONLY: load the public test mnemonic
  pubkey CONTEXT [--index N]         the key for CONTEXT (confirm on the device)
  sign CONTEXT MESSAGE [--index N]   sign MESSAGE for CONTEXT (read and accept on the device)
  verify PUBKEY CONTEXT MESSAGE SIG [--index N]
                                     check a signature (no device needed)
"""

import argparse
import os
import sys

from .device import Device, DeviceError
from .message import MessageError, message_hash, verify

TEST_MNEMONIC = 'abandon ' * 11 + 'about'


def connect(spec: str) -> Device:
    kind, _, rest = spec.partition(':')
    if kind == 'serial':
        return Device.serial(rest, on_log=lambda m: print(f'  device: {m}', file=sys.stderr))
    if kind == 'tcp':
        host, _, port = rest.rpartition(':')
        return Device.tcp(host or 'localhost', int(port))
    raise SystemExit(f'bad --device {spec!r}')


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
    s = sub.add_parser('sign')
    s.add_argument('context')
    s.add_argument('message')
    s.add_argument('--index', type=int, default=0)
    s = sub.add_parser('verify')
    s.add_argument('pubkey')
    s.add_argument('context')
    s.add_argument('message')
    s.add_argument('sig')
    s.add_argument('--index', type=int, default=0)
    a = p.parse_args(argv)

    if a.cmd == 'verify':
        ok = verify(bytes.fromhex(a.pubkey), a.context, a.index, a.message, bytes.fromhex(a.sig))
        print('valid' if ok else 'INVALID')
        return 0 if ok else 1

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
            elif a.cmd == 'sign':
                print(f'The device will show ID {message_hash(a.context, a.index, a.message)[:4].hex()}. '
                      'Read every page, then accept...')
                sig = dev.sign(a.context, a.message, a.index)
                print(f'signature {sig.hex()}  (anti-exfil checked)')
        except (DeviceError, MessageError) as e:
            print(f'refused: {e}')
            return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
