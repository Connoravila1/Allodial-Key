"""Capture every approval screen as a PNG, from a libjade build with
manual input (make_libjade.sh --no-ci --display v1, i.e. 240x135 like the
T-Display), driven over the libjade daemon's TCP port.

  python3 tools/screens.py --port 30121 --out screens/

For each sample statement it starts the signing exchange, saves the screen,
presses "next" (right, then click) until the confirm page, saves each page,
then rejects, so nothing is ever signed.
"""

import argparse
import os
import socket
import sys
import time
import zlib
import struct

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from authority import cbor  # noqa: E402
from authority.keys import bip39_seed, context_pubkey  # noqa: E402
from authority.secp import ae_host_commit  # noqa: E402
from authority.statement import CAVEAT_EQ, CAVEAT_MAX, CAVEAT_ONEOF, Caveat, Grant, Intent  # noqa: E402

SEED = bip39_seed('abandon ' * 11 + 'about')


def png(path, rgb565: bytes, w: int, h: int, scale: int = 3):
    rows = []
    for y in range(h):
        row = bytearray([0])
        for x in range(w):
            v = rgb565[2 * (y * w + x)] << 8 | rgb565[2 * (y * w + x) + 1]
            px = bytes([((v >> 11) & 0x1F) << 3, ((v >> 5) & 0x3F) << 2, (v & 0x1F) << 3])
            row += px * scale
        rows += [bytes(row)] * scale

    def chunk(t, d):
        c = struct.pack('>I', len(d)) + t + d
        return c + struct.pack('>I', zlib.crc32(t + d) & 0xFFFFFFFF)

    data = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w * scale, h * scale, 8, 2, 0, 0, 0))
    data += chunk(b'IDAT', zlib.compress(b''.join(rows), 9)) + chunk(b'IEND', b'')
    with open(path, 'wb') as f:
        f.write(data)


class Raw:
    """Minimal async-ish client: send requests, collect replies by id."""

    def __init__(self, port):
        self.s = socket.create_connection(('localhost', port), timeout=30)
        self.buf = b''
        self.replies = {}
        self.n = 0

    def send(self, method, params=None):
        self.n += 1
        rid = f'r{self.n}'
        m = {'id': rid, 'method': method}
        if params is not None:
            m['params'] = params
        self.s.sendall(cbor.encode(m))
        return rid

    def wait(self, rid, timeout=30):
        end = time.time() + timeout
        while rid not in self.replies:
            while self.buf:
                try:
                    msg, used = cbor.decode_prefix(self.buf)
                except EOFError:
                    break
                except Exception:
                    self.buf = self.buf[1:]
                    continue
                self.buf = self.buf[used:]
                if isinstance(msg, dict) and 'id' in msg:
                    self.replies[msg['id']] = msg
            if rid in self.replies:
                break
            if time.time() > end:
                raise TimeoutError(rid)
            self.s.settimeout(max(0.05, end - time.time()))
            try:
                self.buf += self.s.recv(65536)
            except socket.timeout:
                pass
        return self.replies.pop(rid)

    def call(self, method, params=None):
        r = self.wait(self.send(method, params))
        if 'error' in r:
            raise RuntimeError(r['error'])
        return r.get('result')

    def lj(self, request, **kw):
        return self.call('libjade_request', dict(request=request, **kw))


def samples():
    agent = context_pubkey(SEED, 'sample-agent')
    return {
        'intent_pay': Intent(context='bank.example', action='pay', expires=1766070000,
                             fields=[('amount', '400 USD'), ('to', 'Acme Travel'), ('memo', 'Flight LIS-JFK 2 Jan')],
                             nonce=b'\x07' * 16).encode(),
        'intent_long': Intent(context='very-long-context-name.subdomain.example-organisation.org/path', key_index=7,
                              action='approve-wire-transfer-request',
                              fields=[('beneficiary account', 'GB33BUKB20201555555555 (Acme Travel Ltd, London)'),
                                      ('l' * 20, 'W' * 64), ('x', 'i' * 64)]).encode(),
        'intent_widest': Intent(context='m' * 64, action='w' * 32, key_index=3, expires=0xFFFFFFFFFF,
                                nonce=b'\xab' * 32, fields=[('W' * 20, 'W' * 64), ('M', 'M' * 64)]).encode(),
        'grant_agent': Grant(context='bank.example', delegate=agent, name='travel agent',
                             actions=['pay', 'quote'],
                             caveats=[Caveat(CAVEAT_MAX, 'amount_usd', 400), Caveat(CAVEAT_EQ, 'to', 'Acme Travel'),
                                      Caveat(CAVEAT_ONEOF, 'class', ['economy', 'premium economy'])],
                             expires=1766300000, depth=1).encode(),
        'grant_widest': Grant(context='w' * 64, delegate=agent, name='N' * 32, key_index=0x7FFFFFFF,
                              actions=['a' * 32], caveats=[Caveat(CAVEAT_EQ, 'F' * 20, 'M' * 64),
                                                           Caveat(CAVEAT_MAX, 'G' * 20, 2 ** 64 - 1)],
                              expires=0xFFFFFFFFFF, depth=3).encode(),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--port', type=int, default=30121)
    ap.add_argument('--out', default='screens')
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    c = Raw(a.port)
    size = c.lj('get_display_size')
    w, h = size['width'], size['height']
    print(f'display {w}x{h}')
    # Without CI auto-accept the debug seed shows a warning to acknowledge
    rid = c.send('debug_set_mnemonic', {'mnemonic': 'abandon ' * 11 + 'about'})
    for _ in range(10):
        time.sleep(0.5)
        c.lj('send_input', event='click')
        try:
            c.wait(rid, timeout=1)
            break
        except TimeoutError:
            pass
    else:
        raise RuntimeError('debug_set_mnemonic did not complete')

    def snap(name):
        time.sleep(0.4)
        png(os.path.join(a.out, name + '.png'), c.lj('get_display_bytes'), w, h)
        print('  saved', name)

    def press(ev):
        c.lj('send_input', event=ev)

    for name, data in samples().items():
        print(name)
        rid = c.send('authority_sign', {'statement': data, 'ae_host_commitment': ae_host_commit(os.urandom(32))})
        last = None
        for page in range(1, 60):
            time.sleep(0.4)
            frame = c.lj('get_display_bytes')
            if frame == last:
                break
            last = frame
            png(os.path.join(a.out, f'{name}_{page:02d}.png'), frame, w, h)
            # 'Next' starts selected; on the final page 'reject' starts selected
            press('click')
            r = c.replies.get(rid)
            if r is not None:
                break
        r = c.wait(rid, timeout=10)
        print('  result:', r.get('error', {}).get('message', 'signed?!'))
    print('done')


if __name__ == '__main__':
    main()
