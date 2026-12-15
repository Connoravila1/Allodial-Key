"""Talk to the device over USB serial, or over TCP (QEMU / libjade daemon).

The wire format is the firmware's CBOR RPC: each request is a CBOR map
{id, method, params}; each reply is {id, result} or {id, error}.  The
device may also send {log: ...} messages, which are passed to a callback.

No third-party packages: serial uses termios directly (Linux/macOS).
"""

import json
import os
import select
import socket
import time
import urllib.request

from . import cbor
from .secp import ae_host_commit, ae_host_verify, is_xonly_pubkey, parse_compressed
from .message import MessageError, check, message_hash
from .screen import message_pages


class DeviceError(Exception):
    def __init__(self, code, message, data=None):
        super().__init__(f'{message} (code {code})')
        self.code = code
        self.message = message
        self.data = data


USER_CANCELLED = -32000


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


def _http_relay(params: dict) -> dict:
    """Make the http call the firmware asks for (used by the PIN server exchange)."""
    url = next(u for u in params['urls'] if not u.endswith('.onion'))
    if not url.startswith(('https://', 'http://')):
        raise DeviceError(0, f'refusing to fetch {url!r} for the device')
    use_json = params.get('accept') in ('json', 'application/json')
    data = None
    if params['method'] == 'POST':
        data = json.dumps(params['data']).encode() if use_json else params['data']
    req = urllib.request.Request(url, data=data, method=params['method'],
                                 headers={'Content-Type': 'application/json'} if use_json else {})
    with urllib.request.urlopen(req, timeout=30) as f:
        body = f.read()
    return {'body': json.loads(body) if use_json else body.decode()}


class Device:
    def __init__(self, transport, on_log=None, http_request_fn=_http_relay):
        self.t = transport
        self.buf = b''
        self.next_id = 0
        self.on_log = on_log
        self.http_request_fn = http_request_fn

    @classmethod
    def serial(cls, path: str = '/dev/ttyUSB0', **kw):
        return cls(_Serial(path), **kw)

    @classmethod
    def tcp(cls, host: str = 'localhost', port: int = 30121, **kw):
        return cls(_Tcp(host, port), **kw)

    def close(self):
        self.t.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    # -- framing --------------------------------------------------------

    def _read_message(self, timeout: float):
        deadline = time.monotonic() + timeout
        while True:
            while self.buf:
                try:
                    msg, used = cbor.decode_prefix(self.buf)
                except EOFError:
                    break  # need more bytes
                except (cbor.CborError, UnicodeDecodeError, ValueError):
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
            result = reply.get('result')
            if isinstance(result, dict) and 'http_request' in result:
                hr = result['http_request']
                response = self.http_request_fn(hr['params'])
                return self.call(hr['on-reply'], response, timeout)
            return result

    # -- device methods -------------------------------------------------

    def version_info(self):
        return self.call('get_version_info', timeout=10)

    def add_entropy(self, entropy: bytes):
        return self.call('add_entropy', {'entropy': entropy})

    def auth_user(self, network: str = 'mainnet', epoch=None):
        return self.call('auth_user', {'network': network, 'epoch': int(time.time()) if epoch is None else epoch})

    def debug_set_mnemonic(self, mnemonic: str, passphrase=None, temporary=False):
        """Debug builds only: load a test seed without PIN setup."""
        return self.call('debug_set_mnemonic',
                         {'mnemonic': mnemonic, 'passphrase': passphrase, 'temporary_wallet': temporary})

    def get_pubkey(self, context: str, index: int = 0) -> bytes:
        params = {'context': context}
        if index:
            params['index'] = index
        pk = self.call('authority_get_pubkey', params)
        if not isinstance(pk, bytes) or len(pk) != 32:
            raise DeviceError(0, 'bad pubkey reply')
        return pk

    def sign(self, context: str, message: str, index: int = 0, expect_pubkey: bytes = None) -> bytes:
        """Have the device sign a message with anti-exfil.

        Returns the 64-byte signature only after checking that it is valid,
        that it is over this message, and that the device's nonce is the one
        it committed to before seeing our entropy.

        Pass expect_pubkey whenever the key is known: without it the
        signature is checked against the key the device reports, which a
        verifier holding the real key would still catch."""
        check(context, index, message)  # don't send what the device must refuse anyway
        mh = message_hash(context, index, message)
        if message_pages(context, index, message, mh) is None:
            raise MessageError('the device cannot show this message without hiding a space '
                               '(it needs a place to break each line between two non-space characters)')
        rho = os.urandom(32)
        params = {'context': context, 'message': message, 'ae_host_commitment': ae_host_commit(rho)}
        if index:
            params['index'] = index
        reply = self.call('authority_sign', params)
        try:
            commitment, pubkey, rid = reply['signer_commitment'], reply['pubkey'], reply['id']
        except (TypeError, KeyError):
            raise DeviceError(0, 'bad commitment reply')
        if rid != mh:
            raise DeviceError(0, 'device is signing something else')
        if expect_pubkey is not None and pubkey != expect_pubkey:
            raise DeviceError(0, 'device used an unexpected key')
        # Anti-exfil step 3: check the device's commitment before revealing rho
        try:
            parse_compressed(commitment)
        except (TypeError, ValueError):
            raise DeviceError(0, 'bad signer commitment: not revealing entropy')
        if not (isinstance(pubkey, bytes) and is_xonly_pubkey(pubkey)):
            raise DeviceError(0, 'bad pubkey in reply')
        sig = self.call('authority_signature', {'ae_host_entropy': rho})
        if not isinstance(sig, bytes) or not ae_host_verify(mh, pubkey, sig, rho, commitment):
            raise DeviceError(0, 'anti-exfil check failed: signature rejected')
        return sig
