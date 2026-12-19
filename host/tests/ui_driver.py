"""Drive the emulator's screens by its wheel and button, for tests of the on-device setup flows.

Needs libjade built WITHOUT the unattended CI mode (libjade/make_libjade.sh Debug --camera --no-ci), run with
--tcp, so that every screen waits for a press.  In that build the PIN digits start at random; the driver finds
the digit it wants by comparing what is drawn (the highlighted cell) with what it drew when it first chose it."""
import os
import time
import zlib
import struct

from authority import cbor
from authority.device import Device


NVS_MAGIC = b'JADE_NVS'


def nvs_parse(data: bytes):
    """A dump of the emulator's storage (libjade_request get_nvs) as [(namespace, key, value)]"""
    assert data[:len(NVS_MAGIC)] == NVS_MAGIC
    p, out = len(NVS_MAGIC), []
    while p < len(data):
        n = data[p]
        ns = data[p + 1:p + 1 + n].decode()
        p += 1 + n
        n = data[p]
        key = data[p + 1:p + 1 + n].decode()
        p += 1 + n
        length = int.from_bytes(data[p:p + 4], 'little')
        out.append((ns, key, data[p + 4:p + 4 + length]))
        p += 4 + length
    return out


def nvs_build(entries) -> bytes:
    """The inverse of nvs_parse, for libjade_request set_nvs"""
    out = bytearray(NVS_MAGIC)
    for ns, key, value in entries:
        out += bytes([len(ns)]) + ns.encode() + bytes([len(key)]) + key.encode() + len(value).to_bytes(4, 'little') + value
    return bytes(out)


class Screens:
    def __init__(self, host: str, port: int, width: int = 240, height: int = 135, shots: str = None):
        self.dev = Device.tcp(host, port)
        self.w, self.h = width, height
        self.shots = shots
        self.n = 1000
        self.pending = {}

    def close(self):
        self.dev.close()

    # -- messages ----------------------------------------------------------

    def send(self, method, params=None) -> str:
        self.n += 1
        rid = str(self.n)
        req = {'id': rid, 'method': method}
        if params is not None:
            req['params'] = params
        self.dev.t.write(cbor.encode(req))
        return rid

    def wait(self, rid: str, timeout: float = 30):
        deadline = time.monotonic() + timeout
        while rid not in self.pending:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError('no reply from device')
            msg = self.dev._read_message(left)
            self.pending[msg['id']] = msg
        reply = self.pending.pop(rid)
        if 'error' in reply:
            raise RuntimeError(reply['error'])
        return reply.get('result')

    def call(self, method, params=None, timeout: float = 30):
        return self.wait(self.send(method, params), timeout)

    def libjade(self, request, **params):
        return self.call('libjade_request', dict(params, request=request))

    # -- the screen --------------------------------------------------------

    def press(self, event: str = 'click', times: int = 1):
        for _ in range(times):
            self.libjade('send_input', event=event)
            time.sleep(0.25)

    def pixels(self) -> bytes:
        return self.libjade('get_display_bytes')

    def rgb(self, raw: bytes, x: int, y: int):
        i = 2 * (y * self.w + x)
        v = raw[i] | (raw[i + 1] << 8)
        return (v >> 11) & 31, (v >> 5) & 63, v & 31

    def is_green(self, raw: bytes, x: int, y: int) -> bool:
        r, g, b = self.rgb(raw, x, y)
        return g > 30 and r < 20 and b < 16 and g > 2 * r

    def shot(self, name: str):
        """Save the screen as a PNG under 'shots' (if the directory was given)."""
        if not self.shots:
            return
        raw = self.pixels()
        rows = []
        for y in range(self.h):
            row = bytearray([0])
            for x in range(self.w):
                r, g, b = self.rgb(raw, x, y)
                row += bytes([r * 255 // 31, g * 255 // 63, b * 255 // 31])
            rows.append(bytes(row))

        def chunk(t, c):
            return struct.pack('>I', len(c)) + t + c + struct.pack('>I', zlib.crc32(t + c) & 0xffffffff)
        png = (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', self.w, self.h, 8, 2, 0, 0, 0))
               + chunk(b'IDAT', zlib.compress(b''.join(rows))) + chunk(b'IEND', b''))
        os.makedirs(self.shots, exist_ok=True)
        with open(os.path.join(self.shots, name + '.png'), 'wb') as f:
            f.write(png)

    def reset(self):
        """debug_clean_reset: the device shows a warning that needs a press."""
        rid = self.send('debug_clean_reset')
        time.sleep(1)
        self.press()
        self.wait(rid)

    # -- PIN ---------------------------------------------------------------

    def _active_cell(self):
        raw = self.pixels()
        cols = {}
        for y in range(self.h):
            for x in range(self.w):
                if self.is_green(raw, x, y):
                    cols[x] = cols.get(x, 0) + 1
        xs = sorted(x for x, c in cols.items() if c > 25)
        if not xs:
            return None
        x0, x1 = xs[0], xs[-1]
        ys = [y for y in range(self.h) if self.is_green(raw, x0, y) or self.is_green(raw, x1, y)]
        return b''.join(raw[2 * (y * self.w + x0): 2 * (y * self.w + x1 + 1)] for y in range(ys[0], ys[-1] + 1))

    def pin(self, digits=None):
        """Enter six digits.  First time (no 'digits'): whatever the device starts on; the glyphs drawn are
        returned, to enter the same PIN again (to confirm it, or later to unlock)."""
        got = []
        for k in range(6):
            time.sleep(0.3)
            if digits is not None:
                for _ in range(12):  # the digits (and one more state) come round
                    if self._active_cell() == digits[k]:
                        break
                    self.press('right')
                else:
                    raise RuntimeError(f'digit {k} not found')
            got.append(self._active_cell())
            self.press()
        return got

    # -- requests that show pages ------------------------------------------

    def accept(self, rid: str, timeout: float = 60):
        """Click through the pages of a request; on the last page the reject button is the selected one, so
        move to accept first."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                return self.wait(rid, timeout=0.6)
            except TimeoutError:
                pass
            raw = self.pixels()
            if sum(self.is_green(raw, x, y) for x in range(0, 40) for y in range(0, 34)) > 300:
                self.press('right')
            self.press()
        raise TimeoutError('request not finished')
