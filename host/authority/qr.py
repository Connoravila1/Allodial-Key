"""The air-gap QR transport, from the computer's side, against the libjade emulator.

The device's QR code is the firmware's own: libqrhost.so (host/qr/build.sh) is built from the same C sources
(the QR encoder, BC-UR with its fountain codes, the k_quirc decoder), so what this module encodes is what the
device shows, and what it decodes is what the device's camera scan would read.

QrTransport is a Device transport (see device.py): it carries each request as an 'authority-rpc' UR by putting
the QR frames in the emulator's camera, and reads each reply off the emulator's screen.  The emulator accepts
one connection, so the same connection also carries libjade's own requests (set_camera_bytes,
get_display_bytes, send_input) and is returned by .control() for the test's other calls.

A real computer would use a webcam and a window on the screen instead; the messages are the same.
"""

import ctypes
import os
import time

from .device import Device

UR_TYPE = 'authority-rpc'
CAMERA_WIDTH, CAMERA_HEIGHT = 320, 240
DISPLAY_WIDTH, DISPLAY_HEIGHT = 320, 170
QR_VER_MID, QR_VER_HIGH = 6, 9  # as the device: shorter messages at 6, the long ones at 9
MID_DENSITY_MAX_LEN = 400
QR_AREA_X = 140  # the QR is on the right of the device's screen, the prompt on the left
UR_PROCESSING = 1
UR_OK = 0

_lib = None


def _load():
    global _lib
    if _lib is None:
        here = os.path.dirname(os.path.abspath(__file__))
        path = os.environ.get('QRHOST_LIB') or os.path.join(here, '..', 'build', 'libqrhost.so')
        if not os.path.exists(path):
            raise FileNotFoundError(f'{path} not found: run host/qr/build.sh')
        lib = ctypes.CDLL(path)
        lib.qrh_encode.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_int]
        lib.qrh_encode_text.argtypes = [ctypes.c_char_p, ctypes.c_int]
        lib.qrh_icon_size.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int)]
        lib.qrh_icon_pixels.argtypes = [ctypes.c_int, ctypes.c_char_p]
        lib.qrh_decode.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t]
        lib.qrh_ur_new.restype = ctypes.c_void_p
        lib.qrh_ur_free.argtypes = [ctypes.c_void_p]
        lib.qrh_ur_receive.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        lib.qrh_ur_result.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p,
                                      ctypes.c_size_t]
        _lib = lib
    return _lib


class Frame:
    """One QR code: width x height pixels, 1 = dark."""

    def __init__(self, width, height, pixels):
        self.width, self.height, self.pixels = width, height, pixels


def encode(payload: bytes, version: int = None, ur_type: str = UR_TYPE):
    """The frames of the animated QR for a payload: as the device builds them (the pure fragments then the
    fountain-code ones), at the density it would choose unless 'version' is given."""
    lib = _load()
    if version is None:
        version = QR_VER_MID if len(payload) <= MID_DENSITY_MAX_LEN else QR_VER_HIGH
    n = lib.qrh_encode(payload, len(payload), ur_type.encode(), version)
    if n < 0:
        raise ValueError('payload cannot be shown as a QR at this version')
    return _frames(lib, n)


def encode_text(text: str, version: int = QR_VER_MID) -> Frame:
    """A plain QR code (not a UR) holding 'text', for trying the scanner with something that is no message."""
    lib = _load()
    if lib.qrh_encode_text(text.encode(), version) != 1:
        raise ValueError('text does not fit')
    return _frames(lib, 1)[0]


def _frames(lib, n):
    frames = []
    for i in range(n):
        w, h = ctypes.c_int(), ctypes.c_int()
        lib.qrh_icon_size(i, ctypes.byref(w), ctypes.byref(h))
        buf = ctypes.create_string_buffer(w.value * h.value)
        lib.qrh_icon_pixels(i, buf)
        frames.append(Frame(w.value, h.value, buf.raw))
    return frames


def camera_image(frame: Frame = None, shade: int = 0, noise: int = None) -> bytes:
    """A grayscale camera frame (CAMERA_WIDTH x CAMERA_HEIGHT) holding the QR centred on white, as the
    camera would see it on a screen.  With no frame, a blank image; 'noise' makes it a fixed pseudo-random
    pattern instead (a camera looking at nothing in particular)."""
    img = bytearray([255 - shade]) * (CAMERA_WIDTH * CAMERA_HEIGHT)
    if noise is not None:
        x = noise or 1
        for i in range(len(img)):
            x = (x * 1103515245 + 12345) & 0x7fffffff
            img[i] = (x >> 16) & 0xff
    if frame is not None:
        x0 = (CAMERA_WIDTH - frame.width) // 2
        y0 = (CAMERA_HEIGHT - frame.height) // 2
        for y in range(frame.height):
            row = frame.pixels[y * frame.width:(y + 1) * frame.width]
            img[(y0 + y) * CAMERA_WIDTH + x0:(y0 + y) * CAMERA_WIDTH + x0 + frame.width] = \
                bytes(0 if p else 255 - shade for p in row)
    return bytes(img)


def decode_gray(gray: bytes, width: int, height: int):
    """The text of the first QR code in an 8-bit grayscale image, or None."""
    lib = _load()
    out = ctypes.create_string_buffer(2048)
    n = lib.qrh_decode(gray, width, height, out, len(out))
    return out.raw[:n].decode('latin-1') if n >= 0 else None


def display_gray(rgb565: bytes, width: int = DISPLAY_WIDTH, height: int = DISPLAY_HEIGHT, x0: int = QR_AREA_X,
                 margin: int = 8) -> bytes:
    """The QR on the emulator's screen (RGB565, as get_display_bytes: the part from column 'x0' to the right
    edge) as a grayscale image a decoder can read.  The device draws the code dark on a dim colour, so the
    levels are stretched to the full range and thresholded; 'margin' pixels of white are added around, standing
    in for the quiet zone a webcam would see.  See display_gray_size() for the image's dimensions."""
    w = width - x0
    lum = bytearray(w * height)
    for y in range(height):
        for x in range(w):
            i = 2 * (y * width + x0 + x)
            v = rgb565[i] | (rgb565[i + 1] << 8)  # little-endian words
            r, g, b = (v >> 11) & 31, (v >> 5) & 63, v & 31
            lum[y * w + x] = (r * 8 * 77 + g * 4 * 150 + b * 8 * 29) >> 8
    lo, hi = min(lum), max(lum)
    w2, h2 = w + 2 * margin, height + 2 * margin
    if hi - lo < 16:
        return bytes([255]) * (w2 * h2)
    mid = (lo + hi) // 2
    out = bytearray([255]) * (w2 * h2)
    for y in range(height):
        base = (y + margin) * w2 + margin
        row = lum[y * w:(y + 1) * w]
        out[base:base + w] = bytes(255 if p > mid else 0 for p in row)
    return bytes(out)


def display_gray_size(width: int = DISPLAY_WIDTH, height: int = DISPLAY_HEIGHT, x0: int = QR_AREA_X,
                      margin: int = 8):
    return width - x0 + 2 * margin, height + 2 * margin


def decode_screen(rgb565: bytes):
    """The text of the QR code on the emulator's screen, or None."""
    w, h = display_gray_size()
    return decode_gray(display_gray(rgb565), w, h)


class UrDecoder:
    """BC-UR decoding, as the device does it: any order, duplicates and fountain parts allowed."""

    def __init__(self):
        self.lib = _load()
        self.d = self.lib.qrh_ur_new()
        self.state = UR_PROCESSING

    def receive(self, part: str) -> int:
        self.state = self.lib.qrh_ur_receive(self.d, part.encode())
        return self.state

    @property
    def complete(self):
        return self.state == UR_OK

    def result(self):
        """(ur_type, payload) once complete."""
        buf = ctypes.create_string_buffer(300 * 1024)
        typ = ctypes.create_string_buffer(64)
        n = self.lib.qrh_ur_result(self.d, buf, len(buf), typ, len(typ))
        if n < 0:
            raise ValueError('UR not complete')
        return typ.value.decode(), buf.raw[:n]

    def close(self):
        if self.d:
            self.lib.qrh_ur_free(self.d)
            self.d = None

    def __del__(self):
        self.close()


def _ur_part(text: str):
    """The UR part, as text, if a QR's text is one."""
    return text if text[:3].lower() == 'ur:' else None


class QrTransport:
    """A Device transport over the emulator's camera and screen.  write() shows the request to the camera;
    read() returns what the device then shows, a message at a time.

    Every message a device sends is shown until the user says the computer has read it (a button press on the
    device): read() presses it once the whole message is in, and the device is back to scanning.  Replies are
    returned as the CBOR bytes of the message."""

    FRAME_PAUSE = 0.06  # seconds a frame stays in the camera
    BUTTON = 'click'  # the device's 'done' button is the selected one when the code is shown

    def __init__(self, control: Device, pace: float = None):
        self.ctl = control
        self.pace = self.FRAME_PAUSE if pace is None else pace
        self.sent_parts = set()  # the camera preview on the screen shows our own frames: not replies
        self.stale = set()  # parts of replies already read: the device may still show one for a moment
        self.frames = []
        self.next_frame = 0
        self.decoder = None
        self.done = []  # complete messages not yet read

    # -- emulator ----------------------------------------------------------

    def _libjade(self, request, timeout=20, **params):
        return self.ctl.call('libjade_request', dict(params, request=request), timeout=timeout)

    def push_camera(self, image: bytes):
        self._libjade('set_camera_bytes', bytes=image)

    def screen(self) -> bytes:
        return self._libjade('get_display_bytes')

    def press(self, event: str = None):
        self._libjade('send_input', event=event or self.BUTTON)

    # -- Device transport --------------------------------------------------

    def write(self, data: bytes):
        self.frames = encode(data)
        self.sent_parts = set()
        for f in self.frames:  # every frame the camera will see, so none is taken for a reply
            img = camera_image(f)
            self.sent_parts.add(decode_gray(img, CAMERA_WIDTH, CAMERA_HEIGHT))
        self.next_frame = 0
        self.decoder = None
        self.done = []
        self._show_next_frame()

    def _show_next_frame(self):
        if not self.frames:
            return
        self.push_camera(camera_image(self.frames[self.next_frame]))
        self.next_frame = (self.next_frame + 1) % len(self.frames)

    def read(self, timeout: float) -> bytes:
        """The next message from the device (CBOR), waiting up to 'timeout'.  b'' if none yet: a message the
        device is still showing is kept, and read on by the next call (Device asks in short turns)."""
        deadline = time.monotonic() + timeout
        if self.done:
            return self.done.pop(0)
        while time.monotonic() < deadline:
            if self.decoder is None:
                self._show_next_frame()  # keep offering the request until the device has it
                time.sleep(self.pace)
            text = decode_screen(self.screen())
            if text is None or text in self.sent_parts or text in self.stale or _ur_part(text) is None:
                continue
            if self.decoder is None:
                self.decoder = UrDecoder()  # the device is showing a reply: the request has been taken
                self.frames = []
            self.decoder.receive(text)
            self.stale.add(text)
            if self.decoder.complete:
                msg = self._finish()
                if msg is not None:
                    return msg
        return b''

    def _finish(self):
        """The whole message is in: press the button so the device goes back to scanning."""
        dec, self.decoder = self.decoder, None
        try:
            typ, payload = dec.result()
        finally:
            dec.close()
        self.dismiss()
        if typ != UR_TYPE:
            raise ValueError(f'device sent UR type {typ}')
        return payload

    def dismiss(self):
        """Press the device's button until the code is gone.  A press before the device is waiting for one is
        lost, and a message of a single code is decoded long before that."""
        for _ in range(20):
            time.sleep(0.3)
            self.press()
            time.sleep(0.3)
            if decode_screen(self.screen()) is None:
                return
        raise TimeoutError('the device keeps showing its message')

    def close(self):
        pass  # the control connection is the test's


def control_connection(host: str = '127.0.0.1', port: int = 30135) -> Device:
    return Device.tcp(host, port)
