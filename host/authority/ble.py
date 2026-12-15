"""Bluetooth LE transport: ATT over a Linux L2CAP socket, no third-party packages.

Pair and trust the device once with BlueZ (bluetoothctl).  This module then
opens an L2CAP socket on the LE ATT fixed channel (CID 4) with BT_SECURITY
raised, so the kernel encrypts the link with the bonded key, and speaks ATT
itself: exchange MTU, find the device's UART-style service and its two
characteristics by UUID, switch on indications, and write requests.  Whatever
the device sends comes back as a byte stream for the CBOR reader.

The firmware (a Jade fork, NimBLE) exposes:
  service  6e400001-b5a3-f393-e0a9-e50e24dcca9e
  write    6e400002-...  (host to device; Write Request, encrypted+authenticated)
  indicate 6e400003-...  (device to host; Indications, each one confirmed)
and its address type is random.

The ATT parts here are pure functions and a small client over any object with
send(bytes) and recv(n) (a SOCK_SEQPACKET socket, or a fake in tests).
"""

import ctypes
import errno
import select
import socket
import struct
import time
import uuid as _uuid

SERVICE_UUID = _uuid.UUID('6e400001-b5a3-f393-e0a9-e50e24dcca9e')
WRITE_UUID = _uuid.UUID('6e400002-b5a3-f393-e0a9-e50e24dcca9e')   # host -> device
NOTIFY_UUID = _uuid.UUID('6e400003-b5a3-f393-e0a9-e50e24dcca9e')  # device -> host (indications)

# ATT opcodes
ERROR_RSP = 0x01
MTU_REQ, MTU_RSP = 0x02, 0x03
FIND_INFO_REQ, FIND_INFO_RSP = 0x04, 0x05
READ_BY_TYPE_REQ, READ_BY_TYPE_RSP = 0x08, 0x09
READ_BY_GROUP_REQ, READ_BY_GROUP_RSP = 0x10, 0x11
WRITE_REQ, WRITE_RSP = 0x12, 0x13
WRITE_CMD = 0x52
NOTIFICATION = 0x1b
INDICATION, CONFIRMATION = 0x1d, 0x1e
# requests a peer could send us; each gets "request not supported"
_PEER_REQUESTS = {0x02, 0x04, 0x06, 0x08, 0x0a, 0x0c, 0x0e, 0x10, 0x12, 0x16, 0x18, 0x20}

ATT_NOT_FOUND = 0x0a
ATT_REQUEST_NOT_SUPPORTED = 0x06
_ATT_ERRORS = {0x01: 'invalid handle', 0x02: 'read not permitted', 0x03: 'write not permitted',
               0x05: 'insufficient authentication', 0x06: 'request not supported',
               0x08: 'insufficient authorization', 0x0a: 'attribute not found',
               0x0c: 'insufficient encryption key size', 0x0e: 'unlikely error',
               0x0f: 'insufficient encryption', 0x13: 'value not allowed'}

# attribute types
PRIMARY_SERVICE, CHARACTERISTIC, CCCD = 0x2800, 0x2803, 0x2902
# characteristic properties
PROP_WRITE_NO_RSP, PROP_WRITE, PROP_NOTIFY, PROP_INDICATE = 0x04, 0x08, 0x10, 0x20

DEFAULT_MTU = 23
WANT_MTU = 517          # what Jade accepts; the usable write is min(mtu - 3, 512)
MAX_ATTR = 512
ATT_CID = 4
BDADDR_LE_PUBLIC, BDADDR_LE_RANDOM = 1, 2
SOL_BLUETOOTH, BT_SECURITY = 274, 4
BT_SECURITY_MEDIUM, BT_SECURITY_HIGH = 2, 3


class BleError(OSError):
    pass


class AttError(BleError):
    def __init__(self, request: int, handle: int, code: int):
        self.request, self.handle, self.code = request, handle, code
        why = _ATT_ERRORS.get(code, f'code 0x{code:02x}')
        hint = ''
        if code in (0x05, 0x0f, 0x0c):
            hint = ' (is the device paired? run bluetoothctl pair and trust first)'
        super().__init__(f'ATT error for request 0x{request:02x} at handle {handle}: {why}{hint}')


# -- address strings ------------------------------------------------------

def parse_address(spec: str):
    """'AA:BB:CC:DD:EE:FF' or 'AA:BB:CC:DD:EE:FF/random' (or '/public').
    Returns (address, 'public' or 'random').  Jade's own address is random."""
    addr, _, kind = spec.partition('/')
    kind = kind or 'public'
    parts = addr.split(':')
    if kind not in ('public', 'random') or len(parts) != 6 or \
            not all(len(p) == 2 and all(c in '0123456789abcdefABCDEF' for c in p) for p in parts):
        raise ValueError(f'bad BLE address {spec!r}')
    return addr.upper(), kind


# -- PDU encoding ---------------------------------------------------------

def uuid_bytes(u) -> bytes:
    """The wire form of a UUID: a 16-bit int, or a UUID object, little-endian."""
    if isinstance(u, int):
        return struct.pack('<H', u)
    return u.bytes[::-1]


def uuid_from_bytes(b: bytes):
    """Inverse of uuid_bytes: an int for 16 bits, a UUID for 128 bits."""
    if len(b) == 2:
        return struct.unpack('<H', b)[0]
    if len(b) == 16:
        return _uuid.UUID(bytes=b[::-1])
    raise ValueError('bad uuid length')


def mtu_req(mtu: int) -> bytes:
    return struct.pack('<BH', MTU_REQ, mtu)


def find_info_req(start: int, end: int) -> bytes:
    return struct.pack('<BHH', FIND_INFO_REQ, start, end)


def read_by_type_req(start: int, end: int, type_) -> bytes:
    return struct.pack('<BHH', READ_BY_TYPE_REQ, start, end) + uuid_bytes(type_)


def read_by_group_req(start: int, end: int, type_) -> bytes:
    return struct.pack('<BHH', READ_BY_GROUP_REQ, start, end) + uuid_bytes(type_)


def write_req(handle: int, value: bytes) -> bytes:
    return struct.pack('<BH', WRITE_REQ, handle) + value


def write_cmd(handle: int, value: bytes) -> bytes:
    return struct.pack('<BH', WRITE_CMD, handle) + value


def confirmation() -> bytes:
    return bytes([CONFIRMATION])


def error_rsp(request: int, handle: int, code: int) -> bytes:
    return struct.pack('<BBHB', ERROR_RSP, request, handle, code)


# -- PDU decoding ---------------------------------------------------------

def parse_error(pdu: bytes):
    """(request opcode, handle, error code)"""
    if len(pdu) != 5 or pdu[0] != ERROR_RSP:
        raise ValueError('bad error response')
    return struct.unpack('<BHB', pdu[1:])


def parse_mtu_rsp(pdu: bytes) -> int:
    if len(pdu) != 3 or pdu[0] != MTU_RSP:
        raise ValueError('bad MTU response')
    return struct.unpack('<H', pdu[1:])[0]


def _records(pdu: bytes, opcode: int, minimum: int):
    if len(pdu) < 2 or pdu[0] != opcode:
        raise ValueError('bad response')
    n = pdu[1]
    body = pdu[2:]
    if n < minimum or not body or len(body) % n:
        raise ValueError('bad response length')
    return [body[i:i + n] for i in range(0, len(body), n)]


def parse_group_rsp(pdu: bytes):
    """Read By Group Type response for primary services:
    [(start handle, end handle, service uuid)]"""
    out = []
    for r in _records(pdu, READ_BY_GROUP_RSP, 6):
        start, end = struct.unpack('<HH', r[:4])
        out.append((start, end, uuid_from_bytes(r[4:])))
    return out


def parse_characteristics_rsp(pdu: bytes):
    """Read By Type response for characteristic declarations:
    [(declaration handle, properties, value handle, uuid)]"""
    out = []
    for r in _records(pdu, READ_BY_TYPE_RSP, 7):
        handle, props, value_handle = struct.unpack('<HBH', r[:5])
        out.append((handle, props, value_handle, uuid_from_bytes(r[5:])))
    return out


def parse_find_info_rsp(pdu: bytes):
    """Find Information response: [(handle, uuid)]"""
    if len(pdu) < 2 or pdu[0] != FIND_INFO_RSP or pdu[1] not in (1, 2):
        raise ValueError('bad find information response')
    size = 2 if pdu[1] == 1 else 16
    body = pdu[2:]
    if not body or len(body) % (2 + size):
        raise ValueError('bad find information length')
    return [(struct.unpack('<H', body[i:i + 2])[0], uuid_from_bytes(body[i + 2:i + 2 + size]))
            for i in range(0, len(body), 2 + size)]


def parse_handle_value(pdu: bytes):
    """Notification or indication: (handle, value)"""
    if len(pdu) < 3 or pdu[0] not in (NOTIFICATION, INDICATION):
        raise ValueError('bad handle value')
    return struct.unpack('<H', pdu[1:3])[0], pdu[3:]


def chunks(data: bytes, size: int):
    """Split a message into writes of at most size bytes."""
    if size < 1:
        raise ValueError('bad chunk size')
    return [data[i:i + size] for i in range(0, len(data), size)]


def write_size(mtu: int) -> int:
    """Largest value one write carries: min(mtu - 3, 512), as the firmware."""
    return min(mtu - 3, MAX_ATTR)


# -- the ATT client -------------------------------------------------------

class Link:
    """ATT client over a packet socket (anything with send, recv, settimeout)
    and the transport the Device uses (write, read, close)."""

    def __init__(self, sock, want_mtu: int = WANT_MTU, timeout: float = 10):
        self.sock = sock
        self.timeout = timeout
        self.inbox = b''
        self.mtu = DEFAULT_MTU
        self.write_handle = None
        self.notify_handle = None
        self.write_with_response = True
        self._exchange_mtu(want_mtu)
        self._discover()

    # -- plumbing

    def _recv(self, timeout: float):
        """One PDU, or None on timeout."""
        self.sock.settimeout(max(timeout, 0.001))
        try:
            pdu = self.sock.recv(1024)
        except (TimeoutError, BlockingIOError):
            return None
        if not pdu:
            raise ConnectionError('device closed the connection')
        return pdu

    def _async(self, pdu: bytes) -> bool:
        """Handle a PDU that is not a reply to us.  True if it was one."""
        op = pdu[0]
        if op in (NOTIFICATION, INDICATION):
            handle, value = parse_handle_value(pdu)
            if op == INDICATION:
                self.sock.send(confirmation())  # unconfirmed, the device stalls
            if handle == self.notify_handle:
                self.inbox += value
            return True
        if op in _PEER_REQUESTS:
            self.sock.send(error_rsp(op, 0, ATT_REQUEST_NOT_SUPPORTED))
            return True
        return False

    def _request(self, pdu: bytes, reply_op: int) -> bytes:
        """Send a request and return its reply.  Raises AttError on an error
        response; returns the error PDU's decoded failure only via the raise."""
        self.sock.send(pdu)
        deadline = time.monotonic() + self.timeout
        while True:
            rsp = self._recv(deadline - time.monotonic())
            if rsp is None:
                raise TimeoutError(f'no ATT reply to 0x{pdu[0]:02x}')
            if rsp[0] == reply_op:
                return rsp
            if rsp[0] == ERROR_RSP:
                req, handle, code = parse_error(rsp)
                if req == pdu[0]:
                    raise AttError(req, handle, code)
                continue
            self._async(rsp)

    def _request_or_none(self, pdu: bytes, reply_op: int):
        """Like _request, but 'attribute not found' (end of a listing) is None."""
        try:
            return self._request(pdu, reply_op)
        except AttError as e:
            if e.code == ATT_NOT_FOUND:
                return None
            raise

    # -- setup

    def _exchange_mtu(self, want: int):
        server = parse_mtu_rsp(self._request(mtu_req(want), MTU_RSP))
        self.mtu = max(DEFAULT_MTU, min(want, server))

    def _discover(self):
        mine, start = [], 1
        while not mine and start <= 0xffff:
            rsp = self._request_or_none(read_by_group_req(start, 0xffff, PRIMARY_SERVICE), READ_BY_GROUP_RSP)
            if rsp is None:
                break
            services = parse_group_rsp(rsp)
            mine = [s for s in services if s[2] == SERVICE_UUID]
            if services[-1][1] < start:
                raise BleError('service listing does not advance')
            start = services[-1][1] + 1
        if not mine:
            raise BleError('the device does not have the signer service (wrong device, or not paired?)')
        s_start, s_end, _ = mine[0]
        chars, start = [], s_start
        while start <= s_end:
            rsp = self._request_or_none(read_by_type_req(start, s_end, CHARACTERISTIC), READ_BY_TYPE_RSP)
            if rsp is None:
                break
            items = parse_characteristics_rsp(rsp)
            chars += items
            if items[-1][0] < start:
                raise BleError('characteristic listing does not advance')
            start = items[-1][0] + 1
        by_uuid = {c[3]: c for c in chars}
        if WRITE_UUID not in by_uuid or NOTIFY_UUID not in by_uuid:
            raise BleError('the signer service lacks its write or indicate characteristic')
        w, n = by_uuid[WRITE_UUID], by_uuid[NOTIFY_UUID]
        if w[1] & PROP_WRITE:
            self.write_with_response = True
        elif w[1] & PROP_WRITE_NO_RSP:
            self.write_with_response = False
        else:
            raise BleError('the write characteristic cannot be written')
        self.write_handle, self.notify_handle = w[2], n[2]
        if n[1] & PROP_INDICATE:
            mode = 0x0002
        elif n[1] & PROP_NOTIFY:
            mode = 0x0001
        else:
            raise BleError('the output characteristic neither indicates nor notifies')
        # its CCCD lies between its value and the next declaration (or the service end)
        later = [c[0] for c in chars if c[0] > n[0]]
        end = (min(later) - 1) if later else s_end
        cccd = None
        if n[2] < end:
            rsp = self._request_or_none(find_info_req(n[2] + 1, end), FIND_INFO_RSP)
            if rsp is not None:
                cccd = next((h for h, u in parse_find_info_rsp(rsp) if u == CCCD), None)
        if cccd is None:
            raise BleError('no client characteristic configuration for the output characteristic')
        self._request(write_req(cccd, struct.pack('<H', mode)), WRITE_RSP)

    # -- transport (the Device's interface)

    def write(self, data: bytes):
        for part in chunks(data, write_size(self.mtu)):
            if self.write_with_response:
                self._request(write_req(self.write_handle, part), WRITE_RSP)
            else:
                self.sock.send(write_cmd(self.write_handle, part))

    def read(self, timeout: float) -> bytes:
        deadline = time.monotonic() + timeout
        while not self.inbox:
            left = deadline - time.monotonic()
            if left <= 0:
                return b''
            pdu = self._recv(left)
            if pdu is not None:
                self._async(pdu)  # anything else unsolicited is ignored
        data, self.inbox = self.inbox, b''
        return data

    def close(self):
        self.sock.close()


# -- the socket -----------------------------------------------------------

class _SockaddrL2(ctypes.Structure):
    _fields_ = [('family', ctypes.c_ushort), ('psm', ctypes.c_uint16.__ctype_le__),
                ('bdaddr', ctypes.c_ubyte * 6), ('cid', ctypes.c_uint16.__ctype_le__),
                ('bdaddr_type', ctypes.c_ubyte)]


def sockaddr_l2(address: str, address_type: int, cid: int = ATT_CID) -> _SockaddrL2:
    """struct sockaddr_l2 for ctypes: the address bytes are reversed."""
    sa = _SockaddrL2()
    sa.family = socket.AF_BLUETOOTH
    sa.psm = 0
    sa.bdaddr = (ctypes.c_ubyte * 6)(*bytes(int(p, 16) for p in address.split(':'))[::-1])
    sa.cid = cid
    sa.bdaddr_type = address_type
    return sa


def _ctypes_connect(sock, address: str, address_type: int, timeout: float):
    """bind and connect through libc, for Pythons whose socket module has no
    cid / address-type fields for L2CAP (before 3.14)."""
    libc = ctypes.CDLL(None, use_errno=True)
    any_addr = sockaddr_l2('00:00:00:00:00:00', BDADDR_LE_PUBLIC)
    sock.setblocking(False)
    if libc.bind(sock.fileno(), ctypes.byref(any_addr), ctypes.sizeof(any_addr)) != 0:
        raise OSError(ctypes.get_errno(), 'bind failed')
    dst = sockaddr_l2(address, address_type)
    if libc.connect(sock.fileno(), ctypes.byref(dst), ctypes.sizeof(dst)) != 0:
        err = ctypes.get_errno()
        if err != errno.EINPROGRESS:
            raise OSError(err, 'connect failed')
        _, w, _ = select.select([], [sock], [], timeout)
        if not w:
            raise TimeoutError('timed out connecting to the device')
        err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if err:
            raise OSError(err, 'connect failed')


def open_att_socket(address: str, address_type: str = 'random', security: int = BT_SECURITY_HIGH,
                    timeout: float = 20):
    """A connected, encrypted L2CAP socket on the ATT channel.

    BT_SECURITY is set before connecting so the kernel starts encryption with
    the bonded key (it fails the connect if there is none).  The default
    level, high, needs the authenticated key that numeric comparison gives;
    pass BT_SECURITY_MEDIUM to accept an unauthenticated one (the firmware
    would still refuse its writes)."""
    atype = {'public': BDADDR_LE_PUBLIC, 'random': BDADDR_LE_RANDOM}[address_type]
    sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_SEQPACKET, socket.BTPROTO_L2CAP)
    try:
        sock.setsockopt(SOL_BLUETOOTH, BT_SECURITY, struct.pack('BB', security, 0))
        sock.settimeout(timeout)
        try:
            # Python 3.14 and later take (bdaddr, psm, cid, bdaddr_type)
            sock.bind(('00:00:00:00:00:00', 0, ATT_CID, BDADDR_LE_PUBLIC))
            sock.connect((address, 0, ATT_CID, atype))
        except (TypeError, ValueError):
            sock.close()
            sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_SEQPACKET, socket.BTPROTO_L2CAP)
            sock.setsockopt(SOL_BLUETOOTH, BT_SECURITY, struct.pack('BB', security, 0))
            _ctypes_connect(sock, address, atype, timeout)
        sock.settimeout(None)
        return sock
    except BaseException:
        sock.close()
        raise


def connect(address: str, address_type: str = 'random', **kw) -> Link:
    sock = open_att_socket(address, address_type, **kw)
    try:
        return Link(sock)
    except BaseException:
        sock.close()
        raise
