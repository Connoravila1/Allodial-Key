"""Minimal CBOR (RFC 8949) for the device RPC and for statements.

encode() always writes the shortest form and definite lengths, and sorts
map keys by their encoded bytes, so it produces the deterministic encoding
statements require.  decode() is a general reader for RPC replies;
statements are read by the strict reader in statement.py instead.
"""


class CborError(ValueError):
    pass


def _head(major: int, arg: int) -> bytes:
    if arg < 0:
        raise CborError('negative length')
    if arg < 24:
        return bytes([major << 5 | arg])
    for ai, n in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if arg < (1 << (8 * n)):
            return bytes([major << 5 | ai]) + arg.to_bytes(n, 'big')
    raise CborError('integer too large')


def encode(obj) -> bytes:
    if obj is False:
        return b'\xf4'
    if obj is True:
        return b'\xf5'
    if obj is None:
        return b'\xf6'
    if isinstance(obj, int):
        return _head(0, obj) if obj >= 0 else _head(1, -1 - obj)
    if isinstance(obj, (bytes, bytearray)):
        return _head(2, len(obj)) + bytes(obj)
    if isinstance(obj, str):
        b = obj.encode('utf-8')
        return _head(3, len(b)) + b
    if isinstance(obj, (list, tuple)):
        return _head(4, len(obj)) + b''.join(encode(x) for x in obj)
    if isinstance(obj, dict):
        items = sorted((encode(k), encode(v)) for k, v in obj.items())
        keys = [k for k, _ in items]
        if len(set(keys)) != len(keys):
            raise CborError('duplicate map key')
        return _head(5, len(items)) + b''.join(k + v for k, v in items)
    raise CborError(f'cannot encode {type(obj).__name__}')


class _Reader:
    def __init__(self, data: bytes, pos: int = 0):
        self.data = data
        self.pos = pos

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise EOFError('truncated')
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def item(self, depth=0):
        if depth > 16:
            raise CborError('too deep')
        ib = self.take(1)[0]
        major, ai = ib >> 5, ib & 0x1F
        if major == 7:
            if ai == 20:
                return False
            if ai == 21:
                return True
            if ai in (22, 23):
                return None
            if ai == 25:
                self.take(2)
                raise CborError('half floats not supported')
            if ai == 26:
                import struct
                return struct.unpack('>f', self.take(4))[0]
            if ai == 27:
                import struct
                return struct.unpack('>d', self.take(8))[0]
            raise CborError('unsupported simple value')
        if ai < 24:
            arg = ai
        elif ai in (24, 25, 26, 27):
            arg = int.from_bytes(self.take(1 << (ai - 24)), 'big')
        else:
            raise CborError('indefinite or reserved length')
        if major == 0:
            return arg
        if major == 1:
            return -1 - arg
        if major == 2:
            return self.take(arg)
        if major == 3:
            return self.take(arg).decode('utf-8')
        if major == 4:
            return [self.item(depth + 1) for _ in range(arg)]
        if major == 5:
            out = {}
            for _ in range(arg):
                k = self.item(depth + 1)
                if isinstance(k, (list, dict)):
                    raise CborError('unhashable key')
                out[k] = self.item(depth + 1)
            return out
        if major == 6:
            return self.item(depth + 1)  # ignore tags in RPC replies
        raise CborError('bad major type')


def decode(data: bytes):
    r = _Reader(data)
    v = r.item()
    if r.pos != len(data):
        raise CborError('trailing bytes')
    return v


def decode_prefix(data: bytes):
    """Decode one item from the start of data; returns (item, bytes used).
    Raises EOFError if data holds only part of an item."""
    r = _Reader(data)
    v = r.item()
    return v, r.pos
