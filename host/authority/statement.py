"""Statements: intents and grants.

This is a second, independent implementation of the rules in
main/authority_statement.c (written separately from it, so tests can run
the two against each other).  See docs/AUTHORITY.md for the format.
"""

import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from . import cbor
from .secp import tagged_hash

STATEMENT_TAG = 'authority/v0/statement'
MAX_LEN = 1024

INTENT, GRANT = 1, 2
CAVEAT_MAX, CAVEAT_EQ, CAVEAT_ONEOF = 1, 2, 3

CONTEXT_RE = re.compile(r'[a-z0-9._:/@-]{1,64}')
ACTION_RE = re.compile(r'[a-z0-9._-]{1,32}')
DECIMAL_RE = re.compile(r'(0|[1-9][0-9]{0,18})')
TIME_MAX = 0xFFFFFFFFFF
INDEX_MAX = 0x7FFFFFFF


class StatementError(ValueError):
    pass


def statement_id(data: bytes) -> bytes:
    """The 32 bytes that are signed, and the statement's identifier."""
    return tagged_hash(STATEMENT_TAG, data)


def _display_ok(s: str, lo: int, hi: int) -> bool:
    if not lo <= len(s) <= hi:
        return False
    if any(not 0x20 <= ord(c) <= 0x7E for c in s):
        return False
    if s and (s[0] == ' ' or s[-1] == ' ' or '  ' in s):
        return False
    return True


@dataclass
class Caveat:
    op: int
    field: str
    value: object  # int for MAX, str for EQ, list of str for ONEOF

    def to_cbor(self):
        return [self.op, self.field, self.value]

    def allows(self, fields: dict) -> bool:
        if self.field not in fields:
            return False
        v = fields[self.field]
        if self.op == CAVEAT_MAX:
            return bool(DECIMAL_RE.fullmatch(v)) and int(v) <= self.value
        if self.op == CAVEAT_EQ:
            return v == self.value
        if self.op == CAVEAT_ONEOF:
            return v in self.value
        return False

    def describe(self) -> str:
        if self.op == CAVEAT_MAX:
            return f'{self.field} <= {self.value}'
        if self.op == CAVEAT_EQ:
            return f'{self.field} == {self.value!r}'
        return f'{self.field} in {self.value!r}'


@dataclass
class Intent:
    context: str
    action: str
    fields: List[Tuple[str, str]] = field(default_factory=list)
    key_index: int = 0
    expires: Optional[int] = None
    nonce: Optional[bytes] = None
    type: int = INTENT

    def to_map(self):
        m = {0: INTENT, 1: self.context, 2: self.key_index, 3: self.action}
        if self.fields:
            m[4] = [list(p) for p in self.fields]
        if self.expires is not None:
            m[5] = self.expires
        if self.nonce is not None:
            m[6] = self.nonce
        return m

    def encode(self) -> bytes:
        data = cbor.encode(self.to_map())
        parse(data, allow_parent=True)  # never emit something the rules reject
        return data

    def field_dict(self):
        return dict(self.fields)


@dataclass
class Grant:
    context: str
    delegate: bytes
    name: str
    actions: List[str]
    expires: int
    caveats: List[Caveat] = field(default_factory=list)
    depth: int = 0
    key_index: int = 0
    parent: Optional[bytes] = None
    type: int = GRANT

    def to_map(self):
        m = {0: GRANT, 1: self.context, 2: self.key_index, 3: self.delegate, 4: self.name, 5: list(self.actions)}
        if self.caveats:
            m[6] = [c.to_cbor() for c in self.caveats]
        m[7] = self.expires
        if self.depth:
            m[8] = self.depth
        if self.parent is not None:
            m[9] = self.parent
        return m

    def encode(self) -> bytes:
        data = cbor.encode(self.to_map())
        parse(data, allow_parent=True)
        return data


# ---- strict reader -------------------------------------------------------

class _Strict:
    """Reads only the canonical subset: uint, bytes, text, array, map; shortest heads."""

    def __init__(self, data: bytes):
        self.d = data
        self.i = 0

    def head(self):
        if self.i >= len(self.d):
            raise StatementError('truncated')
        ib = self.d[self.i]
        self.i += 1
        major, ai = ib >> 5, ib & 0x1F
        if major not in (0, 2, 3, 4, 5):
            raise StatementError('type not allowed')
        if ai < 24:
            return major, ai
        if ai > 27:
            raise StatementError('indefinite or reserved')
        n = 1 << (ai - 24)
        if self.i + n > len(self.d):
            raise StatementError('truncated')
        v = int.from_bytes(self.d[self.i:self.i + n], 'big')
        self.i += n
        if v < (24 if n == 1 else 1 << (4 * n)):
            raise StatementError('not shortest form')
        return major, v

    def uint(self):
        m, v = self.head()
        if m != 0:
            raise StatementError('expected uint')
        return v

    def raw(self, major):
        m, n = self.head()
        if m != major or self.i + n > len(self.d):
            raise StatementError('expected string')
        b = self.d[self.i:self.i + n]
        self.i += n
        return b

    def bytes_(self, lo, hi):
        b = self.raw(2)
        if not lo <= len(b) <= hi:
            raise StatementError('bad byte length')
        return bytes(b)

    def text(self, kind, lo=1, hi=64):
        b = self.raw(3)
        try:
            s = b.decode('ascii')
        except UnicodeDecodeError:
            raise StatementError('non-ascii text')
        if kind == 'context':
            ok = CONTEXT_RE.fullmatch(s) is not None
        elif kind == 'action':
            ok = ACTION_RE.fullmatch(s) is not None
        elif kind == 'label':
            # No ':' in labels: the screen shows "label:\nvalue", so a label
            # must not be able to fake that boundary
            ok = _display_ok(s, lo, hi) and ':' not in s
        else:
            ok = _display_ok(s, lo, hi)
        if not ok:
            raise StatementError(f'bad {kind} text')
        return s

    def array(self, lo, hi):
        m, n = self.head()
        if m != 4 or not lo <= n <= hi:
            raise StatementError('bad array')
        return n


def parse(data: bytes, allow_parent: bool = True):
    """Parse a statement, enforcing every rule the device enforces."""
    if not isinstance(data, (bytes, bytearray)) or not 0 < len(data) <= MAX_LEN:
        raise StatementError('bad length')
    r = _Strict(bytes(data))
    m, nkeys = r.head()
    if m != 5 or not 3 <= nkeys <= 16:
        raise StatementError('not a statement')

    if r.uint() != 0:
        raise StatementError('bad type key')
    typ = r.uint()
    if typ not in (INTENT, GRANT):
        raise StatementError('unknown type')
    if r.uint() != 1:
        raise StatementError('bad context key')
    context = r.text('context')
    if r.uint() != 2:
        raise StatementError('bad index key')
    key_index = r.uint()
    if key_index > INDEX_MAX:
        raise StatementError('bad key index')

    vals = {}
    prev = 2
    for _ in range(nkeys - 3):
        k = r.uint()
        if k <= prev or k > 31:
            raise StatementError('bad key order')
        prev = k
        if typ == INTENT:
            if k == 3:
                vals[k] = r.text('action')
            elif k == 4:
                n = r.array(1, 10)
                pairs = []
                for _ in range(n):
                    if r.array(2, 2) != 2:
                        raise StatementError('bad field')
                    pairs.append((r.text('label', 1, 20), r.text('display', 1, 64)))
                if len({p[0] for p in pairs}) != len(pairs):
                    raise StatementError('duplicate field')
                vals[k] = pairs
            elif k == 5:
                v = r.uint()
                if not 0 < v <= TIME_MAX:
                    raise StatementError('bad expiry')
                vals[k] = v
            elif k == 6:
                vals[k] = r.bytes_(8, 64)
            else:
                raise StatementError('unknown key')
        else:
            if k == 3:
                vals[k] = r.bytes_(32, 32)
            elif k == 4:
                vals[k] = r.text('display', 1, 32)
            elif k == 5:
                n = r.array(1, 8)
                acts = [r.text('action') for _ in range(n)]
                if len(set(acts)) != len(acts):
                    raise StatementError('duplicate action')
                vals[k] = acts
            elif k == 6:
                n = r.array(1, 8)
                cavs = []
                for _ in range(n):
                    if r.array(3, 3) != 3:
                        raise StatementError('bad caveat')
                    op = r.uint()
                    fld = r.text('label', 1, 20)
                    if op == CAVEAT_MAX:
                        val = r.uint()
                    elif op == CAVEAT_EQ:
                        val = r.text('display', 1, 64)
                    elif op == CAVEAT_ONEOF:
                        m2 = r.array(2, 8)
                        val = [r.text('display', 1, 64) for _ in range(m2)]
                        if len(set(val)) != len(val):
                            raise StatementError('duplicate caveat value')
                    else:
                        raise StatementError('unknown caveat')
                    cavs.append(Caveat(op, fld, val))
                vals[k] = cavs
            elif k == 7:
                v = r.uint()
                if not 0 < v <= TIME_MAX:
                    raise StatementError('bad expiry')
                vals[k] = v
            elif k == 8:
                v = r.uint()
                if not 1 <= v <= 3:
                    raise StatementError('bad depth')
                vals[k] = v
            elif k == 9:
                if not allow_parent:
                    raise StatementError('parent not allowed')
                vals[k] = r.bytes_(32, 32)
            else:
                raise StatementError('unknown key')

    if r.i != len(r.d):
        raise StatementError('trailing bytes')

    if typ == INTENT:
        if 3 not in vals:
            raise StatementError('missing action')
        return Intent(context=context, key_index=key_index, action=vals[3], fields=vals.get(4, []),
                      expires=vals.get(5), nonce=vals.get(6))
    for k in (3, 4, 5, 7):
        if k not in vals:
            raise StatementError('missing grant field')
    return Grant(context=context, key_index=key_index, delegate=vals[3], name=vals[4], actions=vals[5],
                 caveats=vals.get(6, []), expires=vals[7], depth=vals.get(8, 0), parent=vals.get(9))
