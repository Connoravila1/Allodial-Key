"""Where the computer keeps its secrets: the OS login keyring, or plain files.

Two secrets live on the computer: the everyday branch of each wallet (chain
code and private key, JSON) and the holder secrets that unlock the device (32
bytes each, by holder id).  A store keeps them by (kind, name):

  kind 'everyday'  name '0', '1', ...      the wallet number; the value is the JSON of everyday-N.json
                   name '0-3'              a wallet's branches kept for a generation (several seeds, cli.py)
  kind 'holder'    name 32 hex characters  the holder id; the value is the 32 secret bytes

  put(kind, name, data)     durable: returns only when the value can be read back
  get(kind, name)           the bytes, or None
  delete(kind, name)
  names(kind)               the names held

  KeyringStore   the default: the freedesktop Secret Service (gnome-keyring, KWallet) on the session
                 bus, through the small D-Bus client below.  Standard library only.
  FileStore      files in a directory, as before: everyday-N.json and holder-secrets.json (0600 in a
                 0700 directory, every write atomic).  `--holder-home DIR` is a FileStore.

The keyring is never silently replaced by files: when it cannot be used, SecretStoreError says so and
names `--store files`.

D-Bus subset.  A unix socket from $DBUS_SESSION_BUS_ADDRESS (unix:path= or unix:abstract=), SASL EXTERNAL
with the uid, Hello; little-endian messages with the types y b u i s o g a v ( ) { }; method calls with
replies and error replies; the Prompt.Completed signal.  Secret Service: OpenSession("plain") (any process
of this user can already ask the keyring for an item, so encrypting the hop to it adds nothing), the
default collection (/org/freedesktop/secrets/aliases/default), Unlock and its prompt, CreateItem with
replace, SearchItems, GetSecret, Delete.  Items carry the attributes application, kind and name.
"""

import collections
import json
import os
import re
import socket
import struct
import time
import urllib.parse

from .holder_store import HolderFile, HolderFileError

APPLICATION = 'allodial-key'
KINDS = ('everyday', 'holder')
HINT = 'use --store files (or AUTHORITY_STORE=files) to keep the secrets in --home instead'


class SecretStoreError(ValueError):
    pass


# -- D-Bus marshalling (little-endian) -------------------------------------------------------------

_ALIGN = {'y': 1, 'b': 4, 'i': 4, 'u': 4, 's': 4, 'o': 4, 'g': 1, 'a': 4, 'v': 1, '(': 8, '{': 8}


def split_types(sig: str) -> list:
    """The complete types of a signature: 'sa{sv}(oayays)' -> ['s', 'a{sv}', '(oayays)']."""
    out, i = [], 0
    while i < len(sig):
        j = _type_end(sig, i)
        out.append(sig[i:j])
        i = j
    return out


def _type_end(sig: str, i: int) -> int:
    c = sig[i]
    if c == 'a':
        return _type_end(sig, i + 1)
    if c in '({':
        close = ')' if c == '(' else '}'
        depth, j = 0, i
        while j < len(sig):
            if sig[j] in '({':
                depth += 1
            elif sig[j] in ')}':
                depth -= 1
                if depth == 0:
                    return j + 1
            j += 1
        raise ValueError(f'unbalanced signature {sig!r} (no {close})')
    if c in 'ybiusogv':
        return i + 1
    raise ValueError(f'unsupported type {c!r} in {sig!r}')


class Writer:
    def __init__(self):
        self.buf = bytearray()

    def align(self, n: int):
        self.buf += b'\0' * (-len(self.buf) % n)

    def write(self, t: str, v):
        """Append value v of complete type t.  Variants are (signature, value); structs tuples;
        a{kv} arrays dicts; ay bytes."""
        c = t[0]
        self.align(_ALIGN[c])
        if c == 'y':
            self.buf.append(v)
        elif c == 'b':
            self.buf += struct.pack('<I', 1 if v else 0)
        elif c == 'u':
            self.buf += struct.pack('<I', v)
        elif c == 'i':
            self.buf += struct.pack('<i', v)
        elif c in 'so':
            b = v.encode()
            if b'\0' in b:
                raise ValueError('a string cannot contain NUL')
            self.buf += struct.pack('<I', len(b)) + b + b'\0'
        elif c == 'g':
            b = v.encode()
            self.buf += bytes([len(b)]) + b + b'\0'
        elif c == 'v':
            sig, val = v
            self.write('g', sig)
            self.write(sig, val)
        elif c == 'a':
            el = t[1:]
            if el == 'y':
                self.buf += struct.pack('<I', len(v)) + bytes(v)
                return
            items = list(v.items()) if isinstance(v, dict) else list(v)
            at = len(self.buf)
            self.buf += b'\0\0\0\0'
            self.align(_ALIGN[el[0]])           # padding before the first element, even if empty
            start = len(self.buf)
            for item in items:
                self.write(el, item)
            self.buf[at:at + 4] = struct.pack('<I', len(self.buf) - start)
        elif c == '(':
            members = split_types(t[1:-1])
            if len(members) != len(v):
                raise ValueError('struct length does not match its signature')
            for m, x in zip(members, v):
                self.write(m, x)
        elif c == '{':
            k, val = split_types(t[1:-1])
            self.write(k, v[0])
            self.write(val, v[1])
        else:
            raise ValueError(f'cannot write {t!r}')


def marshal(sig: str, values) -> bytes:
    types = split_types(sig)
    if len(types) != len(values):
        raise ValueError('wrong number of values for the signature')
    w = Writer()
    for t, v in zip(types, values):
        w.write(t, v)
    return bytes(w.buf)


class Reader:
    def __init__(self, data: bytes, pos: int = 0):
        self.data, self.pos = data, pos

    def align(self, n: int):
        self.pos += -self.pos % n

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError('message ends early')
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def read(self, t: str):
        c = t[0]
        self.align(_ALIGN[c])
        if c == 'y':
            return self.take(1)[0]
        if c == 'b':
            return struct.unpack('<I', self.take(4))[0] != 0
        if c == 'u':
            return struct.unpack('<I', self.take(4))[0]
        if c == 'i':
            return struct.unpack('<i', self.take(4))[0]
        if c in 'so':
            n = struct.unpack('<I', self.take(4))[0]
            s = self.take(n + 1)
            if s[-1] != 0:
                raise ValueError('string is not NUL terminated')
            return s[:-1].decode()
        if c == 'g':
            n = self.take(1)[0]
            s = self.take(n + 1)
            if s[-1] != 0:
                raise ValueError('signature is not NUL terminated')
            return s[:-1].decode()
        if c == 'v':
            sig = self.read('g')
            if len(split_types(sig)) != 1:
                raise ValueError('a variant holds one value')
            return self.read(sig)               # the value only: the signature is dropped
        if c == 'a':
            el = t[1:]
            n = struct.unpack('<I', self.take(4))[0]
            if n > 1 << 26:
                raise ValueError('array too long')
            if el == 'y':
                return self.take(n)
            self.align(_ALIGN[el[0]])
            end = self.pos + n
            if end > len(self.data):
                raise ValueError('message ends early')
            out = []
            while self.pos < end:
                out.append(self.read(el))
            if self.pos != end:
                raise ValueError('array length does not match its elements')
            return dict(out) if el[0] == '{' else out
        if c == '(':
            return tuple(self.read(m) for m in split_types(t[1:-1]))
        if c == '{':
            k, v = split_types(t[1:-1])
            return (self.read(k), self.read(v))
        raise ValueError(f'cannot read {t!r}')


def unmarshal(sig: str, data: bytes) -> list:
    r = Reader(data)
    return [r.read(t) for t in split_types(sig)]


METHOD_CALL, METHOD_RETURN, ERROR, SIGNAL = 1, 2, 3, 4
PATH, INTERFACE, MEMBER, ERROR_NAME, REPLY_SERIAL, DESTINATION, SENDER, SIGNATURE = range(1, 9)
_FIELD_TYPE = {PATH: 'o', INTERFACE: 's', MEMBER: 's', ERROR_NAME: 's', REPLY_SERIAL: 'u', DESTINATION: 's',
               SENDER: 's', SIGNATURE: 'g'}


def encode_message(mtype: int, serial: int, fields: dict, sig: str = '', args=(), flags: int = 0) -> bytes:
    """A whole message.  `fields` maps header field codes (PATH, MEMBER, ...) to values."""
    body = marshal(sig, args) if sig else b''
    fl = dict(fields)
    if sig:
        fl[SIGNATURE] = sig
    w = Writer()
    w.buf += bytes([ord('l'), mtype, flags, 1]) + struct.pack('<II', len(body), serial)
    w.write('a(yv)', [(code, (_FIELD_TYPE[code], val)) for code, val in sorted(fl.items())])
    w.align(8)
    return bytes(w.buf) + body


def decode_message(data: bytes):
    """(type, serial, fields, body values) of a whole message."""
    if data[:1] != b'l':
        raise ValueError('only little-endian messages are supported')
    mtype, flags, version = data[1], data[2], data[3]
    if version != 1:
        raise ValueError('bad D-Bus protocol version')
    blen, serial = struct.unpack('<II', data[4:12])
    r = Reader(data, 12)
    fields = dict(r.read('a(yv)'))
    r.align(8)
    body = data[r.pos:]
    if len(body) != blen:
        raise ValueError('body length does not match the header')
    sig = fields.get(SIGNATURE, '')
    return mtype, serial, fields, (unmarshal(sig, body) if sig else [])


def message_length(prefix: bytes) -> int:
    """Total length of a message from its first 16 bytes."""
    blen = struct.unpack('<I', prefix[4:8])[0]
    flen = struct.unpack('<I', prefix[12:16])[0]
    return 16 + flen + (-(16 + flen) % 8) + blen


# -- D-Bus connection --------------------------------------------------------------------------------

class DBusError(Exception):
    def __init__(self, name: str, text: str = ''):
        super().__init__(f'{name}: {text}' if text else name)
        self.name, self.text = name, text


def session_bus_socket_address(env: str):
    """The socket address (a path, or bytes for an abstract socket) in a D-Bus address string."""
    for entry in env.split(';'):
        kind, _, opts = entry.partition(':')
        if kind != 'unix':
            continue
        kv = {}
        for o in opts.split(','):
            k, _, v = o.partition('=')
            kv[k] = urllib.parse.unquote_to_bytes(v)
        if 'path' in kv:
            return os.fsdecode(kv['path'])
        if 'abstract' in kv:
            return b'\0' + kv['abstract']
    raise SecretStoreError(f'no unix socket in DBUS_SESSION_BUS_ADDRESS={env!r}')


class Connection:
    def __init__(self, address: str, timeout: float = 30):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.timeout = timeout
        self.serial = 0
        self.signals = collections.deque()
        try:
            self.sock.connect(session_bus_socket_address(address))
            self._auth()
            self.call('org.freedesktop.DBus', '/org/freedesktop/DBus', 'org.freedesktop.DBus', 'Hello')
        except BaseException:
            self.close()
            raise

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def _recv(self, n: int) -> bytes:
        out = b''
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise SecretStoreError('the session bus closed the connection')
            out += chunk
        return out

    def _auth(self):
        uid = str(os.getuid()).encode().hex()
        self.sock.sendall(b'\0AUTH EXTERNAL ' + uid.encode() + b'\r\n')
        line = b''
        while not line.endswith(b'\r\n'):
            line += self._recv(1)
            if len(line) > 512:
                raise SecretStoreError('bad reply from the session bus during authentication')
        if not line.startswith(b'OK '):
            raise SecretStoreError(f'the session bus refused authentication: {line.strip().decode(errors="replace")}')
        self.sock.sendall(b'BEGIN\r\n')

    def _read_message(self):
        prefix = self._recv(16)
        try:
            total = message_length(prefix)
            if total > 1 << 27:
                raise ValueError('message too long')
            return decode_message(prefix + self._recv(total - 16))
        except (ValueError, struct.error) as e:
            raise SecretStoreError(f'bad message from the session bus: {e}')

    def call(self, dest, path, iface, member, sig='', args=()):
        """Call a method and return the reply's values; DBusError for an error reply."""
        self.serial += 1
        serial = self.serial
        fields = {PATH: path, MEMBER: member, DESTINATION: dest}
        if iface:
            fields[INTERFACE] = iface
        self.sock.sendall(encode_message(METHOD_CALL, serial, fields, sig, args))
        while True:
            mtype, _, f, body = self._read_message()
            if mtype == SIGNAL:
                self.signals.append((f, body))
            elif f.get(REPLY_SERIAL) == serial:
                if mtype == METHOD_RETURN:
                    return body
                if mtype == ERROR:
                    raise DBusError(f.get(ERROR_NAME, 'error'), body[0] if body and isinstance(body[0], str) else '')

    def wait_signal(self, path: str, iface: str, member: str, timeout: float):
        """The body of the next such signal, or None on timeout."""
        deadline = time.monotonic() + timeout
        while True:
            for i, (f, body) in enumerate(self.signals):
                if f.get(PATH) == path and f.get(INTERFACE) == iface and f.get(MEMBER) == member:
                    del self.signals[i]
                    return body
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            self.sock.settimeout(left)
            try:
                mtype, _, f, body = self._read_message()
            except socket.timeout:
                return None
            finally:
                self.sock.settimeout(self.timeout)
            if mtype == SIGNAL:
                self.signals.append((f, body))


# -- Secret Service ----------------------------------------------------------------------------------

BUS = 'org.freedesktop.secrets'
SERVICE_PATH = '/org/freedesktop/secrets'
COLLECTION_PATH = '/org/freedesktop/secrets/aliases/default'
I_SERVICE = 'org.freedesktop.Secret.Service'
I_COLLECTION = 'org.freedesktop.Secret.Collection'
I_ITEM = 'org.freedesktop.Secret.Item'
I_PROMPT = 'org.freedesktop.Secret.Prompt'
I_PROPS = 'org.freedesktop.DBus.Properties'
NO_PROMPT = '/'


class SecretService:
    """One session with the default collection of the Secret Service."""

    def __init__(self, address: str, prompt_timeout: float = 120):
        self.prompt_timeout = prompt_timeout
        self.conn = Connection(address)
        try:
            out, self.session = self.conn.call(BUS, SERVICE_PATH, I_SERVICE, 'OpenSession', 'sv', ('plain', ('s', '')))
            self.conn.call('org.freedesktop.DBus', '/org/freedesktop/DBus', 'org.freedesktop.DBus', 'AddMatch', 's',
                           ("type='signal',interface='org.freedesktop.Secret.Prompt',member='Completed'",))
            self._unlock([COLLECTION_PATH])
        except BaseException:
            self.close()
            raise

    def close(self):
        try:
            if getattr(self, 'session', None):
                self.conn.call(BUS, self.session, 'org.freedesktop.Secret.Session', 'Close')
        except (DBusError, OSError, SecretStoreError):
            pass
        self.conn.close()

    def _prompt(self, path: str):
        """Run a prompt and wait for it; the result value, or SecretStoreError if dismissed or too slow."""
        if path == NO_PROMPT:
            return None
        self.conn.call(BUS, path, I_PROMPT, 'Prompt', 's', ('',))
        body = self.conn.wait_signal(path, I_PROMPT, 'Completed', self.prompt_timeout)
        if body is None:
            raise SecretStoreError(f'the keyring prompt was not answered within {self.prompt_timeout:.0f} seconds')
        dismissed, result = body
        if dismissed:
            raise SecretStoreError('the keyring prompt was dismissed')
        return result

    def _unlock(self, paths: list):
        locked = [p for p in paths if self.conn.call(BUS, p, I_PROPS, 'Get', 'ss', (I_COLLECTION if p == COLLECTION_PATH
                                                                              else I_ITEM, 'Locked'))[0]]
        if locked:
            _, prompt = self.conn.call(BUS, SERVICE_PATH, I_SERVICE, 'Unlock', 'ao', (locked,))
            self._prompt(prompt)
            for p in locked:
                if self.conn.call(BUS, p, I_PROPS, 'Get', 'ss', (I_COLLECTION if p == COLLECTION_PATH
                                                                  else I_ITEM, 'Locked'))[0]:
                    raise SecretStoreError('the keyring is still locked')

    def search(self, attrs: dict) -> list:
        items = self.conn.call(BUS, COLLECTION_PATH, I_COLLECTION, 'SearchItems', 'a{ss}', (attrs,))[0]
        self._unlock(items)
        return items

    def attributes(self, item: str) -> dict:
        return self.conn.call(BUS, item, I_PROPS, 'Get', 'ss', (I_ITEM, 'Attributes'))[0]

    def get_secret(self, item: str) -> bytes:
        _, _, value, _ = self.conn.call(BUS, item, I_ITEM, 'GetSecret', 'o', (self.session,))[0]
        return bytes(value)

    def create(self, label: str, attrs: dict, value: bytes, content_type: str):
        props = {'org.freedesktop.Secret.Item.Label': ('s', label),
                 'org.freedesktop.Secret.Item.Attributes': ('a{ss}', attrs)}
        item, prompt = self.conn.call(BUS, COLLECTION_PATH, I_COLLECTION, 'CreateItem', 'a{sv}(oayays)b',
                                      (props, (self.session, b'', value, content_type), True))
        if item == NO_PROMPT:
            item = self._prompt(prompt)
        else:
            self._prompt(prompt)
        return item

    def delete(self, item: str):
        self._prompt(self.conn.call(BUS, item, I_ITEM, 'Delete')[0])


# -- the stores --------------------------------------------------------------------------------------

_NAME = {'everyday': re.compile(r'[0-9]{1,10}(-[0-9]{1,10})?'), 'holder': re.compile(r'[0-9a-f]{32}')}


def check_kind_name(kind: str, name: str):
    if kind not in KINDS:
        raise SecretStoreError(f'unknown kind {kind!r}')
    if not _NAME[kind].fullmatch(name):
        raise SecretStoreError(f'bad {kind} name {name!r}')


class KeyringStore:
    def __init__(self, application: str = APPLICATION, address=None, prompt_timeout: float = 120):
        self.application = application
        self.address = address
        self.prompt_timeout = prompt_timeout

    def describe(self) -> str:
        return 'the OS login keyring'

    def _open(self) -> SecretService:
        address = self.address or os.environ.get('DBUS_SESSION_BUS_ADDRESS')
        try:
            if not address:
                raise SecretStoreError('there is no session bus (DBUS_SESSION_BUS_ADDRESS is not set)')
            try:
                return SecretService(address, self.prompt_timeout)
            except DBusError as e:
                raise SecretStoreError(f'no Secret Service on the session bus ({e})')
            except (OSError, ValueError) as e:
                raise SecretStoreError(f'cannot reach the session bus ({e})')
        except SecretStoreError as e:
            if HINT in str(e):
                raise
            raise SecretStoreError(f'the OS keyring is unavailable: {e}; {HINT}') from None

    def _op(self, fn):
        svc = self._open()
        try:
            return fn(svc)
        except DBusError as e:
            raise SecretStoreError(f'the keyring refused: {e}; {HINT}') from None
        except (OSError, ValueError) as e:
            raise SecretStoreError(f'the keyring failed: {e}; {HINT}') from None
        except SecretStoreError as e:
            if HINT in str(e):
                raise
            raise SecretStoreError(f'{e}; {HINT}') from None
        finally:
            svc.close()

    def _attrs(self, kind, name=None) -> dict:
        a = {'application': self.application, 'kind': kind}
        if name is not None:
            a['name'] = name
        return a

    def _find(self, svc, kind, name) -> list:
        # the keyring may add attributes of its own (xdg:schema); ours must all match, so only our items are touched
        want = self._attrs(kind, name)
        return [i for i in svc.search(want) if want.items() <= svc.attributes(i).items()]

    def get(self, kind: str, name: str):
        check_kind_name(kind, name)

        def f(svc):
            items = self._find(svc, kind, name)
            return svc.get_secret(items[0]) if items else None
        return self._op(f)

    def put(self, kind: str, name: str, data: bytes):
        """Store, then read the value back and compare: raises unless the keyring returns the same bytes."""
        check_kind_name(kind, name)
        data = bytes(data)
        label = (f'Allodial Key everyday key (wallet {name})' if kind == 'everyday'
                 else f'Allodial Key holder secret {name[:8]}')
        ctype = 'application/json' if kind == 'everyday' else 'application/octet-stream'

        def f(svc):
            item = svc.create(label, self._attrs(kind, name), data, ctype)
            back = svc.get_secret(item)
            if back != data:
                raise SecretStoreError(f'the keyring did not keep the {kind} secret {name} exactly '
                                       '(read-back differs)')
        self._op(f)

    def delete(self, kind: str, name: str):
        check_kind_name(kind, name)

        def f(svc):
            for item in self._find(svc, kind, name):
                svc.delete(item)
        self._op(f)

    def names(self, kind: str) -> list:
        if kind not in KINDS:
            raise SecretStoreError(f'unknown kind {kind!r}')

        def f(svc):
            out = []
            for item in svc.search(self._attrs(kind)):
                a = svc.attributes(item)
                if a.get('application') == self.application and a.get('kind') == kind and 'name' in a:
                    out.append(a['name'])
            return sorted(out)
        return self._op(f)


class FileStore:
    """Files in a directory, byte for byte as before: everyday-N.json, and holder-secrets.json."""

    HOLDERS = 'holder-secrets.json'
    _EVERYDAY = re.compile(r'everyday-([0-9]{1,10}(?:-[0-9]{1,10})?)\.json')

    @staticmethod
    def _everyday_name(name: str) -> str:
        return '-'.join(str(int(x)) for x in name.split('-'))

    def __init__(self, directory: str):
        self.dir = directory

    def describe(self) -> str:
        return f'files in {self.dir}'

    def _file(self, name: str) -> str:
        return os.path.join(self.dir, name)

    def holders(self) -> HolderFile:
        return HolderFile(self._file(self.HOLDERS))

    def get(self, kind: str, name: str):
        check_kind_name(kind, name)
        if kind == 'holder':
            try:
                return self.holders().get(bytes.fromhex(name))
            except HolderFileError as e:
                raise SecretStoreError(str(e))
        try:
            with open(self._file(f'everyday-{self._everyday_name(name)}.json'), 'rb') as f:
                return f.read()
        except FileNotFoundError:
            return None

    def put(self, kind: str, name: str, data: bytes):
        check_kind_name(kind, name)
        if kind == 'holder':
            try:
                self.holders().save(bytes.fromhex(name), data)
            except HolderFileError as e:
                raise SecretStoreError(str(e))
            return
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        fd = os.open(self._file(f'everyday-{self._everyday_name(name)}.json'), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)

    def delete(self, kind: str, name: str):
        check_kind_name(kind, name)
        if kind == 'holder':
            try:
                self.holders().delete(bytes.fromhex(name))
            except HolderFileError as e:
                raise SecretStoreError(str(e))
            return
        try:
            os.unlink(self._file(f'everyday-{self._everyday_name(name)}.json'))
        except FileNotFoundError:
            pass

    def names(self, kind: str) -> list:
        if kind == 'holder':
            try:
                return sorted(i.hex() for i in self.holders().ids())
            except HolderFileError as e:
                raise SecretStoreError(str(e))
        if kind != 'everyday':
            raise SecretStoreError(f'unknown kind {kind!r}')
        try:
            found = [self._EVERYDAY.fullmatch(n) for n in os.listdir(self.dir)]
        except FileNotFoundError:
            return []
        return sorted((self._everyday_name(m.group(1)) for m in found if m),
                      key=lambda n: [int(x) for x in n.split('-')])

    def secret_files(self) -> list:
        """The files in this directory that hold secrets."""
        out = [self._file(f'everyday-{n}.json') for n in self.names('everyday')]
        if os.path.exists(self._file(self.HOLDERS)):
            out.append(self._file(self.HOLDERS))
        return out

    def erase(self):
        """Overwrite every secret file with zeros, fsync, unlink, fsync the directory."""
        for path in self.secret_files():
            with open(path, 'r+b') as f:
                n = os.fstat(f.fileno()).st_size
                f.write(b'\0' * n)
                f.flush()
                os.fsync(f.fileno())
            os.unlink(path)
        dfd = os.open(self.dir, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)


class StoreHolder:
    """A store seen as the holder file the device client expects: save(id, secret), get(id), ids()."""

    def __init__(self, store):
        self.store = store
        self.path = store.describe()

    def ids(self) -> list:
        return [bytes.fromhex(n) for n in self.store.names('holder')]

    def get(self, holder_id: bytes):
        return self.store.get('holder', holder_id.hex())

    def save(self, holder_id: bytes, secret: bytes):
        if len(holder_id) != 16 or len(secret) != 32:
            raise SecretStoreError('a holder id is 16 bytes and a secret 32')
        self.store.put('holder', holder_id.hex(), secret)


def get_everyday(store, wallet):
    """The kept everyday branch as a dict (wallet, generation, chain_code, privkey), or None."""
    raw = store.get('everyday', str(wallet))
    if raw is None:
        return None
    try:
        d = json.loads(raw)
    except ValueError:
        raise SecretStoreError(f'the everyday key of wallet {wallet} in {store.describe()} is not valid JSON')
    if not isinstance(d, dict):
        raise SecretStoreError(f'the everyday key of wallet {wallet} in {store.describe()} is not a key record')
    return d


def put_everyday(store, wallet, record: dict):
    store.put('everyday', str(wallet), json.dumps(record, indent=1).encode())


def everyday_record(wallet: int, generation: int, branches) -> dict:
    """The everyday-branch record for a wallet: one branch is the record as it always was (chain_code and
    privkey at the top); several seeds keep one branch each, in slot order, under 'branches'.  Either way it is
    one secret in the store, (everyday, wallet)."""
    branches = [(bytes(c), bytes(k)) for c, k in branches]
    if not 1 <= len(branches) <= 15 or any(len(c) != 32 or len(k) != 32 for c, k in branches):
        raise SecretStoreError('an everyday record holds 1 to 15 branches')
    if len(branches) == 1:
        return {'wallet': wallet, 'generation': generation, 'chain_code': branches[0][0].hex(),
                'privkey': branches[0][1].hex()}
    return {'wallet': wallet, 'generation': generation,
            'branches': [{'chain_code': c.hex(), 'privkey': k.hex()} for c, k in branches]}


def record_branches(record: dict) -> list:
    """[(chain code, private key)], one per seed, of an everyday record."""
    try:
        if 'branches' in record:
            if not 2 <= len(record['branches']) <= 15:
                raise ValueError('2 to 15 branches')
            return [(bytes.fromhex(b['chain_code']), bytes.fromhex(b['privkey'])) for b in record['branches']]
        return [(bytes.fromhex(record['chain_code']), bytes.fromhex(record['privkey']))]
    except (KeyError, TypeError, ValueError):
        raise SecretStoreError('the everyday record is not a key record')


def make_store(kind: str, home: str):
    if kind == 'keyring':
        return KeyringStore()
    if kind == 'files':
        return FileStore(home)
    raise SecretStoreError(f'--store is keyring or files, not {kind!r}')


def move_to_keyring(files: FileStore, keyring, say=print) -> int:
    """Copy every secret in `files` into `keyring`, check each by reading it back, and only then erase
    the files.  All or nothing: a conflict (an item there with different bytes) or any failure leaves
    every file as it was.  Returns the number of secrets moved."""
    entries = [(k, n, files.get(k, n)) for k in KINDS for n in files.names(k)]
    entries = [(k, n, d) for k, n, d in entries if d is not None]
    if not entries:
        return 0
    for k, n, d in entries:
        have = keyring.get(k, n)
        if have is not None and have != d:
            raise SecretStoreError(f'the keyring already has a {k} secret {n} with different contents; '
                                   'not touching it or the files')
    for k, n, d in entries:
        keyring.put(k, n, d)
    for k, n, d in entries:
        if keyring.get(k, n) != d:
            raise SecretStoreError(f'the {k} secret {n} did not read back from the keyring; no file was deleted')
    for k, n, _ in entries:
        say(f'moved {k} {n}')
    files.erase()
    return len(entries)
