"""The holder's secrets: the second factor that unlocks the device.

When a PIN is set the device makes a long random secret and hands it to this
computer; at every unlock it asks for it back.  The secret is kept here, in a
JSON file {holder id (hex): secret (hex)}, so nothing leaves the cable or
Bluetooth link and nothing is on the internet.  Lose the file and the device
can only be restored from the seed words.

The file is 0600 in a directory made 0700, and every write replaces it
atomically (temp file, fsync, rename, fsync of the directory), because the
device is told the secret is safe only after save() returns.
"""

import json
import os
import tempfile


class HolderFileError(Exception):
    pass


class HolderFile:
    def __init__(self, path: str):
        self.path = path

    def _load(self) -> dict:
        try:
            with open(self.path) as f:
                data = json.load(f)
        except FileNotFoundError:
            return {}
        except ValueError:
            raise HolderFileError(f'{self.path} is not valid JSON; not touching it')
        if not isinstance(data, dict):
            raise HolderFileError(f'{self.path} is not a holder file; not touching it')
        return data

    def ids(self) -> list:
        return [bytes.fromhex(k) for k in self._load()]

    def get(self, holder_id: bytes):
        """The secret for a holder id, or None."""
        s = self._load().get(holder_id.hex())
        return bytes.fromhex(s) if s else None

    def save(self, holder_id: bytes, secret: bytes):
        """Durably add a secret.  Returns only once it is on disk."""
        if len(holder_id) != 16 or len(secret) != 32:
            raise HolderFileError('a holder id is 16 bytes and a secret 32')
        data = self._load()
        data[holder_id.hex()] = secret.hex()
        self._write(data)

    def delete(self, holder_id: bytes):
        """Durably drop a holder's secret (nothing if it is not there)."""
        data = self._load()
        if data.pop(holder_id.hex(), None) is not None:
            self._write(data)

    def _write(self, data: dict):
        directory = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(directory, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=directory, prefix='.holder-')  # created 0600
        try:
            with os.fdopen(fd, 'w') as f:
                json.dump(data, f, indent=1)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        dfd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
