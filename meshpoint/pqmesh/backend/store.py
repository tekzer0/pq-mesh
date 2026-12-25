"""Identity, contacts and replay counters, in one file. SPDX-License-Identifier: MIT

One file on purpose: the key can't be present without its counters. It is replaced in one
step and synced to disk before any call goes out, and never written anywhere else.
"""
import json
import os
import secrets


class Locked(Exception):
    """An identity exists but can't be trusted any more. Only an administrator can replace it."""


class Store:
    VERSION = 1

    def __init__(self, folder, generation):
        self.file = folder / "identity.json"
        self.generation = str(generation)
        self.data = None

    def load(self):
        """True if there is a usable identity, False if there is none. Raises Locked."""
        self.data = None
        try:
            raw = self.file.read_bytes()
        except FileNotFoundError:
            return False
        except OSError as e:
            raise Locked(f"The identity file can't be read ({type(e).__name__}).") from e
        try:
            d = json.loads(raw)
            good = (d["version"] == self.VERSION and len(bytes.fromhex(d["seed"])) == 32
                    and self._count(d["tx_ctr"]) and all(self._count(v) for v in d["rx_high"].values())
                    and all(len(k) == 8 and isinstance(c["name"], str) and len(bytes.fromhex(c["peer"])) == 1216
                            for k, c in d["contacts"].items()) and isinstance(d["generation"], str))
        except (ValueError, KeyError, TypeError, AttributeError):
            good = False
        if not good:
            raise Locked("The identity file is damaged, so its replay counters can't be trusted.")
        if d["generation"] != self.generation:
            raise Locked("A backup was restored on this Meshpoint, so the replay counters can't be trusted.")
        self.data = d
        return True

    @staticmethod
    def _count(v):
        return type(v) is int and 0 <= v < 2**64

    def create(self):
        """A fresh identity. Contacts are dropped: they trusted the old key."""
        self.data = dict(version=self.VERSION, generation=self.generation, seed=secrets.token_hex(32),
                         tx_ctr=0, rx_high={}, contacts={})
        self.save()

    def save(self):
        """Raises if the data isn't safely on disk."""
        tmp = self.file.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(self.data, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.file)
        folder = os.open(self.file.parent, os.O_RDONLY)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)
