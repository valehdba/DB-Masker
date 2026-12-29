"""Job files (for resume) and the codec for checkpoint keys."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import secrets
import uuid
from dataclasses import asdict, dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from dbmasker import secretstore
from dbmasker.appdirs import sub_dir, write_json_atomic
from dbmasker.errors import PolicyError


def encode_value(value: Any) -> list:
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return ["j", value]
    if isinstance(value, int):
        return ["j", value]
    if isinstance(value, Decimal):
        return ["D", str(value)]
    if isinstance(value, dt.datetime):
        return ["dt", value.isoformat()]
    if isinstance(value, dt.date):
        return ["d", value.isoformat()]
    if isinstance(value, uuid.UUID):
        return ["u", str(value)]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return ["b", base64.b64encode(bytes(value)).decode()]
    if isinstance(value, float):
        return ["j", value]
    raise TypeError(f"Unsupported key type {type(value).__name__}")


_DECODERS = {
    "j": lambda x: x,
    "D": Decimal,
    "dt": dt.datetime.fromisoformat,
    "d": dt.date.fromisoformat,
    "u": uuid.UUID,
    "b": base64.b64decode,
}


def encode_key(key: tuple | None) -> list | None:
    return None if key is None else [encode_value(v) for v in key]


def decode_key(data: list | None) -> tuple | None:
    return None if data is None else tuple(_DECODERS[tag](raw) for tag, raw in data)


def _canonical(value: Any) -> str:
    if value is None:
        return "\x00null"
    if isinstance(value, Decimal):
        return format(value.normalize(), "f")
    if isinstance(value, float):
        return f"{value:.6g}"
    if isinstance(value, str):
        return value.rstrip(" ")
    return str(value)


def row_digest(values: tuple) -> str:
    """Fingerprint of a row's masked values, used to learn whether a batch was committed."""
    return hashlib.sha256("\x1f".join(_canonical(v) for v in values).encode("utf-8", "replace")).hexdigest()


#: Parts of a table entry that hold values of key columns.
_PRIVATE = ("checkpoint", "ranges")


@dataclass
class JobState:
    job_id: str
    created: str
    connection: dict
    plan: dict
    options: dict
    secret: str = ""  # hex; empty when the user supplied a passphrase
    passphrase_salt: str = ""
    secret_check: str = ""  # detects a wrong passphrase on resume
    status: str = "running"  # running | completed | failed | cancelled
    tables: dict[str, dict] = field(default_factory=dict)
    # foreign key masking: constraints taken down, and common column limits per linked column
    constraints: list[dict] = field(default_factory=list)
    shapes: list[list] = field(default_factory=list)
    samples: dict[str, dict] = field(default_factory=dict)  # table -> column -> keyed digests
    secret_ref: str = ""  # "store": the key is in the credential store of this computer
    #: False until every check has passed and the first write may follow. Older jobs have no such mark.
    prepared: bool = True
    target: dict = field(default_factory=dict)  # alias and identity of the approved database
    schema: dict[str, str] = field(default_factory=dict)  # planned table -> fingerprint of its columns
    profile: dict = field(default_factory=dict)  # reference to the shared mapping profile
    release: dict = field(default_factory=dict)

    @staticmethod
    def new_id() -> str:
        return dt.datetime.now().strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)

    @property
    def path(self) -> Path:
        return sub_dir("jobs") / f"{self.job_id}.json"

    @property
    def restore_script(self) -> Path:
        """Plain SQL to put suspended constraints back by hand, if it ever comes to that."""
        return sub_dir("jobs") / f"{self.job_id}.restore.sql"

    @property
    def evidence_path(self) -> Path:
        return sub_dir("jobs") / f"{self.job_id}.evidence"

    # -- protection ----------------------------------------------------------------
    def keep_secret(self, secret: bytes) -> None:
        secretstore.put(f"job-{self.job_id}", secret.hex())
        self.secret_ref = "store"

    def read_secret(self) -> bytes | None:
        """The recovery key, wherever this version or an older one has put it."""
        raw = secretstore.get(f"job-{self.job_id}") if self.secret_ref == "store" else self.secret
        return bytes.fromhex(raw) if raw else None

    def migrate_secret(self) -> None:
        """Move a plain-text key of an older version away, once the new place is proven to work."""
        if self.secret and secretstore.available():
            secret = self.secret
            self.keep_secret(bytes.fromhex(secret))  # reads it back before it returns
            self.secret = ""
            self.save()

    def unlock(self, secret: bytes) -> None:
        """Key values of rows in this file are encrypted from now on, and readable in memory."""
        box = AESGCM(hashlib.sha256(b"dbmasker job file\x00" + secret).digest())
        for entry in self.tables.values():
            for name in _PRIVATE:
                value = entry.get(name)
                if isinstance(value, dict) and set(value) == {"sealed"}:
                    raw = base64.b64decode(value["sealed"])
                    try:
                        entry[name] = json.loads(box.decrypt(raw[:12], raw[12:], self.job_id.encode()))
                    except InvalidTag:
                        raise PolicyError("the progress in this job file cannot be decrypted") from None
        self.__dict__["_box"] = box

    def to_dict(self) -> dict:
        data, box = asdict(self), self.__dict__.get("_box")
        if box is not None:
            for entry in data["tables"].values():
                for name in _PRIVATE:
                    if entry.get(name):
                        nonce = secrets.token_bytes(12)
                        sealed = box.encrypt(nonce, json.dumps(entry[name]).encode(), self.job_id.encode())
                        entry[name] = {"sealed": base64.b64encode(nonce + sealed).decode()}
        return data

    def save(self) -> None:
        write_json_atomic(self.path, self.to_dict())

    @classmethod
    def load(cls, job_id: str) -> JobState:
        path = sub_dir("jobs") / f"{Path(job_id).name}.json"
        return cls(**json.loads(path.read_text(encoding="utf-8")))

    @classmethod
    def unfinished(cls) -> list[JobState]:
        jobs = []
        for path in sorted(sub_dir("jobs").glob("*.json"), reverse=True):
            try:
                job = cls(**json.loads(path.read_text(encoding="utf-8")))
            except (ValueError, TypeError, OSError):
                continue
            if job.status != "completed":
                jobs.append(job)
        return jobs

    def delete(self) -> None:
        self.forget()
        self.path.unlink(missing_ok=True)

    def forget(self) -> None:
        """Remove the key and the evidence: neither is needed any more."""
        if self.secret_ref == "store":
            secretstore.delete(f"job-{self.job_id}")
        self.secret = self.secret_ref = ""
        self.evidence_path.unlink(missing_ok=True)
