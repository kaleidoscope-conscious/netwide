#!/usr/bin/env python3
"""Airwave — encrypted, infrastructure-free messaging.

A phone number is only a local alias for a public key.  A message is sealed to
the recipient's X25519 key and carried as an opaque bundle over whatever
transport exists: a USB stick, a LAN UDP broadcast, a LoRa radio, a QR code, or
a speaker.  Relays store and forward bundles without being able to read, forge,
or redirect them.

What this deliberately does not do
----------------------------------
* No interception: nothing here reads or mutates traffic between other hosts.
* No discovery: contact cards are exchanged out of band (QR, file, paste).
* Gateways are explicit: bridging to SMS/voice is a separate policy and legal
  decision.  This code only forwards bundles you already hold; it never
  intercepts someone else's traffic.

Cryptography
------------
* Ed25519 signs contact cards (number -> keys binding).
* X25519 + HKDF-SHA256 + ChaCha20-Poly1305 seals each message with a fresh
  ephemeral key.  The recipient tag is a hash of the X25519 public key, so a
  relay routes without learning the phone number.
* Per-message ephemeral keys give forward secrecy against ephemeral-key
  compromise, but not against compromise of the recipient's static key.  A
  double ratchet is the next step for that.
"""

from __future__ import annotations

import argparse
import array
import base64
import hashlib
import json
import math
import os
import re
import secrets
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import time
import wave
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:  # optional: only needed for the serial radio carrier
    import serial as _serial
except ImportError:  # pragma: no cover - exercised only without pyserial
    _serial = None

__all__ = [
    "AirwaveError",
    "Identity",
    "AddressBook",
    "RelayStore",
    "seal",
    "open_bundle",
    "receive",
    "udp_send",
    "UdpRelay",
    "MeshNode",
    "bundle_to_text",
    "text_to_bundles",
    "write_text_chunks",
    "send_serial",
    "listen_serial",
    "send_sms_via",
    "sms_inbox_via",
    "forward_store",
    "CarrierSelector",
    "audio_encode",
    "audio_decode",
    "write_wav",
    "read_wav",
    "build_report",
    "classify_report",
    "seal_report",
    "open_report",
    "receive_reports",
]

VERSION = 1
DEFAULT_TTL = 7 * 24 * 3600
MAX_HOPS = 8
NONCE_BYTES = 12
TAG_BYTES = 16
REPORT_ENVELOPE = "airwave.report"
REPORT_VERSION = 1
_NUMBER_RE = re.compile(r"^\+[1-9]\d{7,14}$")
_BUNDLE_ID_RE = re.compile(r"^[0-9a-f]{16}$")


class AirwaveError(ValueError):
    """A malformed key, card, or bundle."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64d(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise AirwaveError("invalid base64 material") from exc


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def normalize_number(number: str) -> str:
    """Return a canonical E.164 number, or raise."""
    cleaned = re.sub(r"[\s().-]", "", str(number).strip())
    if not _NUMBER_RE.match(cleaned):
        raise AirwaveError(f"not an E.164 number: {number!r} (example: +15551234567)")
    return cleaned


def _now(value: Optional[float] = None) -> int:
    return int(value if value is not None else time.time())


def recipient_tag(x25519_b64: str) -> str:
    """Stable 16-byte routing tag derived from the encryption key."""
    raw = _b64d(x25519_b64)
    if len(raw) != 32:
        raise AirwaveError("X25519 public key must be 32 bytes")
    return hashlib.sha256(raw).hexdigest()[: TAG_BYTES * 2]


def _write_json(path: Path, payload: Any, *, private: bool = False) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if private else 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.replace(tmp, path)


def _read_json(path: Path) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AirwaveError(f"cannot read JSON from {path}: {exc}") from exc


# ---------------------------------------------------------------------------
# Identity and contact cards
# ---------------------------------------------------------------------------
@dataclass
class Identity:
    number: str
    ed_private: Ed25519PrivateKey
    x_private: X25519PrivateKey

    @classmethod
    def generate(cls, number: str) -> "Identity":
        return cls(
            number=normalize_number(number),
            ed_private=Ed25519PrivateKey.generate(),
            x_private=X25519PrivateKey.generate(),
        )

    @property
    def ed_public_b64(self) -> str:
        return _b64e(self.ed_private.public_key().public_bytes_raw())

    @property
    def x_public_b64(self) -> str:
        return _b64e(self.x_private.public_key().public_bytes_raw())

    @property
    def tag(self) -> str:
        return recipient_tag(self.x_public_b64)

    def card(self) -> Dict[str, str]:
        """Self-signed public card: the binding between number and keys."""
        payload = {
            "number": self.number,
            "ed25519": self.ed_public_b64,
            "x25519": self.x_public_b64,
        }
        signature = self.ed_private.sign(_canonical(payload))
        return {**payload, "signature": _b64e(signature)}

    def save(self, path: str | Path) -> Path:
        target = Path(path)
        _write_json(
            target,
            {
                "v": VERSION,
                "number": self.number,
                "ed25519_private": _b64e(self.ed_private.private_bytes_raw()),
                "x25519_private": _b64e(self.x_private.private_bytes_raw()),
            },
            private=True,
        )
        return target

    @classmethod
    def load(cls, path: str | Path) -> "Identity":
        raw = _read_json(Path(path))
        if raw.get("v") != VERSION:
            raise AirwaveError("unsupported identity version")
        return cls(
            number=normalize_number(raw["number"]),
            ed_private=Ed25519PrivateKey.from_private_bytes(_b64d(raw["ed25519_private"])),
            x_private=X25519PrivateKey.from_private_bytes(_b64d(raw["x25519_private"])),
        )


def verify_card(card: Dict[str, Any]) -> Dict[str, str]:
    """Verify a contact card's self-signature and return normalized fields."""
    try:
        number = normalize_number(card["number"])
        ed_b64 = str(card["ed25519"])
        x_b64 = str(card["x25519"])
        signature = _b64d(str(card["signature"]))
    except KeyError as exc:
        raise AirwaveError(f"contact card missing field: {exc}") from exc

    if len(_b64d(ed_b64)) != 32 or len(_b64d(x_b64)) != 32:
        raise AirwaveError("contact card keys must be 32 bytes")
    payload = {"number": number, "ed25519": ed_b64, "x25519": x_b64}
    try:
        Ed25519PublicKey.from_public_bytes(_b64d(ed_b64)).verify(
            signature, _canonical(payload)
        )
    except InvalidSignature as exc:
        raise AirwaveError("contact card signature is invalid") from exc
    return payload


class AddressBook:
    """Local number -> contact card map. Exchange cards out of band."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else None
        self._cards: Dict[str, Dict[str, str]] = {}
        if self.path and self.path.exists():
            for entry in _read_json(self.path).get("contacts", []):
                verified = verify_card(entry)
                self._cards[verified["number"]] = entry

    def add(self, card: Dict[str, Any]) -> str:
        verified = verify_card(card)
        self._cards[verified["number"]] = {**verified, "signature": card["signature"]}
        self.save()
        return verified["number"]

    def cards(self) -> List[Dict[str, str]]:
        return list(self._cards.values())

    def resolve(self, number: str) -> Dict[str, str]:
        canonical = normalize_number(number)
        try:
            return self._cards[canonical]
        except KeyError as exc:
            raise AirwaveError(
                f"no card for {canonical}; add it first (QR/file exchange)"
            ) from exc

    def save(self) -> None:
        if not self.path:
            return
        _write_json(
            self.path,
            {"v": VERSION, "contacts": list(self._cards.values())},
        )


# ---------------------------------------------------------------------------
# Sealed bundles
# ---------------------------------------------------------------------------
def _derive_key(shared: bytes, bundle_id: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=bytes.fromhex(bundle_id),
        info=b"airwave/v1",
    ).derive(shared)


def _header(bundle: Dict[str, Any]) -> Dict[str, Any]:
    return {key: bundle[key] for key in ("v", "id", "to", "epk", "iat", "exp")}


def seal(
    sender: Identity,
    recipient_card: Dict[str, Any],
    body: str,
    *,
    ttl: int = DEFAULT_TTL,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Seal one message for the card's owner. Returns a relayable bundle."""
    card = verify_card(recipient_card)
    if not isinstance(body, str) or not body:
        raise AirwaveError("message body must be a non-empty string")

    ephemeral = X25519PrivateKey.generate()
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(_b64d(card["x25519"])))
    bundle_id = secrets.token_hex(8)
    issued = _now(now)
    bundle: Dict[str, Any] = {
        "v": VERSION,
        "id": bundle_id,
        "to": recipient_tag(card["x25519"]),
        "epk": _b64e(ephemeral.public_key().public_bytes_raw()),
        "iat": issued,
        "exp": issued + int(ttl),
        "hops": 0,
    }
    key = _derive_key(shared, bundle_id)
    nonce = os.urandom(NONCE_BYTES)
    plaintext = _canonical(
        {
            "from": sender.number,
            "to": card["number"],
            "body": body,
            "sent": issued,
        }
    )
    ciphertext = ChaCha20Poly1305(key).encrypt(nonce, plaintext, _canonical(_header(bundle)))
    bundle["n"] = _b64e(nonce)
    bundle["ct"] = _b64e(ciphertext)
    return bundle


def open_bundle(identity: Identity, bundle: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Decrypt a bundle for this identity. Returns None if not addressed to it."""
    try:
        if int(bundle["v"]) != VERSION or int(bundle["exp"]) <= _now():
            return None
        if bundle["to"] != identity.tag:
            return None
        if not _BUNDLE_ID_RE.match(str(bundle["id"])):
            return None

        ephemeral = X25519PublicKey.from_public_bytes(_b64d(str(bundle["epk"])))
        shared = identity.x_private.exchange(ephemeral)
        key = _derive_key(shared, str(bundle["id"]))
        plaintext = ChaCha20Poly1305(key).decrypt(
            _b64d(str(bundle["n"])),
            _b64d(str(bundle["ct"])),
            _canonical(_header(bundle)),
        )
        message = json.loads(plaintext.decode("utf-8"))
    except (InvalidTag, KeyError, ValueError, TypeError, AirwaveError, UnicodeDecodeError):
        return None

    if message.get("to") != identity.number:
        return None
    return {
        "from": message.get("from"),
        "to": message.get("to"),
        "body": message.get("body"),
        "sent": message.get("sent"),
        "id": bundle["id"],
    }


# ---------------------------------------------------------------------------
# Relay store (sneakernet or spool directory)
# ---------------------------------------------------------------------------
class RelayStore:
    """Opaque bundle spool. Deduplicates by id and drops expired bundles."""

    REQUIRED = ("v", "id", "to", "epk", "iat", "exp", "hops", "n", "ct")

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.delivered = self.directory / "delivered"
        self.delivered.mkdir(exist_ok=True)

    def put(self, bundle: Dict[str, Any], *, now: Optional[float] = None) -> bool:
        missing = [key for key in self.REQUIRED if key not in bundle]
        if missing:
            raise AirwaveError(f"bundle missing fields: {', '.join(missing)}")
        if not _BUNDLE_ID_RE.match(str(bundle["id"])):
            raise AirwaveError("bundle id must be 16 lowercase hex characters")
        if int(bundle["v"]) != VERSION:
            raise AirwaveError("unsupported bundle version")
        if int(bundle["exp"]) <= _now(now):
            return False
        try:
            hop_count = int(bundle["hops"])
        except (TypeError, ValueError) as exc:
            raise AirwaveError("bundle hop count must be an integer") from exc
        if hop_count < 0 or hop_count > MAX_HOPS:
            return False

        target = self.directory / f"{bundle['id']}.json"
        if target.exists():
            return False
        _write_json(target, bundle)
        return True

    def bundles(self) -> Iterator[Tuple[Path, Dict[str, Any]]]:
        for path in sorted(self.directory.glob("*.json")):
            if not _BUNDLE_ID_RE.match(path.stem):
                continue  # ignore ledger/meta files
            try:
                yield path, _read_json(path)
            except AirwaveError:
                continue

    def mark_delivered(self, path: Path) -> None:
        os.replace(path, self.delivered / path.name)

    def expire(self, *, now: Optional[float] = None) -> int:
        removed = 0
        moment = _now(now)
        for path, bundle in list(self.bundles()):
            try:
                expired = int(bundle.get("exp", 0)) <= moment
            except (TypeError, ValueError):
                expired = True
            if expired:
                path.unlink(missing_ok=True)
                removed += 1
        return removed


def receive(identity: Identity, store: RelayStore) -> List[Dict[str, Any]]:
    """Decrypt everything addressed to this identity and archive it."""
    messages: List[Dict[str, Any]] = []
    for path, bundle in list(store.bundles()):
        message = open_bundle(identity, bundle)
        if message is not None:
            messages.append(message)
            store.mark_delivered(path)
    return messages


# ---------------------------------------------------------------------------
# Observer / spectrum reports in the same encrypted bundle layer
# ---------------------------------------------------------------------------
def classify_report(report: Dict[str, Any]) -> str:
    """Name the common measured-report shapes without altering the payload."""
    if "segments" in report and "start_hz" in report:
        return "sweep"
    if "center_hz" in report and (
        "psd_dbfs" in report or "peaks" in report or "sample_rate_hz" in report
    ):
        return "spectrum"
    if "field" in report and "stats" in report:
        return "observer"
    return "generic"


def build_report(
    report: Dict[str, Any],
    *,
    kind: Optional[str] = None,
    source: Optional[str] = None,
    sent_at: Optional[float] = None,
) -> Dict[str, Any]:
    """Wrap one measured report in a recognizable envelope."""
    if not isinstance(report, dict):
        raise AirwaveError("report must be a JSON object")
    label = str(kind or classify_report(report)).strip().lower()
    if not re.fullmatch(r"[a-z0-9_.-]{1,40}", label):
        raise AirwaveError("report kind must be 1-40 chars: a-z, 0-9, _, ., -")
    return {
        "kind": REPORT_ENVELOPE,
        "version": REPORT_VERSION,
        "report_kind": label,
        "source": str(source or socket.gethostname())[:120],
        "sent_at": _now(sent_at),
        "report": report,
    }


def seal_report(
    sender: Identity,
    recipient_card: Dict[str, Any],
    report: Dict[str, Any],
    *,
    kind: Optional[str] = None,
    source: Optional[str] = None,
    ttl: int = DEFAULT_TTL,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Seal a report like a message; relays still cannot read it."""
    envelope = build_report(report, kind=kind, source=source, sent_at=now)
    return seal(
        sender,
        recipient_card,
        json.dumps(envelope, separators=(",", ":"), sort_keys=True),
        ttl=ttl,
        now=now,
    )


def open_report(identity: Identity, bundle: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Decrypt a report bundle; normal messages and foreign bundles return None."""
    message = open_bundle(identity, bundle)
    if message is None:
        return None
    try:
        envelope = json.loads(message["body"])
    except (TypeError, json.JSONDecodeError):
        return None
    if not isinstance(envelope, dict) or envelope.get("kind") != REPORT_ENVELOPE:
        return None
    try:
        version = int(envelope.get("version", 0))
    except (TypeError, ValueError):
        return None
    if version != REPORT_VERSION or not isinstance(envelope.get("report"), dict):
        return None
    return {**message, "envelope": envelope}


def receive_reports(
    identity: Identity,
    store: RelayStore,
    out_dir: str | Path,
    *,
    now: Optional[float] = None,
) -> List[Dict[str, Any]]:
    """Decrypt report bundles into ``out_dir``; leave normal messages spooled."""
    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    received_at = _now(now)
    records: List[Dict[str, Any]] = []
    for path, bundle in list(store.bundles()):
        opened = open_report(identity, bundle)
        if opened is None:
            continue
        envelope = opened["envelope"]
        target = target_dir / f"{received_at}-{bundle['id']}.json"
        record = {
            "from": opened["from"],
            "received_at": received_at,
            "bundle_id": str(bundle["id"]),
            "report_kind": str(envelope.get("report_kind") or "generic"),
            "source": envelope.get("source"),
            "sent_at": envelope.get("sent_at"),
            "report": envelope["report"],
            "file": str(target),
        }
        _write_json(target, record)
        store.mark_delivered(path)
        records.append(record)
    return records


# ---------------------------------------------------------------------------
# UDP carrier (LAN / Wi-Fi, no provider)
# ---------------------------------------------------------------------------
def udp_send(bundle: Dict[str, Any], host: str = "127.0.0.1", port: int = 9999) -> int:
    data = json.dumps(bundle, separators=(",", ":")).encode("utf-8")
    if len(data) > 60_000:
        raise AirwaveError("bundle too large for one UDP datagram")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(data, (host, port))
    return len(data)


class UdpRelay:
    """Receive bundles on a UDP port and spool them into a RelayStore."""

    def __init__(self, store: RelayStore, host: str = "0.0.0.0", port: int = 9999) -> None:
        self.store = store
        self.host = host
        self.port = port
        self._socket: Optional[socket.socket] = None
        self.accepted = 0
        self.rejected = 0

    def __enter__(self) -> "UdpRelay":
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.settimeout(0.5)
        self._socket = sock
        self.port = sock.getsockname()[1]
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._socket is not None:
            self._socket.close()
            self._socket = None

    def serve(self, duration: float) -> Tuple[int, int]:
        assert self._socket is not None, "use UdpRelay as a context manager"
        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            try:
                data, _addr = self._socket.recvfrom(65_535)
            except socket.timeout:
                continue
            try:
                if self.store.put(json.loads(data.decode("utf-8"))):
                    self.accepted += 1
                else:
                    self.rejected += 1
            except (AirwaveError, json.JSONDecodeError, UnicodeDecodeError):
                self.rejected += 1
                continue
        return self.accepted, self.rejected


# ---------------------------------------------------------------------------
# Mesh: delay-tolerant, multi-hop bundle gossip over UDP
# ---------------------------------------------------------------------------
# A node keeps a spool.  It advertises the bundle ids it holds, pulls missing
# ones, and re-advertises them to every peer.  Relays cannot read the bundles;
# they only move opaque files.  The bundle's hop count is incremented in
# transit (it is not part of the AEAD), which bounds floods; dedupe by id stops
# loops.  Because the spool is persistent, a node can be offline while a
# message waits, then join later and carry it the rest of the way.
MESH_PROTOCOL = 1
MESH_MAX_INVENTORY = 256
MESH_MAX_WANT = 64


def parse_peer(value: str) -> Tuple[str, int]:
    host, _, port_text = str(value).rpartition(":")
    if not host or not port_text.isdigit() or not 0 < int(port_text) < 65536:
        raise AirwaveError(f"peer must be host:port, got {value!r}")
    return host, int(port_text)


class MeshNode:
    """One delay-tolerant mesh relay.

    Run it next to a spool; any bundle already in the spool is advertised.
    Incoming bundles are stored, hop-counted, and advertised onward.  No
    identity or account is required to relay; only the recipient can decrypt.
    """

    def __init__(
        self,
        store: RelayStore,
        *,
        host: str = "0.0.0.0",
        port: int = 0,
        peers: Optional[Iterable[Any]] = None,
        node_id: Optional[str] = None,
        interval: float = 0.5,
        on_bundle: Optional[Any] = None,
    ) -> None:
        self.store = store
        self.node_id = node_id or secrets.token_hex(4)
        self.interval = max(0.05, float(interval))
        self.on_bundle = on_bundle
        self.peers: set[Tuple[str, int]] = set()
        self.stats = {"accepted": 0, "duplicates": 0, "dropped": 0, "wants": 0}
        self._last_announce = 0.0
        self._discover_port: Optional[int] = None
        self._last_discover = 0.0
        self.closed = False

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        sock.setblocking(False)
        self._socket = sock
        self.host, self.port = sock.getsockname()[:2]

        for peer in peers or ():
            if isinstance(peer, str):
                self.add_peer(*parse_peer(peer))
            else:
                self.add_peer(*peer)

    def __enter__(self) -> "MeshNode":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            self._socket.close()

    def add_peer(self, host: str, port: int) -> None:
        port = int(port)
        if not 0 < port < 65536:
            return
        if port == self.port and host in ("127.0.0.1", "0.0.0.0", self.host):
            return
        self.peers.add((host, port))

    def remove_peer(self, host: str, port: int) -> None:
        self.peers.discard((host, int(port)))

    def _send(self, message: Dict[str, Any], address: Tuple[str, int]) -> bool:
        if self.closed:
            return False
        raw = json.dumps(message, separators=(",", ":")).encode("utf-8")
        if len(raw) > 60_000:
            return False
        try:
            self._socket.sendto(raw, address)
            return True
        except OSError:
            return False

    def _local_ids(self) -> List[str]:
        return [str(bundle["id"]) for _path, bundle in self.store.bundles()]

    def _delivered_ids(self) -> set[str]:
        """Bundles this node already consumed, so peers cannot re-deliver them."""
        return {
            path.stem
            for path in self.store.delivered.glob("*.json")
            if _BUNDLE_ID_RE.match(path.stem)
        }

    def announce(self, only: Optional[Iterable[Tuple[str, int]]] = None) -> int:
        ids = self._local_ids()[:MESH_MAX_INVENTORY]
        targets = list(only) if only is not None else list(self.peers)
        message = {"v": MESH_PROTOCOL, "t": "inv", "node": self.node_id, "ids": ids}
        return sum(1 for address in targets if self._send(message, address))

    def discover(self, port: int) -> None:
        self._discover_port = int(port)
        self._send(
            {"v": MESH_PROTOCOL, "t": "hello", "node": self.node_id, "port": self.port},
            ("255.255.255.255", int(port)),
        )

    def handle(self, raw: bytes, address: Tuple[str, int]) -> None:
        try:
            message = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return
        if not isinstance(message, dict) or int(message.get("v", 0)) != MESH_PROTOCOL:
            return
        kind = message.get("t")
        if kind == "hello":
            try:
                self.add_peer(address[0], int(message.get("port", address[1])))
            except (TypeError, ValueError):
                return
            self.add_peer(*address)
            self._send(
                {"v": MESH_PROTOCOL, "t": "hello", "node": self.node_id, "port": self.port},
                address,
            )
            self.announce([address])
            return

        self.add_peer(*address)
        if kind == "inv":
            local = set(self._local_ids()) | self._delivered_ids()
            wanted = []
            for bundle_id in message.get("ids", []):
                if isinstance(bundle_id, str) and _BUNDLE_ID_RE.match(bundle_id):
                    if bundle_id not in local:
                        wanted.append(bundle_id)
                if len(wanted) >= MESH_MAX_WANT:
                    break
            if wanted:
                self.stats["wants"] += 1
                self._send(
                    {"v": MESH_PROTOCOL, "t": "want", "node": self.node_id, "ids": wanted},
                    address,
                )
        elif kind == "want":
            for bundle_id in message.get("ids", []):
                if not isinstance(bundle_id, str) or not _BUNDLE_ID_RE.match(bundle_id):
                    continue
                path = self.store.directory / f"{bundle_id}.json"
                if not path.exists():
                    continue
                try:
                    bundle = _read_json(path)
                except AirwaveError:
                    continue
                self._send(
                    {"v": MESH_PROTOCOL, "t": "bundle", "node": self.node_id, "bundle": bundle},
                    address,
                )
        elif kind == "bundle":
            bundle = message.get("bundle")
            if not isinstance(bundle, dict):
                return
            if str(bundle.get("id")) in self._delivered_ids():
                self.stats["duplicates"] += 1
                return
            forwarded = dict(bundle)
            try:
                hops = int(forwarded.get("hops", 0)) + 1
            except (TypeError, ValueError):
                self.stats["dropped"] += 1
                return
            if hops > MAX_HOPS:
                self.stats["dropped"] += 1
                return
            forwarded["hops"] = hops
            try:
                accepted = self.store.put(forwarded)
            except AirwaveError:
                self.stats["dropped"] += 1
                return
            if accepted:
                self.stats["accepted"] += 1
                if self.on_bundle is not None:
                    self.on_bundle(forwarded, address)
                self.announce()
            else:
                self.stats["duplicates"] += 1

    def poll(self, timeout: float = 0.02) -> int:
        """Process incoming datagrams for up to ``timeout`` seconds."""
        deadline = time.monotonic() + max(0.0, float(timeout))
        processed = 0
        while not self.closed:
            try:
                raw, address = self._socket.recvfrom(65_535)
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.002)
                continue
            except OSError:
                break
            self.handle(raw, address)
            processed += 1
        return processed

    def step(self, duration: float = 0.02) -> None:
        now = time.monotonic()
        if now - self._last_announce >= self.interval:
            self.announce()
            self._last_announce = now
        if self._discover_port is not None and now - self._last_discover >= 5.0:
            self.discover(self._discover_port)
            self._last_discover = now
        self.poll(duration)

    def run(self, duration: float = 60.0, *, discover_port: Optional[int] = None) -> None:
        if discover_port:
            self.discover(discover_port)
        deadline = time.monotonic() + max(0.0, float(duration))
        while not self.closed and time.monotonic() < deadline:
            self.step(min(0.05, max(0.0, deadline - time.monotonic())))


# ---------------------------------------------------------------------------
# Text carrier (SMS, chat, email, paper)
# ---------------------------------------------------------------------------
TEXT_PREFIX = "AIR1"
# GSM-7 SMS is 160 characters.  110 data chars plus the header stays under it.
TEXT_CHUNK = 110


def bundle_to_text(bundle: Dict[str, Any], chunk_size: int = TEXT_CHUNK) -> List[str]:
    """Encode one bundle as ordered text lines that survive SMS/chat/print.

    Format: ``AIR1/<bundle-id>/<index>/<total>/<base64 chunk>``.  The bundle is
    ciphertext, so the carrier only ever sees opaque text; reassembly is by id.
    """
    if not 40 <= int(chunk_size) <= 900:
        raise AirwaveError("chunk size must be between 40 and 900 characters")
    payload = _b64e(json.dumps(bundle, separators=(",", ":")).encode("utf-8"))
    payload = payload.rstrip("=")
    chunks = [payload[i : i + chunk_size] for i in range(0, len(payload), chunk_size)]
    total = len(chunks)
    if total > 99:
        raise AirwaveError("bundle needs more than 99 text chunks; raise --chunk")
    bundle_id = str(bundle["id"])
    return [
        f"{TEXT_PREFIX}/{bundle_id}/{index}/{total}/{chunk}"
        for index, chunk in enumerate(chunks, start=1)
    ]


def text_to_bundles(lines: Iterable[str]) -> List[Dict[str, Any]]:
    """Reassemble bundles from text lines; incomplete groups are ignored."""
    groups: Dict[str, Dict[str, Any]] = {}
    for raw in lines:
        line = raw.strip()
        if not line.startswith(TEXT_PREFIX + "/"):
            continue
        parts = line.split("/", 4)
        if len(parts) != 5:
            continue
        _, bundle_id, index_text, total_text, chunk = parts
        if not _BUNDLE_ID_RE.match(bundle_id):
            continue
        try:
            index, total = int(index_text), int(total_text)
        except ValueError:
            continue
        if not (1 <= index <= total <= 99) or not chunk:
            continue
        group = groups.setdefault(bundle_id, {"total": total, "chunks": {}})
        if group["total"] != total:
            continue
        group["chunks"][index] = chunk

    bundles: List[Dict[str, Any]] = []
    for bundle_id, group in groups.items():
        if len(group["chunks"]) != group["total"]:
            continue
        encoded = "".join(group["chunks"][i] for i in range(1, group["total"] + 1))
        encoded += "=" * (-len(encoded) % 4)
        try:
            bundle = json.loads(_b64d(encoded).decode("utf-8"))
        except (AirwaveError, ValueError, UnicodeDecodeError):
            continue
        if isinstance(bundle, dict) and bundle.get("id") == bundle_id:
            bundles.append(bundle)
    return bundles


# ---------------------------------------------------------------------------
# Serial radio carrier (LoRa / any transparent serial link)
# ---------------------------------------------------------------------------
def write_text_chunks(bundle: Dict[str, Any], link: Any, *, delay: float = 0.0) -> int:
    """Write a bundle as text lines to an open serial-like link."""
    lines = bundle_to_text(bundle)
    for line in lines:
        link.write((line + "\n").encode("ascii"))
        link.flush()
        if delay:
            time.sleep(delay)
    return len(lines)


def _require_serial() -> Any:
    if _serial is None:
        raise AirwaveError("pyserial is required for the serial carrier (pip install pyserial)")
    return _serial


def send_serial(
    bundle: Dict[str, Any],
    port: str,
    *,
    baud: int = 9600,
    delay: float = 0.05,
) -> int:
    """Send a bundle over a serial radio (LoRa module in transparent mode)."""
    serial = _require_serial()
    with serial.serial_for_url(port, baudrate=baud, timeout=2, write_timeout=5) as link:
        return write_text_chunks(bundle, link, delay=delay)


def listen_serial(
    port: str,
    store: RelayStore,
    *,
    baud: int = 9600,
    duration: float = 30.0,
) -> int:
    """Read text chunks from a serial radio and spool completed bundles.

    Incomplete groups stay buffered until their remaining chunks arrive.  A
    completed bundle is stored once; duplicate transmissions are ignored.
    """
    serial = _require_serial()
    deadline = time.monotonic() + max(0.0, float(duration))
    buffer: List[str] = []
    seen: set[str] = set()
    with serial.serial_for_url(port, baudrate=baud, timeout=0.5) as link:
        while time.monotonic() < deadline:
            raw = link.readline()
            if not raw:
                continue
            line = raw.decode("ascii", errors="ignore").strip()
            if not line.startswith(TEXT_PREFIX + "/"):
                continue
            buffer.append(line)
            for bundle in text_to_bundles(buffer):
                bundle_id = str(bundle["id"])
                if bundle_id in seen:
                    continue
                if store.put(bundle):
                    seen.add(bundle_id)
                buffer = [item for item in buffer if f"/{bundle_id}/" not in item]
            if len(buffer) > 10_000:
                buffer = buffer[-5_000:]
    return len(seen)


# ---------------------------------------------------------------------------
# Acoustic carrier (speaker -> microphone, no radio at all)
# ---------------------------------------------------------------------------
# 16 tones, 4 bits each, 20 ms per tone plus a 4 ms guard.  A preamble lets the
# receiver find the frame anywhere in a recording; a magic + length + CRC32
# header rejects noise.  The payload is the same sealed bundle JSON, so sound
# changes the carrier, not the cryptography.
AUDIO_RATE = 8000
AUDIO_TONES = tuple(600.0 + 160.0 * i for i in range(16))
AUDIO_SYMBOL_SECONDS = 0.020
AUDIO_GUARD_SECONDS = 0.004
AUDIO_SYMBOL_SAMPLES = int(round(AUDIO_RATE * AUDIO_SYMBOL_SECONDS))
AUDIO_GUARD_SAMPLES = int(round(AUDIO_RATE * AUDIO_GUARD_SECONDS))
AUDIO_STRIDE = AUDIO_SYMBOL_SAMPLES + AUDIO_GUARD_SAMPLES
AUDIO_PREAMBLE = [0, 15] * 8
AUDIO_MAGIC = b"AWV1"
AUDIO_LEAD_SILENCE = 0.25
AUDIO_TAIL_SILENCE = 0.10
AUDIO_BPS = 4.0 / (AUDIO_STRIDE / AUDIO_RATE)
_AUDIO_TONE_CACHE: Dict[int, List[float]] = {}


def _audio_tone(symbol: int) -> List[float]:
    """One windowed tone, cached.  The 2 ms ramp avoids clicks on playback."""
    symbol = int(symbol) % len(AUDIO_TONES)
    cached = _AUDIO_TONE_CACHE.get(symbol)
    if cached is not None:
        return cached
    freq = AUDIO_TONES[symbol]
    ramp = max(1, int(AUDIO_RATE * 0.002))
    tone: List[float] = []
    for i in range(AUDIO_SYMBOL_SAMPLES):
        envelope = 1.0
        if i < ramp:
            envelope = i / ramp
        elif i >= AUDIO_SYMBOL_SAMPLES - ramp:
            envelope = (AUDIO_SYMBOL_SAMPLES - 1 - i) / ramp
        tone.append(math.sin(2.0 * math.pi * freq * i / AUDIO_RATE) * envelope)
    _AUDIO_TONE_CACHE[symbol] = tone
    return tone


def _bytes_to_nibbles(data: bytes) -> Iterator[int]:
    for byte in data:
        yield (byte >> 4) & 0x0F
        yield byte & 0x0F


def _nibbles_to_bytes(symbols: Sequence[int]) -> bytes:
    return bytes(
        ((int(symbols[i]) & 0x0F) << 4) | (int(symbols[i + 1]) & 0x0F)
        for i in range(0, len(symbols) - 1, 2)
    )


def audio_encode(bundle: Dict[str, Any], *, gain: float = 0.5) -> List[float]:
    """Modulate a bundle into 8 kHz mono samples.

    Frame: 0.25 s silence, 16-symbol preamble, 12-byte header (magic, payload
    length, CRC32), then two 4-bit symbols per payload byte.  At ~167 bps a
    typical short message is roughly half a minute of sound.
    """
    payload = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if not payload:
        raise AirwaveError("cannot encode an empty bundle")
    if len(payload) > 2_000_000:
        raise AirwaveError("bundle is too large for the acoustic carrier")
    header = struct.pack(
        ">4sII", AUDIO_MAGIC, len(payload), zlib.crc32(payload) & 0xFFFFFFFF
    )
    symbols = list(AUDIO_PREAMBLE) + list(_bytes_to_nibbles(header + payload))
    amplitude = max(0.02, min(0.95, float(gain)))

    samples: List[float] = [0.0] * int(AUDIO_LEAD_SILENCE * AUDIO_RATE)
    for symbol in symbols:
        samples.extend(amplitude * value for value in _audio_tone(symbol))
        samples.extend([0.0] * AUDIO_GUARD_SAMPLES)
    samples.extend([0.0] * int(AUDIO_TAIL_SILENCE * AUDIO_RATE))
    return samples


def _goertzel(samples: Sequence[float], start: int, length: int, freq: float) -> float:
    end = min(start + length, len(samples))
    if start < 0 or end - start < length // 2:
        return 0.0
    coeff = 2.0 * math.cos(2.0 * math.pi * freq / AUDIO_RATE)
    s1 = s2 = 0.0
    for i in range(start, end):
        s0 = samples[i] + coeff * s1 - s2
        s2 = s1
        s1 = s0
    return s1 * s1 + s2 * s2 - coeff * s1 * s2


def _audio_symbol(samples: Sequence[float], start: int) -> int:
    energies = [
        _goertzel(samples, start, AUDIO_SYMBOL_SAMPLES, freq) for freq in AUDIO_TONES
    ]
    return max(range(len(energies)), key=energies.__getitem__)


def _preamble_score(samples: Sequence[float], start: int, count: int) -> float:
    total = 0.0
    for i in range(min(count, len(AUDIO_PREAMBLE))):
        expected = AUDIO_PREAMBLE[i]
        other = 15 - expected
        pos = start + i * AUDIO_STRIDE
        e_expected = _goertzel(samples, pos, AUDIO_SYMBOL_SAMPLES, AUDIO_TONES[expected])
        e_other = _goertzel(samples, pos, AUDIO_SYMBOL_SAMPLES, AUDIO_TONES[other])
        total += (e_expected - e_other) / (e_expected + e_other + 1e-9)
    return total / max(1, min(count, len(AUDIO_PREAMBLE)))


def _find_preamble(samples: Sequence[float]) -> int:
    """Find the preamble start in the first 2.5 seconds of a recording."""
    span = len(AUDIO_PREAMBLE) * AUDIO_STRIDE
    max_start = min(len(samples) - span, int(2.5 * AUDIO_RATE))
    if max_start <= 0:
        raise AirwaveError("recording is too short to contain an Airwave frame")

    coarse: List[Tuple[float, int]] = []
    for start in range(0, max_start, 16):
        score = _preamble_score(samples, start, 4)
        if score > 0.35:
            coarse.append((score, start))
    if not coarse:
        raise AirwaveError("no acoustic preamble found")
    coarse.sort(reverse=True)

    best_score, best_start = 0.0, None
    for _, start in coarse[:12]:
        score = _preamble_score(samples, start, len(AUDIO_PREAMBLE))
        if score > best_score:
            best_score, best_start = score, start
    if best_start is None or best_score < 0.5:
        raise AirwaveError("no acoustic preamble found")

    center = best_start
    for start in range(max(0, center - 16), min(len(samples), center + 17)):
        score = _preamble_score(samples, start, len(AUDIO_PREAMBLE))
        if score > best_score:
            best_score, best_start = score, start
    assert best_start is not None
    return best_start


def _decode_frame_at(samples: Sequence[float], start: int) -> Optional[Dict[str, Any]]:
    header_symbols = []
    for index in range(24):  # 12 header bytes, two nibbles each
        position = start + index * AUDIO_STRIDE
        if position + AUDIO_SYMBOL_SAMPLES > len(samples):
            return None
        header_symbols.append(_audio_symbol(samples, position))
    header = _nibbles_to_bytes(header_symbols)
    if len(header) != 12:
        return None
    magic, length, crc = struct.unpack(">4sII", header)
    if magic != AUDIO_MAGIC or not 0 < length <= 2_000_000:
        return None

    needed = length * 2
    payload_start = start + 24 * AUDIO_STRIDE
    if payload_start + needed * AUDIO_STRIDE > len(samples):
        return None
    payload_symbols = []
    for index in range(needed):
        position = payload_start + index * AUDIO_STRIDE
        payload_symbols.append(_audio_symbol(samples, position))
    payload = _nibbles_to_bytes(payload_symbols)
    if len(payload) != length or (zlib.crc32(payload) & 0xFFFFFFFF) != crc:
        return None
    try:
        bundle = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return bundle if isinstance(bundle, dict) else None


def audio_decode(
    samples: Sequence[float], *, rate: int = AUDIO_RATE
) -> Dict[str, Any]:
    """Demodulate an acoustic Airwave frame from 8 kHz mono samples."""
    if int(rate) != AUDIO_RATE:
        raise AirwaveError("acoustic carrier expects 8000 Hz mono audio; resample first")
    offset = _find_preamble(samples)
    first_header = offset + len(AUDIO_PREAMBLE) * AUDIO_STRIDE
    # A preamble shifted by two symbols has the same pattern; try aliases too.
    for shift in (0, 1, -1, 2, -2):
        bundle = _decode_frame_at(samples, first_header + shift * AUDIO_STRIDE)
        if bundle is not None:
            return bundle
    raise AirwaveError("acoustic frame found but its header or CRC did not validate")


def write_wav(path: str | Path, samples: Sequence[float], *, rate: int = AUDIO_RATE) -> None:
    """Write mono 16-bit PCM WAV; clamps instead of wrapping on gain overshoot."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    pcm = array.array(
        "h", (int(max(-1.0, min(1.0, sample)) * 32767) for sample in samples)
    )
    if sys.byteorder == "big":
        pcm.byteswap()
    with wave.open(str(destination), "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(int(rate))
        wav.writeframes(pcm.tobytes())


def read_wav(path: str | Path) -> Tuple[List[float], int]:
    """Read a 16-bit PCM WAV as mono float samples plus its sample rate."""
    try:
        with wave.open(str(path), "rb") as wav:
            if wav.getsampwidth() != 2:
                raise AirwaveError("acoustic carrier needs 16-bit PCM WAV")
            channels = wav.getnchannels()
            rate = wav.getframerate()
            raw = wav.readframes(wav.getnframes())
    except (OSError, wave.Error) as exc:
        raise AirwaveError(f"cannot read WAV {path}: {exc}") from exc
    pcm = array.array("h")
    pcm.frombytes(raw)
    if sys.byteorder == "big":
        pcm.byteswap()
    if channels == 1:
        samples = [value / 32768.0 for value in pcm]
    else:
        samples = [
            sum(pcm[i : i + channels]) / (channels * 32768.0)
            for i in range(0, len(pcm), channels)
        ]
    return samples, rate


# ---------------------------------------------------------------------------
# SMS via an external command (Termux, gammu, mmcli, ...)
# ---------------------------------------------------------------------------
def _command_argv(template: str, number: str, text: str) -> List[str]:
    if "{text}" not in template or "{number}" not in template:
        raise AirwaveError("SMS command must contain {number} and {text} placeholders")
    return [
        part.replace("{number}", number).replace("{text}", text)
        for part in shlex.split(template)
    ]


def send_sms_via(
    command: str,
    number: str,
    lines: Sequence[str],
    *,
    timeout: float = 60.0,
) -> int:
    """Send text chunks through a CLI SMS tool.

    ``command`` is a shell-free template such as
    ``termux-sms-send -n {number} {text}`` or
    ``gammu sendsms TEXT {number} -text {text}``.
    """
    number = normalize_number(number)
    sent = 0
    for line in lines:
        argv = _command_argv(command, number, line)
        try:
            completed = subprocess.run(
                argv, capture_output=True, text=True, timeout=timeout
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise AirwaveError(f"SMS command failed: {exc}") from exc
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout).strip()[:200]
            raise AirwaveError(f"SMS command exited {completed.returncode}: {detail}")
        sent += 1
    return sent


def sms_inbox_via(command: str, store: RelayStore, *, timeout: float = 60.0) -> int:
    """Read SMS bodies from a CLI tool and spool any complete bundles.

    Works with Termux (``termux-sms-list -l 100``) and anything else that emits
    a JSON array of objects containing a ``body`` field, or plain text lines.
    """
    try:
        completed = subprocess.run(
            shlex.split(command), capture_output=True, text=True, timeout=timeout
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AirwaveError(f"SMS inbox command failed: {exc}") from exc
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()[:200]
        raise AirwaveError(f"SMS inbox command exited {completed.returncode}: {detail}")

    bodies: List[str] = []
    try:
        payload = json.loads(completed.stdout)
        if isinstance(payload, dict):
            payload = [payload]
        if isinstance(payload, list):
            for item in payload:
                if isinstance(item, dict) and isinstance(item.get("body"), str):
                    bodies.append(item["body"])
    except json.JSONDecodeError:
        bodies = completed.stdout.splitlines()

    accepted = 0
    for bundle in text_to_bundles(bodies):
        if store.put(bundle):
            accepted += 1
    return accepted


# ---------------------------------------------------------------------------
# Gateway: forward pending bundles to another carrier
# ---------------------------------------------------------------------------
def tag_index(book: AddressBook) -> Dict[str, str]:
    """Map recipient tags to phone numbers for gateway egress."""
    return {recipient_tag(card["x25519"]): card["number"] for card in book.cards()}


def forward_store(
    store: RelayStore,
    *,
    transport: str,
    udp_target: Optional[str] = None,
    serial_port: Optional[str] = None,
    baud: int = 9600,
    sms_command: Optional[str] = None,
    book: Optional[AddressBook] = None,
    timeout: float = 60.0,
) -> int:
    """Send each not-yet-forwarded bundle over one carrier and record it.

    The ledger lives in the spool (``forwarded.json``) so a restart does not
    re-send the same bundle.  Bundles are kept, not deleted: another egress or
    the recipient can still use them.
    """
    ledger_path = store.directory / "forwarded.json"
    recorded: set[str] = set()
    if ledger_path.exists():
        recorded = set(_read_json(ledger_path).get("ids", []))

    if transport == "sms" and book is None:
        raise AirwaveError("SMS forwarding needs --book for tag -> number mapping")
    numbers = tag_index(book) if transport == "sms" else {}
    sent = 0
    for _path, bundle in list(store.bundles()):
        bundle_id = str(bundle.get("id", ""))
        if not bundle_id or bundle_id in recorded:
            continue
        if int(bundle.get("exp", 0)) < int(time.time()):
            continue  # expired while waiting for a carrier
        if transport == "udp":
            if not udp_target:
                raise AirwaveError("UDP forwarding needs --udp host:port")
            host, _, port = udp_target.rpartition(":")
            udp_send(bundle, host or "127.0.0.1", int(port or 9999))
        elif transport == "serial":
            if not serial_port:
                raise AirwaveError("serial forwarding needs --serial-port")
            send_serial(bundle, serial_port, baud=baud)
        elif transport == "sms":
            if not sms_command:
                raise AirwaveError("SMS forwarding needs --sms-command")
            number = numbers.get(str(bundle.get("to", "")))
            if number is None:
                continue  # gateway has no number for this recipient
            send_sms_via(sms_command, number, bundle_to_text(bundle), timeout=timeout)
        else:
            raise AirwaveError(f"unknown transport: {transport}")
        recorded.add(bundle_id)
        sent += 1
        _write_json(ledger_path, {"ids": sorted(recorded)})
    return sent


# ---------------------------------------------------------------------------
# Carrier selection (UCB1 over available transports)
# ---------------------------------------------------------------------------
class CarrierSelector:
    """Persist pull counts and mean rewards; choose by UCB1."""

    def __init__(self, state_path: str | Path | None = None) -> None:
        self.path = Path(state_path).expanduser() if state_path else None
        self.pulls: Dict[str, int] = {}
        self.means: Dict[str, float] = {}
        if self.path and self.path.exists():
            raw = _read_json(self.path)
            self.pulls = {str(k): int(v) for k, v in raw.get("pulls", {}).items()}
            self.means = {str(k): float(v) for k, v in raw.get("means", {}).items()}

    def order(self, names: Sequence[str]) -> List[str]:
        total = sum(self.pulls.values()) + 1

        def score(name: str) -> float:
            pulls = self.pulls.get(name, 0)
            if pulls == 0:
                return float("inf")
            return self.means.get(name, 0.0) + math.sqrt(2.0 * math.log(total) / pulls)

        return sorted(names, key=score, reverse=True)

    def reward(self, name: str, value: float) -> None:
        pulls = self.pulls.get(name, 0) + 1
        mean = self.means.get(name, 0.0)
        mean += (float(value) - mean) / pulls
        self.pulls[name] = pulls
        self.means[name] = mean
        if self.path:
            _write_json(self.path, {"pulls": self.pulls, "means": self.means})


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _cmd_keygen(args: argparse.Namespace) -> int:
    identity = Identity.generate(args.number)
    target = identity.save(args.out)
    card_path = Path(args.card or (str(target) + ".card.json"))
    _write_json(card_path, identity.card())
    print(f"identity: {target}")
    print(f"card:     {card_path}")
    print(f"tag:      {identity.tag}")
    return 0


def _cmd_contact(args: argparse.Namespace) -> int:
    book = AddressBook(args.book)
    number = book.add(_read_json(args.card))
    print(f"added {number} -> {book.resolve(number)['x25519'][:12]}...")
    return 0


def _resolve_card(args: argparse.Namespace) -> Dict[str, Any]:
    if args.contact:
        return _read_json(args.contact)
    if args.book and args.to:
        return AddressBook(args.book).resolve(args.to)
    raise AirwaveError("provide --contact or both --book and --to")


def _cmd_send(args: argparse.Namespace) -> int:
    sender = Identity.load(args.key)
    card = _resolve_card(args)
    bundle = seal(sender, card, args.body, ttl=args.ttl)
    number = normalize_number(card["number"])

    if args.auto:
        return _send_auto(args, bundle, number)
    if args.udp:
        host, _, port = args.udp.rpartition(":")
        size = udp_send(bundle, host or "127.0.0.1", int(port or 9999))
        print(f"sent {size} bytes over UDP to {args.udp}")
    else:
        _write_json(args.out, bundle)
        print(f"bundle: {args.out}")
    return 0


def _send_auto(args: argparse.Namespace, bundle: Dict[str, Any], number: str) -> int:
    """Try available network carriers by UCB1, then fall back to a file."""
    options: List[Tuple[str, Any]] = []
    if args.udp:
        host, _, port = args.udp.rpartition(":")
        options.append(("udp", lambda: udp_send(bundle, host or "127.0.0.1", int(port or 9999))))
    if args.serial_port:
        options.append(("serial", lambda: send_serial(bundle, args.serial_port, baud=args.baud)))
    if args.sms_command:
        options.append(("sms", lambda: send_sms_via(args.sms_command, number, bundle_to_text(bundle))))

    state = args.state or os.path.expanduser("~/.airwave/carriers.json")
    selector = CarrierSelector(state)
    errors: List[str] = []
    for name in selector.order([name for name, _ in options]):
        action = next(action for candidate, action in options if candidate == name)
        try:
            ok = bool(action())
        except Exception as exc:  # noqa: BLE001 - try the next carrier
            selector.reward(name, 0.0)
            errors.append(f"{name}: {exc}")
            continue
        selector.reward(name, 1.0 if ok else 0.0)
        if ok:
            print(f"sent via {name}")
            return 0
        errors.append(f"{name}: no delivery")

    _write_json(args.out, bundle)
    print("no network carrier succeeded; bundle written to " + str(args.out))
    if errors:
        print("  " + "; ".join(errors), file=sys.stderr)
    return 0


def _cmd_sms_send(args: argparse.Namespace) -> int:
    sender = Identity.load(args.key)
    card = _resolve_card(args)
    number = normalize_number(card["number"])
    bundle = seal(sender, card, args.body, ttl=args.ttl)
    chunks = bundle_to_text(bundle, chunk_size=args.chunk)
    sent = send_sms_via(args.command, number, chunks)
    print(f"sent {sent} SMS chunk(s) to {number}")
    return 0


def _cmd_sms_inbox(args: argparse.Namespace) -> int:
    store = RelayStore(args.store)
    accepted = sms_inbox_via(args.command, store)
    print(f"accepted {accepted} bundle(s) into {store.directory}")
    return 0


def _cmd_forward(args: argparse.Namespace) -> int:
    store = RelayStore(args.store)
    book = AddressBook(args.book) if args.book else None
    sent = forward_store(
        store,
        transport=args.transport,
        udp_target=args.udp,
        serial_port=args.serial_port,
        baud=args.baud,
        sms_command=args.sms_command,
        book=book,
    )
    print(f"forwarded {sent} bundle(s) via {args.transport}")
    return 0


def _cmd_carriers(args: argparse.Namespace) -> int:
    termux = shutil.which("termux-sms-send")
    serial_ready = bool(args.serial_port) and Path(args.serial_port).exists()
    serial_detail = (
        args.serial_port
        if serial_ready
        else (f"{args.serial_port} not found" if args.serial_port else "pass --serial-port")
    )
    live_audio = bool(shutil.which("aplay") and shutil.which("arecord"))
    rows = [
        ("file", True, "always available"),
        ("udp", bool(args.udp), args.udp or "pass --udp host:port"),
        ("serial", serial_ready, serial_detail),
        ("sms", bool(args.sms_command), args.sms_command or "pass --sms-command"),
        ("termux", bool(termux), termux or "Termux:API not installed"),
        (
            "audio",
            True,
            "wav ready; aplay+arecord live"
            if live_audio
            else "wav ready; install aplay/arecord for live sound",
        ),
        ("mesh", True, "udp; pass --peer or --discover-port"),
    ]
    for name, ready, detail in rows:
        print(f"{name:8s} {'ready' if ready else 'no   '}  {detail}")
    return 0


def _cmd_relay(args: argparse.Namespace) -> int:
    store = RelayStore(args.store)
    accepted = 0
    for source in args.bundles:
        bundle = _read_json(source)
        bundle["hops"] = int(bundle.get("hops", 0)) + 1
        if store.put(bundle):
            accepted += 1
    print(f"accepted {accepted}/{len(args.bundles)}; expired={store.expire()}")
    return 0


def _cmd_inbox(args: argparse.Namespace) -> int:
    identity = Identity.load(args.key)
    store = RelayStore(args.store)
    messages = receive(identity, store)
    print(json.dumps({"number": identity.number, "messages": messages}, indent=2))
    return 0


def _cmd_listen(args: argparse.Namespace) -> int:
    store = RelayStore(args.store)
    with UdpRelay(store, args.host, args.port) as relay:
        print(
            f"listening on {args.host}:{relay.port} -> {store.directory}",
            flush=True,
        )
        accepted, rejected = relay.serve(args.duration)
    print(f"accepted={accepted} rejected={rejected}")
    return 0


def _cmd_report_send(args: argparse.Namespace) -> int:
    sender = Identity.load(args.key)
    card = _resolve_card(args)
    number = normalize_number(card["number"])

    if args.report == "-":
        raw = sys.stdin.read()
    else:
        try:
            raw = Path(args.report).read_text(encoding="utf-8")
        except OSError as exc:
            raise AirwaveError(f"cannot read report: {exc}") from exc
    try:
        report = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AirwaveError(f"report is not valid JSON: {exc}") from exc
    if not isinstance(report, dict):
        raise AirwaveError("report must be a JSON object")

    envelope = build_report(report, kind=args.kind, source=args.source)
    body = json.dumps(envelope, separators=(",", ":"), sort_keys=True)
    bundle = seal(sender, card, body, ttl=args.ttl)

    print(
        f"report: {envelope['report_kind']} from {envelope['source']} "
        f"({len(body)} bytes)"
    )
    print(f"to:     {number}")
    if args.udp:
        host, _, port = args.udp.rpartition(":")
        size = udp_send(bundle, host or "127.0.0.1", int(port or 9999))
        print(f"sent {size} bytes over UDP to {args.udp}")
    elif args.serial_port:
        chunks = send_serial(bundle, args.serial_port, baud=args.baud)
        print(f"sent {chunks} chunk(s) over {args.serial_port} at {args.baud} baud")
    elif args.sms_command:
        chunks = bundle_to_text(bundle)
        sent = send_sms_via(args.sms_command, number, chunks)
        print(f"sent {sent} SMS chunk(s) to {number}")
        if len(chunks) > 10:
            print(
                f"note: this report needs {len(chunks)} SMS messages",
                file=sys.stderr,
            )
    else:
        _write_json(args.out, bundle)
        print(f"bundle: {args.out}")
    return 0


def _cmd_report_inbox(args: argparse.Namespace) -> int:
    identity = Identity.load(args.key)
    store = RelayStore(args.store)
    reports = receive_reports(identity, store, args.out)
    print(f"accepted {len(reports)} report(s) into {Path(args.out)}")
    for record in reports:
        print(
            f"  {record['report_kind']:10s} from {record['from']} "
            f"-> {Path(record['file']).name}"
        )
    if args.json:
        print(json.dumps(reports, indent=2))
    return 0


def _cmd_encode_text(args: argparse.Namespace) -> int:
    bundle = _read_json(args.bundle)
    for line in bundle_to_text(bundle, chunk_size=args.chunk):
        print(line)
    return 0


def _cmd_decode_text(args: argparse.Namespace) -> int:
    store = RelayStore(args.store)
    if args.file:
        lines = Path(args.file).read_text(encoding="utf-8").splitlines()
    else:
        lines = sys.stdin.read().splitlines()
    accepted = 0
    for bundle in text_to_bundles(lines):
        if store.put(bundle):
            accepted += 1
    print(f"accepted {accepted} bundle(s) into {store.directory}")
    return 0


def _cmd_serial_send(args: argparse.Namespace) -> int:
    bundle = _read_json(args.bundle)
    chunks = send_serial(bundle, args.port, baud=args.baud, delay=args.delay)
    print(f"sent {chunks} chunk(s) over {args.port} at {args.baud} baud")
    return 0


def _cmd_serial_listen(args: argparse.Namespace) -> int:
    store = RelayStore(args.store)
    accepted = listen_serial(args.port, store, baud=args.baud, duration=args.duration)
    print(f"accepted {accepted} bundle(s) from {args.port} into {store.directory}")
    return 0


def _cmd_audio_send(args: argparse.Namespace) -> int:
    if args.bundle:
        bundle = _read_json(args.bundle)
    else:
        if not (args.key and args.body):
            raise AirwaveError("provide --bundle, or --key and --body")
        bundle = seal(Identity.load(args.key), _resolve_card(args), args.body)
    samples = audio_encode(bundle, gain=args.gain)
    write_wav(args.out, samples)
    print(
        f"wav: {args.out}  {len(samples) / AUDIO_RATE:.1f}s  "
        f"{AUDIO_BPS:.0f} bps  id={bundle['id']}"
    )
    if args.play:
        player = shutil.which("aplay")
        if not player:
            raise AirwaveError("aplay not found; play the WAV with any audio player")
        completed = subprocess.run([player, "-q", str(args.out)], check=False)
        if completed.returncode != 0:
            print("aplay could not play the file", file=sys.stderr)
    return 0


def _cmd_audio_recv(args: argparse.Namespace) -> int:
    samples, rate = read_wav(args.wav)
    bundle = audio_decode(samples, rate=rate)
    store = RelayStore(args.store)
    accepted = store.put(bundle)
    print(
        f"decoded {bundle['id']}; "
        f"{'stored' if accepted else 'already present'} in {store.directory}"
    )
    return 0


def _cmd_mesh(args: argparse.Namespace) -> int:
    store = RelayStore(args.store)
    peers = [parse_peer(value) for value in args.peer]

    def report(bundle: Dict[str, Any], address: Tuple[str, int]) -> None:
        if not args.quiet:
            print(
                f"relayed {bundle['id']} hops={bundle['hops']} "
                f"from {address[0]}:{address[1]}"
            )

    node = MeshNode(
        store,
        host=args.host,
        port=args.port,
        peers=peers,
        interval=args.interval,
        on_bundle=report,
    )
    print(
        f"mesh node {node.node_id} on {node.host}:{node.port} "
        f"store={store.directory} peers={len(node.peers)}"
    )
    try:
        node.run(args.duration, discover_port=args.discover_port or None)
    except KeyboardInterrupt:
        pass
    finally:
        node.close()
    print(
        f"accepted={node.stats['accepted']} duplicates={node.stats['duplicates']} "
        f"dropped={node.stats['dropped']}"
    )
    return 0


def _cmd_mesh_demo(_args: argparse.Namespace) -> int:
    import tempfile

    with tempfile.TemporaryDirectory(prefix="airwave_mesh_") as tmp:
        root = Path(tmp)
        alice = Identity.generate("+15550000001")
        bob = Identity.generate("+15550000002")
        names = ("A", "B", "C", "D", "E")
        stores = [RelayStore(root / name) for name in names]
        nodes = [
            MeshNode(store, host="127.0.0.1", port=0, interval=0.05)
            for store in stores
        ]

        def link(i: int, j: int) -> None:
            nodes[i].add_peer("127.0.0.1", nodes[j].port)
            nodes[j].add_peer("127.0.0.1", nodes[i].port)

        def unlink(i: int, j: int) -> None:
            nodes[i].remove_peer("127.0.0.1", nodes[j].port)
            nodes[j].remove_peer("127.0.0.1", nodes[i].port)

        def pump(seconds: float) -> None:
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline:
                for node in nodes:
                    node.step(0.01)

        def delivered(index: int, bundle: Dict[str, Any]) -> bool:
            return (stores[index].directory / f"{bundle['id']}.json").exists()

        def hops_at(index: int, bundle: Dict[str, Any]) -> Optional[int]:
            path = stores[index].directory / f"{bundle['id']}.json"
            if not path.exists():
                return None
            return int(_read_json(path).get("hops", 0))

        try:
            link(0, 1)
            link(3, 4)
            first = seal(alice, bob.card(), "the mesh finds a way")
            stores[0].put(first)
            pump(0.8)
            print(
                "partition: A-B      D-E      C isolated; "
                f"E has first message: {delivered(4, first)}"
            )

            link(1, 2)
            link(2, 3)
            pump(2.0)
            print(
                "bridge B-C-D added; "
                f"E has first message: {delivered(4, first)} "
                f"after {hops_at(4, first)} hops"
            )
            first_messages = receive(bob, stores[4])
            print("E decrypted:", first_messages[0]["body"] if first_messages else None)

            second = seal(alice, bob.card(), "rerouted around a dead link")
            stores[0].put(second)
            link(0, 2)
            unlink(1, 2)
            pump(2.0)
            print(
                "link B-C cut, A-C added; "
                f"E has second message: {delivered(4, second)} "
                f"after {hops_at(4, second)} hops"
            )
            second_messages = receive(bob, stores[4])
            print("E decrypted:", second_messages[0]["body"] if second_messages else None)
        finally:
            for node in nodes:
                node.close()
    return 0


def _cmd_demo(_args: argparse.Namespace) -> int:
    import tempfile

    with tempfile.TemporaryDirectory(prefix="airwave_demo_") as tmp:
        root = Path(tmp)
        alice = Identity.generate("+15550000001")
        bob = Identity.generate("+15550000002")
        alice.save(root / "alice.json")
        bob.save(root / "bob.json")

        store = RelayStore(root / "relay")
        bundle = seal(alice, bob.card(), "hello over any wave")
        store.put(bundle)

        print("relay sees:", sorted(bundle))
        print("first two hops cannot read it:", b"hello" not in (root / "relay" / f"{bundle['id']}.json").read_bytes())
        messages = receive(bob, RelayStore(root / "relay"))
        print("bob received:", messages)
        print("alice cannot read it:", receive(alice, RelayStore(root / "relay")))

        samples = audio_encode(bundle, gain=0.4)
        recovered = audio_decode(samples)
        print(
            "acoustic frame: "
            f"{len(samples) / AUDIO_RATE:.1f}s, {AUDIO_BPS:.0f} bps, "
            f"round-trip={recovered['id'] == bundle['id']}"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="airwave", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("keygen", help="create an identity and public contact card")
    p.add_argument("--number", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--card")
    p.set_defaults(func=_cmd_keygen)

    p = sub.add_parser("contact", help="add a signed contact card to a local address book")
    p.add_argument("--book", required=True)
    p.add_argument("--card", required=True)
    p.set_defaults(func=_cmd_contact)

    p = sub.add_parser("send", help="seal a message into a bundle")
    p.add_argument("--key", required=True)
    p.add_argument("--contact")
    p.add_argument("--book")
    p.add_argument("--to")
    p.add_argument("--body", required=True)
    p.add_argument("--out", default="bundle.json")
    p.add_argument("--ttl", type=int, default=DEFAULT_TTL)
    p.add_argument("--udp", help="host:port instead of writing a file")
    p.add_argument("--auto", action="store_true", help="try network carriers, then fall back to a file")
    p.add_argument("--serial-port", help="serial/LoRa device for --auto")
    p.add_argument("--baud", type=int, default=9600)
    p.add_argument("--sms-command", help="SMS command template for --auto")
    p.add_argument("--state", help="carrier statistics file (default: ~/.airwave/carriers.json)")
    p.set_defaults(func=_cmd_send)

    p = sub.add_parser("relay", help="accept bundles into a spool")
    p.add_argument("--store", required=True)
    p.add_argument("bundles", nargs="+")
    p.set_defaults(func=_cmd_relay)

    p = sub.add_parser("inbox", help="decrypt and archive bundles for a key")
    p.add_argument("--key", required=True)
    p.add_argument("--store", required=True)
    p.set_defaults(func=_cmd_inbox)

    report = sub.add_parser(
        "report-send", help="seal an observer/spectrum JSON report and send it"
    )
    report.add_argument("--key", required=True)
    report.add_argument("--contact")
    report.add_argument("--book")
    report.add_argument("--to")
    report.add_argument("--report", required=True, help="JSON report file, or - for stdin")
    report.add_argument("--kind", help="override the detected kind (spectrum, sweep, observer, ...)")
    report.add_argument("--source", help="source label (default: hostname)")
    report.add_argument("--ttl", type=int, default=DEFAULT_TTL)
    report.add_argument("--out", default="report-bundle.json")
    carriers = report.add_mutually_exclusive_group()
    carriers.add_argument("--udp", help="host:port")
    carriers.add_argument("--serial-port", help="serial/LoRa device")
    carriers.add_argument("--sms-command", help="SMS command template")
    report.add_argument("--baud", type=int, default=9600)
    report.set_defaults(func=_cmd_report_send)

    p = sub.add_parser("report-inbox", help="decrypt report bundles into a directory")
    p.add_argument("--key", required=True)
    p.add_argument("--store", required=True)
    p.add_argument("--out", default="reports")
    p.add_argument("--json", action="store_true", help="also print the decoded records")
    p.set_defaults(func=_cmd_report_inbox)

    p = sub.add_parser("listen", help="receive bundles over UDP into a spool")
    p.add_argument("--store", required=True)
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=9999)
    p.add_argument("--duration", type=float, default=10.0)
    p.set_defaults(func=_cmd_listen)

    p = sub.add_parser("encode-text", help="render a bundle as SMS/chat-safe text lines")
    p.add_argument("--bundle", required=True)
    p.add_argument("--chunk", type=int, default=TEXT_CHUNK)
    p.set_defaults(func=_cmd_encode_text)

    p = sub.add_parser("decode-text", help="reassemble bundles from text lines")
    p.add_argument("--store", required=True)
    p.add_argument("file", nargs="?")
    p.set_defaults(func=_cmd_decode_text)

    p = sub.add_parser("serial-send", help="send a bundle over a LoRa/serial link")
    p.add_argument("--port", required=True, help="serial device, e.g. /dev/ttyUSB0")
    p.add_argument("--bundle", required=True)
    p.add_argument("--baud", type=int, default=9600)
    p.add_argument("--delay", type=float, default=0.05, help="seconds between chunks")
    p.set_defaults(func=_cmd_serial_send)

    p = sub.add_parser("serial-listen", help="receive bundles from a LoRa/serial link")
    p.add_argument("--port", required=True)
    p.add_argument("--store", required=True)
    p.add_argument("--baud", type=int, default=9600)
    p.add_argument("--duration", type=float, default=30.0)
    p.set_defaults(func=_cmd_serial_listen)

    p = sub.add_parser("mesh", help="join a delay-tolerant multi-hop mesh")
    p.add_argument("--store", required=True)
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=9998)
    p.add_argument("--peer", action="append", default=[], metavar="HOST:PORT")
    p.add_argument("--discover-port", type=int, default=0)
    p.add_argument("--duration", type=float, default=3600.0)
    p.add_argument("--interval", type=float, default=0.5)
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=_cmd_mesh)

    p = sub.add_parser("mesh-demo", help="five-node partition-healing mesh demo")
    p.set_defaults(func=_cmd_mesh_demo)

    p = sub.add_parser("audio-send", help="encode a bundle as an acoustic WAV")
    p.add_argument("--bundle")
    p.add_argument("--key")
    p.add_argument("--contact")
    p.add_argument("--book")
    p.add_argument("--to")
    p.add_argument("--body")
    p.add_argument("--out", default="airwave.wav")
    p.add_argument("--gain", type=float, default=0.5)
    p.add_argument("--play", action="store_true", help="play through aplay after writing")
    p.set_defaults(func=_cmd_audio_send)

    p = sub.add_parser("audio-recv", help="decode an acoustic WAV into a spool")
    p.add_argument("--wav", required=True)
    p.add_argument("--store", required=True)
    p.set_defaults(func=_cmd_audio_recv)

    p = sub.add_parser("sms-send", help="send a sealed bundle as SMS chunks")
    p.add_argument("--key", required=True)
    p.add_argument("--contact")
    p.add_argument("--book")
    p.add_argument("--to")
    p.add_argument("--body", required=True)
    p.add_argument("--command", required=True, help="e.g. 'termux-sms-send -n {number} {text}'")
    p.add_argument("--chunk", type=int, default=TEXT_CHUNK)
    p.add_argument("--ttl", type=int, default=DEFAULT_TTL)
    p.set_defaults(func=_cmd_sms_send)

    p = sub.add_parser("sms-inbox", help="read SMS bodies and spool complete bundles")
    p.add_argument("--store", required=True)
    p.add_argument("--command", required=True, help="e.g. 'termux-sms-list -l 100'")
    p.set_defaults(func=_cmd_sms_inbox)

    p = sub.add_parser("forward", help="gateway: send pending spooled bundles over another carrier")
    p.add_argument("--store", required=True)
    p.add_argument("--transport", required=True, choices=["udp", "serial", "sms"])
    p.add_argument("--udp")
    p.add_argument("--serial-port")
    p.add_argument("--baud", type=int, default=9600)
    p.add_argument("--sms-command")
    p.add_argument("--book", help="address book for tag -> number mapping on SMS egress")
    p.set_defaults(func=_cmd_forward)

    p = sub.add_parser("carriers", help="show which carriers are available")
    p.add_argument("--udp")
    p.add_argument("--serial-port")
    p.add_argument("--sms-command")
    p.set_defaults(func=_cmd_carriers)

    p = sub.add_parser("demo", help="two identities, one relay, no infrastructure")
    p.set_defaults(func=_cmd_demo)
    return parser


def main(argv: Optional[Iterable[str]] = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        return int(args.func(args))
    except AirwaveError as exc:
        print(f"airwave: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
