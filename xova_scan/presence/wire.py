"""Version 1 wire primitives. UTF-8 JSON with sorted keys, integers and no floats."""

import base64
import hashlib
import json
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

PREFIX = b"xova.network.v1\x00"
VERSION = 1
IDENTIFIER = r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}"
HASH = r"[0-9a-f]{64}"


class Refusal(ValueError):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def require(ok, message="Invalid request", status=400):
    if not ok:
        raise Refusal(status, message)


def fields(value, *names, optional=()):
    require(type(value) is dict and set(names) <= value.keys() <= set(names) | set(optional),
            "Missing or unsupported fields")
    return value


def integer(value, low=0, high=2**53 - 1):
    require(type(value) is int and low <= value <= high, "Invalid number")
    return value


def label(value, limit=90):
    require(type(value) is str and 0 < len(value) <= limit and value == value.strip() and value.isprintable(),
            "Provide short printable text")
    return value


def matching(value, pattern=IDENTIFIER):
    require(type(value) is str and re.fullmatch(pattern, value, re.ASCII), "Invalid identifier")
    return value


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()


def digest(data):
    return hashlib.sha256(data if isinstance(data, bytes) else canonical(data)).hexdigest()


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode(value, size):
    require(type(value) is str and len(value) == (size * 8 + 5) // 6, "Invalid signature or key", 401)
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
        require(b64(raw) == value and len(raw) == size, "Invalid signature or key", 401)
        return raw
    except (ValueError, UnicodeError):
        raise Refusal(401, "Invalid signature or key") from None


def public(key):
    return b64(key.public_key().public_bytes_raw())


def signed(key, kind, message):
    body = PREFIX + kind.encode("ascii") + b"\x00" + canonical(message)
    return {"message": message, "signature": b64(key.sign(body))}


def verify(key, kind, envelope):
    fields(envelope, "message", "signature")
    message = envelope["message"]
    require(type(message) is dict)
    try:
        Ed25519PublicKey.from_public_bytes(decode(key, 32)).verify(
            decode(envelope["signature"], 64), PREFIX + kind.encode("ascii") + b"\x00" + canonical(message))
    except (InvalidSignature, ValueError):
        raise Refusal(401, "Signature verification failed") from None
    return message
