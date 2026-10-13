"""Client-owned payload ciphertext signing and exact-match blind indexes.

The payload ciphertext and its AES-GCM AAD convention belong to the caller.
These helpers implement the server's envelope/signature contract; they never
send data keys or plaintext to Qdrant.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from qdrant_client.crypto.ckks import QuerySigner, b64url_nopad_decode, b64url_nopad_encode

CLIENT_PAYLOAD_MARKER = "$qdrant_client_aead"
CLIENT_PAYLOAD_KDF_DOMAIN = "qdrant-sec/client-payload-text/v1"
_SIGNATURE_DOMAIN = "qdrant-sec/client-payload-signature/v1"
_BLIND_INDEX_DOMAIN = "qdrant-sec/client-payload-blind-index/v1"
_MAX_CIPHERTEXT_BYTES = 1024 * 1024


@dataclass(frozen=True)
class ClientPayloadConfig:
    collection_id: str
    point_id: str
    field_path: str
    key_id: str
    rk_id: str
    rk_epoch: int
    signature_key_id: str

    def __post_init__(self) -> None:
        for name in ("collection_id", "point_id", "field_path"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value:
                raise ValueError(f"{name} must be a nonempty string")
        for name in ("key_id", "rk_id", "signature_key_id"):
            _validate_identifier(getattr(self, name))
        _validate_epoch(self.rk_epoch)


def build_client_payload_envelope(
    ciphertext: bytes,
    *,
    nonce: bytes | str,
    config: ClientPayloadConfig,
    signer: QuerySigner | Callable[[bytes], bytes],
    blind_indexes: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Sign caller-encrypted AES-GCM bytes (including the 16-byte tag).

    ``nonce`` must be the fresh 12-byte nonce actually used for encryption.
    Retrying a write requires new encryption with a new nonce and signature.
    The optional blind-index mapping contains token field paths and tokens.
    """
    if not isinstance(ciphertext, bytes) or not 16 <= len(ciphertext) <= _MAX_CIPHERTEXT_BYTES:
        raise ValueError("ciphertext must contain 16..1048576 bytes")
    nonce_b64 = b64url_nopad_encode(nonce) if isinstance(nonce, bytes) else nonce
    _decode_fixed(nonce_b64, 12)
    envelope: dict[str, Any] = {
        "version": 1,
        "kind": "payload_text",
        "algorithm": "AES-256-GCM",
        "key_id": config.key_id,
        "rk_id": config.rk_id,
        "rk_epoch": config.rk_epoch,
        "kdf_domain": CLIENT_PAYLOAD_KDF_DOMAIN,
        "aad": {
            "collection_id": config.collection_id,
            "point_id": config.point_id,
            "field_path": config.field_path,
            "schema_version": 1,
        },
        "nonce": nonce_b64,
        "ciphertext": b64url_nopad_encode(ciphertext),
        "signature": {
            "alg": "ed25519",
            "key_id": config.signature_key_id,
            "sig": b64url_nopad_encode(bytes(64)),
        },
    }
    if blind_indexes:
        envelope["blind_indexes"] = [
            {"field_path": path, "token": token} for path, token in sorted(blind_indexes.items())
        ]
    value = {CLIENT_PAYLOAD_MARKER: envelope}
    message = client_payload_signature_message(value)
    sign = getattr(signer, "sign", None)
    if sign is not None:
        signature = sign(message)
    elif callable(signer):
        signature = signer(message)
    else:
        raise TypeError("signer must be callable or expose sign(message)")
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise ValueError("Ed25519 payload signatures must be 64 bytes")
    envelope["signature"]["sig"] = b64url_nopad_encode(signature)
    return value


def client_payload_signature_message(value: Mapping[str, Any]) -> bytes:
    """Return the canonical signing bytes for a $qdrant_client_aead marker."""
    envelope = _validate_envelope(value)
    message = bytearray(_length_prefixed(_SIGNATURE_DOMAIN))
    message.extend((1).to_bytes(2, "big"))
    for field in ("kind", "algorithm"):
        message.extend(_length_prefixed(envelope[field]))
    for field in ("key_id", "rk_id"):
        message.extend(b"\x01" + _length_prefixed(envelope[field]))
    message.extend(b"\x01" + envelope["rk_epoch"].to_bytes(8, "big"))
    message.extend(b"\x01" + _length_prefixed(envelope["kdf_domain"]))
    for field in ("collection_id", "point_id", "field_path"):
        message.extend(_length_prefixed(envelope["aad"][field]))
    message.extend((1).to_bytes(2, "big"))
    bindings = sorted(
        envelope.get("blind_indexes", []), key=lambda item: (item["field_path"], item["token"])
    )
    message.extend(len(bindings).to_bytes(4, "big"))
    for binding in bindings:
        message.extend(_length_prefixed(binding["field_path"]))
        message.extend(_length_prefixed(binding["token"]))
    for field in ("nonce", "ciphertext"):
        message.extend(_length_prefixed(envelope[field]))
    for field in ("alg", "key_id"):
        message.extend(_length_prefixed(envelope["signature"][field]))
    return bytes(message)


def verify_client_payload_envelope(
    value: Mapping[str, Any], *, config: ClientPayloadConfig, public_key: bytes
) -> None:
    """Verify an envelope's expected context and Ed25519 signature before use.

    This authenticates the opaque ciphertext. The caller must also authenticate
    its AES-GCM tag when decrypting. ``public_key`` is the trusted 32-byte key
    associated with ``config.signature_key_id``, never an envelope-provided key.
    """
    envelope = _validate_envelope(value)
    for field in ("key_id", "rk_id", "rk_epoch"):
        if envelope[field] != getattr(config, field):
            raise ValueError("payload resource-key context mismatch")
    for field in ("collection_id", "point_id", "field_path"):
        if envelope["aad"][field] != getattr(config, field):
            raise ValueError("payload AAD context mismatch")
    if envelope["signature"]["key_id"] != config.signature_key_id:
        raise ValueError("payload signing key id mismatch")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    Ed25519PublicKey.from_public_bytes(public_key).verify(
        _decode_fixed(envelope["signature"]["sig"], 64), client_payload_signature_message(value)
    )


def client_payload_blind_index_token(
    plaintext: str,
    *,
    blind_index_key: bytes,
    tenant_id: str,
    collection_id: str,
    field_path: str,
    key_id: str,
    rk_id: str,
    rk_epoch: int,
) -> str:
    """Compute the server fixture's NFC/trim/lowercase HMAC-SHA256 token.

    Use a separate client-owned 32-byte blind-index key. Store the returned
    token in the configured exact-match token field and bind it in the signed
    payload envelope. ``field_path`` identifies the source plaintext field.
    """
    if not isinstance(blind_index_key, bytes) or len(blind_index_key) != 32:
        raise ValueError("blind_index_key must be 32 bytes")
    for value in (tenant_id, collection_id, field_path):
        if not isinstance(value, str) or not value:
            raise ValueError("blind-index context fields must be nonempty strings")
    _validate_identifier(key_id)
    _validate_identifier(rk_id)
    _validate_epoch(rk_epoch)
    normalized = unicodedata.normalize("NFC", plaintext).strip().lower()
    message = b"".join(
        _length_prefixed(field)
        for field in (
            _BLIND_INDEX_DOMAIN,
            "1",
            tenant_id,
            collection_id,
            field_path,
            key_id,
            rk_id,
            str(rk_epoch),
            normalized,
        )
    )
    return b64url_nopad_encode(hmac.new(blind_index_key, message, hashlib.sha256).digest())


def _length_prefixed(value: str) -> bytes:
    encoded = value.encode("utf-8")
    return len(encoded).to_bytes(4, "big") + encoded


def _validate_identifier(value: str) -> None:
    if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9._:/@-]{1,128}", value) is None:
        raise ValueError("invalid crypto identifier")


def _validate_epoch(value: int) -> None:
    if (not isinstance(value, int) or isinstance(value, bool)) or not 0 < value < 2**64:
        raise ValueError("rk_epoch must be a positive uint64")


def _decode_fixed(value: Any, size: int) -> bytes:
    if not isinstance(value, str) or len(value) != (size * 8 + 5) // 6:
        raise ValueError("invalid encoded field length")
    decoded = b64url_nopad_decode(value)
    if len(decoded) != size:
        raise ValueError("invalid decoded field length")
    return decoded


def _validate_envelope(value: Mapping[str, Any]) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or set(value) != {CLIENT_PAYLOAD_MARKER}:
        raise ValueError("expected a client payload envelope marker")
    envelope = value[CLIENT_PAYLOAD_MARKER]
    required = {
        "version",
        "kind",
        "algorithm",
        "key_id",
        "rk_id",
        "rk_epoch",
        "kdf_domain",
        "aad",
        "nonce",
        "ciphertext",
        "signature",
    }
    if (
        not isinstance(envelope, Mapping)
        or not required <= set(envelope)
        or set(envelope) - required - {"blind_indexes"}
    ):
        raise ValueError("invalid client payload envelope fields")
    if (
        not isinstance(envelope["version"], int) or isinstance(envelope["version"], bool)
    ) or envelope["version"] != 1:
        raise ValueError("unsupported client payload version")
    if (
        envelope["kind"] != "payload_text"
        or envelope["algorithm"] != "AES-256-GCM"
        or envelope["kdf_domain"] != CLIENT_PAYLOAD_KDF_DOMAIN
    ):
        raise ValueError("unsupported client payload kind, algorithm, or KDF domain")
    aad, signature = envelope["aad"], envelope["signature"]
    if not isinstance(aad, Mapping) or set(aad) != {
        "collection_id",
        "point_id",
        "field_path",
        "schema_version",
    }:
        raise ValueError("invalid payload AAD fields")
    if (
        not isinstance(aad["schema_version"], int) or isinstance(aad["schema_version"], bool)
    ) or aad["schema_version"] != 1:
        raise ValueError("unsupported payload AAD schema version")
    if (
        not isinstance(signature, Mapping)
        or set(signature) != {"alg", "key_id", "sig"}
        or signature["alg"] != "ed25519"
    ):
        raise ValueError("invalid payload signature fields")
    ClientPayloadConfig(
        collection_id=aad["collection_id"],
        point_id=aad["point_id"],
        field_path=aad["field_path"],
        key_id=envelope["key_id"],
        rk_id=envelope["rk_id"],
        rk_epoch=envelope["rk_epoch"],
        signature_key_id=signature["key_id"],
    )
    _decode_fixed(envelope["nonce"], 12)
    _decode_fixed(signature["sig"], 64)
    ciphertext = envelope["ciphertext"]
    if not isinstance(ciphertext, str) or len(ciphertext) > (_MAX_CIPHERTEXT_BYTES * 8 + 5) // 6:
        raise ValueError("invalid payload ciphertext length")
    if not 16 <= len(b64url_nopad_decode(ciphertext)) <= _MAX_CIPHERTEXT_BYTES:
        raise ValueError("invalid payload ciphertext length")
    bindings = envelope.get("blind_indexes", [])
    if not isinstance(bindings, list):
        raise ValueError("blind_indexes must be a list")
    seen = set()
    for binding in bindings:
        if not isinstance(binding, Mapping) or set(binding) != {"field_path", "token"}:
            raise ValueError("invalid blind-index binding fields")
        path = binding["field_path"]
        if not isinstance(path, str) or not path or path in seen:
            raise ValueError("blind-index paths must be nonempty and unique")
        seen.add(path)
        _decode_fixed(binding["token"], 32)
    return envelope
