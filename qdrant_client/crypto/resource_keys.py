"""Local AES-256-GCM resource-key wrapping compatible with qdrant-sec."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Mapping

from qdrant_client.crypto.ckks import b64url_nopad_encode
from qdrant_client.crypto.payload import (
    _decode_fixed,
    _length_prefixed,
    _validate_epoch,
    _validate_identifier,
)


@dataclass(frozen=True)
class ResourceKeyWrapConfig:
    material_name: str
    wrapped_by: str
    rk_epoch: int
    scope: str

    def __post_init__(self) -> None:
        _validate_identifier(self.material_name)
        _validate_identifier(self.wrapped_by)
        _validate_epoch(self.rk_epoch)
        if not isinstance(self.scope, str) or not self.scope:
            raise ValueError("scope must be a nonempty string")


def resource_key_wrap_aad(config: ResourceKeyWrapConfig) -> bytes:
    return b"".join(
        _length_prefixed(value)
        for value in (
            "qdrant-sec",
            "v1",
            "resource-key-wrap",
            config.material_name,
            str(config.rk_epoch),
            config.scope,
            config.wrapped_by,
            "AES-256-GCM",
        )
    )


def wrap_resource_key(
    resource_key: bytes,
    *,
    master_key: bytes,
    config: ResourceKeyWrapConfig,
) -> dict[str, Any]:
    """Create a runtime material patch using a fresh 96-bit random nonce.

    Both keys stay local. Return data can be used as the value of the runtime
    material named by ``config.material_name``.
    """
    _validate_key(resource_key)
    _validate_key(master_key)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = os.urandom(12)
    ciphertext = AESGCM(master_key).encrypt(nonce, resource_key, resource_key_wrap_aad(config))
    return {
        "kind": "wrapped_symmetric_key_32",
        "wrapped_by": config.wrapped_by,
        "wrap_algorithm": "AES-256-GCM",
        "nonce": b64url_nopad_encode(nonce),
        "wrapped_key_b64": b64url_nopad_encode(ciphertext),
        "rk_epoch": config.rk_epoch,
        "scope": config.scope,
    }


def unwrap_resource_key(
    material: Mapping[str, Any],
    *,
    master_key: bytes,
    config: ResourceKeyWrapConfig,
) -> bytes:
    """Authenticate a material against explicitly expected identity and lineage."""
    _validate_key(master_key)
    expected = {
        "kind": "wrapped_symmetric_key_32",
        "wrapped_by": config.wrapped_by,
        "wrap_algorithm": "AES-256-GCM",
        "rk_epoch": config.rk_epoch,
        "scope": config.scope,
    }
    if not isinstance(material, Mapping) or any(
        material.get(key) != value for key, value in expected.items()
    ):
        raise ValueError("wrapped resource-key metadata mismatch")
    if not isinstance(material["rk_epoch"], int) or isinstance(material["rk_epoch"], bool):
        raise ValueError("wrapped resource-key epoch must be an integer")
    nonce = _decode_fixed(material.get("nonce"), 12)
    ciphertext = _decode_fixed(material.get("wrapped_key_b64"), 48)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    return AESGCM(master_key).decrypt(nonce, ciphertext, resource_key_wrap_aad(config))


def rewrap_resource_key(
    material: Mapping[str, Any],
    *,
    old_master_key: bytes,
    new_master_key: bytes,
    old_config: ResourceKeyWrapConfig,
    new_config: ResourceKeyWrapConfig,
) -> dict[str, Any]:
    """Rotate the local wrapping key while preserving resource-key lineage."""
    for field in ("material_name", "rk_epoch", "scope"):
        if getattr(old_config, field) != getattr(new_config, field):
            raise ValueError(
                "rewrapping must preserve material name, resource-key epoch, and scope"
            )
    resource_key = unwrap_resource_key(material, master_key=old_master_key, config=old_config)
    result = wrap_resource_key(resource_key, master_key=new_master_key, config=new_config)
    if "state" in material:
        result["state"] = material["state"]
    return result


def _validate_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("encryption keys must be exactly 32 bytes")
