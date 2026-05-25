from __future__ import annotations

import base64
import hashlib
import importlib
import os
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Protocol, Sequence

from qdrant_client.http import models

CKKS_SCHEME = "openfhe-ckks"
CKKS_SECURITY_PROFILE = "ckks-128-n16384-d4-scale50"
_SIGNATURE_DOMAIN = b"qdrant-sec/client-ckks-query-signature/v1\0"


class CkksQueryEncryptor(Protocol):
    def encrypt(self, values: Sequence[float | complex], slots: int) -> bytes:
        ...


class QuerySigner(Protocol):
    def sign(self, message: bytes) -> bytes:
        ...


@dataclass(frozen=True)
class CkksParameters:
    poly_modulus_degree: int = 16_384
    multiplicative_depth: int = 4
    scaling_mod_size: int = 50
    first_mod_size: int = 60
    batch_size: int = 8_192

    @classmethod
    def openfhe_default_128_bit(cls) -> "CkksParameters":
        return cls()

    @property
    def security_profile(self) -> str:
        if (
            self.poly_modulus_degree,
            self.multiplicative_depth,
            self.scaling_mod_size,
            self.first_mod_size,
        ) != (16_384, 4, 50, 60):
            raise ValueError(
                "Unsupported CKKS parameters for qdrant-sec profile "
                f"{CKKS_SECURITY_PROFILE}"
            )
        return CKKS_SECURITY_PROFILE


@dataclass(frozen=True)
class CkksPublicMaterial:
    crypto_context: bytes
    public_key: bytes
    parameters: CkksParameters = CkksParameters()

    @property
    def context_digest_b64url(self) -> str:
        return ckks_context_digest(
            crypto_context=self.crypto_context,
            public_key=self.public_key,
            parameters=self.parameters,
        )


@dataclass(frozen=True)
class CkksEncryptedQueryConfig:
    collection_id: str
    vector_name: str
    key_id: str
    rk_id: str
    rk_epoch: int
    context_digest: bytes | str
    slots: int
    signature_key_id: str
    signature_alg: str = "ed25519"
    scheme: str = CKKS_SCHEME
    security_profile: str = CKKS_SECURITY_PROFILE
    version: int = 1

    @property
    def context_digest_b64url(self) -> str:
        return _normalize_b64url_value(self.context_digest, 32, "context_digest")


def b64url_nopad_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_nopad_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode((value + padding).encode("ascii"))


def sha256_b64url_nopad(data: bytes) -> str:
    return b64url_nopad_encode(hashlib.sha256(data).digest())


def ckks_context_digest(
    *,
    crypto_context: bytes,
    public_key: bytes,
    parameters: CkksParameters | None = None,
) -> str:
    parameters = parameters or CkksParameters.openfhe_default_128_bit()
    parameters.security_profile
    if not crypto_context:
        raise ValueError("crypto_context must not be empty")
    if not public_key:
        raise ValueError("public_key must not be empty")

    hasher = hashlib.sha256()
    hasher.update(b"qdrant-sec-openfhe-context-v1")
    for value in (
        parameters.poly_modulus_degree,
        parameters.multiplicative_depth,
        parameters.scaling_mod_size,
        parameters.first_mod_size,
        parameters.batch_size,
    ):
        hasher.update(value.to_bytes(4, "big"))
    hasher.update(len(crypto_context).to_bytes(8, "big"))
    hasher.update(crypto_context)
    hasher.update(len(public_key).to_bytes(8, "big"))
    hasher.update(public_key)
    return b64url_nopad_encode(hasher.digest())


def ckks_client_query_signature_message(
    *,
    collection_id: str,
    vector_name: str,
    key_id: str,
    rk_id: str,
    rk_epoch: int,
    query_nonce: str,
    context_digest: str,
    slots: int,
    encrypted_query: bytes,
    signature_alg: str,
    signature_key_id: str,
    scheme: str = CKKS_SCHEME,
    security_profile: str = CKKS_SECURITY_PROFILE,
) -> bytes:
    message = bytearray(_SIGNATURE_DOMAIN)
    for value in (
        "1",
        scheme,
        security_profile,
        collection_id,
        vector_name,
        key_id,
        rk_id,
        str(rk_epoch),
        query_nonce,
        context_digest,
        str(slots),
        sha256_b64url_nopad(encrypted_query),
        signature_alg,
        signature_key_id,
    ):
        _append_length_prefixed(message, value.encode("utf-8"))
    _append_length_prefixed(message, encrypted_query)
    return bytes(message)


class OpenFheCkksQueryEncryptor:
    def __init__(
        self,
        *,
        crypto_context: Any,
        public_key: Any,
        serializer: Callable[[Any], bytes | bytearray | memoryview | str] | None = None,
        plaintext_factory: Callable[[Any, Sequence[float | complex], int], Any] | None = None,
        openfhe_module: Any | None = None,
    ) -> None:
        self.crypto_context = crypto_context
        self.public_key = public_key
        self.serializer = serializer
        self.plaintext_factory = plaintext_factory
        self.openfhe_module = openfhe_module

    def encrypt(self, values: Sequence[float | complex], slots: int) -> bytes:
        plaintext = self._make_plaintext(values, slots)
        ciphertext = self._encrypt_plaintext(plaintext)
        return self._serialize_ciphertext(ciphertext)

    def _make_plaintext(self, values: Sequence[float | complex], slots: int) -> Any:
        if self.plaintext_factory is not None:
            return self.plaintext_factory(self.crypto_context, values, slots)

        make_plaintext = getattr(self.crypto_context, "MakeCKKSPackedPlaintext", None)
        if make_plaintext is None:
            raise TypeError("crypto_context must expose MakeCKKSPackedPlaintext")

        packed_values = list(values)
        attempts = (
            ((packed_values,), {"slots": slots}),
            ((packed_values,), {"scaleDeg": 1, "level": 0, "params": None, "slots": slots}),
            ((packed_values, 1, 0, None, slots), {}),
            ((packed_values, slots), {}),
            ((packed_values,), {}),
        )
        return _call_first_supported(make_plaintext, attempts)

    def _encrypt_plaintext(self, plaintext: Any) -> Any:
        encrypt = getattr(self.crypto_context, "Encrypt", None)
        if encrypt is None:
            raise TypeError("crypto_context must expose Encrypt")
        return _call_first_supported(
            encrypt,
            (
                ((self.public_key, plaintext), {}),
                ((plaintext, self.public_key), {}),
            ),
        )

    def _serialize_ciphertext(self, ciphertext: Any) -> bytes:
        if self.serializer is not None:
            return _coerce_bytes(self.serializer(ciphertext), "serialized ciphertext")

        openfhe = self.openfhe_module
        if openfhe is None:
            try:
                openfhe = importlib.import_module("openfhe")
            except ImportError as exc:
                raise ImportError(
                    "OpenFHE serialization requires the optional 'openfhe' package "
                    "or an explicit serializer callable."
                ) from exc

        serialize_to_string = getattr(openfhe, "SerializeToString", None)
        if serialize_to_string is not None:
            serde_mode = getattr(openfhe, "BINARY", None)
            attempts = [((ciphertext,), {})]
            if serde_mode is not None:
                attempts.insert(0, ((ciphertext, serde_mode), {}))
            return _coerce_bytes(
                _call_first_supported(serialize_to_string, tuple(attempts)),
                "serialized ciphertext",
            )

        for method_name in ("SerializeToString", "serialize", "to_bytes"):
            method = getattr(ciphertext, method_name, None)
            if method is not None:
                return _coerce_bytes(method(), "serialized ciphertext")

        raise TypeError(
            "Could not serialize OpenFHE ciphertext. Pass serializer=... to "
            "OpenFheCkksQueryEncryptor for this OpenFHE build."
        )


@dataclass(frozen=True)
class Ed25519PrivateKeySigner:
    key_id: str
    private_key: Any

    @classmethod
    def from_private_bytes(cls, key_id: str, private_bytes: bytes) -> "Ed25519PrivateKeySigner":
        try:
            from cryptography.hazmat.primitives.asymmetric import ed25519
        except ImportError as exc:
            raise ImportError(
                "Ed25519PrivateKeySigner.from_private_bytes requires the optional "
                "'cryptography' package."
            ) from exc

        return cls(
            key_id=key_id,
            private_key=ed25519.Ed25519PrivateKey.from_private_bytes(private_bytes),
        )

    def sign(self, message: bytes) -> bytes:
        return self.private_key.sign(message)


def build_ckks_encrypted_query_vector(
    values: Sequence[float | complex],
    *,
    config: CkksEncryptedQueryConfig,
    encryptor: CkksQueryEncryptor | Callable[[Sequence[float | complex]], bytes],
    signer: QuerySigner | Callable[[bytes], bytes],
    query_nonce: bytes | str | None = None,
) -> models.CkksEncryptedQueryVector:
    if config.version != 1:
        raise ValueError("qdrant-sec CKKS query envelope currently supports version=1 only")
    if config.slots <= 0:
        raise ValueError("slots must be positive")
    if config.rk_epoch <= 0:
        raise ValueError("rk_epoch must be greater than 0")
    if config.signature_alg != "ed25519":
        raise ValueError("qdrant-sec CKKS query signatures must use ed25519")
    for field_name in ("collection_id", "vector_name", "key_id", "rk_id", "signature_key_id"):
        if not getattr(config, field_name):
            raise ValueError(f"{field_name} must not be empty")

    nonce = _normalize_nonce(query_nonce)
    encrypted_query = _encrypt_query(encryptor, values, config.slots)
    if not encrypted_query:
        raise ValueError("encrypted query ciphertext must not be empty")
    ciphertext_sha256 = sha256_b64url_nopad(encrypted_query)
    message = ckks_client_query_signature_message(
        collection_id=config.collection_id,
        vector_name=config.vector_name,
        key_id=config.key_id,
        rk_id=config.rk_id,
        rk_epoch=config.rk_epoch,
        query_nonce=nonce,
        context_digest=config.context_digest_b64url,
        slots=config.slots,
        encrypted_query=encrypted_query,
        signature_alg=config.signature_alg,
        signature_key_id=config.signature_key_id,
        scheme=config.scheme,
        security_profile=config.security_profile,
    )
    signature = _sign_query(signer, message)
    if len(signature) != 64:
        raise ValueError("Ed25519 query signatures must be 64 bytes")

    return models.CkksEncryptedQueryVector(
        envelope=models.CkksEncryptedQueryVectorEnvelope(
            version=config.version,
            scheme=config.scheme,
            security_profile=config.security_profile,
            collection_id=config.collection_id,
            vector_name=config.vector_name,
            key_id=config.key_id,
            rk_id=config.rk_id,
            rk_epoch=config.rk_epoch,
            query_nonce=nonce,
            context_digest=config.context_digest_b64url,
            slots=config.slots,
            ciphertext_sha256=ciphertext_sha256,
            ciphertext=b64url_nopad_encode(encrypted_query),
            signature=models.CkksEncryptedQuerySignature(
                alg=config.signature_alg,
                key_id=config.signature_key_id,
                sig=b64url_nopad_encode(signature),
            ),
        )
    )


def _append_length_prefixed(message: bytearray, value: bytes) -> None:
    message.extend(len(value).to_bytes(8, "big"))
    message.extend(value)


def _normalize_nonce(query_nonce: bytes | str | None) -> str:
    if query_nonce is None:
        return b64url_nopad_encode(os.urandom(12))
    return _normalize_b64url_value(query_nonce, 12, "query_nonce")


def _normalize_b64url_value(value: bytes | str, expected_len: int, name: str) -> str:
    if isinstance(value, bytes):
        if len(value) != expected_len:
            raise ValueError(f"{name} must be {expected_len} bytes")
        return b64url_nopad_encode(value)

    decoded = b64url_nopad_decode(value)
    if len(decoded) != expected_len:
        raise ValueError(f"{name} must decode to {expected_len} bytes")
    return value


def _encrypt_query(
    encryptor: CkksQueryEncryptor | Callable[[Sequence[float | complex]], bytes],
    values: Sequence[float | complex],
    slots: int,
) -> bytes:
    if hasattr(encryptor, "encrypt"):
        return _coerce_bytes(encryptor.encrypt(values, slots), "encrypted query")

    try:
        return _coerce_bytes(encryptor(values, slots=slots), "encrypted query")  # type: ignore[call-arg]
    except TypeError:
        return _coerce_bytes(encryptor(values), "encrypted query")


def _sign_query(signer: QuerySigner | Callable[[bytes], bytes], message: bytes) -> bytes:
    sign = getattr(signer, "sign", None)
    if sign is not None:
        return _coerce_bytes(sign(message), "query signature")
    return _coerce_bytes(signer(message), "query signature")


def _call_first_supported(
    function: Callable[..., Any],
    attempts: Iterable[tuple[tuple[Any, ...], dict[str, Any]]],
) -> Any:
    last_error: TypeError | None = None
    for args, kwargs in attempts:
        try:
            return function(*args, **kwargs)
        except TypeError as exc:
            last_error = exc
    if last_error is not None:
        raise last_error
    raise TypeError("No call signatures were provided")


def _coerce_bytes(value: bytes | bytearray | memoryview | str, name: str) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, memoryview):
        return value.tobytes()
    if isinstance(value, str):
        return value.encode("utf-8")
    raise TypeError(f"{name} must be bytes-like or str")
