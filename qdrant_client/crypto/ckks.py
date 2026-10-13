from __future__ import annotations

import base64
import hashlib
import importlib
import inspect
import math
import os
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Protocol, Sequence

from qdrant_client.http import models

CKKS_SCHEME = "openfhe-ckks"
CKKS_SECURITY_PROFILE = "ckks-128-n16384-d4-scale50"
_SIGNATURE_DOMAIN = b"qdrant-sec/client-ckks-query-signature/v1\0"


class CkksQueryEncryptor(Protocol):
    def encrypt(self, values: Sequence[float | complex], slots: int) -> bytes: ...


class QuerySigner(Protocol):
    def sign(self, message: bytes) -> bytes: ...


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
                "Unsupported CKKS parameters for qdrant-sec profile " f"{CKKS_SECURITY_PROFILE}"
            )
        if not isinstance(self.batch_size, int) or not 1 <= self.batch_size <= 8_192:
            raise ValueError("batch_size must be in 1..8192")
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
    if not isinstance(value, str):
        raise TypeError("base64url value must be a string")
    padding = "=" * (-len(value) % 4)
    try:
        decoded = base64.b64decode(
            (value + padding).encode("ascii"), altchars=b"-_", validate=True
        )
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError("invalid unpadded base64url value") from exc
    if b64url_nopad_encode(decoded) != value:
        raise ValueError("invalid unpadded base64url value")
    return decoded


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
    """Encrypt logical vector values using the context's configured CKKS packing.

    ``slots`` passed to :meth:`encrypt` is the vector dimension in the Qdrant
    envelope. OpenFHE's physical packing capacity comes from the crypto context.
    """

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
        _validate_query_values(values, slots)
        plaintext = self._make_plaintext(values, slots)
        ciphertext = self._encrypt_plaintext(plaintext)
        return self._serialize_ciphertext(ciphertext)

    def _make_plaintext(self, values: Sequence[float | complex], slots: int) -> Any:
        if self.plaintext_factory is not None:
            return self.plaintext_factory(self.crypto_context, values, slots)

        make_plaintext = getattr(self.crypto_context, "MakeCKKSPackedPlaintext", None)
        if make_plaintext is None:
            raise TypeError("crypto_context must expose MakeCKKSPackedPlaintext")

        # Vector dimensions need not be powers of two. Passing that dimension
        # as OpenFHE's packing slots changes the ciphertext layout (or fails).
        return make_plaintext(list(values))

    def _encrypt_plaintext(self, plaintext: Any) -> Any:
        encrypt = getattr(self.crypto_context, "Encrypt", None)
        if encrypt is None:
            raise TypeError("crypto_context must expose Encrypt")
        return encrypt(self.public_key, plaintext)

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

        serialize = getattr(openfhe, "Serialize", None)
        if serialize is not None:
            return _coerce_bytes(serialize(ciphertext, openfhe.BINARY), "serialized ciphertext")

        serialize_to_string = getattr(openfhe, "SerializeToString", None)
        if serialize_to_string is not None:
            serde_mode = getattr(openfhe, "BINARY", None)
            attempts: list[tuple[tuple[Any, ...], dict[str, Any]]] = [((ciphertext,), {})]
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
    _validate_query_values(values, config.slots)
    if (
        not isinstance(config.rk_epoch, int) or isinstance(config.rk_epoch, bool)
    ) or not 0 < config.rk_epoch < 2**64:
        raise ValueError("rk_epoch must be a positive uint64")
    if config.scheme != CKKS_SCHEME or config.security_profile != CKKS_SECURITY_PROFILE:
        raise ValueError("unsupported qdrant-sec CKKS scheme or security profile")
    if config.signature_alg != "ed25519":
        raise ValueError("qdrant-sec CKKS query signatures must use ed25519")
    for field_name in ("collection_id", "key_id", "rk_id", "signature_key_id"):
        if not getattr(config, field_name):
            raise ValueError(f"{field_name} must not be empty")

    nonce = _normalize_nonce(query_nonce)
    context_digest = config.context_digest_b64url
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
        context_digest=context_digest,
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
            context_digest=context_digest,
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
        signature = inspect.signature(encryptor)
    except (TypeError, ValueError):
        return _coerce_bytes(encryptor(values), "encrypted query")
    try:
        signature.bind(values, slots=slots)
    except TypeError:
        return _coerce_bytes(encryptor(values), "encrypted query")
    return _coerce_bytes(encryptor(values, slots=slots), "encrypted query")  # type: ignore[call-arg]


def _validate_query_values(values: Sequence[float | complex], slots: int) -> None:
    if (not isinstance(slots, int) or isinstance(slots, bool)) or not 1 <= slots <= 8_192:
        raise ValueError("slots must be in 1..8192")
    if len(values) != slots:
        raise ValueError("slots must equal the query vector dimension")
    for value in values:
        if isinstance(value, complex):
            finite = math.isfinite(value.real) and math.isfinite(value.imag)
        else:
            finite = math.isfinite(value)
        if not finite:
            raise ValueError("query vector values must be finite")


def _sign_query(signer: QuerySigner | Callable[[bytes], bytes], message: bytes) -> bytes:
    sign = getattr(signer, "sign", None)
    if sign is not None:
        return _coerce_bytes(sign(message), "query signature")
    if callable(signer):
        return _coerce_bytes(signer(message), "query signature")
    raise TypeError("signer must be callable or expose sign(message)")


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
