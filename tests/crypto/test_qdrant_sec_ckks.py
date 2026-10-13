import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from qdrant_client.crypto import (
    CkksEncryptedQueryConfig,
    CkksParameters,
    CkksPublicMaterial,
    OpenFheCkksQueryEncryptor,
    b64url_nopad_decode,
    build_ckks_encrypted_query_vector,
    ckks_client_query_signature_message,
    ckks_context_digest,
    sha256_b64url_nopad,
)


class FakeEncryptor:
    ciphertext = b"ciphertext payload bytes"

    def __init__(self):
        self.values = None
        self.slots = None

    def encrypt(self, values, slots):
        self.values = values
        self.slots = slots
        return self.ciphertext


class FakeSigner:
    signature = b"\x07" * 64

    def __init__(self):
        self.message = None

    def sign(self, message):
        self.message = message
        return self.signature


def test_ckks_context_digest_matches_qdrant_sec_public_material_contract():
    assert (
        ckks_context_digest(
            crypto_context=b"openfhe context",
            public_key=b"openfhe public key",
        )
        == "xLRqjIr_QNRwTXfHZnMY285NOezTbGGARvFNwr32vv0"
    )
    assert (
        CkksPublicMaterial(
            crypto_context=b"openfhe context",
            public_key=b"openfhe public key",
        ).context_digest_b64url
        == "xLRqjIr_QNRwTXfHZnMY285NOezTbGGARvFNwr32vv0"
    )


def test_build_ckks_encrypted_query_vector_signs_server_message():
    encryptor = FakeEncryptor()
    signer = FakeSigner()
    config = CkksEncryptedQueryConfig(
        collection_id="collection-uuid",
        vector_name="embedding",
        key_id="tenant-a:vector",
        rk_id="tenant-a/vector-v1",
        rk_epoch=3,
        context_digest=b"\x01" * 32,
        slots=2,
        signature_key_id="tenant-a/query-signing-v1",
    )

    query = build_ckks_encrypted_query_vector(
        [1.0, 2.0],
        config=config,
        encryptor=encryptor,
        signer=signer,
        query_nonce=b"\x02" * 12,
    )

    envelope = query.envelope
    assert encryptor.values == [1.0, 2.0]
    assert encryptor.slots == 2
    assert envelope.scheme == "openfhe-ckks"
    assert envelope.security_profile == "ckks-128-n16384-d4-scale50"
    assert envelope.query_nonce == "AgICAgICAgICAgIC"
    assert b64url_nopad_decode(envelope.ciphertext) == FakeEncryptor.ciphertext
    assert envelope.ciphertext_sha256 == sha256_b64url_nopad(FakeEncryptor.ciphertext)
    assert b64url_nopad_decode(envelope.signature.sig) == FakeSigner.signature
    assert signer.message == ckks_client_query_signature_message(
        collection_id="collection-uuid",
        vector_name="embedding",
        key_id="tenant-a:vector",
        rk_id="tenant-a/vector-v1",
        rk_epoch=3,
        query_nonce="AgICAgICAgICAgIC",
        context_digest=envelope.context_digest,
        slots=2,
        encrypted_query=FakeEncryptor.ciphertext,
        signature_alg="ed25519",
        signature_key_id="tenant-a/query-signing-v1",
    )


class FakeCiphertext:
    def __init__(self, payload):
        self.payload = payload


class FakeOpenFheContext:
    def __init__(self):
        self.plaintext_args = None
        self.encrypt_args = None

    def MakeCKKSPackedPlaintext(self, *args, **kwargs):
        self.plaintext_args = (args, kwargs)
        return ("plaintext", args, kwargs)

    def Encrypt(self, public_key, plaintext):
        self.encrypt_args = (public_key, plaintext)
        return FakeCiphertext(b"serialized-openfhe-ciphertext")


def test_openfhe_encryptor_uses_context_public_key_and_serializer():
    context = FakeOpenFheContext()
    encryptor = OpenFheCkksQueryEncryptor(
        crypto_context=context,
        public_key="public-key",
        serializer=lambda ciphertext: ciphertext.payload,
    )

    encrypted = encryptor.encrypt([1.0, 2.0], slots=2)

    assert encrypted == b"serialized-openfhe-ciphertext"
    assert context.plaintext_args == (([1.0, 2.0],), {})
    assert context.encrypt_args[0] == "public-key"
    assert context.encrypt_args[1][0] == "plaintext"


def test_openfhe_encryptor_uses_official_binary_serializer_and_context_packing():
    context = FakeOpenFheContext()
    mode = object()
    calls = []

    def serialize(ciphertext, serialization_mode):
        calls.append(serialization_mode)
        return ciphertext.payload

    encryptor = OpenFheCkksQueryEncryptor(
        crypto_context=context,
        public_key="public-key",
        openfhe_module=SimpleNamespace(Serialize=serialize, BINARY=mode),
    )
    assert encryptor.encrypt([1.0, 2.0, 3.0], slots=3) == b"serialized-openfhe-ciphertext"
    assert calls == [mode]
    assert context.plaintext_args == (([1.0, 2.0, 3.0],), {})


@pytest.fixture
def query_config():
    return CkksEncryptedQueryConfig(
        collection_id="collection-uuid",
        vector_name="",
        key_id="tenant-a:vector",
        rk_id="tenant-a/vector-v1",
        rk_epoch=3,
        context_digest=b"\x01" * 32,
        slots=2,
        signature_key_id="tenant-a/query-signing-v1",
    )


def test_default_vector_name_and_single_argument_encryptor(query_config):
    query = build_ckks_encrypted_query_vector(
        [1.0, 2.0],
        config=query_config,
        encryptor=lambda values: b"ciphertext",
        signer=FakeSigner(),
    )
    assert query.envelope.vector_name == ""
    assert len(b64url_nopad_decode(query.envelope.query_nonce)) == 12


@pytest.mark.parametrize(
    "encoded",
    [
        "AgICAgICAgICAgIC===",
        "AgIC!AgICAgICAgIC",
        "AgIC AgICAgICAgIC",
        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQF",
        "+w",
        "/w",
        "é",
        "A",
    ],
)
def test_base64url_decoder_rejects_noncanonical_values(encoded):
    with pytest.raises(ValueError):
        b64url_nopad_decode(encoded)


@pytest.mark.parametrize("batch_size", [0, -1, 8193])
def test_context_digest_rejects_invalid_batch_size(batch_size):
    with pytest.raises(ValueError, match="batch_size"):
        ckks_context_digest(
            crypto_context=b"context",
            public_key=b"key",
            parameters=CkksParameters(batch_size=batch_size),
        )


@pytest.mark.parametrize(
    "values, changes",
    [
        ([], {"slots": 0}),
        ([1.0], {}),
        ([1.0, 2.0], {"slots": 8193}),
        ([1.0, float("nan")], {}),
        ([1.0, float("inf")], {}),
        ([1.0, complex(1, float("inf"))], {}),
        ([1.0, 2.0], {"rk_epoch": 2**64}),
        ([1.0, 2.0], {"scheme": "other"}),
        ([1.0, 2.0], {"security_profile": "other"}),
        ([1.0, 2.0], {"context_digest": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQF"}),
    ],
)
def test_invalid_query_input_fails_before_encryption(query_config, values, changes):
    encryptor = FakeEncryptor()
    with pytest.raises(ValueError):
        build_ckks_encrypted_query_vector(
            values,
            config=replace(query_config, **changes),
            encryptor=encryptor,
            signer=FakeSigner(),
        )
    assert encryptor.values is None


def test_encryptor_internal_type_error_is_not_retried(query_config):
    calls = []

    def encrypt(values, *, slots=None):
        calls.append(slots)
        raise TypeError("encryption failed")

    with pytest.raises(TypeError, match="encryption failed"):
        build_ckks_encrypted_query_vector(
            [1.0, 2.0], config=query_config, encryptor=encrypt, signer=FakeSigner()
        )
    assert calls == [2]


def test_query_signature_matches_published_server_fixture():
    fixture = json.loads(
        (Path(__file__).parent / "data" / "ckks-query-signature.json").read_text()
    )
    message = ckks_client_query_signature_message(
        collection_id=fixture["collection_id"],
        vector_name=fixture["vector_name"],
        key_id=fixture["key_id"],
        rk_id=fixture["rk_id"],
        rk_epoch=fixture["rk_epoch"],
        query_nonce=fixture["query_nonce"],
        context_digest=fixture["context_digest"],
        slots=fixture["slots"],
        encrypted_query=b64url_nopad_decode(fixture["ciphertext_b64"]),
        signature_alg=fixture["signature_alg"],
        signature_key_id=fixture["signature_key_id"],
    )
    assert message == b64url_nopad_decode(fixture["signature_message_b64"])
