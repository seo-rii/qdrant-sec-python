import copy
import json
from dataclasses import replace
from pathlib import Path

import pytest

from qdrant_client.crypto import (
    CLIENT_PAYLOAD_MARKER,
    ClientPayloadConfig,
    b64url_nopad_decode,
    b64url_nopad_encode,
    build_client_payload_envelope,
    client_payload_blind_index_token,
    client_payload_signature_message,
    verify_client_payload_envelope,
)


@pytest.fixture
def config():
    return ClientPayloadConfig(
        collection_id="collection-uuid",
        point_id="point-1",
        field_path="document.body",
        key_id="tenant-a/client-rk-2026-04",
        rk_id="tenant-a/client-rk-2026-04",
        rk_epoch=3,
        signature_key_id="tenant-a/client-signing-v1",
    )


@pytest.fixture
def signing_key():
    ed25519 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    return ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))


def public_bytes(key):
    from cryptography.hazmat.primitives import serialization

    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def make_envelope(config, signer, **kwargs):
    return build_client_payload_envelope(
        b"ciphertext-bytes!", nonce=bytes(12), config=config, signer=signer, **kwargs
    )


def test_payload_signature_matches_published_server_fixture(config):
    fixture = json.loads(
        (Path(__file__).parent / "data" / "client-payload-signature.json").read_text()
    )
    messages = []

    def sign(message):
        messages.append(message)
        return bytes(64)

    value = build_client_payload_envelope(
        b64url_nopad_decode(fixture["ciphertext"]),
        nonce=fixture["nonce"],
        config=config,
        signer=sign,
    )
    expected = b64url_nopad_decode(fixture["signature_message_b64"])
    assert len(expected) == fixture["signature_message_len"]
    assert messages == [expected]
    assert client_payload_signature_message(value) == expected


def test_signed_payload_verifies_and_binds_sorted_blind_indexes(config, signing_key):
    bindings = {
        "z_token": b64url_nopad_encode(bytes([2]) * 32),
        "a_token": b64url_nopad_encode(bytes([1]) * 32),
    }
    value = make_envelope(config, signing_key, blind_indexes=bindings)
    verify_client_payload_envelope(value, config=config, public_key=public_bytes(signing_key))
    message = client_payload_signature_message(value)
    value[CLIENT_PAYLOAD_MARKER]["blind_indexes"].reverse()
    assert client_payload_signature_message(value) == message
    verify_client_payload_envelope(value, config=config, public_key=public_bytes(signing_key))


@pytest.mark.parametrize(
    "field",
    ["collection_id", "point_id", "field_path", "key_id", "rk_id", "rk_epoch", "signature_key_id"],
)
def test_payload_verifier_requires_expected_context(config, signing_key, field):
    value = make_envelope(config, signing_key)
    changed_config = replace(config, **{field: 4 if field == "rk_epoch" else "other"})
    with pytest.raises(ValueError, match="mismatch"):
        verify_client_payload_envelope(
            value, config=changed_config, public_key=public_bytes(signing_key)
        )


@pytest.mark.parametrize("field", ["ciphertext", "nonce", "signature", "blind_indexes"])
def test_payload_verifier_rejects_tampering(config, signing_key, field):
    from cryptography.exceptions import InvalidSignature

    value = make_envelope(
        config, signing_key, blind_indexes={"token": b64url_nopad_encode(bytes(32))}
    )
    envelope = value[CLIENT_PAYLOAD_MARKER]
    if field == "signature":
        envelope[field]["sig"] = b64url_nopad_encode(bytes(64))
    elif field == "blind_indexes":
        envelope[field][0]["token"] = b64url_nopad_encode(bytes([1]) * 32)
    else:
        envelope[field] = b64url_nopad_encode(bytes([1]) * (12 if field == "nonce" else 16))
    with pytest.raises(InvalidSignature):
        verify_client_payload_envelope(value, config=config, public_key=public_bytes(signing_key))


def test_payload_verifier_rejects_wrong_trusted_key(config, signing_key):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    value = make_envelope(config, signing_key)
    wrong_key = Ed25519PrivateKey.from_private_bytes(bytes([99]) * 32)
    with pytest.raises(InvalidSignature):
        verify_client_payload_envelope(value, config=config, public_key=public_bytes(wrong_key))


@pytest.mark.parametrize(
    "mutation",
    [
        lambda body: body.update(extra="unexpected"),
        lambda body: body.update(version=True),
        lambda body: body.update(algorithm="other"),
        lambda body: body.update(kdf_domain="other"),
        lambda body: body.update(ciphertext="AA"),
        lambda body: body.update(nonce=body["nonce"] + "="),
        lambda body: body["aad"].update(extra="unexpected"),
        lambda body: body["signature"].update(alg="other"),
        lambda body: body["blind_indexes"].append(copy.deepcopy(body["blind_indexes"][0])),
    ],
)
def test_payload_message_rejects_malformed_envelopes(config, mutation):
    value = make_envelope(
        config, lambda message: bytes(64), blind_indexes={"token": b64url_nopad_encode(bytes(32))}
    )
    mutation(value[CLIENT_PAYLOAD_MARKER])
    with pytest.raises(ValueError):
        client_payload_signature_message(value)


@pytest.mark.parametrize("ciphertext", [bytes(15), bytes(1024 * 1024 + 1)])
def test_payload_builder_bounds_ciphertext_before_signing(config, ciphertext):
    def signer(message):
        pytest.fail("must not sign invalid ciphertext")

    with pytest.raises(ValueError, match="ciphertext"):
        build_client_payload_envelope(ciphertext, nonce=bytes(12), config=config, signer=signer)


def test_blind_index_matches_published_server_fixture():
    fixture = json.loads((Path(__file__).parent / "data" / "client-blind-index.json").read_text())
    context = {
        field: fixture[field]
        for field in ("tenant_id", "collection_id", "field_path", "key_id", "rk_id", "rk_epoch")
    }
    token = client_payload_blind_index_token(
        fixture["plaintext"],
        blind_index_key=b64url_nopad_decode(fixture["blind_index_key_b64"]),
        **context,
    )
    assert token == fixture["token_b64"]
    for field in context:
        changed = {**context, field: 4 if field == "rk_epoch" else "other"}
        assert (
            client_payload_blind_index_token(
                fixture["plaintext"],
                blind_index_key=b64url_nopad_decode(fixture["blind_index_key_b64"]),
                **changed,
            )
            != token
        )


def test_blind_index_unicode_normalization_and_key_separation():
    context = dict(
        tenant_id="tenant",
        collection_id="collection",
        field_path="body",
        key_id="key",
        rk_id="rk",
        rk_epoch=1,
    )
    token = client_payload_blind_index_token(" CAFÉ ", blind_index_key=bytes(32), **context)
    assert token == client_payload_blind_index_token(
        "cafe\u0301", blind_index_key=bytes(32), **context
    )
    assert token != client_payload_blind_index_token(
        "café", blind_index_key=bytes([1]) * 32, **context
    )
