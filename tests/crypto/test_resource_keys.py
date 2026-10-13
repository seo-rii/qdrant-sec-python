import json
from dataclasses import replace
from pathlib import Path

import pytest

from qdrant_client.crypto import (
    ResourceKeyWrapConfig,
    b64url_nopad_decode,
    b64url_nopad_encode,
    resource_key_wrap_aad,
    rewrap_resource_key,
    unwrap_resource_key,
    wrap_resource_key,
)


@pytest.fixture
def fixture():
    return json.loads((Path(__file__).parent / "data" / "resource-key-rotation.json").read_text())


@pytest.fixture
def config(fixture):
    return ResourceKeyWrapConfig(
        material_name=fixture["material_name"],
        wrapped_by=fixture["old_mk_id"],
        rk_epoch=fixture["rk_epoch"],
        scope=fixture["scope"],
    )


@pytest.fixture
def material(fixture):
    return {
        "kind": "wrapped_symmetric_key_32",
        "wrapped_by": fixture["old_mk_id"],
        "wrap_algorithm": fixture["wrap_algorithm"],
        "nonce": fixture["old_wrapped_nonce"],
        "wrapped_key_b64": fixture["old_wrapped_key_b64"],
        "rk_epoch": fixture["rk_epoch"],
        "scope": fixture["scope"],
    }


def test_resource_key_aad_matches_published_server_fixture(config, fixture):
    assert resource_key_wrap_aad(config) == b64url_nopad_decode(fixture["old_aad_b64"])
    assert resource_key_wrap_aad(
        replace(config, wrapped_by=fixture["new_mk_id"])
    ) == b64url_nopad_decode(fixture["new_aad_b64"])


def test_resource_key_wrap_matches_published_server_fixture(
    config, fixture, material, monkeypatch
):
    pytest.importorskip("cryptography")
    monkeypatch.setattr(
        "qdrant_client.crypto.resource_keys.os.urandom",
        lambda size: b64url_nopad_decode(fixture["old_wrapped_nonce"]),
    )
    assert (
        wrap_resource_key(
            b64url_nopad_decode(fixture["resource_key_b64"]),
            master_key=b64url_nopad_decode(fixture["old_mk_b64"]),
            config=config,
        )
        == material
    )
    assert unwrap_resource_key(
        material, master_key=b64url_nopad_decode(fixture["old_mk_b64"]), config=config
    ) == b64url_nopad_decode(fixture["resource_key_b64"])


def test_resource_key_rewrap_matches_published_server_fixture(
    config, fixture, material, monkeypatch
):
    pytest.importorskip("cryptography")
    material["state"] = "retired"
    new_config = replace(config, wrapped_by=fixture["new_mk_id"])
    monkeypatch.setattr(
        "qdrant_client.crypto.resource_keys.os.urandom",
        lambda size: b64url_nopad_decode(fixture["new_wrapped_nonce"]),
    )
    result = rewrap_resource_key(
        material,
        old_master_key=b64url_nopad_decode(fixture["old_mk_b64"]),
        new_master_key=b64url_nopad_decode(fixture["new_mk_b64"]),
        old_config=config,
        new_config=new_config,
    )
    assert result["nonce"] == fixture["new_wrapped_nonce"]
    assert result["wrapped_key_b64"] == fixture["new_wrapped_key_b64"]
    assert result["state"] == "retired"
    assert unwrap_resource_key(
        result, master_key=b64url_nopad_decode(fixture["new_mk_b64"]), config=new_config
    ) == b64url_nopad_decode(fixture["resource_key_b64"])


def test_resource_key_wrap_generates_fresh_nonces(config):
    pytest.importorskip("cryptography")
    first = wrap_resource_key(bytes(32), master_key=bytes([1]) * 32, config=config)
    second = wrap_resource_key(bytes(32), master_key=bytes([1]) * 32, config=config)
    assert first["nonce"] != second["nonce"]
    assert first["wrapped_key_b64"] != second["wrapped_key_b64"]


@pytest.mark.parametrize(
    "field, value",
    [
        ("wrapped_by", "other"),
        ("rk_epoch", 4),
        ("scope", "other"),
        ("nonce", "AA"),
        ("wrapped_key_b64", "AA"),
        ("wrap_algorithm", "other"),
    ],
)
def test_resource_key_unwrap_rejects_malformed_or_mismatched_material(
    config, fixture, material, field, value
):
    material[field] = value
    with pytest.raises(ValueError):
        unwrap_resource_key(
            material, master_key=b64url_nopad_decode(fixture["old_mk_b64"]), config=config
        )


@pytest.mark.parametrize("change", ["master_key", "material_name", "ciphertext"])
def test_resource_key_unwrap_authenticates_key_context_and_ciphertext(
    config, fixture, material, change
):
    pytest.importorskip("cryptography")
    from cryptography.exceptions import InvalidTag

    master_key = b64url_nopad_decode(fixture["old_mk_b64"])
    if change == "master_key":
        master_key = bytes(32)
    elif change == "material_name":
        config = replace(config, material_name="other")
    else:
        material["wrapped_key_b64"] = b64url_nopad_encode(bytes(48))
    with pytest.raises(InvalidTag):
        unwrap_resource_key(material, master_key=master_key, config=config)


@pytest.mark.parametrize(
    "field, value", [("material_name", "other"), ("rk_epoch", 4), ("scope", "other")]
)
def test_resource_key_rewrap_refuses_lineage_changes(config, material, field, value):
    with pytest.raises(ValueError, match="preserve"):
        rewrap_resource_key(
            material,
            old_master_key=bytes(32),
            new_master_key=bytes(32),
            old_config=config,
            new_config=replace(config, **{field: value}),
        )
