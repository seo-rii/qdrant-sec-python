"""Checks of the clients that need no service."""

import inspect
import subprocess
import sys

import numpy as np
import pytest

from qdrant_client import models, sec
from qdrant_client.sec import client as sync_module
from qdrant_client.sec.async_client import AsyncExportPages


def public_members(cls):
    return {n: m for n, m in inspect.getmembers(cls) if not n.startswith("_")}


@pytest.mark.parametrize(
    "sync, asynchronous, differing",
    [
        (sec.SecClient, sec.AsyncSecClient, {"raw", "sync"}),
        (sec.PrivateCollection, sec.AsyncPrivateCollection, set()),
        (sec.ExportPages, AsyncExportPages, set()),
    ],
)
def test_async_clients_mirror_the_sync_ones(sync, asynchronous, differing):
    a, b = public_members(sync), public_members(asynchronous)
    assert set(a) ^ set(b) == differing
    for name in set(a) & set(b):
        if not callable(a[name]) or not callable(b[name]):
            continue
        mine, theirs = inspect.signature(b[name]), inspect.signature(a[name])
        assert mine.parameters == theirs.parameters, name
        starts_lazily = name == "export_pages"
        assert inspect.iscoroutinefunction(b[name]) != starts_lazily, name


@pytest.fixture
def client():
    return sec.SecClient(
        "http://127.0.0.1:9", tenant_id="t", token="x", trust_on_first_use=True, no_proxy=True
    )


def test_vectors():
    assert sync_module._vector(np.array([1, 2.5], dtype=np.float32)) == [1.0, 2.5]
    assert sync_module._vector((1, 2)) == [1.0, 2.0]
    with pytest.raises(ValueError):
        sync_module._vector(np.zeros((1, 2)))


def test_distances():
    assert sync_module._distance(models.Distance.COSINE) == "cosine"
    assert sync_module._distance("dot") == "dot"
    with pytest.raises(ValueError):
        sync_module._distance(models.Distance.EUCLID)


def test_the_newest_key_epoch_is_used():
    def keys(*pairs):
        return {"managed_keys": [{"key_id": k, "key_epoch": e} for k, e in pairs]}

    assert sync_module._managed_key(keys(("a", 1), ("a", 3), ("a", 2)), None) == ("a", 3)
    assert sync_module._managed_key(keys(("a", 1), ("b", 2)), "b") == ("b", 2)
    for capabilities, key_id in [
        (keys(("a", 1), ("b", 2)), None),
        (keys(("a", 1)), "b"),
        (keys(), None),
    ]:
        with pytest.raises(ValueError, match="key_id"):
            sync_module._managed_key(capabilities, key_id)


def test_fields_of_another_profile_are_refused():
    record = sec.SecRecord("a", [1.0], protected={"body": "secret text"}, payload=b"secret")
    for build in (sync_module._managed_record, sync_module._trusted_record):
        with pytest.raises(ValueError) as e:
            build(record)
        assert "payload" in str(e.value) and "secret" not in str(e.value)


def test_records_do_not_show_their_content():
    record = sec.SecRecord("a", [0.125], protected={"body": "secret"}, payload=b"hidden")
    assert not any(s in repr(record) for s in ("0.125", "secret", "hidden"))


def test_errors_have_a_code(client):
    with pytest.raises(sec.SecError) as e:
        client.capabilities()
    assert e.value.code in ("UNAVAILABLE", "OUTCOME_PENDING")
    assert e.value.message


def test_a_missing_binding_is_explained():
    code = """
import sys
sys.modules["qdrant_sec"] = None
import qdrant_client
try:
    import qdrant_client.sec
except ImportError as e:
    print(e)
"""
    run = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert "crates/sec-client-py" in run.stdout
