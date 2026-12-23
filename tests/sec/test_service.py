"""The clients against a running service."""

import asyncio
import math
import threading
import time

import numpy as np
import pytest
import qdrant_sec

from qdrant_client import models, sec
from tests.sec.conftest import CKKS_PROFILE, keygen

FIELDS = {"lang": "keyword", "year": "integer"}
KOREAN = models.Filter(
    must=[models.FieldCondition(key="lang", match=models.MatchValue(value="ko"))]
)


def record(i, **fields):
    angle = i * math.pi / 200
    return sec.SecRecord(
        f"r{i:03}",
        np.array([math.cos(angle), math.sin(angle), 0, 0], dtype=np.float32),
        **{"public": {"lang": "ko" if i % 2 else "en", "year": 2000 + i}, **fields},
    )


def unit(i, size=8):
    v = np.full(size, 0.1)
    v[i] = 1.0
    return v


def ids(result):
    return [h.id for h in result.hits]


def expect(code):
    return pytest.raises(sec.SecError, match=code)


@pytest.fixture
def client(service, tmp_path):
    return sec.SecClient(**service.options(head_freshness=tmp_path / "heads"))


@pytest.fixture
def owner(tmp_path):
    return sec.OwnerKeys.generate("owner-1", "data-1", 1, str(tmp_path / "owner.key"))


def test_an_authority_key_is_needed(service, client):
    options = service.options()
    del options["authority_key"]
    info = client.create_managed_collection("pinned", 4, "cosine")
    with pytest.raises(sec.SecError):
        sec.SecClient(**options).get_collection(info.collection_id)


def test_managed_collection(client):
    limits = {**sec.default_limits(), "max_response_bytes": 16 << 10}
    info = client.create_managed_collection(
        "managed", 4, models.Distance.COSINE, public_fields=FIELDS, limits=limits
    )
    assert (info.display_name, info.profile, info.dimension) == ("managed", "managed_payload", 4)
    assert (info.distance, info.status, info.revision) == ("cosine", "active", 0)
    cid = info.collection_id

    records = [record(i, protected={"body": f"secret {i}"}) for i in range(90)]
    rid = sec.new_request_id("write")
    written = client.upsert(cid, records, request_id=rid, expected_access_revision=0)
    assert (written.request_id, written.revision) == (rid, 1)
    operation = client.get_operation(rid, cid)
    assert (operation.operation, operation.status) == ("write_records", "committed")
    assert operation.receipt == written.receipt
    with expect("STALE_REVISION"):
        client.upsert(cid, records[:1], expected_access_revision=0)

    got = client.retrieve(cid, ["r007", "nope"], decrypt=True)
    assert got.missing == ["nope"] and got.revision == 1
    [r] = got.records
    assert (r.id, r.protected) == ("r007", {"body": "secret 7"})
    assert r.public == {"lang": "ko", "year": 2007}
    np.testing.assert_allclose(r.vector, records[7].vector, rtol=1e-6)
    assert client.retrieve(cid, ["r007"]).records[0].protected is None
    assert client.retrieve(cid, []) == sec.RetrieveResult([], [], 1)

    # Exports: whole, in pages, and imported into a new collection.
    whole = client.export(cid)
    assert len(whole.items) == whole.manifest["manifest"]["item_count"] == 90
    with client.export_pages(cid) as pages:
        sizes = [len(items) for items in pages]
        assert client.get_export(cid, pages.export_id).status == "producing"
    assert len(sizes) > 1 and sum(sizes) == 90
    assert client.get_export(cid, pages.export_id).status == "completed"
    with pytest.raises(KeyError):
        with client.export_pages(cid) as pages:
            raise KeyError
    assert client.get_export(cid, pages.export_id).status == "aborted"
    with pytest.raises(sec.SecError):
        with client.export_pages(cid) as pages:
            pages.next_page()
    copy = client.create_managed_collection(
        "copy", 4, "cosine", public_fields=FIELDS, records=records[:5], source=whole.manifest
    )
    assert copy.collection_id != cid
    assert len(client.retrieve(copy.collection_id, ["r000", "r004", "r005"]).records) == 2

    deleted = client.delete(cid, ["r000"])
    assert deleted.revision == 2
    assert client.retrieve(cid, ["r000"]).missing == ["r000"]
    client.delete_collection(cid)
    with expect("NOT_FOUND"):
        client.retrieve(cid, ["r001"])


def test_key_rotation(service, client):
    info = client.create_managed_collection("newest", 4, "dot")
    assert (info.manifest["key_id"], info.manifest["key_epoch"]) == ("managed-1", 2)

    # A collection from before the key's second epoch.
    manifest = qdrant_sec.managed_manifest(
        service.authority_key, "managed-1", 1, client.tenant_id, "old", 4, "dot"
    )
    request = {"request_id": "old", "manifest": manifest, "owner_signature": None}
    cid = client.raw.create_collection(request)["manifest"]["manifest"]["collection_id"]
    client.upsert(cid, [record(1, protected={"body": "secret"}, public=None)])
    rotation = client.rotate_key(cid)
    assert (rotation.key_id, rotation.key_epoch, rotation.rotated_records) == ("managed-1", 2, 1)
    assert client.get_collection(cid).manifest["key_epoch"] == 2
    assert client.retrieve(cid, ["r001"], decrypt=True).records[0].protected == {"body": "secret"}


def test_head_freshness(service, client, tmp_path):
    cid = client.create_managed_collection("anchored", 4, "cosine").collection_id
    client.upsert(cid, [sec.SecRecord("a", [1, 0, 0, 0])])
    # Another client over the same file knows the state, also after a restart.
    anchor = sec.HeadFreshness(tmp_path / "heads")
    again = sec.SecClient(**service.options(head_freshness=anchor))
    assert again.get_collection(cid).revision == 1
    client.delete_collection(cid)
    with expect("NOT_FOUND"):
        again.get_collection(cid)
    anchor.forget(cid)


def test_wrong_profile(client, owner, tmp_path):
    private = client.create_private_collection(
        owner, "p", 8, "cosine", capacity=100, state_dir=tmp_path / "state"
    )
    with private, pytest.raises(ValueError):
        client.upsert(private.collection_id, [sec.SecRecord("a", unit(0))])


def test_private_collection(client, owner, tmp_path):
    state = tmp_path / "state"
    vectors = np.random.default_rng(7).normal(size=(60, 8))
    normed = vectors / np.linalg.norm(vectors, axis=1, keepdims=True)
    records = [
        sec.SecRecord(f"doc-{i}", v, payload=f"payload {i}".encode() if i % 2 == 0 else None)
        for i, v in enumerate(vectors)
    ]
    with client.create_private_collection(
        owner, "private", 8, "cosine", capacity=200, state_dir=state, max_payload_bytes=32
    ) as private:
        with pytest.raises(ValueError):
            private.bulk_build([sec.SecRecord("x", vectors[0], public={"a": 1})])
        built = private.bulk_build(records)
        assert built.revision == 1
        hits = private.search(vectors[4], 3)
        assert (hits[0].id, hits[0].payload) == ("doc-4", b"payload 4")
        assert hits[0].score == pytest.approx(1.0, abs=1e-4)
        assert private.search(vectors[5], 1) == [sec.PrivateHit("doc-5", pytest.approx(1.0), None)]
        cid, revision = private.collection_id, private.access_revision
    with pytest.raises(sec.SecError):
        private.search(vectors[0])

    with client.open_private_collection(owner, cid, state_dir=state) as private:
        assert private.access_revision == revision and not private.recovery_pending
        assert private.recover() == sec.Recovery("clean", None, [])
        query = np.random.default_rng(8).normal(size=8)
        assert private.search(query, 1)[0].id == f"doc-{np.argmax(normed @ query)}"
        private.check_head()
        assert private.abandon_unresolved() == 0
        assert private.manifest["manifest"]["profile"] == "private_ann_ids_hidden"


def test_trusted_ckks_collection(client, owner, worker, tmp_path):
    info = client.create_trusted_ckks_collection(
        "trusted", 8, "cosine", owner=owner, public_fields=FIELDS
    )
    cid = info.collection_id
    client.upsert(
        cid,
        [
            sec.SecRecord(f"t{i}", unit(i), public={"lang": "ko" if i % 2 else "en"})
            for i in range(7)
        ],
    )
    encryptor = client.ckks_encryptor(
        worker, sec.sha256_file(worker), cid, work_dir=tmp_path / "public"
    )
    client.upsert_encrypted(
        cid,
        [sec.SecRecord("t7", unit(7), public={"lang": "ko"})],
        owner=owner,
        encryptor=encryptor,
    )

    result = client.search(cid, unit(7), 3, with_public=True)
    assert result.hits[0].id == "t7" and result.hits[0].public == {"lang": "ko"}
    assert result.hits[0].score == pytest.approx(1.0, abs=1e-4)
    assert (result.consistency, result.scanned, result.revision) == ("authoritative", 8, 2)
    assert "t7" not in ids(client.search(cid, unit(7), 8, revision=1))
    assert set(ids(client.search(cid, unit(7), 8, filter=KOREAN))) == {"t1", "t3", "t5", "t7"}

    encrypted = client.search_encrypted(
        cid, unit(3), 1, owner=owner, encryptor=encryptor, filter=KOREAN
    )
    assert ids(encrypted) == ["t3"]
    batch = client.search_batch(
        cid, [sec.SearchQuery(unit(i), 1, filter=KOREAN if i == 1 else None) for i in range(3)]
    )
    assert [ids(r) for r in batch] == [["t0"], ["t1"], ["t2"]]
    with pytest.raises(ValueError):
        client.create_trusted_ckks_collection("other", 8, "cosine", ckks_profile="no-such")


def test_client_ckks_storage(service, owner, worker, tmp_path):
    client = sec.SecClient(
        **service.options(owner_keys=[owner], record_freshness=sec.RecordFreshness.next_to(owner))
    )
    keygen(worker, tmp_path / "ckks")
    context = sec.ClientCkksContext.load(tmp_path / "ckks")
    assert context.profile_name == CKKS_PROFILE
    info = client.create_client_ckks_collection(
        owner, context, "storage", 8, "cosine", public_fields=FIELDS
    )
    encryptor = sec.LocalCkksEncryptor.start(
        worker, sec.sha256_file(worker), tmp_path / "ckks", info.manifest["context_digest"]
    )
    cid = info.collection_id
    records = [
        sec.SecRecord("a", unit(0), public={"lang": "ko"}, payload=b"client secret"),
        sec.SecRecord("b", unit(1)),
    ]
    client.upsert_encrypted(cid, records, owner=owner, encryptor=encryptor)
    a, b = client.retrieve(cid, ["a", "b"], owner=owner).records
    assert (a.payload, a.vector, a.public) == (b"client secret", None, {"lang": "ko"})
    assert b.payload is None
    assert client.retrieve(cid, ["a"]).records[0].payload is None
    client.upsert_encrypted(cid, records[1:], owner=owner, encryptor=encryptor)
    with expect("STALE_REVISION"):
        client.delete(cid, ["b"], expected_access_revision=1)
    assert client.delete(cid, ["b"]).revision == 3
    with pytest.raises(sec.SecError):
        client.search(cid, unit(0))

    # A client that expects another owner does not accept the collection's records.
    other = sec.OwnerKeys.generate("owner-2", "data-2", 1, str(tmp_path / "other.key"))
    stranger = sec.SecClient(**service.options(owner_keys=[other]))
    with pytest.raises(sec.SecError):
        stranger.retrieve(cid, ["a"])


@pytest.mark.parametrize("cancel_after_start", [False, True])
def test_cancelled_async_export_is_given_up(service, monkeypatch, cancel_after_start):
    client = sec.AsyncSecClient(**service.options())
    started, go_on = threading.Event(), threading.Event()
    exports = []
    export_pages = sec.SecClient.export_pages

    def slow(self, *args, **kwargs):
        if not cancel_after_start:
            started.set()
            assert go_on.wait(30)
        exports.append(export_pages(self, *args, **kwargs))
        return exports[-1]

    monkeypatch.setattr(sec.SecClient, "export_pages", slow)

    async def run():
        info = await client.create_managed_collection("cancelled", 4, "cosine")
        cid = info.collection_id
        await client.upsert(cid, [sec.SecRecord("a", [1.0, 0.0, 0.0, 0.0])])
        task = asyncio.create_task(client.export_pages(cid).__aenter__())
        if cancel_after_start:
            # The thread is done, but the task has not seen it yet.
            await asyncio.sleep(0)
            while not exports:
                time.sleep(0.01)
            time.sleep(0.2)
        else:
            assert await asyncio.to_thread(started.wait, 30)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        go_on.set()
        deadline = time.monotonic() + 30
        while not exports or (
            (await client.get_export(cid, exports[0].export_id)).status != "aborted"
        ):
            assert time.monotonic() < deadline, "the export is still running"
            await asyncio.sleep(0.02)

    asyncio.run(run())


def test_async_client(service, owner, tmp_path):
    async def run():
        client = sec.AsyncSecClient(**service.options())
        assert "managed_payload" in (await client.capabilities())["profiles"]
        info = await client.create_managed_collection("async", 4, "cosine", public_fields=FIELDS)
        cid = info.collection_id
        await client.upsert(cid, [record(i) for i in range(20)])
        got = await asyncio.gather(*(client.retrieve(cid, [f"r{i:03}"]) for i in range(20)))
        assert [g.records[0].id for g in got] == [f"r{i:03}" for i in range(20)]
        async with client.export_pages(cid) as pages:
            assert sum([len(items) async for items in pages]) == 20
        with pytest.raises(RuntimeError):
            await client.export_pages(cid).next_page()
        await client.delete_collection(cid)
        with expect("NOT_FOUND"):
            await client.get_collection(cid)

        async with await client.create_private_collection(
            owner, "async-private", 8, "cosine", capacity=50, state_dir=tmp_path / "state"
        ) as private:
            await private.bulk_build([sec.SecRecord(f"d{i}", unit(i)) for i in range(8)])
            hits = await asyncio.gather(*(private.search(unit(i), 1) for i in range(4)))
            assert [h[0].id for h in hits] == ["d0", "d1", "d2", "d3"]
            assert not await private.recovery_pending()

    asyncio.run(run())
