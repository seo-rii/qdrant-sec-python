"""The ordinary Qdrant clients through the ``/compat/qdrant`` routes of the service."""

import asyncio
import time
import uuid

import pytest

from qdrant_client import AsyncQdrantClient, QdrantClient, models, sec
from qdrant_client.http.exceptions import UnexpectedResponse


def options(service):
    # The proxy takes the service's bearer token and has no version route.
    return {
        "url": f"{service.url}/compat/qdrant",
        "auth_token_provider": lambda: service.token,
        "check_compatibility": False,
    }


KOREAN = models.Filter(
    must=[models.FieldCondition(key="lang", match=models.MatchValue(value="ko"))]
)


def test_managed_collection(service):
    name = f"docs-{uuid.uuid4().hex[:8]}"
    secure = sec.SecClient(**service.options())
    info = secure.create_managed_collection(name, 4, "cosine", public_fields={"lang": "keyword"})
    records = [
        sec.SecRecord(
            "a", [1.0, 0.0, 0.0, 0.0], public={"lang": "ko"}, protected={"body": "secret"}
        ),
        sec.SecRecord("b", [0.9, 0.1, 0.0, 0.0], public={"lang": "en"}),
    ]
    written = secure.upsert(info.collection_id, records)
    assert written.revision == 1

    client = QdrantClient(**options(service))
    found = client.retrieve(name, ["a", "b"], with_payload=True)
    assert {p.id: p.payload["lang"] for p in found} == {"a": "ko", "b": "en"}
    assert "secret" not in str(found)
    # Only queries and reads of a secure collection are mapped.
    with pytest.raises(UnexpectedResponse, match="UNSUPPORTED_CAPABILITY"):
        client.upsert(name, [models.PointStruct(id=1, vector=[1.0, 0.0, 0.0, 0.0])])
    with pytest.raises(UnexpectedResponse, match="UNSUPPORTED_CAPABILITY"):
        client.delete_collection(name)

    if service.has_qdrant:
        for _ in range(100):  # The projection in Qdrant follows the commit.
            points = client.query_points(name, [1.0, 0.0, 0.0, 0.0], limit=2).points
            if len(points) == 2:
                break
            time.sleep(0.05)
        assert [p.id for p in points] == ["a", "b"]
        points = client.query_points(name, [0.0, 1.0, 0.0, 0.0], query_filter=KOREAN).points
        assert [p.id for p in points] == ["a"]
    secure.delete_collection(info.collection_id)


def test_plain_collection(qdrant_service):
    client = QdrantClient(**options(qdrant_service))
    name = f"plain-{uuid.uuid4().hex[:8]}"
    vectors = models.VectorParams(size=4, distance=models.Distance.COSINE)
    assert client.create_collection(name, vectors_config=vectors)
    try:
        assert client.collection_exists(name)
        assert name in [c.name for c in client.get_collections().collections]
        client.create_payload_index(name, "lang", models.PayloadSchemaType.KEYWORD)
        client.upsert(
            name,
            [
                models.PointStruct(id=1, vector=[1.0, 0.0, 0.0, 0.0], payload={"lang": "ko"}),
                models.PointStruct(id=2, vector=[0.0, 1.0, 0.0, 0.0], payload={"lang": "en"}),
            ],
        )
        assert client.get_collection(name).points_count == 2
        assert client.query_points(name, [0.0, 1.0, 0.0, 0.0], limit=1).points[0].id == 2
        assert (
            client.query_points(name, [0.0, 1.0, 0.0, 0.0], query_filter=KOREAN).points[0].id == 1
        )
        client.set_payload(name, {"year": 2020}, points=[1])
        assert client.retrieve(name, [1])[0].payload == {"lang": "ko", "year": 2020}
        client.delete(name, [2])
        assert client.count(name).count == 1
        assert [p.id for p in client.scroll(name)[0]] == [1]
        # Not on the allowlist of the proxy.
        with pytest.raises(UnexpectedResponse, match="UNSUPPORTED_CAPABILITY"):
            client.query_batch_points(name, [models.QueryRequest(query=[1.0, 0.0, 0.0, 0.0])])
    finally:
        client.delete_collection(name)
    assert not client.collection_exists(name)


def test_plain_collection_async(qdrant_service):
    async def run():
        client = AsyncQdrantClient(**options(qdrant_service))
        name = f"plain-{uuid.uuid4().hex[:8]}"
        vectors = models.VectorParams(size=2, distance=models.Distance.DOT)
        await client.create_collection(name, vectors_config=vectors)
        try:
            await client.upsert(name, [models.PointStruct(id=1, vector=[1.0, 0.0])])
            assert (await client.query_points(name, [1.0, 0.0])).points[0].id == 1
        finally:
            await client.delete_collection(name)
            await client.close()

    asyncio.run(run())
