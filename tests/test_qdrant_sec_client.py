import inspect
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import UUID

import httpx
import pytest

from qdrant_client import AsyncQdrantClient, QdrantClient, grpc, models


@pytest.fixture(params=[QdrantClient, AsyncQdrantClient], ids=["sync", "async"])
def client_class(request):
    return request.param


async def resolve(result):
    return await result if inspect.isawaitable(result) else result


@pytest.fixture
def encrypted_query():
    return models.CkksEncryptedQueryVector(
        envelope=models.CkksEncryptedQueryVectorEnvelope(
            version=1,
            scheme="openfhe-ckks",
            security_profile="ckks-128-n16384-d4-scale50",
            collection_id="collection-uuid",
            vector_name="embedding",
            key_id="tenant-a:docs",
            rk_id="tenant-a/vector-v1",
            rk_epoch=3,
            query_nonce="A" * 16,
            context_digest="B" * 43,
            slots=8192,
            ciphertext_sha256="C" * 43,
            ciphertext="D" * 64,
            signature=models.CkksEncryptedQuerySignature(
                alg="ed25519", key_id="tenant-a/client-signing-v1", sig="E" * 86
            ),
        )
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("prefer_grpc", [False, True])
@pytest.mark.parametrize("operation", ["query", "batch", "groups"])
async def test_encrypted_query_reaches_transport(
    client_class, encrypted_query, prefer_grpc, operation
):
    requests = []
    rest_result = {
        "query": {"points": []},
        "batch": [{"points": []}],
        "groups": {"groups": []},
    }[operation]

    def respond(request):
        requests.append(request)
        return httpx.Response(
            200, json={"status": "ok", "time": 0, "result": rest_result}
        )

    client = client_class(
        host="example.test",
        prefer_grpc=prefer_grpc,
        check_compatibility=False,
        transport=httpx.MockTransport(respond),
    )
    mock_class = AsyncMock if client_class is AsyncQdrantClient else Mock
    grpc_result = {
        "query": grpc.QueryResponse(),
        "batch": grpc.QueryBatchResponse(result=[grpc.BatchResult()]),
        "groups": grpc.QueryGroupsResponse(result=grpc.GroupsResult()),
    }[operation]
    rpc = mock_class(return_value=grpc_result)
    client._client._grpc_points_client_pool = [
        SimpleNamespace(Query=rpc, QueryBatch=rpc, QueryGroups=rpc)
    ]
    try:
        if operation == "query":
            result = await resolve(client.query_points("docs", query=encrypted_query))
            assert result.points == []
        elif operation == "batch":
            result = await resolve(
                client.query_batch_points(
                    "docs", [models.QueryRequest(query=encrypted_query)]
                )
            )
            assert len(result) == 1
            assert result[0].points == []
        else:
            result = await resolve(
                client.query_points_groups("docs", "tag", query=encrypted_query)
            )
            assert result.groups == []

        if prefer_grpc:
            request = rpc.call_args.args[0]
            if operation == "batch":
                request = request.query_points[0]
            assert request.query.nearest.WhichOneof("variant") == "ckks_encrypted_query"
            assert request.query.nearest.ckks_encrypted_query.ciphertext == "D" * 64
            assert requests == []
        else:
            body = json.loads(requests[0].content)
            if operation == "batch":
                body = body["searches"][0]
            assert (
                body["query"]["nearest"]["$qdrant_sec_ckks_query"]["ciphertext"]
                == "D" * 64
            )
            rpc.assert_not_called()
    finally:
        await resolve(client.close())


@pytest.mark.asyncio
@pytest.mark.parametrize("prefer_grpc", [False, True])
@pytest.mark.parametrize("config_type", ["model", "mapping", "json"])
async def test_encrypted_collection_creation_uses_rest(
    client_class, prefer_grpc, config_type
):
    requests = []

    def respond(request):
        requests.append(request)
        return httpx.Response(200, json={"status": "ok", "time": 0, "result": True})

    encryption = {"version": 1, "rules": []}
    config = {
        "model": models.CollectionEncryptionConfig(**encryption),
        "mapping": encryption,
        "json": json.dumps(encryption),
    }[config_type]
    client = client_class(
        host="example.test",
        prefer_grpc=prefer_grpc,
        check_compatibility=False,
        transport=httpx.MockTransport(respond),
    )
    try:
        assert await resolve(
            client.create_collection(
                "docs", encryption_config=config, hnsw_config=grpc.HnswConfigDiff(m=16)
            )
        )
        assert requests[0].method == "PUT"
        body = json.loads(requests[0].content)
        assert body["encryption"]["version"] == 1
        assert body["encryption"]["rules"] == []
        assert body["hnsw_config"]["m"] == 16
        assert client._client._grpc_collections_client_pool is None
    finally:
        await resolve(client.close())


@pytest.mark.asyncio
@pytest.mark.parametrize("offset", [grpc.PointId(num=7), UUID(int=7)])
async def test_payload_export_converts_grpc_and_uuid_arguments(client_class, offset):
    requests = []

    def respond(request):
        requests.append(request)
        return httpx.Response(
            200,
            json={
                "status": "ok",
                "time": 0,
                "result": {
                    "points": [{"id": 7, "payload": {"tag": "a"}}],
                    "next_page_offset": 8,
                },
            },
        )

    client = client_class(
        host="example.test",
        prefer_grpc=True,
        check_compatibility=False,
        transport=httpx.MockTransport(respond),
    )
    try:
        points, next_offset = await resolve(
            client.export_payload_points(
                "docs",
                encrypted_payload=models.EncryptedPayloadReadMode.RAW,
                offset=offset,
                scroll_filter=grpc.Filter(
                    must=[
                        grpc.Condition(
                            field=grpc.FieldCondition(
                                key="tag", match=grpc.Match(keyword="a")
                            )
                        )
                    ]
                ),
                order_by=grpc.OrderBy(key="rank", direction=grpc.Direction.Asc),
                consistency=models.ReadConsistencyType.MAJORITY,
            )
        )
        assert next_offset == 8
        assert points[0].payload == {"tag": "a"}
        assert requests[0].url.params["encrypted_payload"] == "raw"
        assert requests[0].url.params["consistency"] == "majority"
        body = json.loads(requests[0].content)
        assert body["offset"] == (str(offset) if isinstance(offset, UUID) else 7)
        assert body["filter"]["must"][0] == {"key": "tag", "match": {"value": "a"}}
        assert body["order_by"] == {"key": "rank", "direction": "asc"}
    finally:
        await resolve(client.close())


@pytest.mark.asyncio
@pytest.mark.parametrize("config_type", ["model", "mapping", "json"])
async def test_local_collection_rejects_encryption_without_creating_data(
    client_class, tmp_path, config_type
):
    encryption = {"version": 1, "rules": []}
    config = {
        "model": models.CollectionEncryptionConfig(**encryption),
        "mapping": encryption,
        "json": json.dumps(encryption),
    }[config_type]
    client = client_class(path=str(tmp_path))
    try:
        with pytest.raises(
            NotImplementedError, match="encryption.*not supported in local"
        ):
            await resolve(client.create_collection("docs", encryption_config=config))
        assert not await resolve(client.collection_exists("docs"))
        assert not (tmp_path / "collection" / "docs").exists()
        assert json.loads((tmp_path / "meta.json").read_text())["collections"] == {}
    finally:
        await resolve(client.close())


def test_local_collection_rejects_persisted_encryption(client_class, tmp_path):
    (tmp_path / "meta.json").write_text(
        json.dumps(
            {
                "collections": {
                    "docs": {"vectors": {}, "encryption": {"version": 1, "rules": []}}
                },
                "aliases": {},
            }
        )
    )
    with pytest.raises(NotImplementedError, match="encryption.*not supported in local"):
        client_class(path=str(tmp_path))
    assert not (tmp_path / "collection" / "docs").exists()
