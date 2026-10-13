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
