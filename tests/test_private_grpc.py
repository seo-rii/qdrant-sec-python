import importlib
import inspect
from unittest.mock import AsyncMock, Mock

import pytest

from qdrant_client import AsyncQdrantClient, QdrantClient, grpc


@pytest.fixture(params=[QdrantClient, AsyncQdrantClient], ids=["sync", "async"])
def client_class(request):
    return request.param


async def close_client(client):
    result = client.close()
    if inspect.isawaitable(result):
        await result


@pytest.mark.asyncio
async def test_private_grpc_reuses_authenticated_channel_pool(client_class, monkeypatch):
    channels = [Mock(), Mock()]
    if client_class is AsyncQdrantClient:
        for channel in channels:
            channel.close = AsyncMock()
    remote_module = importlib.import_module(
        "qdrant_client.async_qdrant_remote"
        if client_class is AsyncQdrantClient
        else "qdrant_client.qdrant_remote"
    )
    get_channel = Mock(side_effect=channels)
    monkeypatch.setattr(remote_module, "get_channel", get_channel)

    def token_provider():
        return "test-token"

    client = client_class(
        host="example.test",
        grpc_port=7443,
        api_key="test-key",
        auth_token_provider=token_provider,
        headers={"x-tenant": "tenant-a"},
        grpc_options={"grpc.max_receive_message_length": 4096},
        pool_size=2,
        check_compatibility=False,
    )
    try:
        get_channel.assert_not_called()
        first = client.grpc_private_hnsw_oram
        second = client.grpc_private_hnsw_oram
        assert isinstance(first, grpc.PrivateHnswOramStub)
        assert second is not first
        assert client.grpc_private_hnsw_oram is first
        assert isinstance(client.grpc_private_result_oram, grpc.PrivateResultOramStub)
        assert isinstance(client.grpc_points, grpc.PointsStub)
        assert get_channel.call_count == 2
        for call in get_channel.call_args_list:
            assert call.kwargs["host"] == "example.test"
            assert call.kwargs["port"] == 7443
            assert call.kwargs["ssl"] is True
            assert call.kwargs["auth_token_provider"] is token_provider
            assert ("api-key", "test-key") in call.kwargs["metadata"]
            assert ("x-tenant", "tenant-a") in call.kwargs["metadata"]
            assert call.kwargs["options"]["grpc.max_receive_message_length"] == 4096
        for channel in channels:
            routes = [call.args[0] for call in channel.unary_unary.call_args_list]
            assert "/qdrant.PrivateHnswOram/GetPrivateHnswManifest" in routes
            assert "/qdrant.PrivateResultOram/GetPrivateResultOramManifest" in routes
            assert "/qdrant.Points/Query" in routes
    finally:
        await close_client(client)
    assert client._client.closed
    for channel in channels:
        channel.close.assert_called_once()
        if client_class is AsyncQdrantClient:
            channel.close.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("service", ["grpc_private_hnsw_oram", "grpc_private_result_oram"])
async def test_private_grpc_is_not_available_in_local_mode(client_class, service):
    client = client_class(":memory:")
    try:
        with pytest.raises(NotImplementedError, match="gRPC client is not supported"):
            getattr(client, service)
    finally:
        await close_client(client)
