import asyncio
import json
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from qdrant_client._pydantic_compat import to_dict
from qdrant_client.http.api.private_api import AsyncPrivateApi, SyncPrivateApi
from qdrant_client.http.api_client import ApiClient, AsyncApiClient
from qdrant_client.http.models import sec_models as m


SERVER_INPUTS = json.loads(
    (Path(__file__).parents[1] / "fixtures" / "private_oram_v2.json").read_text()
)["inputs"]
SIGNATURE = {"alg": "ed25519", "key_id": "owner", "sig": "signed"}
TOKEN = "t" * 43
MAX_U64 = 2**64 - 1


def protocol_examples():
    immutable = SERVER_INPUTS["immutable_manifest_v2"]
    params = immutable["indexes"][0]["params"]
    hnsw_manifest = {
        **{
            key: params[key]
            for key in (
                "provider",
                "binding",
                "key_id",
                "rk_id",
                "rk_epoch",
                "dim",
                "distance",
                "hnsw",
                "oram",
            )
        },
        "version": 1,
        "collection_id": immutable["collection_id"],
        "vector_name": "text",
        "fixed_budget": params["fixed_search_budget"],
        "index_epoch": MAX_U64,
        "root_hash": "root",
        "bucket_count": 15,
        "logical_node_count": 3,
        "dummy_node_count": 13,
        "result_privacy": immutable["result_privacy"],
        "owner_signing_key_id": immutable["owner_signing_key_id"],
        "created_at_unix": immutable["created_at_unix"],
    }
    result_params = immutable["indexes"][1]["params"]
    result_manifest = {
        **{
            key: result_params[key]
            for key in ("provider", "binding", "key_id", "rk_id", "rk_epoch", "oram")
        },
        "version": 1,
        "collection_id": immutable["collection_id"],
        "index_epoch": MAX_U64,
        "root_hash": "root",
        "bucket_count": 15,
        "logical_result_count": 3,
        "dummy_result_count": 13,
        "owner_signing_key_id": immutable["owner_signing_key_id"],
        "created_at_unix": immutable["created_at_unix"],
    }
    bucket = dict(
        version=1,
        bucket_id=MAX_U64,
        index_epoch=MAX_U64,
        ciphertext="ciphertext",
        ciphertext_sha256="digest",
        bucket_commitment="commitment",
    )
    return hnsw_manifest, result_manifest, bucket


def api_cases():
    hnsw_manifest, result_manifest, bucket = protocol_examples()
    epoch = {"index_epoch": MAX_U64, "root_hash": "root"}
    for kind, vector, manifest, model in [
        ("hnsw", True, hnsw_manifest, "Hnsw"),
        ("result_oram", False, result_manifest, "ResultOram"),
    ]:
        path = (
            "/collections/docs/private-hnsw/text"
            if vector
            else "/collections/docs/private-result-oram"
        )
        args = ["docs", "text"] if vector else ["docs"]
        bundle = {"manifest": manifest, "signature": SIGNATURE}
        yield (
            "get_private_" + kind + "_manifest",
            args,
            "GET",
            path + "/manifest",
            bundle,
        )
        request = getattr(m, "UploadPrivate" + model + "ManifestRequest")(**bundle)
        yield (
            "upload_private_" + kind + "_manifest",
            args + [request],
            "POST",
            path + "/manifest",
            epoch,
        )
        request = getattr(m, "UploadPrivate" + model + "BucketsRequest")(
            **epoch, buckets=[bucket]
        )
        yield (
            "upload_private_" + kind + "_buckets",
            args + [request],
            "POST",
            path + "/buckets",
            epoch,
        )
        session = {
            "session_id": "session",
            "collection_id": "collection",
            **epoch,
            "manifest": manifest,
            "lease_expires_unix": 100,
        }
        opening = {
            "client_id": "client",
            "desired_epoch": MAX_U64,
            "fixed_budget": True,
        }
        if vector:
            session["vector_name"] = "text"
            opening["result_privacy"] = "ids_visible"
        request = getattr(m, "OpenPrivate" + model + "SessionRequest")(**opening)
        yield (
            "open_private_" + kind + "_session",
            args + [request],
            "POST",
            path + "/session",
            session,
        )
        read = {"session_id": "session", **epoch}
        if vector:
            read.update(
                paths=["leaf"],
                padding={"requested_paths": 1, "dummy_paths_included": False},
                client_signature=SIGNATURE,
            )
            request = m.OramReadPathsRequest(**read)
            action = "paths"
        else:
            read.update(bucket_ids=[MAX_U64], read_signature=SIGNATURE)
            request = m.ReadPrivateResultOramBucketsRequest(**read)
            action = "buckets"
        response = {
            **epoch,
            "buckets": [bucket],
            "proof": {"kind": "merkle", "value": "proof"},
        }
        yield (
            "read_private_" + kind + "_" + action,
            args + [request],
            "POST",
            path + "/oram/read_" + action,
            response,
        )
        commit = {
            "session_id": "session",
            "old_epoch": MAX_U64 - 1,
            "new_epoch": MAX_U64,
            "old_root_hash": "old",
            "new_root_hash": "new",
            "updated_buckets": [bucket],
            "commit_signature": SIGNATURE,
        }
        request = (
            m.OramCommitRequest(**commit)
            if vector
            else m.CommitPrivateResultOramBucketsRequest(**commit)
        )
        yield (
            "commit_private_" + kind + "_" + action,
            args + [request],
            "POST",
            path + "/oram/commit",
            epoch,
        )
        yield (
            "close_private_" + kind + "_session",
            args + ["session"],
            "POST",
            path + "/session/session/close",
            True,
        )

    path = "/collections/docs/private-oram/v2/mutation/"
    manifest_bundle = {
        "manifest": SERVER_INPUTS["immutable_manifest_v2"],
        "signature": SIGNATURE,
    }
    state_bundle = {"state": SERVER_INPUTS["signed_state_v2"], "signature": SIGNATURE}
    yield (
        "get_private_oram_mutation_enrollment_template",
        ["docs", m.PrivateOramMutationEnrollmentTemplateInputV2(vector_name="text")],
        "POST",
        path + "enrollment-template",
        {
            "collection_id": "collection",
            "layout_generation": str(MAX_U64),
            "layout_digest": "layout",
            "enrolled": False,
            "indexes": [
                {
                    "kind": "hnsw",
                    "index_name": "text",
                    "index_epoch": str(MAX_U64),
                    "root_hash": "root",
                    "writeback_digest": None,
                }
            ],
        },
    )
    yield (
        "enroll_private_oram_mutation",
        [
            "docs",
            m.PrivateOramMutationEnrollInputV2(
                client_id="client",
                vector_name="text",
                immutable_manifest=manifest_bundle,
                genesis_state=state_bundle,
            ),
        ],
        "POST",
        path + "enroll",
        {
            "manifest_digest": "manifest",
            "genesis_state_digest": "state",
        },
    )
    yield (
        "open_private_oram_mutation_session",
        [
            "docs",
            m.PrivateOramMutationOpenInputV2(
                client_id="client",
                vector_name="text",
                mutation_id="mutation",
                immutable_manifest=manifest_bundle,
                old_state=state_bundle,
            ),
        ],
        "POST",
        path + "open",
        {
            "session_id": "session",
            "collection_id": "collection",
            "vector_name": "text",
            "mutation_id": "mutation",
            "manifest_digest": "manifest",
            "old_state_digest": "state",
            "mutation_lease_generation": str(MAX_U64),
            "writer_lease_digest": "lease",
            "writer_fence": str(MAX_U64),
            "issued_at_unix": "1",
            "lease_expires_unix": "100",
            "indexes": [],
        },
    )
    yield (
        "read_private_oram_mutation",
        [
            "docs",
            m.PrivateOramMutationResultReadRequestV2(
                session_id="session", bucket_ids=[MAX_U64], read_signature=SIGNATURE
            ),
        ],
        "POST",
        path + "read",
        {
            "kind": "result",
            "response": {
                "index_epoch": str(MAX_U64),
                "root_hash": "root",
                "buckets": [],
                "proof": {"kind": "merkle", "value": "proof"},
            },
        },
    )
    prepare = {
        "version": 1,
        "mutation_bundle": {
            "mutation": SERVER_INPUTS["append_mutation_v1"],
            "signature": SIGNATURE,
        },
        "indexes": [],
    }
    yield (
        "append_private_oram_mutation",
        [
            "docs",
            m.PrivateOramMutationAppendInputV2(
                session_id="session", owner_prepare=prepare
            ),
        ],
        "POST",
        path + "append",
        {"accepted": True, "phase": "prestage_pending"},
    )
    session_request = m.PrivateOramMutationSessionRequestV2(session_id="session")
    yield (
        "get_private_oram_mutation_status",
        ["docs", session_request],
        "POST",
        path + "status",
        {
            "phase": "reading",
            "append_phase": None,
            "lease_expires_unix": "100",
            "hnsw_windows_accepted": 0,
            "hnsw_windows_required": 2,
            "result_windows_accepted": 0,
            "result_windows_required": 2,
        },
    )
    yield (
        "close_private_oram_mutation_session",
        ["docs", session_request],
        "POST",
        path + "close",
        True,
    )

    path = "/collections/docs/private-oram/recovery/"
    status = {
        "phase": "uploading",
        "backup_generation": 1,
        "bytes_received": 0,
        "snapshot_size_bytes": 3,
        "next_chunk_index": 0,
        "chunk_size_bytes": 1024,
        "lease_expires_at_unix": 100,
    }
    checkpoint = {
        "version": 1,
        "collection_id": "collection",
        "backup_generation": 1,
        "source_peer_id": MAX_U64,
        "source_shard_ids": [0],
        "layout_generation": 1,
        "owner_peer_ids": [MAX_U64],
        "layout_digest": "layout",
        "index_state_digest": "state",
        "snapshot_size_bytes": 3,
        "snapshot_sha256": "a" * 64,
        "client_recovery_state_digest": "digest",
        "owner_signing_key_id": "owner",
        "created_at_unix": 1,
    }
    yield (
        "begin_private_oram_recovery",
        [
            "docs",
            m.BeginPrivateOramExternalRecoveryRequest(
                checkpoint=checkpoint, signature=SIGNATURE
            ),
        ],
        "POST",
        path + "begin",
        {"operation_token": TOKEN, "status": status},
    )
    for action in ("verify", "abort", "commit"):
        request = m.PrivateOramExternalRecoveryOperationRequest(operation_token=TOKEN)
        yield (
            action + "_private_oram_recovery",
            ["docs", request],
            "POST",
            path + action,
            status if action == "verify" else True,
        )
    yield (
        "get_private_oram_recovery_status",
        ["docs", TOKEN],
        "GET",
        path + "status",
        status,
    )
    yield (
        "upload_private_oram_recovery_chunk",
        ["docs", TOKEN, 0, "a" * 64, b"abc"],
        "POST",
        path + "upload",
        status,
    )
    yield (
        "get_audit_logs",
        [m.AuditLogRequest(limit=10, filters={"method": "upsert_points"})],
        "POST",
        "/audit/logs",
        {
            "entries": [
                {
                    "timestamp": "2026-10-14T00:00:00Z",
                    "method": "upsert_points",
                    "auth_type": "ApiKey",
                    "result": "ok",
                    "metadata": {},
                }
            ],
        },
    )


CASES = list(api_cases())


@pytest.mark.parametrize("async_mode", [False, True], ids=["sync", "async"])
@pytest.mark.parametrize(
    "name,args,method,path,result", CASES, ids=[case[0] for case in CASES]
)
def test_private_api_wire_and_response(async_mode, name, args, method, path, result):
    def handler(request):
        assert request.method == method
        assert request.url.path == "/prefix" + path
        if name == "get_private_oram_recovery_status":
            assert request.headers["x-qdrant-private-oram-recovery-token"] == TOKEN
            assert TOKEN not in str(request.url)
        elif name == "upload_private_oram_recovery_chunk":
            assert request.headers["content-type"].startswith(
                "multipart/form-data; boundary="
            )
            for field in ("operation_token", "chunk_index", "chunk_sha256", "chunk"):
                assert ('name="' + field + '"').encode() in request.content
            assert b"abc" in request.content
        elif request.content:
            body = json.loads(request.content)
            if name == "enroll_private_oram_mutation":
                assert (
                    body["immutable_manifest"]["manifest"]["indexes"][0]["params"][
                        "rk_epoch"
                    ]
                    == "7"
                )
                assert isinstance(body["genesis_state"]["state"]["state_sequence"], str)
            if name == "read_private_oram_mutation":
                assert body["kind"] == "result"
                assert body["bucket_ids"] == [str(MAX_U64)]
            if name == "append_private_oram_mutation":
                mutation = body["owner_prepare"]["mutation_bundle"]["mutation"]
                assert isinstance(mutation["writer_fence"], str)
                assert isinstance(
                    mutation["new_state"]["state"]["indexes"][0]["index_epoch"], str
                )
            if name == "upload_private_hnsw_buckets":
                assert body["index_epoch"] == MAX_U64
                assert body["buckets"][0]["bucket_id"] == MAX_U64
            if name == "begin_private_oram_recovery":
                assert body["checkpoint"]["owner_peer_ids"] == [MAX_U64]
            if name == "get_audit_logs":
                assert request.url.params["timeout"] == "8"
                assert body["filters"] == {"method": "upsert_points"}
        return httpx.Response(200, json={"result": result, "status": "ok", "time": 0.1})

    if async_mode:

        async def run():
            client = AsyncApiClient(
                "http://test/prefix", transport=httpx.MockTransport(handler)
            )
            try:
                return await getattr(AsyncPrivateApi(client), name)(*args, timeout=8)
            finally:
                await client.aclose()

        response = asyncio.run(run())
    else:
        client = ApiClient("http://test/prefix", transport=httpx.MockTransport(handler))
        try:
            response = getattr(SyncPrivateApi(client), name)(*args, timeout=8)
        finally:
            client.close()
    assert response.status == "ok"
    assert response.result is not None
    if name == "open_private_oram_mutation_session":
        assert response.result.writer_fence == MAX_U64
    if name == "get_audit_logs":
        assert response.result.entries[0].auth_type == m.AuthType.API_KEY


@pytest.mark.parametrize(
    "model,key",
    [
        (m.PrivateOramImmutableManifestV2, "immutable_manifest_v2"),
        (m.PrivateOramSignedStateV2, "signed_state_v2"),
        (m.PrivateOramAppendMutationV1, "append_mutation_v1"),
    ],
)
def test_signed_models_round_trip_server_fixtures(model, key):
    assert to_dict(model(**SERVER_INPUTS[key])) == SERVER_INPUTS[key]


@pytest.mark.parametrize(
    "invalid", [-1, 2**64, True, 1.5, "01", "+1", "-1", "18446744073709551616"]
)
def test_v2_rejects_noncanonical_u64_before_network(invalid):
    def handler(request):
        pytest.fail("Invalid V2 fields must not reach the network")

    client = ApiClient("http://test", transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(ValueError):
            SyncPrivateApi(client).read_private_oram_mutation(
                "docs",
                {
                    "kind": "result",
                    "session_id": "session",
                    "bucket_ids": [invalid],
                    "read_signature": SIGNATURE,
                },
            )
    finally:
        client.close()


def test_unknown_signed_fields_rejected():
    with pytest.raises(ValidationError):
        m.PrivateOramImmutableManifestV2(
            **SERVER_INPUTS["immutable_manifest_v2"], arbitrary="unsigned"
        )


def test_private_path_segments_are_encoded():
    def handler(request):
        assert (
            request.url.raw_path
            == b"/prefix/collections/docs%2Ftenant/private-hnsw/text%3Fx%3D1/manifest"
        )
        return httpx.Response(
            200,
            json={
                "result": {"manifest": protocol_examples()[0], "signature": SIGNATURE},
                "status": "ok",
                "time": 0,
            },
        )

    client = ApiClient("http://test/prefix", transport=httpx.MockTransport(handler))
    try:
        SyncPrivateApi(client).get_private_hnsw_manifest("docs/tenant", "text?x=1")
    finally:
        client.close()


def test_recovery_token_is_not_in_repr():
    request = m.PrivateOramExternalRecoveryOperationRequest(operation_token=TOKEN)
    assert TOKEN not in repr(request)
    with pytest.raises(ValidationError):
        m.PrivateOramExternalRecoveryOperationRequest(operation_token="short")


@pytest.mark.parametrize("invalid", [True, 1.5, "01", "+1", "-1", -1, 2**64])
def test_typed_v2_models_do_not_coerce_invalid_integer_values(invalid):
    with pytest.raises(ValidationError):
        m.PrivateOramMutationResultReadRequestV2(
            session_id="session", bucket_ids=[invalid], read_signature=SIGNATURE
        )
    with pytest.raises(ValidationError):
        m.PrivateOramIndexStateV2(
            kind="hnsw",
            index_name="text",
            index_epoch=invalid,
            root_hash="root",
            logical_count=1,
            dummy_count=1,
            last_writeback_digest="digest",
        )


@pytest.mark.parametrize("timeout", [0, -1, 0.5, 8.0, True, 2**64])
@pytest.mark.parametrize("async_mode", [False, True])
def test_audit_timeout_requires_positive_integer_seconds(timeout, async_mode):
    def handler(request):
        pytest.fail("Invalid audit timeout must not reach the network")

    if async_mode:

        async def run():
            client = AsyncApiClient(
                "http://test", transport=httpx.MockTransport(handler)
            )
            try:
                with pytest.raises(ValueError):
                    await AsyncPrivateApi(client).get_audit_logs(
                        m.AuditLogRequest(), timeout=timeout
                    )
            finally:
                await client.aclose()

        asyncio.run(run())
    else:
        client = ApiClient("http://test", transport=httpx.MockTransport(handler))
        try:
            with pytest.raises(ValueError):
                SyncPrivateApi(client).get_audit_logs(
                    m.AuditLogRequest(), timeout=timeout
                )
        finally:
            client.close()


@pytest.mark.parametrize("bucket_ids", [(1.5,), {1, 2}, iter([1.5])])
def test_protocol_integer_arrays_cannot_bypass_validation(bucket_ids):
    with pytest.raises(ValidationError):
        m.PrivateOramMutationResultReadRequestV2(
            session_id="session", bucket_ids=bucket_ids, read_signature=SIGNATURE
        )
