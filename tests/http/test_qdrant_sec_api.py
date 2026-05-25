import json

from qdrant_client import models
from qdrant_client.http.api.collections_api import SyncCollectionsApi
from qdrant_client.http.api.points_api import SyncPointsApi
from qdrant_client.http.api.service_api import SyncServiceApi
from qdrant_client.http.api.snapshots_api import SyncSnapshotsApi


class CaptureApiClient:
    def __init__(self):
        self.request_kwargs = None

    def request(self, **kwargs):
        self.request_kwargs = kwargs
        return kwargs


def test_collection_crypto_manifest_request_shape():
    api_client = CaptureApiClient()

    SyncCollectionsApi(api_client).get_collection_crypto_manifest("docs")

    assert api_client.request_kwargs["method"] == "GET"
    assert api_client.request_kwargs["url"] == "/collections/{collection_name}/crypto/manifest"
    assert api_client.request_kwargs["path_params"] == {"collection_name": "docs"}
    assert api_client.request_kwargs["type_"] is models.InlineResponse20028


def test_crypto_migration_plan_request_uses_alias_body():
    api_client = CaptureApiClient()
    plan = models.CryptoMigrationPlan(
        from_=models.CryptoMigrationState.DISABLED,
        to=models.CryptoMigrationState.ACTIVE,
        target_epoch=2,
        active_rk_id="tenant-a/payload-v2",
    )

    SyncCollectionsApi(api_client).apply_crypto_migration_plan(
        "docs", timeout=17, crypto_migration_plan=plan
    )

    assert api_client.request_kwargs["method"] == "POST"
    assert api_client.request_kwargs["url"] == "/collections/{collection_name}/crypto/migration/plan"
    assert api_client.request_kwargs["params"] == {"timeout": "17"}
    assert json.loads(api_client.request_kwargs["content"]) == {
        "from": "disabled",
        "to": "active",
        "target_epoch": 2,
        "active_rk_id": "tenant-a/payload-v2",
    }


def test_payload_crypto_migration_request_shape():
    api_client = CaptureApiClient()

    SyncCollectionsApi(api_client).run_payloads_for_crypto_migration(
        "docs",
        run_payload_crypto_migration=models.RunPayloadCryptoMigration(
            active_rk_id="tenant-a/payload-v2",
            retired_rk_id="tenant-a/payload-v1",
            dry_run=True,
        ),
    )

    assert api_client.request_kwargs["method"] == "POST"
    assert (
        api_client.request_kwargs["url"]
        == "/collections/{collection_name}/crypto/migration/run-payloads"
    )
    assert json.loads(api_client.request_kwargs["content"]) == {
        "active_rk_id": "tenant-a/payload-v2",
        "retired_rk_id": "tenant-a/payload-v1",
        "dry_run": True,
    }


def test_payload_export_request_shape():
    api_client = CaptureApiClient()

    SyncPointsApi(api_client).export_payload_points(
        "docs",
        encrypted_payload=models.EncryptedPayloadReadMode.RAW,
        timeout=5,
        scroll_request=models.ScrollRequest(limit=5, with_vector=False),
    )

    assert api_client.request_kwargs["method"] == "POST"
    assert api_client.request_kwargs["url"] == "/collections/{collection_name}/points/export"
    assert api_client.request_kwargs["params"] == {
        "encrypted_payload": "raw",
        "timeout": "5",
    }
    assert json.loads(api_client.request_kwargs["content"]) == {
        "limit": 5,
        "with_vector": False,
    }


def test_runtime_resource_key_requests_shape():
    api_client = CaptureApiClient()

    SyncServiceApi(api_client).generate_runtime_resource_key(
        models.RuntimeResourceKeyGenerateRequest(
            material="tenant-a/payload-v2",
            wrapped_by="kms:tenant-a",
            rk_epoch=2,
            scope="collection:docs",
            dry_run=True,
        )
    )

    assert api_client.request_kwargs["method"] == "POST"
    assert api_client.request_kwargs["url"] == "/crypto/resource-keys/generate"
    assert api_client.request_kwargs["type_"] is models.InlineResponse20030
    assert json.loads(api_client.request_kwargs["content"]) == {
        "material": "tenant-a/payload-v2",
        "wrapped_by": "kms:tenant-a",
        "rk_epoch": 2,
        "scope": "collection:docs",
        "dry_run": True,
    }


def test_snapshot_download_can_request_raw_encrypted_payload():
    api_client = CaptureApiClient()

    SyncSnapshotsApi(api_client).get_snapshot(
        "docs",
        "docs.snapshot",
        encrypted_payload=models.SnapshotEncryptedPayloadExportMode.RAW,
    )

    assert api_client.request_kwargs["method"] == "GET"
    assert api_client.request_kwargs["url"] == "/collections/{collection_name}/snapshots/{snapshot_name}"
    assert api_client.request_kwargs["params"] == {"encrypted_payload": "raw"}
