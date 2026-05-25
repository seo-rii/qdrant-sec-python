import json

from qdrant_client import grpc, models
from qdrant_client.conversions.conversion import GrpcToRest, RestToGrpc


def test_collection_encryption_config_json_uses_qdrant_sec_selector_shape():
    encryption = models.CollectionEncryptionConfig(
        version=1,
        key_id="tenant-a:docs",
        encryption_epoch=3,
        migration_state=models.CryptoMigrationState.ACTIVE,
        rules=[
            models.EncryptionRuleRef(
                id="body_conf",
                selector=models.EncryptionSelectorPayloadPaths(paths=["body"]),
                instance="docs_payload_v1",
                binding="payload-field/v1",
            )
        ],
    )

    encoded = json.loads(RestToGrpc.convert_collection_encryption_config_json(encryption))

    assert encoded["migration_state"] == "active"
    assert encoded["rules"][0]["selector"] == {"kind": "payload_paths", "paths": ["body"]}


def test_encrypted_payload_selector_round_trips_grpc():
    selector = models.PayloadEncryptedReadPolicy(
        encrypted_payload=models.EncryptedPayloadReadMode.REDACTED
    )

    grpc_selector = RestToGrpc.convert_with_payload_interface(selector)

    assert grpc_selector.WhichOneof("selector_options") == "encrypted"
    assert (
        grpc_selector.encrypted.mode
        == grpc.PayloadEncryptedSelector.ENCRYPTED_PAYLOAD_REDACTED
    )
    assert GrpcToRest.convert_with_payload_interface(grpc_selector) == selector


def test_ckks_encrypted_query_vector_round_trips_grpc():
    query = models.CkksEncryptedQueryVector(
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
                alg="ed25519",
                key_id="tenant-a/client-signing-v1",
                sig="E" * 86,
            ),
        )
    )

    grpc_query = RestToGrpc.convert_vector_input(query)

    assert grpc_query.WhichOneof("variant") == "ckks_encrypted_query"
    assert GrpcToRest.convert_vector_input(grpc_query) == query
