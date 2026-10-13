"""qdrant-sec public REST protocol models.

Contracts follow qdrant-sec commit 615d88480. Cryptographic payloads are signed
by the caller; constructing a model does not verify signatures or ORAM proofs.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import (
    Annotated,
    TYPE_CHECKING,
    Any,
    Dict,
    Generic,
    List,
    Literal,
    Optional,
    TypeVar,
    Union,
    get_args,
    get_origin,
    get_type_hints,
)

from pydantic import BaseModel, Field
from qdrant_client._pydantic_compat import PYDANTIC_V2, update_forward_refs

if TYPE_CHECKING or PYDANTIC_V2:
    from pydantic import BaseModel as _GenericModel
else:
    from pydantic.generics import GenericModel as _GenericModel

_U16 = Annotated[int, Field(ge=0, le=2**16 - 1)]
_U32 = Annotated[int, Field(ge=0, le=2**32 - 1)]
_U64 = Annotated[int, Field(ge=0, le=2**64 - 1)]
_Result = TypeVar("_Result")


class PrivateApiResponse(_GenericModel, Generic[_Result]):
    result: _Result
    status: str
    time: float


def _validate_integer_input(annotation: Any, value: Any) -> None:
    if value is None:
        return
    origin = get_origin(annotation)
    if origin is Annotated:
        _validate_integer_input(get_args(annotation)[0], value)
        for unsigned_type, maximum in (
            (_U16, 2**16 - 1),
            (_U32, 2**32 - 1),
            (_U64, 2**64 - 1),
        ):
            if annotation == unsigned_type and not 0 <= int(value) <= maximum:
                raise ValueError("Unsigned protocol integer is outside its wire range")
    elif origin is Union:
        for argument in get_args(annotation):
            _validate_integer_input(argument, value)
    elif origin is list:
        if not isinstance(value, (list, tuple)):
            raise ValueError("Protocol array fields require ordered lists or tuples")
        for item in value:
            _validate_integer_input(get_args(annotation)[0], item)
    elif annotation is int:
        if isinstance(value, int) and not isinstance(value, bool):
            return
        if isinstance(value, str) and value.isascii() and value.isdecimal():
            if str(int(value)) == value:
                return
        raise ValueError("Integer protocol fields require integers or canonical decimal strings")


def _validate_protocol_inputs(cls: type[BaseModel], values: Any) -> Any:
    if isinstance(values, dict):
        for name, annotation in get_type_hints(cls, include_extras=True).items():
            if name in values:
                _validate_integer_input(annotation, values[name])
    return values


if TYPE_CHECKING or PYDANTIC_V2:
    from pydantic import ConfigDict, model_validator

    class _SecModel(BaseModel):
        model_config = ConfigDict(extra="forbid")

        @model_validator(mode="before")
        @classmethod
        def _check_integer_inputs(cls, values: Any) -> Any:
            return _validate_protocol_inputs(cls, values)
else:
    from pydantic import root_validator

    class _SecModel(BaseModel, extra="forbid"):
        @root_validator(pre=True, allow_reuse=True)
        def _check_integer_inputs(cls, values: Any) -> Any:
            return _validate_protocol_inputs(cls, values)


class DistanceKind(str, Enum):
    COSINE = "cosine"
    DOT = "dot"
    EUCLID = "euclid"
    MANHATTAN = "manhattan"


class ResultPrivacyMode(str, Enum):
    IDS_VISIBLE = "ids_visible"
    PRIVATE_PAYLOAD_ORAM_REQUIRED = "private_payload_oram_required"


class OramKind(str, Enum):
    PATH_ORAM = "path_oram"


class PrivateHnswParams(_SecModel):
    m: _U32
    ef_construction: _U32
    max_layers: _U32
    fixed_neighbor_slots: _U32


class OramParams(_SecModel):
    kind: OramKind
    bucket_size: _U32
    block_size_bytes: _U32
    tree_height: _U32
    path_batch_size: _U32


class FixedBudgetParams(_SecModel):
    enabled: bool
    upper_layer_steps: _U32
    base_layer_steps: _U32
    paths_per_round: _U32
    fixed_result_k: _U32


class PrivateHnswOramManifest(_SecModel):
    version: _U16
    provider: str
    binding: str
    collection_id: str
    vector_name: str
    key_id: str
    rk_id: str
    rk_epoch: _U64
    dim: _U32
    distance: DistanceKind
    hnsw: PrivateHnswParams
    oram: OramParams
    fixed_budget: FixedBudgetParams
    index_epoch: _U64
    root_hash: str
    bucket_count: _U64
    logical_node_count: _U64
    dummy_node_count: _U64
    result_privacy: ResultPrivacyMode
    owner_signing_key_id: str
    created_at_unix: _U64


class PrivateHnswOramBucket(_SecModel):
    version: _U16
    bucket_id: _U64
    index_epoch: _U64
    ciphertext: str
    ciphertext_sha256: str
    bucket_commitment: str


class PrivateHnswOramSignature(_SecModel):
    alg: str
    key_id: str
    sig: str


class PrivateHnswOramEpochState(_SecModel):
    index_epoch: _U64
    root_hash: str


class PrivateResultOramManifest(_SecModel):
    version: _U16
    provider: str
    binding: str
    collection_id: str
    key_id: str
    rk_id: str
    rk_epoch: _U64
    oram: OramParams
    index_epoch: _U64
    root_hash: str
    bucket_count: _U64
    logical_result_count: _U64
    dummy_result_count: _U64
    owner_signing_key_id: str
    created_at_unix: _U64


class PrivateResultOramBucket(_SecModel):
    version: _U16
    bucket_id: _U64
    index_epoch: _U64
    ciphertext: str
    ciphertext_sha256: str
    bucket_commitment: str


class PrivateResultOramSignature(_SecModel):
    alg: str
    key_id: str
    sig: str


class PrivateResultOramEpochState(_SecModel):
    index_epoch: _U64
    root_hash: str


class PrivateHnswVectorEncoding(str, Enum):
    F32_LE = "f32_le"
    I8_QUANTIZED = "i8_quantized"
    PQ_CODE = "pq_code"
    BINARY_QUANTIZED = "binary_quantized"


class PrivateHnswClientSignature(_SecModel):
    alg: str
    key_id: str
    sig: str


class UploadPrivateHnswManifestRequest(_SecModel):
    manifest: PrivateHnswOramManifest
    signature: PrivateHnswOramSignature


class UploadPrivateHnswBucketsRequest(_SecModel):
    index_epoch: _U64
    root_hash: str
    buckets: List[PrivateHnswOramBucket]


class OpenPrivateHnswSessionRequest(_SecModel):
    client_id: str
    desired_epoch: _U64
    fixed_budget: bool
    result_privacy: ResultPrivacyMode


class PrivateHnswSessionResponse(_SecModel):
    session_id: str
    collection_id: str
    vector_name: str
    index_epoch: _U64
    root_hash: str
    manifest: PrivateHnswOramManifest
    lease_expires_unix: _U64


class OramReadPathsRequest(_SecModel):
    session_id: str
    index_epoch: _U64
    root_hash: str
    paths: List[str]
    padding: OramReadPadding
    client_signature: PrivateHnswClientSignature


class OramReadPadding(_SecModel):
    requested_paths: _U32
    dummy_paths_included: bool


class OramReadPathsResponse(_SecModel):
    index_epoch: _U64
    root_hash: str
    buckets: List[PrivateHnswOramBucket]
    proof: OramReadProof


class OramReadProof(_SecModel):
    kind: str
    value: str


class OramCommitRequest(_SecModel):
    session_id: str
    old_epoch: _U64
    new_epoch: _U64
    old_root_hash: str
    new_root_hash: str
    updated_buckets: List[PrivateHnswOramBucket]
    commit_signature: PrivateHnswClientSignature


class UploadPrivateResultOramManifestRequest(_SecModel):
    manifest: PrivateResultOramManifest
    signature: PrivateResultOramSignature


class UploadPrivateResultOramBucketsRequest(_SecModel):
    index_epoch: _U64
    root_hash: str
    buckets: List[PrivateResultOramBucket]


class OpenPrivateResultOramSessionRequest(_SecModel):
    client_id: str
    desired_epoch: _U64
    fixed_budget: bool


class PrivateResultOramSessionResponse(_SecModel):
    session_id: str
    collection_id: str
    index_epoch: _U64
    root_hash: str
    manifest: PrivateResultOramManifest
    lease_expires_unix: _U64


class ReadPrivateResultOramBucketsRequest(_SecModel):
    session_id: str
    index_epoch: _U64
    root_hash: str
    bucket_ids: List[_U64]
    read_signature: PrivateResultOramSignature


class PrivateResultOramReadBucketsResponse(_SecModel):
    index_epoch: _U64
    root_hash: str
    buckets: List[PrivateResultOramBucket]
    proof: PrivateResultOramReadProof


class PrivateResultOramReadProof(_SecModel):
    kind: str
    value: str


class CommitPrivateResultOramBucketsRequest(_SecModel):
    session_id: str
    old_epoch: _U64
    new_epoch: _U64
    old_root_hash: str
    new_root_hash: str
    updated_buckets: List[PrivateResultOramBucket]
    commit_signature: PrivateResultOramSignature


class PrivateOramIndexKindV2(str, Enum):
    HNSW = "hnsw"
    RESULT = "result"


class PrivateOramIndexCapacityV2(_SecModel):
    bucket_count: _U64
    logical_capacity: _U64
    reserved_physical_slots: _U64
    max_client_stash_blocks: _U32
    fixed_append_read_path_count: _U32
    fixed_append_write_bucket_count: _U32


class PrivateOramImmutableIndexV2(_SecModel):
    index_name: str
    params: PrivateOramImmutableIndexParamsV2
    capacity: PrivateOramIndexCapacityV2


class PrivateOramImmutableManifestV2(_SecModel):
    version: _U16
    collection_id: str
    manifest_nonce: str
    indexes: List[PrivateOramImmutableIndexV2]
    result_privacy: ResultPrivacyMode
    owner_signing_key_id: str
    created_at_unix: _U64


class PrivateOramSignature(_SecModel):
    alg: str
    key_id: str
    sig: str


class PrivateOramImmutableManifestBundleV2(_SecModel):
    manifest: PrivateOramImmutableManifestV2
    signature: PrivateOramSignature


class PrivateOramIndexStateV2(_SecModel):
    kind: PrivateOramIndexKindV2
    index_name: str
    index_epoch: _U64
    root_hash: str
    logical_count: _U64
    dummy_count: _U64
    last_writeback_digest: str


class PrivateOramSignedStateV2(_SecModel):
    version: _U16
    collection_id: str
    manifest_digest: str
    layout_generation: _U64
    layout_digest: str
    state_sequence: _U64
    indexes: List[PrivateOramIndexStateV2]
    client_state_digest: str
    last_mutation_id: Optional[str] = None
    owner_signing_key_id: str
    signed_at_unix: _U64


class PrivateOramSignedStateBundleV2(_SecModel):
    state: PrivateOramSignedStateV2
    signature: PrivateOramSignature


class PrivateOramPointOperationKindV1(str, Enum):
    VISIBLE_POINT_RECORD = "visible_point_record"
    NO_SERVER_POINT_RECORD = "no_server_point_record"


class PrivateOramAppendBucketRefV1(_SecModel):
    bucket_id: _U64
    ciphertext_sha256: str
    bucket_commitment: str


class PrivateOramAppendIndexWritebackV1(_SecModel):
    kind: PrivateOramIndexKindV2
    index_name: str
    read_path_count: _U32
    read_transcript_digest: str
    updated_buckets: List[PrivateOramAppendBucketRefV1]


class PrivateOramAppendMutationV1(_SecModel):
    version: _U16
    mutation_id: str
    collection_id: str
    manifest_digest: str
    layout_generation: _U64
    writer_lease_digest: str
    writer_fence: _U64
    issued_at_unix: _U64
    expires_at_unix: _U64
    old_state: PrivateOramSignedStateBundleV2
    new_state: PrivateOramSignedStateBundleV2
    point_operation_kind: PrivateOramPointOperationKindV1
    point_operation_digest: str
    writebacks: List[PrivateOramAppendIndexWritebackV1]
    owner_signing_key_id: str


class PrivateOramAppendMutationBundleV1(_SecModel):
    mutation: PrivateOramAppendMutationV1
    signature: PrivateOramSignature


class PrivateOramAppendMerkleSiblingPositionV1(str, Enum):
    LEFT = "left"
    RIGHT = "right"


class PrivateOramAppendMerkleSiblingV1(_SecModel):
    level: _U32
    position: PrivateOramAppendMerkleSiblingPositionV1
    hash: str


class PrivateOramAppendMerklePatchLeafV1(_SecModel):
    bucket_id: _U64
    old_commitment: str
    siblings: List[PrivateOramAppendMerkleSiblingV1]


class PrivateOramAppendMerklePatchProofV1(_SecModel):
    version: _U16
    index_epoch: _U64
    old_root_hash: str
    bucket_count: _U64
    leaves: List[PrivateOramAppendMerklePatchLeafV1]


class PrivateOramAppendOwnerIndexPrepareV1(_SecModel):
    index_name: str
    ordered_encrypted_buckets: PrivateOramAppendOwnerBucketBatchV1
    merkle_patch_proof: PrivateOramAppendMerklePatchProofV1


class PrivateOramAppendOwnerPrepareV1(_SecModel):
    version: _U16
    mutation_bundle: PrivateOramAppendMutationBundleV1
    indexes: List[PrivateOramAppendOwnerIndexPrepareV1]


class PrivateOramMutationOpenInputV2(_SecModel):
    client_id: str
    vector_name: str
    mutation_id: str
    immutable_manifest: PrivateOramImmutableManifestBundleV2
    old_state: PrivateOramSignedStateBundleV2


class PrivateOramMutationEnrollInputV2(_SecModel):
    client_id: str
    vector_name: str
    immutable_manifest: PrivateOramImmutableManifestBundleV2
    genesis_state: PrivateOramSignedStateBundleV2


class PrivateOramMutationEnrollmentTemplateInputV2(_SecModel):
    vector_name: str


class PrivateOramMutationEnrollmentTemplateV2(_SecModel):
    collection_id: str
    layout_generation: _U64
    layout_digest: str
    enrolled: bool
    indexes: List[PrivateOramMutationEnrollmentTemplateIndexV2]


class PrivateOramMutationEnrollmentTemplateIndexV2(_SecModel):
    kind: PrivateOramIndexKindV2
    index_name: str
    index_epoch: _U64
    root_hash: str
    writeback_digest: Optional[str] = None


class PrivateOramMutationEnrollResponseV2(_SecModel):
    manifest_digest: str
    genesis_state_digest: str


class PrivateOramMutationAppendInputV2(_SecModel):
    session_id: str
    owner_prepare: PrivateOramAppendOwnerPrepareV1
    staged_insert_frame_b64: Optional[str] = None


class PrivateOramMutationIndexSessionV2(_SecModel):
    kind: PrivateOramIndexKindV2
    index_name: str
    read_session_id: str
    index_epoch: _U64
    root_hash: str
    paths_per_window: _U32
    tree_height: _U32
    fixed_append_read_path_count: _U32


class PrivateOramMutationOpenResponseV2(_SecModel):
    session_id: str
    collection_id: str
    vector_name: str
    mutation_id: str
    manifest_digest: str
    old_state_digest: str
    mutation_lease_generation: _U64
    writer_lease_digest: str
    writer_fence: _U64
    issued_at_unix: _U64
    lease_expires_unix: _U64
    indexes: List[PrivateOramMutationIndexSessionV2]


class PrivateOramMutationSessionPhaseV2(str, Enum):
    READING = "reading"
    READ_COMPLETE = "read_complete"
    APPEND_IN_PROGRESS = "append_in_progress"


class PrivateOramMutationSessionStatusV2(_SecModel):
    phase: PrivateOramMutationSessionPhaseV2
    append_phase: Optional[PrivateOramMutationAppendJobPhaseV2] = None
    lease_expires_unix: _U64
    hnsw_windows_accepted: _U32
    hnsw_windows_required: _U32
    result_windows_accepted: Optional[_U32] = None
    result_windows_required: Optional[_U32] = None


class PrivateOramMutationAppendJobPhaseV2(str, Enum):
    PRESTAGE_PENDING = "prestage_pending"
    PRESTAGING = "prestaging"
    ADMISSION_READY = "admission_ready"
    ADMISSION_SUBMITTING = "admission_submitting"
    ADMISSION_UNKNOWN = "admission_unknown"
    ADMITTED_ACK_PENDING = "admitted_ack_pending"
    ADMITTED_ACK_COMPLETE = "admitted_ack_complete"
    REJECTED_ACK_PENDING = "rejected_ack_pending"
    REJECTED_ACK_COMPLETE = "rejected_ack_complete"
    NOT_SUBMITTED = "not_submitted"
    PARENT_SEQUENCE1 = "parent_sequence1"
    OWNERS_ADOPTING = "owners_adopting"
    PARENT_SEQUENCE2 = "parent_sequence2"
    POINTS_STAGING = "points_staging"
    DECIDING = "deciding"
    FINALIZING = "finalizing"
    CLEANING = "cleaning"
    TERMINAL_COMMITTED = "terminal_committed"
    TERMINAL_ABORTED = "terminal_aborted"
    QUARANTINED = "quarantined"


class PrivateOramMutationSessionRequestV2(_SecModel):
    session_id: str


class PrivateOramMutationAppendAcceptedV2(_SecModel):
    accepted: bool
    phase: PrivateOramMutationAppendJobPhaseV2


class PrivateOramExternalRecoveryCheckpoint(_SecModel):
    version: _U16
    collection_id: str
    backup_generation: _U64
    source_peer_id: _U64
    source_shard_ids: List[_U32]
    layout_generation: _U64
    owner_peer_ids: List[_U64]
    layout_digest: str
    index_state_digest: str
    snapshot_size_bytes: _U64
    snapshot_sha256: str
    client_recovery_state_digest: str
    owner_signing_key_id: str
    created_at_unix: _U64


class PrivateOramRecoverySignature(_SecModel):
    alg: str
    key_id: str
    sig: str


class BeginPrivateOramExternalRecoveryRequest(_SecModel):
    checkpoint: PrivateOramExternalRecoveryCheckpoint
    signature: PrivateOramRecoverySignature


class PrivateOramExternalRecoveryOperationRequest(_SecModel):
    operation_token: str = Field(..., min_length=43, max_length=43, repr=False)


class PrivateOramExternalRecoveryBeginResponse(_SecModel):
    operation_token: str = Field(..., min_length=43, max_length=43, repr=False)
    status: PrivateOramExternalRecoveryStagingStatus


class PrivateOramExternalRecoveryStagingPhase(str, Enum):
    UPLOADING = "uploading"
    VERIFIED = "verified"


class PrivateOramExternalRecoveryStagingStatus(_SecModel):
    phase: PrivateOramExternalRecoveryStagingPhase
    backup_generation: _U64
    bytes_received: _U64
    snapshot_size_bytes: _U64
    next_chunk_index: _U64
    chunk_size_bytes: _U64
    lease_expires_at_unix: _U64


class AuthType(str, Enum):
    JWT = "Jwt"
    API_KEY = "ApiKey"
    NONE = "None"
    INTERNAL = "Internal"


class AuditResult(str, Enum):
    OK = "ok"
    DENIED = "denied"


class AuditEvent(_SecModel):
    timestamp: datetime
    method: str
    auth_type: AuthType
    subject: Optional[str] = None
    remote: Optional[str] = None
    collection: Optional[str] = None
    tracing_id: Optional[str] = None
    result: AuditResult
    error: Optional[str] = None
    metadata: Dict[str, str] = Field(default_factory=dict)


class AuditLogRequest(_SecModel):
    time_from: Optional[datetime] = None
    time_to: Optional[datetime] = None
    limit: Optional[int] = Field(default=None, ge=1, le=10000)
    filters: Dict[str, str] = Field(default_factory=dict)


class AuditLogResponse(_SecModel):
    entries: List[AuditEvent]


class PrivateOramImmutableHnswParamsV2(_SecModel):
    kind: Literal["hnsw"] = "hnsw"
    provider: str
    binding: str
    key_id: str
    rk_id: str
    rk_epoch: _U64
    dim: _U32
    vector_encoding: PrivateHnswVectorEncoding
    distance: DistanceKind
    hnsw: PrivateHnswParams
    oram: OramParams
    fixed_search_budget: FixedBudgetParams
    max_neighbor_rewrites: _U32


class PrivateOramImmutableResultParamsV2(_SecModel):
    kind: Literal["result"] = "result"
    provider: str
    binding: str
    key_id: str
    rk_id: str
    rk_epoch: _U64
    oram: OramParams


PrivateOramImmutableIndexParamsV2 = Union[
    PrivateOramImmutableHnswParamsV2, PrivateOramImmutableResultParamsV2
]


class PrivateOramAppendOwnerHnswBucketBatchV1(_SecModel):
    kind: Literal["hnsw"] = "hnsw"
    buckets: List[PrivateHnswOramBucket]


class PrivateOramAppendOwnerResultBucketBatchV1(_SecModel):
    kind: Literal["result"] = "result"
    buckets: List[PrivateResultOramBucket]


PrivateOramAppendOwnerBucketBatchV1 = Union[
    PrivateOramAppendOwnerHnswBucketBatchV1, PrivateOramAppendOwnerResultBucketBatchV1
]


class PrivateOramMutationHnswReadRequestV2(_SecModel):
    kind: Literal["hnsw"] = "hnsw"
    session_id: str
    paths: List[str]
    padding: OramReadPadding
    client_signature: PrivateHnswClientSignature


class PrivateOramMutationResultReadRequestV2(_SecModel):
    kind: Literal["result"] = "result"
    session_id: str
    bucket_ids: List[_U64]
    read_signature: PrivateResultOramSignature


PrivateOramMutationReadRequestV2 = Union[
    PrivateOramMutationHnswReadRequestV2, PrivateOramMutationResultReadRequestV2
]


class PrivateOramMutationHnswReadResponseV2(BaseModel):
    kind: Literal["hnsw"]
    response: OramReadPathsResponse


class PrivateOramMutationResultReadResponseV2(BaseModel):
    kind: Literal["result"]
    response: PrivateResultOramReadBucketsResponse


PrivateOramMutationReadResponseV2 = Union[
    PrivateOramMutationHnswReadResponseV2, PrivateOramMutationResultReadResponseV2
]

__all__ = [
    "PrivateApiResponse",
    "DistanceKind",
    "ResultPrivacyMode",
    "OramKind",
    "PrivateHnswParams",
    "OramParams",
    "FixedBudgetParams",
    "PrivateHnswOramManifest",
    "PrivateHnswOramBucket",
    "PrivateHnswOramSignature",
    "PrivateHnswOramEpochState",
    "PrivateResultOramManifest",
    "PrivateResultOramBucket",
    "PrivateResultOramSignature",
    "PrivateResultOramEpochState",
    "PrivateHnswVectorEncoding",
    "PrivateHnswClientSignature",
    "UploadPrivateHnswManifestRequest",
    "UploadPrivateHnswBucketsRequest",
    "OpenPrivateHnswSessionRequest",
    "PrivateHnswSessionResponse",
    "OramReadPathsRequest",
    "OramReadPadding",
    "OramReadPathsResponse",
    "OramReadProof",
    "OramCommitRequest",
    "UploadPrivateResultOramManifestRequest",
    "UploadPrivateResultOramBucketsRequest",
    "OpenPrivateResultOramSessionRequest",
    "PrivateResultOramSessionResponse",
    "ReadPrivateResultOramBucketsRequest",
    "PrivateResultOramReadBucketsResponse",
    "PrivateResultOramReadProof",
    "CommitPrivateResultOramBucketsRequest",
    "PrivateOramIndexKindV2",
    "PrivateOramIndexCapacityV2",
    "PrivateOramImmutableIndexV2",
    "PrivateOramImmutableManifestV2",
    "PrivateOramSignature",
    "PrivateOramImmutableManifestBundleV2",
    "PrivateOramIndexStateV2",
    "PrivateOramSignedStateV2",
    "PrivateOramSignedStateBundleV2",
    "PrivateOramPointOperationKindV1",
    "PrivateOramAppendBucketRefV1",
    "PrivateOramAppendIndexWritebackV1",
    "PrivateOramAppendMutationV1",
    "PrivateOramAppendMutationBundleV1",
    "PrivateOramAppendMerkleSiblingPositionV1",
    "PrivateOramAppendMerkleSiblingV1",
    "PrivateOramAppendMerklePatchLeafV1",
    "PrivateOramAppendMerklePatchProofV1",
    "PrivateOramAppendOwnerIndexPrepareV1",
    "PrivateOramAppendOwnerPrepareV1",
    "PrivateOramMutationOpenInputV2",
    "PrivateOramMutationEnrollInputV2",
    "PrivateOramMutationEnrollmentTemplateInputV2",
    "PrivateOramMutationEnrollmentTemplateV2",
    "PrivateOramMutationEnrollmentTemplateIndexV2",
    "PrivateOramMutationEnrollResponseV2",
    "PrivateOramMutationAppendInputV2",
    "PrivateOramMutationIndexSessionV2",
    "PrivateOramMutationOpenResponseV2",
    "PrivateOramMutationSessionPhaseV2",
    "PrivateOramMutationSessionStatusV2",
    "PrivateOramMutationAppendJobPhaseV2",
    "PrivateOramMutationSessionRequestV2",
    "PrivateOramMutationAppendAcceptedV2",
    "PrivateOramExternalRecoveryCheckpoint",
    "PrivateOramRecoverySignature",
    "BeginPrivateOramExternalRecoveryRequest",
    "PrivateOramExternalRecoveryOperationRequest",
    "PrivateOramExternalRecoveryBeginResponse",
    "PrivateOramExternalRecoveryStagingPhase",
    "PrivateOramExternalRecoveryStagingStatus",
    "AuthType",
    "AuditResult",
    "AuditEvent",
    "AuditLogRequest",
    "AuditLogResponse",
    "PrivateOramImmutableHnswParamsV2",
    "PrivateOramImmutableResultParamsV2",
    "PrivateOramAppendOwnerHnswBucketBatchV1",
    "PrivateOramAppendOwnerResultBucketBatchV1",
    "PrivateOramMutationHnswReadRequestV2",
    "PrivateOramMutationResultReadRequestV2",
    "PrivateOramMutationHnswReadResponseV2",
    "PrivateOramMutationResultReadResponseV2",
    "PrivateOramImmutableIndexParamsV2",
    "PrivateOramAppendOwnerBucketBatchV1",
    "PrivateOramMutationReadRequestV2",
    "PrivateOramMutationReadResponseV2",
]

# Resolve the mutually referenced signed protocol types after every definition.
for _model_name in __all__:
    _model = globals()[_model_name]
    if isinstance(_model, type) and issubclass(_model, BaseModel):
        update_forward_refs(_model)
