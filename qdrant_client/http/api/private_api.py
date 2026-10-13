"""Typed transports for qdrant-sec private ORAM and audit endpoints.

ORAM encryption, signatures, proofs, and durable client state remain the caller's
responsibility. These methods do not perform a client-side ORAM search.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, BinaryIO, Optional, Union
from urllib.parse import quote

from pydantic import BaseModel
from qdrant_client._pydantic_compat import PYDANTIC_V2
from qdrant_client.http.models import sec_models as m

if TYPE_CHECKING:
    from qdrant_client.http.api_client import ApiClient, AsyncApiClient

# The V2 REST protocol uses decimal strings for these fields, including nested
# signed manifests and states. V1 and external recovery retain JSON integers.
_V2_U64_FIELDS = frozenset(
    {
        "bucket_count",
        "bucket_id",
        "created_at_unix",
        "dummy_count",
        "dummy_node_count",
        "dummy_result_count",
        "expires_at_unix",
        "generation",
        "index_epoch",
        "initial_leaf",
        "issued_at_unix",
        "layout_generation",
        "lease_expires_unix",
        "level_mask",
        "logical_capacity",
        "logical_count",
        "logical_node_count",
        "logical_result_count",
        "mutation_lease_generation",
        "new_epoch",
        "new_leaf",
        "old_epoch",
        "old_leaf",
        "reserved_physical_slots",
        "rk_epoch",
        "signed_at_unix",
        "state_sequence",
        "writer_fence",
    }
)


def _canonical_u64(value: Any) -> str:
    if (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 0 <= value <= 2**64 - 1
    ):
        return str(value)
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        parsed = int(value)
        if str(parsed) == value and parsed <= 2**64 - 1:
            return value
    raise ValueError(
        "Private ORAM V2 u64 fields require an unsigned 64-bit integer or canonical decimal string"
    )


def _encode_v2_wire(value: Any) -> Any:
    if isinstance(value, list):
        return [_encode_v2_wire(item) for item in value]
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for name, item in value.items():
            if name == "bucket_ids":
                if not isinstance(item, list):
                    raise ValueError("Private ORAM V2 bucket_ids must be a list")
                result[name] = [_canonical_u64(bucket_id) for bucket_id in item]
            elif name in _V2_U64_FIELDS:
                result[name] = _canonical_u64(item)
            else:
                result[name] = _encode_v2_wire(item)
        return result
    return value


class _PrivateApi:
    def __init__(self, api_client: Union[ApiClient, AsyncApiClient]) -> None:
        self.api_client = api_client

    def _request(
        self,
        result_type: Any,
        method: str,
        url: str,
        path_params: Optional[dict[str, str]] = None,
        request: Optional[BaseModel] = None,
        *,
        v2: bool = False,
        timeout: Optional[float] = None,
        headers: Optional[dict[str, str]] = None,
        params: Optional[dict[str, Any]] = None,
        data: Optional[dict[str, str]] = None,
        files: Optional[dict[str, Any]] = None,
    ) -> Any:
        kwargs: dict[str, Any] = {}
        if request is not None:
            if isinstance(request, BaseModel):
                if PYDANTIC_V2:
                    body = json.loads(
                        request.model_dump_json(by_alias=True, exclude_none=True)
                    )
                else:
                    body = json.loads(request.json(by_alias=True, exclude_none=True))
            else:
                body = request
            kwargs["json"] = _encode_v2_wire(body) if v2 else body
        if timeout is not None:
            kwargs["timeout"] = timeout
        if params is not None:
            kwargs["params"] = params
        if data is not None:
            kwargs["data"] = data
        if files is not None:
            kwargs["files"] = files
        return self.api_client.request(
            type_=m.PrivateApiResponse[result_type],
            method=method,
            url=url,
            path_params={
                key: quote(value, safe="") for key, value in (path_params or {}).items()
            },
            headers=headers,
            **kwargs,
        )


class SyncPrivateApi(_PrivateApi):
    def get_private_hnsw_manifest(
        self,
        collection_name: str,
        vector_name: str,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.UploadPrivateHnswManifestRequest]:
        return self._request(
            m.UploadPrivateHnswManifestRequest,
            "GET",
            "/collections/{collection_name}/private-hnsw/{vector_name}/manifest",
            {"collection_name": collection_name, "vector_name": vector_name},
            timeout=timeout,
        )

    def upload_private_hnsw_manifest(
        self,
        collection_name: str,
        vector_name: str,
        request: m.UploadPrivateHnswManifestRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateHnswOramEpochState]:
        return self._request(
            m.PrivateHnswOramEpochState,
            "POST",
            "/collections/{collection_name}/private-hnsw/{vector_name}/manifest",
            {"collection_name": collection_name, "vector_name": vector_name},
            request,
            timeout=timeout,
        )

    def upload_private_hnsw_buckets(
        self,
        collection_name: str,
        vector_name: str,
        request: m.UploadPrivateHnswBucketsRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateHnswOramEpochState]:
        return self._request(
            m.PrivateHnswOramEpochState,
            "POST",
            "/collections/{collection_name}/private-hnsw/{vector_name}/buckets",
            {"collection_name": collection_name, "vector_name": vector_name},
            request,
            timeout=timeout,
        )

    def open_private_hnsw_session(
        self,
        collection_name: str,
        vector_name: str,
        request: m.OpenPrivateHnswSessionRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateHnswSessionResponse]:
        return self._request(
            m.PrivateHnswSessionResponse,
            "POST",
            "/collections/{collection_name}/private-hnsw/{vector_name}/session",
            {"collection_name": collection_name, "vector_name": vector_name},
            request,
            timeout=timeout,
        )

    def read_private_hnsw_paths(
        self,
        collection_name: str,
        vector_name: str,
        request: m.OramReadPathsRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.OramReadPathsResponse]:
        return self._request(
            m.OramReadPathsResponse,
            "POST",
            "/collections/{collection_name}/private-hnsw/{vector_name}/oram/read_paths",
            {"collection_name": collection_name, "vector_name": vector_name},
            request,
            timeout=timeout,
        )

    def commit_private_hnsw_paths(
        self,
        collection_name: str,
        vector_name: str,
        request: m.OramCommitRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateHnswOramEpochState]:
        return self._request(
            m.PrivateHnswOramEpochState,
            "POST",
            "/collections/{collection_name}/private-hnsw/{vector_name}/oram/commit",
            {"collection_name": collection_name, "vector_name": vector_name},
            request,
            timeout=timeout,
        )

    def close_private_hnsw_session(
        self,
        collection_name: str,
        vector_name: str,
        session_id: str,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[bool]:
        return self._request(
            bool,
            "POST",
            "/collections/{collection_name}/private-hnsw/{vector_name}/session/{session_id}/close",
            {
                "collection_name": collection_name,
                "vector_name": vector_name,
                "session_id": session_id,
            },
            timeout=timeout,
        )

    def get_private_result_oram_manifest(
        self,
        collection_name: str,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.UploadPrivateResultOramManifestRequest]:
        return self._request(
            m.UploadPrivateResultOramManifestRequest,
            "GET",
            "/collections/{collection_name}/private-result-oram/manifest",
            {"collection_name": collection_name},
            timeout=timeout,
        )

    def upload_private_result_oram_manifest(
        self,
        collection_name: str,
        request: m.UploadPrivateResultOramManifestRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateResultOramEpochState]:
        return self._request(
            m.PrivateResultOramEpochState,
            "POST",
            "/collections/{collection_name}/private-result-oram/manifest",
            {"collection_name": collection_name},
            request,
            timeout=timeout,
        )

    def upload_private_result_oram_buckets(
        self,
        collection_name: str,
        request: m.UploadPrivateResultOramBucketsRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateResultOramEpochState]:
        return self._request(
            m.PrivateResultOramEpochState,
            "POST",
            "/collections/{collection_name}/private-result-oram/buckets",
            {"collection_name": collection_name},
            request,
            timeout=timeout,
        )

    def open_private_result_oram_session(
        self,
        collection_name: str,
        request: m.OpenPrivateResultOramSessionRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateResultOramSessionResponse]:
        return self._request(
            m.PrivateResultOramSessionResponse,
            "POST",
            "/collections/{collection_name}/private-result-oram/session",
            {"collection_name": collection_name},
            request,
            timeout=timeout,
        )

    def read_private_result_oram_buckets(
        self,
        collection_name: str,
        request: m.ReadPrivateResultOramBucketsRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateResultOramReadBucketsResponse]:
        return self._request(
            m.PrivateResultOramReadBucketsResponse,
            "POST",
            "/collections/{collection_name}/private-result-oram/oram/read_buckets",
            {"collection_name": collection_name},
            request,
            timeout=timeout,
        )

    def commit_private_result_oram_buckets(
        self,
        collection_name: str,
        request: m.CommitPrivateResultOramBucketsRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateResultOramEpochState]:
        return self._request(
            m.PrivateResultOramEpochState,
            "POST",
            "/collections/{collection_name}/private-result-oram/oram/commit",
            {"collection_name": collection_name},
            request,
            timeout=timeout,
        )

    def close_private_result_oram_session(
        self,
        collection_name: str,
        session_id: str,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[bool]:
        return self._request(
            bool,
            "POST",
            "/collections/{collection_name}/private-result-oram/session/{session_id}/close",
            {"collection_name": collection_name, "session_id": session_id},
            timeout=timeout,
        )

    def get_private_oram_mutation_enrollment_template(
        self,
        collection_name: str,
        request: m.PrivateOramMutationEnrollmentTemplateInputV2,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramMutationEnrollmentTemplateV2]:
        return self._request(
            m.PrivateOramMutationEnrollmentTemplateV2,
            "POST",
            "/collections/{collection_name}/private-oram/v2/mutation/enrollment-template",
            {"collection_name": collection_name},
            request,
            v2=True,
            timeout=timeout,
        )

    def enroll_private_oram_mutation(
        self,
        collection_name: str,
        request: m.PrivateOramMutationEnrollInputV2,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramMutationEnrollResponseV2]:
        return self._request(
            m.PrivateOramMutationEnrollResponseV2,
            "POST",
            "/collections/{collection_name}/private-oram/v2/mutation/enroll",
            {"collection_name": collection_name},
            request,
            v2=True,
            timeout=timeout,
        )

    def open_private_oram_mutation_session(
        self,
        collection_name: str,
        request: m.PrivateOramMutationOpenInputV2,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramMutationOpenResponseV2]:
        return self._request(
            m.PrivateOramMutationOpenResponseV2,
            "POST",
            "/collections/{collection_name}/private-oram/v2/mutation/open",
            {"collection_name": collection_name},
            request,
            v2=True,
            timeout=timeout,
        )

    def read_private_oram_mutation(
        self,
        collection_name: str,
        request: m.PrivateOramMutationReadRequestV2,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramMutationReadResponseV2]:
        return self._request(
            m.PrivateOramMutationReadResponseV2,
            "POST",
            "/collections/{collection_name}/private-oram/v2/mutation/read",
            {"collection_name": collection_name},
            request,
            v2=True,
            timeout=timeout,
        )

    def append_private_oram_mutation(
        self,
        collection_name: str,
        request: m.PrivateOramMutationAppendInputV2,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramMutationAppendAcceptedV2]:
        return self._request(
            m.PrivateOramMutationAppendAcceptedV2,
            "POST",
            "/collections/{collection_name}/private-oram/v2/mutation/append",
            {"collection_name": collection_name},
            request,
            v2=True,
            timeout=timeout,
        )

    def get_private_oram_mutation_status(
        self,
        collection_name: str,
        request: m.PrivateOramMutationSessionRequestV2,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramMutationSessionStatusV2]:
        return self._request(
            m.PrivateOramMutationSessionStatusV2,
            "POST",
            "/collections/{collection_name}/private-oram/v2/mutation/status",
            {"collection_name": collection_name},
            request,
            v2=True,
            timeout=timeout,
        )

    def close_private_oram_mutation_session(
        self,
        collection_name: str,
        request: m.PrivateOramMutationSessionRequestV2,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[bool]:
        return self._request(
            bool,
            "POST",
            "/collections/{collection_name}/private-oram/v2/mutation/close",
            {"collection_name": collection_name},
            request,
            v2=True,
            timeout=timeout,
        )

    def begin_private_oram_recovery(
        self,
        collection_name: str,
        request: m.BeginPrivateOramExternalRecoveryRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramExternalRecoveryBeginResponse]:
        return self._request(
            m.PrivateOramExternalRecoveryBeginResponse,
            "POST",
            "/collections/{collection_name}/private-oram/recovery/begin",
            {"collection_name": collection_name},
            request,
            timeout=timeout,
        )

    def verify_private_oram_recovery(
        self,
        collection_name: str,
        request: m.PrivateOramExternalRecoveryOperationRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramExternalRecoveryStagingStatus]:
        return self._request(
            m.PrivateOramExternalRecoveryStagingStatus,
            "POST",
            "/collections/{collection_name}/private-oram/recovery/verify",
            {"collection_name": collection_name},
            request,
            timeout=timeout,
        )

    def abort_private_oram_recovery(
        self,
        collection_name: str,
        request: m.PrivateOramExternalRecoveryOperationRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[bool]:
        return self._request(
            bool,
            "POST",
            "/collections/{collection_name}/private-oram/recovery/abort",
            {"collection_name": collection_name},
            request,
            timeout=timeout,
        )

    def commit_private_oram_recovery(
        self,
        collection_name: str,
        request: m.PrivateOramExternalRecoveryOperationRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[bool]:
        return self._request(
            bool,
            "POST",
            "/collections/{collection_name}/private-oram/recovery/commit",
            {"collection_name": collection_name},
            request,
            timeout=timeout,
        )

    def get_private_oram_recovery_status(
        self,
        collection_name: str,
        operation_token: str,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramExternalRecoveryStagingStatus]:
        m.PrivateOramExternalRecoveryOperationRequest(operation_token=operation_token)
        return self._request(
            m.PrivateOramExternalRecoveryStagingStatus,
            "GET",
            "/collections/{collection_name}/private-oram/recovery/status",
            {"collection_name": collection_name},
            headers={"x-qdrant-private-oram-recovery-token": operation_token},
            timeout=timeout,
        )

    def upload_private_oram_recovery_chunk(
        self,
        collection_name: str,
        operation_token: str,
        chunk_index: int,
        chunk_sha256: str,
        chunk: Union[bytes, BinaryIO],
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramExternalRecoveryStagingStatus]:
        m.PrivateOramExternalRecoveryOperationRequest(operation_token=operation_token)
        if (
            isinstance(chunk_index, bool)
            or not isinstance(chunk_index, int)
            or not 0 <= chunk_index <= 2**64 - 1
        ):
            raise ValueError("chunk_index must be an unsigned 64-bit integer")
        return self._request(
            m.PrivateOramExternalRecoveryStagingStatus,
            "POST",
            "/collections/{collection_name}/private-oram/recovery/upload",
            {"collection_name": collection_name},
            data={
                "operation_token": operation_token,
                "chunk_index": str(chunk_index),
                "chunk_sha256": chunk_sha256,
            },
            files={"chunk": ("chunk", chunk, "application/octet-stream")},
            timeout=timeout,
        )

    def get_audit_logs(
        self,
        request: m.AuditLogRequest,
        *,
        timeout: Optional[int] = None,
    ) -> m.PrivateApiResponse[m.AuditLogResponse]:
        if timeout is not None and (
            isinstance(timeout, bool)
            or not isinstance(timeout, int)
            or not 1 <= timeout <= 2**64 - 1
        ):
            raise ValueError(
                "Audit timeout must be a positive integer number of seconds"
            )
        return self._request(
            m.AuditLogResponse,
            "POST",
            "/audit/logs",
            request=request,
            params={"timeout": timeout} if timeout is not None else None,
            timeout=timeout,
        )


class AsyncPrivateApi(_PrivateApi):
    async def get_private_hnsw_manifest(
        self,
        collection_name: str,
        vector_name: str,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.UploadPrivateHnswManifestRequest]:
        return await self._request(
            m.UploadPrivateHnswManifestRequest,
            "GET",
            "/collections/{collection_name}/private-hnsw/{vector_name}/manifest",
            {"collection_name": collection_name, "vector_name": vector_name},
            timeout=timeout,
        )

    async def upload_private_hnsw_manifest(
        self,
        collection_name: str,
        vector_name: str,
        request: m.UploadPrivateHnswManifestRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateHnswOramEpochState]:
        return await self._request(
            m.PrivateHnswOramEpochState,
            "POST",
            "/collections/{collection_name}/private-hnsw/{vector_name}/manifest",
            {"collection_name": collection_name, "vector_name": vector_name},
            request,
            timeout=timeout,
        )

    async def upload_private_hnsw_buckets(
        self,
        collection_name: str,
        vector_name: str,
        request: m.UploadPrivateHnswBucketsRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateHnswOramEpochState]:
        return await self._request(
            m.PrivateHnswOramEpochState,
            "POST",
            "/collections/{collection_name}/private-hnsw/{vector_name}/buckets",
            {"collection_name": collection_name, "vector_name": vector_name},
            request,
            timeout=timeout,
        )

    async def open_private_hnsw_session(
        self,
        collection_name: str,
        vector_name: str,
        request: m.OpenPrivateHnswSessionRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateHnswSessionResponse]:
        return await self._request(
            m.PrivateHnswSessionResponse,
            "POST",
            "/collections/{collection_name}/private-hnsw/{vector_name}/session",
            {"collection_name": collection_name, "vector_name": vector_name},
            request,
            timeout=timeout,
        )

    async def read_private_hnsw_paths(
        self,
        collection_name: str,
        vector_name: str,
        request: m.OramReadPathsRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.OramReadPathsResponse]:
        return await self._request(
            m.OramReadPathsResponse,
            "POST",
            "/collections/{collection_name}/private-hnsw/{vector_name}/oram/read_paths",
            {"collection_name": collection_name, "vector_name": vector_name},
            request,
            timeout=timeout,
        )

    async def commit_private_hnsw_paths(
        self,
        collection_name: str,
        vector_name: str,
        request: m.OramCommitRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateHnswOramEpochState]:
        return await self._request(
            m.PrivateHnswOramEpochState,
            "POST",
            "/collections/{collection_name}/private-hnsw/{vector_name}/oram/commit",
            {"collection_name": collection_name, "vector_name": vector_name},
            request,
            timeout=timeout,
        )

    async def close_private_hnsw_session(
        self,
        collection_name: str,
        vector_name: str,
        session_id: str,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[bool]:
        return await self._request(
            bool,
            "POST",
            "/collections/{collection_name}/private-hnsw/{vector_name}/session/{session_id}/close",
            {
                "collection_name": collection_name,
                "vector_name": vector_name,
                "session_id": session_id,
            },
            timeout=timeout,
        )

    async def get_private_result_oram_manifest(
        self,
        collection_name: str,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.UploadPrivateResultOramManifestRequest]:
        return await self._request(
            m.UploadPrivateResultOramManifestRequest,
            "GET",
            "/collections/{collection_name}/private-result-oram/manifest",
            {"collection_name": collection_name},
            timeout=timeout,
        )

    async def upload_private_result_oram_manifest(
        self,
        collection_name: str,
        request: m.UploadPrivateResultOramManifestRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateResultOramEpochState]:
        return await self._request(
            m.PrivateResultOramEpochState,
            "POST",
            "/collections/{collection_name}/private-result-oram/manifest",
            {"collection_name": collection_name},
            request,
            timeout=timeout,
        )

    async def upload_private_result_oram_buckets(
        self,
        collection_name: str,
        request: m.UploadPrivateResultOramBucketsRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateResultOramEpochState]:
        return await self._request(
            m.PrivateResultOramEpochState,
            "POST",
            "/collections/{collection_name}/private-result-oram/buckets",
            {"collection_name": collection_name},
            request,
            timeout=timeout,
        )

    async def open_private_result_oram_session(
        self,
        collection_name: str,
        request: m.OpenPrivateResultOramSessionRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateResultOramSessionResponse]:
        return await self._request(
            m.PrivateResultOramSessionResponse,
            "POST",
            "/collections/{collection_name}/private-result-oram/session",
            {"collection_name": collection_name},
            request,
            timeout=timeout,
        )

    async def read_private_result_oram_buckets(
        self,
        collection_name: str,
        request: m.ReadPrivateResultOramBucketsRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateResultOramReadBucketsResponse]:
        return await self._request(
            m.PrivateResultOramReadBucketsResponse,
            "POST",
            "/collections/{collection_name}/private-result-oram/oram/read_buckets",
            {"collection_name": collection_name},
            request,
            timeout=timeout,
        )

    async def commit_private_result_oram_buckets(
        self,
        collection_name: str,
        request: m.CommitPrivateResultOramBucketsRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateResultOramEpochState]:
        return await self._request(
            m.PrivateResultOramEpochState,
            "POST",
            "/collections/{collection_name}/private-result-oram/oram/commit",
            {"collection_name": collection_name},
            request,
            timeout=timeout,
        )

    async def close_private_result_oram_session(
        self,
        collection_name: str,
        session_id: str,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[bool]:
        return await self._request(
            bool,
            "POST",
            "/collections/{collection_name}/private-result-oram/session/{session_id}/close",
            {"collection_name": collection_name, "session_id": session_id},
            timeout=timeout,
        )

    async def get_private_oram_mutation_enrollment_template(
        self,
        collection_name: str,
        request: m.PrivateOramMutationEnrollmentTemplateInputV2,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramMutationEnrollmentTemplateV2]:
        return await self._request(
            m.PrivateOramMutationEnrollmentTemplateV2,
            "POST",
            "/collections/{collection_name}/private-oram/v2/mutation/enrollment-template",
            {"collection_name": collection_name},
            request,
            v2=True,
            timeout=timeout,
        )

    async def enroll_private_oram_mutation(
        self,
        collection_name: str,
        request: m.PrivateOramMutationEnrollInputV2,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramMutationEnrollResponseV2]:
        return await self._request(
            m.PrivateOramMutationEnrollResponseV2,
            "POST",
            "/collections/{collection_name}/private-oram/v2/mutation/enroll",
            {"collection_name": collection_name},
            request,
            v2=True,
            timeout=timeout,
        )

    async def open_private_oram_mutation_session(
        self,
        collection_name: str,
        request: m.PrivateOramMutationOpenInputV2,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramMutationOpenResponseV2]:
        return await self._request(
            m.PrivateOramMutationOpenResponseV2,
            "POST",
            "/collections/{collection_name}/private-oram/v2/mutation/open",
            {"collection_name": collection_name},
            request,
            v2=True,
            timeout=timeout,
        )

    async def read_private_oram_mutation(
        self,
        collection_name: str,
        request: m.PrivateOramMutationReadRequestV2,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramMutationReadResponseV2]:
        return await self._request(
            m.PrivateOramMutationReadResponseV2,
            "POST",
            "/collections/{collection_name}/private-oram/v2/mutation/read",
            {"collection_name": collection_name},
            request,
            v2=True,
            timeout=timeout,
        )

    async def append_private_oram_mutation(
        self,
        collection_name: str,
        request: m.PrivateOramMutationAppendInputV2,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramMutationAppendAcceptedV2]:
        return await self._request(
            m.PrivateOramMutationAppendAcceptedV2,
            "POST",
            "/collections/{collection_name}/private-oram/v2/mutation/append",
            {"collection_name": collection_name},
            request,
            v2=True,
            timeout=timeout,
        )

    async def get_private_oram_mutation_status(
        self,
        collection_name: str,
        request: m.PrivateOramMutationSessionRequestV2,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramMutationSessionStatusV2]:
        return await self._request(
            m.PrivateOramMutationSessionStatusV2,
            "POST",
            "/collections/{collection_name}/private-oram/v2/mutation/status",
            {"collection_name": collection_name},
            request,
            v2=True,
            timeout=timeout,
        )

    async def close_private_oram_mutation_session(
        self,
        collection_name: str,
        request: m.PrivateOramMutationSessionRequestV2,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[bool]:
        return await self._request(
            bool,
            "POST",
            "/collections/{collection_name}/private-oram/v2/mutation/close",
            {"collection_name": collection_name},
            request,
            v2=True,
            timeout=timeout,
        )

    async def begin_private_oram_recovery(
        self,
        collection_name: str,
        request: m.BeginPrivateOramExternalRecoveryRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramExternalRecoveryBeginResponse]:
        return await self._request(
            m.PrivateOramExternalRecoveryBeginResponse,
            "POST",
            "/collections/{collection_name}/private-oram/recovery/begin",
            {"collection_name": collection_name},
            request,
            timeout=timeout,
        )

    async def verify_private_oram_recovery(
        self,
        collection_name: str,
        request: m.PrivateOramExternalRecoveryOperationRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramExternalRecoveryStagingStatus]:
        return await self._request(
            m.PrivateOramExternalRecoveryStagingStatus,
            "POST",
            "/collections/{collection_name}/private-oram/recovery/verify",
            {"collection_name": collection_name},
            request,
            timeout=timeout,
        )

    async def abort_private_oram_recovery(
        self,
        collection_name: str,
        request: m.PrivateOramExternalRecoveryOperationRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[bool]:
        return await self._request(
            bool,
            "POST",
            "/collections/{collection_name}/private-oram/recovery/abort",
            {"collection_name": collection_name},
            request,
            timeout=timeout,
        )

    async def commit_private_oram_recovery(
        self,
        collection_name: str,
        request: m.PrivateOramExternalRecoveryOperationRequest,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[bool]:
        return await self._request(
            bool,
            "POST",
            "/collections/{collection_name}/private-oram/recovery/commit",
            {"collection_name": collection_name},
            request,
            timeout=timeout,
        )

    async def get_private_oram_recovery_status(
        self,
        collection_name: str,
        operation_token: str,
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramExternalRecoveryStagingStatus]:
        m.PrivateOramExternalRecoveryOperationRequest(operation_token=operation_token)
        return await self._request(
            m.PrivateOramExternalRecoveryStagingStatus,
            "GET",
            "/collections/{collection_name}/private-oram/recovery/status",
            {"collection_name": collection_name},
            headers={"x-qdrant-private-oram-recovery-token": operation_token},
            timeout=timeout,
        )

    async def upload_private_oram_recovery_chunk(
        self,
        collection_name: str,
        operation_token: str,
        chunk_index: int,
        chunk_sha256: str,
        chunk: Union[bytes, BinaryIO],
        *,
        timeout: Optional[float] = None,
    ) -> m.PrivateApiResponse[m.PrivateOramExternalRecoveryStagingStatus]:
        m.PrivateOramExternalRecoveryOperationRequest(operation_token=operation_token)
        if (
            isinstance(chunk_index, bool)
            or not isinstance(chunk_index, int)
            or not 0 <= chunk_index <= 2**64 - 1
        ):
            raise ValueError("chunk_index must be an unsigned 64-bit integer")
        return await self._request(
            m.PrivateOramExternalRecoveryStagingStatus,
            "POST",
            "/collections/{collection_name}/private-oram/recovery/upload",
            {"collection_name": collection_name},
            data={
                "operation_token": operation_token,
                "chunk_index": str(chunk_index),
                "chunk_sha256": chunk_sha256,
            },
            files={"chunk": ("chunk", chunk, "application/octet-stream")},
            timeout=timeout,
        )

    async def get_audit_logs(
        self,
        request: m.AuditLogRequest,
        *,
        timeout: Optional[int] = None,
    ) -> m.PrivateApiResponse[m.AuditLogResponse]:
        if timeout is not None and (
            isinstance(timeout, bool)
            or not isinstance(timeout, int)
            or not 1 <= timeout <= 2**64 - 1
        ):
            raise ValueError(
                "Audit timeout must be a positive integer number of seconds"
            )
        return await self._request(
            m.AuditLogResponse,
            "POST",
            "/audit/logs",
            request=request,
            params={"timeout": timeout} if timeout is not None else None,
            timeout=timeout,
        )
