"""Typed client of the qdrant-sec v2 service (``/sec/v1``).

qdrant-sec v2 is a service in front of an unmodified Qdrant. Signing, encryption, the private
index and the recovery of interrupted operations are implemented once, in the Rust SDK of
qdrant-sec; its Python binding is the ``qdrant_sec`` module. This package puts typed inputs and
results, Qdrant models (``models.Filter``, ``models.Distance``), numpy vectors and an asyncio
client on top of it.

>>> from qdrant_client import models, sec                                    # doctest: +SKIP
>>> client = sec.SecClient(url, tenant_id="acme", token=token, authority_key=key)
>>> docs = client.create_managed_collection("docs", 384, models.Distance.COSINE)
>>> client.upsert(docs.collection_id, [sec.SecRecord("a", vector, protected={"body": "..."})])
"""

try:
    from qdrant_sec import (
        ClientCkksContext,
        HeadFreshness,
        LocalCkksEncryptor,
        OwnerKeys,
        PayloadSealer,
        RecordFreshness,
        SecError,
        default_limits,
        new_request_id,
        private_index_advice,
        private_params,
        sha256_file,
    )
except ImportError as e:
    raise ImportError(
        "qdrant_client.sec needs the `qdrant_sec` module, the Python binding of the qdrant-sec v2 "
        "SDK. It is not on PyPI; install it from the qdrant-sec repository (Rust toolchain "
        "needed): pip install "
        "'qdrant-sec @ git+https://github.com/seo-rii/qdrant-sec#subdirectory=crates/sec-client-py'"
        f" ({e})"
    ) from e

from qdrant_client.sec.async_client import AsyncExportPages, AsyncPrivateCollection, AsyncSecClient
from qdrant_client.sec.client import ExportPages, PrivateCollection, SecClient
from qdrant_client.sec.filters import to_public_filter
from qdrant_client.sec.types import (
    CollectionInfo,
    Export,
    ExportStatus,
    KeyRotation,
    OperationInfo,
    PrivateHit,
    RecordInfo,
    Recovery,
    RetrieveResult,
    SearchHit,
    SearchQuery,
    SearchResult,
    SecRecord,
    WriteResult,
)

__all__ = [
    "AsyncExportPages",
    "AsyncPrivateCollection",
    "AsyncSecClient",
    "ClientCkksContext",
    "CollectionInfo",
    "Export",
    "ExportPages",
    "ExportStatus",
    "HeadFreshness",
    "KeyRotation",
    "LocalCkksEncryptor",
    "OperationInfo",
    "OwnerKeys",
    "PayloadSealer",
    "PrivateCollection",
    "PrivateHit",
    "RecordFreshness",
    "RecordInfo",
    "Recovery",
    "RetrieveResult",
    "SearchHit",
    "SearchQuery",
    "SearchResult",
    "SecClient",
    "SecError",
    "SecRecord",
    "WriteResult",
    "default_limits",
    "new_request_id",
    "private_index_advice",
    "private_params",
    "sha256_file",
    "to_public_filter",
]
