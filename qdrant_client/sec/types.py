"""Inputs and results of the qdrant-sec clients.

Results keep the signed documents they came from (manifests, receipts, export manifests) in
their wire form, so that they can be stored or handed to other tools as they are.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Union

import numpy as np

from qdrant_client.sec.filters import FilterLike

PublicValue = Union[bool, int, float, str]
Vector = Union[Sequence[float], np.ndarray]


@dataclass(frozen=True, eq=False)
class SecRecord:
    """A record to write.

    Args:
        id: logical id, 1 to 256 bytes of text.
        vector: the vector. Who gets to see it depends on the method the record is passed to:
            ``upsert`` sends it to the service, ``upsert_encrypted`` and private collections
            encrypt it here.
        public: values of public fields, stored in plaintext and usable in filters.
        protected: text that the service encrypts before it stores it (``managed_payload``).
        payload: bytes that this client encrypts under the owner's key (``client_ckks_storage``
            and private collections).
    """

    id: str
    vector: Vector = field(repr=False)
    public: Mapping[str, PublicValue] | None = None
    protected: Mapping[str, str] | None = field(default=None, repr=False)
    payload: bytes | None = field(default=None, repr=False)


@dataclass(frozen=True)
class CollectionInfo:
    """A collection as the service signed it."""

    collection_id: str
    display_name: str
    profile: str
    status: str
    dimension: int
    distance: str
    #: Data generation: grows with every write or delete. Reads and searches can pin it.
    revision: int
    #: Commit number, including the accesses to a private index.
    access_revision: int
    #: The security manifest.
    manifest: Mapping[str, Any] = field(repr=False)
    #: The whole ``CollectionView``, with its signatures.
    view: Mapping[str, Any] = field(repr=False)

    @classmethod
    def _of(cls, view: Mapping[str, Any]) -> "CollectionInfo":
        manifest, head = view["manifest"]["manifest"], view["head"]["head"]
        return cls(
            collection_id=manifest["collection_id"],
            display_name=manifest["display_name"],
            profile=manifest["profile"],
            status=view["status"],
            dimension=manifest["dimension"],
            distance=manifest["distance"],
            revision=head["data_generation"],
            access_revision=head["access_revision"],
            manifest=manifest,
            view=view,
        )


@dataclass(frozen=True)
class WriteResult:
    """A committed write or delete."""

    request_id: str
    #: Data generation after the commit.
    revision: int
    access_revision: int
    #: The signed receipt.
    receipt: Mapping[str, Any] = field(repr=False)

    @classmethod
    def _of(cls, signed: Mapping[str, Any]) -> "WriteResult":
        receipt = signed["receipt"]
        return cls(
            request_id=receipt["request_id"],
            revision=receipt["data_generation"],
            access_revision=receipt["access_revision"],
            receipt=signed,
        )


@dataclass(frozen=True)
class RecordInfo:
    """A stored record."""

    id: str
    #: Data generation of the write that made this version.
    revision: int
    public: Mapping[str, PublicValue]
    #: ``managed_payload`` only.
    vector: list[float] | None = field(repr=False)
    #: Decrypted text fields, with ``retrieve(decrypt=True)``.
    protected: Mapping[str, str] | None = field(repr=False)
    #: Decrypted client payload, with ``retrieve(owner=...)``.
    payload: bytes | None = field(repr=False)
    #: The whole ``RecordView``, with ciphertexts and the owner's signature.
    view: Mapping[str, Any] = field(repr=False)

    @classmethod
    def _of(cls, view: Mapping[str, Any], payload: bytes | None) -> "RecordInfo":
        return cls(
            id=view["logical_id"],
            revision=view["version_revision"],
            public=view["public"],
            vector=view["vector"],
            protected=view["protected"],
            payload=payload,
            view=view,
        )


@dataclass(frozen=True)
class RetrieveResult:
    records: list[RecordInfo]
    #: Requested ids without a record.
    missing: list[str]
    #: Data generation the records were read at.
    revision: int


@dataclass(frozen=True, eq=False)
class SearchQuery:
    """One search of ``search_batch``."""

    vector: Vector = field(repr=False)
    limit: int = 10
    filter: FilterLike | None = None
    with_public: bool = False


@dataclass(frozen=True)
class SearchHit:
    id: str
    score: float
    #: Public fields, with ``with_public=True``.
    public: Mapping[str, PublicValue] | None = None


@dataclass(frozen=True)
class SearchResult:
    hits: list[SearchHit]
    #: Data generation the result reflects.
    revision: int
    #: ``"authoritative"``, or ``"eventual"`` when the answer came from Qdrant.
    consistency: str
    #: Number of records scored (``trusted_ckks``).
    scanned: int | None

    @classmethod
    def _of(cls, response: Mapping[str, Any]) -> "SearchResult":
        return cls(
            hits=[
                SearchHit(id=h["logical_id"], score=h["score"], public=h["public"])
                for h in response["hits"]
            ],
            revision=response["applied_revision"],
            consistency=response["consistency"],
            scanned=response["scanned"],
        )


@dataclass(frozen=True)
class OperationInfo:
    """Outcome of a request, by its request id."""

    request_id: str
    operation: str
    #: ``"prepared"``, ``"committed"`` or ``"aborted"``.
    status: str
    acked: bool
    receipt: Mapping[str, Any] | None = field(repr=False)

    @classmethod
    def _of(cls, view: Mapping[str, Any]) -> "OperationInfo":
        return cls(
            request_id=view["request_id"],
            operation=view["operation"],
            status=view["status"],
            acked=view["acked"],
            receipt=view["receipt"],
        )


@dataclass(frozen=True)
class KeyRotation:
    key_id: str
    key_epoch: int
    rotated_records: int
    revision: int

    @classmethod
    def _of(cls, view: Mapping[str, Any]) -> "KeyRotation":
        return cls(
            key_id=view["key_id"],
            key_epoch=view["key_epoch"],
            rotated_records=view["rotated_records"],
            revision=view["data_generation"],
        )


@dataclass(frozen=True)
class Export:
    """A complete, verified export."""

    #: The signed export manifest.
    manifest: Mapping[str, Any]
    #: Records, or the encrypted buckets of a private index, in export order.
    items: list[Mapping[str, Any]] = field(repr=False)


@dataclass(frozen=True)
class ExportStatus:
    export_id: str
    collection_id: str
    #: ``"producing"``, ``"completed"`` or ``"aborted"``.
    status: str
    revision: int
    access_revision: int

    @classmethod
    def _of(cls, view: Mapping[str, Any]) -> "ExportStatus":
        return cls(
            export_id=view["export_id"],
            collection_id=view["collection_id"],
            status=view["status"],
            revision=view["data_generation"],
            access_revision=view["access_revision"],
        )


@dataclass(frozen=True)
class PrivateHit:
    """A hit of a private search. The service saw neither the query nor the hit."""

    id: str
    score: float
    payload: bytes | None = field(default=None, repr=False)

    @classmethod
    def _of(cls, hit: Mapping[str, Any]) -> "PrivateHit":
        return cls(id=hit["logical_id"], score=hit["score"], payload=hit["payload"])


@dataclass(frozen=True)
class Recovery:
    """What became of an interrupted private operation."""

    #: ``"clean"``, ``"aborted"``, ``"completed"`` or ``"refreshed"``.
    outcome: str
    request_id: str | None
    #: Result of the search, if a search was completed.
    hits: list[PrivateHit]

    @classmethod
    def _of(cls, recovery: Mapping[str, Any]) -> "Recovery":
        return cls(
            outcome=recovery["outcome"],
            request_id=recovery["request_id"],
            hits=[PrivateHit._of(h) for h in recovery["hits"]],
        )
