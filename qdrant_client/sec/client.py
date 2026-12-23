"""Synchronous client of the qdrant-sec v2 service."""

import os
import threading
from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from types import TracebackType
from typing import Any, Literal, Union

import numpy as np
import qdrant_sec as binding

from qdrant_client.http import models
from qdrant_client.sec.filters import FilterLike, to_public_filter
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
    Vector,
    WriteResult,
)

__all__ = ["ExportPages", "PrivateCollection", "SearchHit", "SecClient"]

FieldKind = Literal["keyword", "integer", "float", "bool"]
DistanceLike = Union[models.Distance, Literal["cosine", "dot"]]
PathLike = Union[str, "os.PathLike[str]"]


def _vector(vector: Vector) -> list[float]:
    if isinstance(vector, np.ndarray):
        if vector.ndim != 1:
            raise ValueError(f"a vector must have one dimension, got shape {vector.shape}")
        return vector.tolist()
    return [float(x) for x in vector]


def _distance(distance: DistanceLike) -> str:
    name = distance.value if isinstance(distance, models.Distance) else distance
    name = name.lower()
    if name not in ("cosine", "dot"):
        raise ValueError(f"qdrant-sec supports the cosine and dot distances, not {distance}")
    return name


def _public_fields(fields: Mapping[str, FieldKind] | None) -> list[dict[str, str]]:
    return [{"path": path, "kind": kind} for path, kind in (fields or {}).items()]


def _refuse(record: SecRecord, where: str, **fields: Any) -> None:
    given = [name for name, value in fields.items() if value is not None]
    if given:
        raise ValueError(f"{where} takes no {', '.join(given)} (record {record.id!r})")


class SecClient:
    """Client of the qdrant-sec v2 service (``/sec/v1``).

    Everything the service returns is checked before a method returns it: manifests, state
    heads, receipts and exports against the authority key, records of ``client_ckks_storage``
    against the owner's key. A failed check, like every other error, is a ``SecError`` with a
    stable ``code`` (``"INTEGRITY_VIOLATION"``, ``"STALE_REVISION"``, ...) and a ``message``.

    A request is retried with the same bytes under the same request id, so it is applied at
    most once. If the outcome is still unknown after the last attempt, the error code is
    ``"OUTCOME_PENDING"`` or ``"UNAVAILABLE"``; pass a ``request_id`` of your own
    (``new_request_id("import")``) to be able to ask ``get_operation`` for it later.

    Methods take the id of a collection (``CollectionInfo.collection_id``), never its display
    name. One client can be used from several threads.

    Args:
        url: base URL of the service, e.g. ``"https://sec.example.com"``.
        tenant_id: tenant of the token.
        token: bearer token.
        authority_key: public key of the service authority, as printed by
            ``qdrant-sec admin gen-authority-key``
            (``{"key_id": ..., "alg": "ed25519", "public_key": ...}``).
        trust_on_first_use: without an ``authority_key``, accept the key the service sends.
            This gives up protection against whoever runs the service; for development only.
        owner_keys: owners whose ``client_ckks_storage`` collections this client reads. A
            collection under another owner key is refused.
        head_freshness: file (or ``HeadFreshness``) that remembers the newest state of each
            collection, so that a rolled-back collection is noticed. One file per client.
        record_freshness: file (or ``RecordFreshness``) that remembers the owner's record
            versions, for ``client_ckks_storage``. Usually ``RecordFreshness.next_to(owner)``.
        ca_file: PEM file with the CA of the service, instead of the system's.
        allow_insecure_http: send the token over plain HTTP to a host that is not local.
        no_proxy: ignore the proxy settings of the environment.
        timeout: seconds for one attempt of a request.
        connect_timeout: seconds to connect.
        max_attempts: attempts per request, the first included.
        request_ttl: seconds for which the service accepts a write after it was made.
        max_response_bytes: larger responses are refused with ``"LIMIT_EXCEEDED"``.
    """

    def __init__(
        self,
        url: str,
        *,
        tenant_id: str,
        token: str | None = None,
        authority_key: Mapping[str, str] | None = None,
        trust_on_first_use: bool = False,
        owner_keys: Sequence[Union[binding.OwnerKeys, Mapping[str, str]]] = (),
        head_freshness: Union[PathLike, binding.HeadFreshness, None] = None,
        record_freshness: Union[PathLike, binding.RecordFreshness, None] = None,
        ca_file: PathLike | None = None,
        allow_insecure_http: bool = False,
        no_proxy: bool = False,
        timeout: float | None = None,
        connect_timeout: float | None = None,
        max_attempts: int | None = None,
        request_ttl: float | None = None,
        max_response_bytes: int | None = None,
    ) -> None:
        if isinstance(head_freshness, (str, os.PathLike)):
            head_freshness = binding.HeadFreshness(Path(head_freshness))
        if isinstance(record_freshness, (str, os.PathLike)):
            record_freshness = binding.RecordFreshness(Path(record_freshness))
        self._tenant_id = tenant_id
        self._authority_key = dict(authority_key) if authority_key is not None else None
        self._raw = binding.Client(
            url,
            token=token,
            authority_key=self._authority_key,
            trust_on_first_use=trust_on_first_use,
            no_proxy=no_proxy,
            ca_file=None if ca_file is None else os.fspath(ca_file),
            allow_insecure_http=allow_insecure_http,
            owner_keys=[
                k.signing_key_ref() if isinstance(k, binding.OwnerKeys) else dict(k)
                for k in owner_keys
            ],
            record_freshness=record_freshness,
            head_freshness=head_freshness,
            timeout_ms=_millis(timeout),
            connect_timeout_ms=_millis(connect_timeout),
            max_attempts=max_attempts,
            request_ttl_ms=_millis(request_ttl),
            max_response_bytes=max_response_bytes,
        )

    @property
    def tenant_id(self) -> str:
        return self._tenant_id

    @property
    def raw(self) -> binding.Client:
        """The ``qdrant_sec.Client`` underneath, which takes and returns wire JSON."""
        return self._raw

    def capabilities(self) -> dict[str, Any]:
        """What the service supports: profiles, limits, managed keys and CKKS contexts."""
        return self._raw.capabilities()

    # Collections

    def create_managed_collection(
        self,
        display_name: str,
        size: int,
        distance: DistanceLike,
        *,
        public_fields: Mapping[str, FieldKind] | None = None,
        limits: Mapping[str, int] | None = None,
        key_id: str | None = None,
        records: Sequence[SecRecord] | None = None,
        source: Mapping[str, Any] | None = None,
        request_id: str | None = None,
    ) -> CollectionInfo:
        """Create a ``managed_payload`` collection.

        The service encrypts the ``protected`` text of the records with its own keys and lets
        Qdrant search the plaintext vectors. That protects the text against whoever reads the
        storage, but not against the service, and not the vectors.

        Args:
            display_name: name for people; letters, digits, ``.``, ``_`` and ``-``.
            size: dimension of the vectors.
            distance: cosine or dot.
            public_fields: names and kinds of the fields that are stored in plaintext and can be
                used in filters.
            limits: limits of the collection, see ``default_limits()``.
            key_id: managed key to use, if the service has more than one.
            records: create the collection with these records, in one step (an import).
            source: signed manifest of the export the ``records`` came from, kept as lineage.
            request_id: idempotency key.
        """
        capabilities = self.capabilities()
        key_id, key_epoch = _managed_key(capabilities, key_id)
        manifest = binding.managed_manifest(
            self._authority(capabilities),
            key_id,
            key_epoch,
            self._tenant_id,
            display_name,
            size,
            _distance(distance),
            public_fields=_public_fields(public_fields),
            limits=_optional(limits),
        )
        writes = None if records is None else [_managed_record(r) for r in records]
        return self._create(manifest, None, writes, source, request_id)

    def create_trusted_ckks_collection(
        self,
        display_name: str,
        size: int,
        distance: DistanceLike,
        *,
        owner: binding.OwnerKeys | None = None,
        plaintext_ingest: bool = True,
        result_mask: bool = True,
        ckks_profile: str | None = None,
        public_fields: Mapping[str, FieldKind] | None = None,
        limits: Mapping[str, int] | None = None,
        key_id: str | None = None,
        records: Sequence[SecRecord] | None = None,
        source: Mapping[str, Any] | None = None,
        request_id: str | None = None,
    ) -> CollectionInfo:
        """Create a ``trusted_ckks`` collection.

        The vectors are stored as CKKS ciphertexts and searched without decrypting them. That
        protects against whoever reads the storage. The service holds the secret key and sees
        the scores and the hits, so it has to be trusted.

        Args:
            display_name: name for people; letters, digits, ``.``, ``_`` and ``-``.
            size: dimension of the vectors.
            distance: cosine or dot.
            owner: may write vectors and send queries that were encrypted at the client
                (``upsert_encrypted``, ``search_encrypted``).
            plaintext_ingest: the service accepts plaintext vectors and encrypts them.
            result_mask: the service adds a mask before it decrypts a score.
            ckks_profile: name of the CKKS context, if the service has more than one.
            public_fields, limits, key_id, records, source, request_id: see
                ``create_managed_collection``.
        """
        capabilities = self.capabilities()
        key_id, key_epoch = _managed_key(capabilities, key_id)
        manifest = binding.trusted_ckks_manifest(
            self._authority(capabilities),
            key_id,
            key_epoch,
            _ckks_context(capabilities, ckks_profile),
            self._tenant_id,
            display_name,
            size,
            _distance(distance),
            owner=owner,
            plaintext_ingest=plaintext_ingest,
            result_mask=result_mask,
            public_fields=_public_fields(public_fields),
            limits=_optional(limits),
        )
        writes = None if records is None else [_trusted_record(r) for r in records]
        return self._create(manifest, None, writes, source, request_id)

    def create_client_ckks_collection(
        self,
        owner: binding.OwnerKeys,
        context: binding.ClientCkksContext,
        display_name: str,
        size: int,
        distance: DistanceLike,
        *,
        public_fields: Mapping[str, FieldKind] | None = None,
        limits: Mapping[str, int] | None = None,
        request_id: str | None = None,
    ) -> CollectionInfo:
        """Create a ``client_ckks_storage`` collection, signed by ``owner``.

        Vectors and payloads are encrypted here (``upsert_encrypted``) under keys that the
        service never gets. The service stores and returns the ciphertexts; it cannot search
        them.

        Args:
            owner: keys of the owner.
            context: public half of the owner's CKKS context.
            display_name: name for people; letters, digits, ``.``, ``_`` and ``-``.
            size: dimension of the vectors.
            distance: cosine or dot.
            public_fields, limits, request_id: see ``create_managed_collection``.
        """
        signed = binding.client_ckks_manifest(
            owner,
            context,
            self._tenant_id,
            display_name,
            size,
            _distance(distance),
            public_fields=_public_fields(public_fields),
            limits=_optional(limits),
        )
        return self._create(signed["manifest"], signed["signature"], None, None, request_id)

    def create_private_collection(
        self,
        owner: binding.OwnerKeys,
        display_name: str,
        size: int,
        distance: DistanceLike,
        *,
        capacity: int,
        state_dir: PathLike,
        max_payload_bytes: int = 0,
        limit: int = 10,
        ids_hidden: bool = True,
        params: Mapping[str, Any] | None = None,
        limits: Mapping[str, int] | None = None,
    ) -> "PrivateCollection":
        """Create a private collection, signed by ``owner``, and open it.

        The index is searched here. The service only moves encrypted buckets: it sees their
        number, size and time, but not the records, the queries or the hits.

        Args:
            owner: keys of the owner.
            display_name: name for people; letters, digits, ``.``, ``_`` and ``-``.
            size: dimension of the vectors.
            distance: cosine or dot.
            capacity: largest number of records.
            state_dir: directory for the checkpoint of the private index. It belongs to this
                collection and to one open ``PrivateCollection`` at a time. Back it up together
                with the owner's key file: the collection cannot be opened without it.
            max_payload_bytes: largest payload of a record.
            limit: largest ``limit`` of a search. Every search costs as much as one for this
                many results.
            ids_hidden: promise in the manifest that the service never learns the ids of hits
                (``private_ann_ids_hidden``). Without it (``private_ann_ids_visible``) a future
                version may reveal them; the present one does not.
            params: index parameters instead of the recommended ones (``private_params``).
            limits: limits of the collection, see ``default_limits()``.
        """
        if params is None:
            params = binding.private_params(
                capacity, size, max_payload_bytes=max_payload_bytes, fixed_result_k=limit
            )
        signed = binding.private_manifest(
            owner,
            self._tenant_id,
            display_name,
            size,
            _distance(distance),
            dict(params),
            ids_hidden=ids_hidden,
            client_payloads=max_payload_bytes > 0,
            limits=_optional(limits),
        )
        return PrivateCollection(
            binding.PrivateCollection.create(self._raw, owner, signed, Path(state_dir))
        )

    def open_private_collection(
        self, owner: binding.OwnerKeys, collection_id: str, *, state_dir: PathLike
    ) -> "PrivateCollection":
        """Open a private collection from its checkpoint in ``state_dir``.

        An operation that was interrupted is finished first; ``take_recovered`` says how.
        """
        return PrivateCollection(
            binding.PrivateCollection.open(self._raw, owner, collection_id, Path(state_dir))
        )

    def get_collection(self, collection_id: str) -> CollectionInfo:
        """The manifest and current state of a collection."""
        return CollectionInfo._of(self._raw.get_collection(collection_id))

    def delete_collection(self, collection_id: str, *, request_id: str | None = None) -> None:
        """Delete a collection."""
        self._raw.delete_collection(collection_id, request_id)

    def rotate_key(self, collection_id: str, *, request_id: str | None = None) -> KeyRotation:
        """Encrypt a ``managed_payload`` collection again under the newest epoch of its key.

        An interrupted rotation goes on when it is called again with the same ``request_id``.
        """
        return KeyRotation._of(self._raw.rotate_key(collection_id, request_id))

    # Records

    def upsert(
        self,
        collection_id: str,
        records: Sequence[SecRecord],
        *,
        expected_access_revision: int | None = None,
        request_id: str | None = None,
    ) -> WriteResult:
        """Write records whose vectors the service may see.

        For ``managed_payload`` and for ``trusted_ckks`` with plaintext ingest. All records are
        written, or none.

        Args:
            collection_id: id of the collection.
            records: at most ``max_batch_records`` of the collection's limits.
            expected_access_revision: write only if this is still the ``access_revision`` of the
                collection, else fail with ``"STALE_REVISION"``.
            request_id: idempotency key.
        """
        profile = self.get_collection(collection_id).profile
        if profile == "managed_payload":
            writes = [_managed_record(r) for r in records]
        elif profile == "trusted_ckks":
            writes = [_trusted_record(r) for r in records]
        else:
            raise ValueError(f"the service must not see the vectors of a {profile} collection")
        return self._write(collection_id, writes, expected_access_revision, request_id)

    def upsert_encrypted(
        self,
        collection_id: str,
        records: Sequence[SecRecord],
        *,
        owner: binding.OwnerKeys,
        encryptor: binding.LocalCkksEncryptor,
        expected_access_revision: int | None = None,
        request_id: str | None = None,
    ) -> WriteResult:
        """Encrypt the vectors and payloads of records here, sign the records and write them.

        For ``client_ckks_storage`` and for ``trusted_ckks`` collections with an owner.

        Args:
            collection_id: id of the collection.
            records: at most ``max_batch_records`` of the collection's limits.
            owner: keys of the collection's owner.
            encryptor: worker that encrypts under the collection's CKKS context.
            expected_access_revision: see ``upsert``. For ``client_ckks_storage`` the service
                insists on one; the default is the current one.
            request_id: idempotency key.
        """
        info = self.get_collection(collection_id)
        for r in records:
            _refuse(r, "a client-encrypted record", protected=r.protected)
        ciphertexts = encryptor.encrypt_for(info.manifest, [_vector(r.vector) for r in records])
        payloads: dict[int, Any] = {}
        with_payload = [i for i, r in enumerate(records) if r.payload is not None]
        if with_payload:
            sealed = binding.PayloadSealer(owner, info.manifest).seal_many(
                [(records[i].id, records[i].payload) for i in with_payload]
            )
            payloads = dict(zip(with_payload, sealed))
        writes = [
            binding.ckks_record(
                owner, info.manifest, r.id, ciphertext, payloads.get(i), _optional(r.public)
            )
            for i, (r, ciphertext) in enumerate(zip(records, ciphertexts))
        ]
        return self._write(
            collection_id, writes, _expected(info, expected_access_revision), request_id
        )

    def retrieve(
        self,
        collection_id: str,
        ids: Sequence[str],
        *,
        decrypt: bool = False,
        owner: binding.OwnerKeys | None = None,
        revision: int | None = None,
    ) -> RetrieveResult:
        """Read records by id.

        Args:
            collection_id: id of the collection.
            ids: ids of the records.
            decrypt: let the service decrypt the ``protected`` text (``managed_payload``; the
                token needs the ``managed_decrypt`` permission).
            owner: decrypt the client payloads here with these keys.
            revision: read at this revision instead of the current one.
        """
        if not ids:
            # The service takes no empty batch, but the ids may be those of a search without hits.
            current = self.get_collection(collection_id).revision
            return RetrieveResult([], [], current if revision is None else revision)
        response = self._raw.get_records(
            collection_id,
            {
                "tenant_id": self._tenant_id,
                "ids": list(ids),
                "revision": revision,
                "decrypt": decrypt,
            },
        )
        views = response["records"]
        payloads: dict[str, bytes] = {}
        if owner is not None and any(v["client_payload"] is not None for v in views):
            manifest = self.get_collection(collection_id).manifest
            sealer = binding.PayloadSealer(owner, manifest)
            for v in views:
                if v["client_payload"] is not None:
                    payloads[v["logical_id"]] = sealer.open(v["logical_id"], v["client_payload"])
        return RetrieveResult(
            records=[RecordInfo._of(v, payloads.get(v["logical_id"])) for v in views],
            missing=response["missing"],
            revision=response["data_generation"],
        )

    def delete(
        self,
        collection_id: str,
        ids: Sequence[str],
        *,
        expected_access_revision: int | None = None,
        request_id: str | None = None,
    ) -> WriteResult:
        """Delete records by id. Ids without a record are ignored.

        ``expected_access_revision`` and ``request_id`` are those of ``upsert_encrypted``.
        """
        expected = _expected(self.get_collection(collection_id), expected_access_revision)
        meta = self._raw.meta(collection_id, request_id=request_id, expected_revision=expected)
        return WriteResult._of(self._raw.delete_records({"meta": meta, "ids": list(ids)}))

    # Search

    def search(
        self,
        collection_id: str,
        vector: Vector,
        limit: int = 10,
        *,
        filter: FilterLike | None = None,
        with_public: bool = False,
        revision: int | None = None,
        request_id: str | None = None,
    ) -> SearchResult:
        """Search with a plaintext query vector (``managed_payload``, ``trusted_ckks``).

        ``managed_payload`` collections are searched in Qdrant, which follows the writes with a
        short delay: ``SearchResult.revision`` tells which write the result includes.

        Args:
            collection_id: id of the collection.
            vector: query vector.
            limit: number of hits.
            filter: condition on public fields, as a Qdrant filter or in wire form; see
                ``to_public_filter``.
            with_public: return the public fields of the hits.
            revision: search this revision instead of the current one (``trusted_ckks``).
            request_id: id of the search in the audit log.
        """
        query = SearchQuery(vector, limit, filter, with_public)
        request = self._search_request(query, revision, request_id)
        return SearchResult._of(self._raw.search(collection_id, request))

    def search_batch(
        self,
        collection_id: str,
        queries: Sequence[SearchQuery],
        *,
        revision: int | None = None,
    ) -> list[SearchResult]:
        """Up to 32 searches of the same revision in one pass (``trusted_ckks``).

        Each query is answered as a search of its own would be, but the collection is scanned
        once.
        """
        response = self._raw.search_batch(
            collection_id,
            {
                "tenant_id": self._tenant_id,
                "searches": [self._search_request(q, revision, None) for q in queries],
            },
        )
        return [SearchResult._of(r) for r in response["results"]]

    def search_encrypted(
        self,
        collection_id: str,
        vector: Vector,
        limit: int = 10,
        *,
        owner: binding.OwnerKeys,
        encryptor: binding.LocalCkksEncryptor,
        filter: FilterLike | None = None,
        with_public: bool = False,
        revision: int | None = None,
        validity: float | None = None,
        request_id: str | None = None,
    ) -> SearchResult:
        """Search a ``trusted_ckks`` collection with a query vector that is encrypted here.

        The owner signs the query with everything that decides what it may reveal (``limit``,
        ``filter``, ``with_public``, ``revision``). The service accepts it once.

        Args:
            collection_id: id of the collection.
            vector: query vector.
            limit: number of hits.
            owner: keys of the collection's owner.
            encryptor: worker that encrypts under the collection's CKKS context.
            filter, with_public, revision, request_id: see ``search``.
            validity: seconds until the signed query expires.
        """
        manifest = self.get_collection(collection_id).manifest
        [ciphertext] = encryptor.encrypt_for(manifest, [_vector(vector)])
        request = owner.ckks_search_request(
            manifest,
            ciphertext,
            limit,
            request_id=request_id,
            filter=to_public_filter(filter),
            with_public=with_public,
            revision=revision,
            validity_ms=_millis(validity),
        )
        return SearchResult._of(self._raw.search(collection_id, request))

    # Local encryption

    def ckks_encryptor(
        self,
        worker: PathLike,
        worker_sha256: str,
        collection_id: str,
        *,
        work_dir: PathLike,
    ) -> binding.LocalCkksEncryptor:
        """Start an encryptor for a ``trusted_ckks`` collection.

        The public CKKS material comes from the service and is checked against the context
        digest in the collection's manifest. For ``client_ckks_storage`` use
        ``LocalCkksEncryptor.start`` or ``from_client_context`` with the owner's context.

        Args:
            worker: the ``openfhe-ckks-worker`` executable.
            worker_sha256: its expected digest, from a source you trust; it is not run otherwise.
            collection_id: id of the collection.
            work_dir: directory for the public material.
        """
        manifest = self.get_collection(collection_id).manifest
        context, digest = manifest["ckks"], manifest["context_digest"]
        if context is None or manifest["profile"] != "trusted_ckks":
            raise ValueError("ckks_encryptor needs a trusted_ckks collection")
        return binding.LocalCkksEncryptor.from_public_material(
            Path(worker),
            worker_sha256,
            Path(work_dir),
            context["profile_name"],
            self._raw.ckks_public(digest),
            digest,
        )

    # Exports and operations

    def export(
        self, collection_id: str, *, revision: int | None = None, request_id: str | None = None
    ) -> Export:
        """Export a collection, encrypted as it is stored. Checked to be complete.

        Everything is held in memory; see ``export_pages`` for large collections.
        """
        exported = self._raw.export_all(collection_id, request_id, revision)
        return Export(manifest=exported["manifest"], items=exported["items"])

    def export_pages(
        self, collection_id: str, *, revision: int | None = None, request_id: str | None = None
    ) -> "ExportPages":
        """Export a collection in pages.

        >>> with client.export_pages(collection_id) as pages:      # doctest: +SKIP
        ...     for items in pages:
        ...         store(items)

        What was read is complete and what the service signed only once the ``with`` block was
        left without an error. A private collection cannot be searched during its export.
        """
        return ExportPages(self._raw.paged_export(collection_id, request_id, revision))

    def get_export(self, collection_id: str, export_id: str) -> ExportStatus:
        """The status of an export."""
        return ExportStatus._of(self._raw.get_export(collection_id, export_id))

    def get_operation(self, request_id: str, collection_id: str | None = None) -> OperationInfo:
        """What became of a request. ``"NOT_FOUND"`` if the service has not committed it."""
        return OperationInfo._of(self._raw.get_operation(request_id, collection_id))

    # Helpers

    def _authority(self, capabilities: Mapping[str, Any]) -> Mapping[str, str]:
        return self._authority_key or capabilities["authority_key"]

    def _create(
        self,
        manifest: Mapping[str, Any],
        signature: Mapping[str, Any] | None,
        records: list[Any] | None,
        source: Mapping[str, Any] | None,
        request_id: str | None,
    ) -> CollectionInfo:
        request: dict[str, Any] = {
            "request_id": request_id or binding.new_request_id("create"),
            "manifest": manifest,
            "owner_signature": signature,
        }
        if records is None:
            if source is not None:
                raise ValueError("`source` needs `records`")
            return CollectionInfo._of(self._raw.create_collection(request))
        view = self._raw.import_collection({**request, "records": records, "source": source})
        return CollectionInfo._of(view["collection"])

    def _write(
        self,
        collection_id: str,
        records: list[Any],
        expected_access_revision: int | None,
        request_id: str | None,
    ) -> WriteResult:
        meta = self._raw.meta(
            collection_id, request_id=request_id, expected_revision=expected_access_revision
        )
        return WriteResult._of(self._raw.write_records({"meta": meta, "records": records}))

    def _search_request(
        self, query: SearchQuery, revision: int | None, request_id: str | None
    ) -> dict[str, Any]:
        return {
            "tenant_id": self._tenant_id,
            "request_id": request_id or binding.new_request_id("search"),
            "query": {"vector": _vector(query.vector)},
            "filter": to_public_filter(query.filter),
            "limit": query.limit,
            "with_public": query.with_public,
            "revision": revision,
        }


class ExportPages:
    """A running export: a context manager and an iterator over lists of items.

    Leaving the ``with`` block checks that every item was read and matches the signed
    manifest, and releases the export. Leaving it with an exception, or before the last page,
    gives the export up.
    """

    def __init__(self, inner: binding.PagedExport) -> None:
        self._inner = inner
        self._lock = threading.Lock()
        self._manifest: Mapping[str, Any] = inner.manifest()
        self._export_id: str = inner.export_id
        self._ended = False

    @property
    def export_id(self) -> str:
        return self._export_id

    @property
    def manifest(self) -> Mapping[str, Any]:
        """The signed export manifest."""
        return self._manifest

    def next_page(self) -> list[Mapping[str, Any]] | None:
        """The next items, or ``None`` after the last ones."""
        with self._lock:
            return self._inner.next_page()

    def finish(self) -> Mapping[str, Any]:
        """Check that the export is complete and release it. Returns its signed manifest."""
        with self._lock:
            self._ended = True
            return self._inner.finish()

    def abort(self) -> None:
        """Give the export up."""
        with self._lock:
            self._ended = True
            self._inner.abort()

    def __iter__(self) -> Iterator[list[Mapping[str, Any]]]:
        while (items := self.next_page()) is not None:
            yield items

    def __enter__(self) -> "ExportPages":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        if self._ended:
            return
        if exc is None:
            self.finish()
            return
        try:
            self.abort()
        except binding.SecError:
            pass  # The lease of the export runs out by itself; the caller needs `exc`.


class PrivateCollection:
    """An open private collection (``create_private_collection``, ``open_private_collection``).

    A result is returned only after the receipt of its access was checked and the checkpoint
    in the state directory was replaced, so a crash at any point can be recovered from. Calls
    from several threads run one after the other.
    """

    def __init__(self, inner: binding.PrivateCollection) -> None:
        self._inner = inner
        self._lock = threading.Lock()
        self._collection_id: str = inner.collection_id
        self._manifest: Mapping[str, Any] = inner.manifest()

    @property
    def collection_id(self) -> str:
        return self._collection_id

    @property
    def manifest(self) -> Mapping[str, Any]:
        """The manifest signed by the owner."""
        return self._manifest

    @property
    def access_revision(self) -> int | None:
        """Commit number of the checkpoint; ``None`` before ``bulk_build``."""
        with self._lock:
            return self._inner.access_revision

    @property
    def recovery_pending(self) -> bool:
        """An interrupted operation must be finished (``recover``) before the next search."""
        with self._lock:
            return self._inner.recovery_pending

    def bulk_build(self, records: Iterable[SecRecord]) -> WriteResult:
        """Build the index from all records. Possible once, on a new collection."""
        items = []
        for r in records:
            _refuse(r, "a private record", public=r.public, protected=r.protected)
            items.append((r.id, _vector(r.vector), r.payload))
        with self._lock:
            return WriteResult._of(self._inner.bulk_build(items))

    def search(self, vector: Vector, limit: int = 10) -> list[PrivateHit]:
        """The nearest records, best first."""
        query = _vector(vector)
        with self._lock:
            return [PrivateHit._of(h) for h in self._inner.search(query, limit)]

    def recover(self) -> Recovery:
        """Finish an interrupted operation."""
        with self._lock:
            return Recovery._of(self._inner.recover())

    def take_recovered(self) -> Recovery | None:
        """What opening the collection recovered; ``None`` if nothing, or if asked before."""
        with self._lock:
            recovery = self._inner.take_recovered()
        return None if recovery is None else Recovery._of(recovery)

    def check_head(self) -> None:
        """Compare the checkpoint with the service.

        Raises:
            SecError: ``"STALE_REVISION"`` if another client went ahead,
                ``"INTEGRITY_VIOLATION"`` if the service went back or shows another history.
        """
        with self._lock:
            self._inner.check_head()

    def abandon_unresolved(self) -> int:
        """Give up operations that cannot be finished, e.g. because the journal was lost.

        Returns how many there were. The next search first re-randomizes what they revealed.
        """
        with self._lock:
            return self._inner.abandon_unresolved()["abandoned"]

    def close(self) -> None:
        """Release the state directory."""
        with self._lock:
            self._inner.close()

    def __enter__(self) -> "PrivateCollection":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()


def _managed_record(r: SecRecord) -> Any:
    _refuse(r, "a managed_payload record", payload=r.payload)
    return binding.managed_record(
        r.id, _vector(r.vector), _optional(r.protected), _optional(r.public)
    )


def _trusted_record(r: SecRecord) -> Any:
    _refuse(r, "a trusted_ckks record", protected=r.protected, payload=r.payload)
    return binding.trusted_record(r.id, _vector(r.vector), _optional(r.public))


def _expected(info: CollectionInfo, given: int | None) -> int | None:
    """The service does not take client_ckks_storage changes without an expected revision."""
    if given is None and info.profile == "client_ckks_storage":
        return info.access_revision
    return given


def _optional(mapping: Mapping[str, Any] | None) -> dict[str, Any] | None:
    return None if mapping is None else dict(mapping)


def _millis(seconds: float | None) -> int | None:
    return None if seconds is None else round(seconds * 1000)


def _managed_key(capabilities: Mapping[str, Any], key_id: str | None) -> tuple[str, int]:
    """The key (the only one, unless named) and its newest epoch."""
    epochs: dict[str, int] = {}
    for key in capabilities["managed_keys"]:
        epochs[key["key_id"]] = max(key["key_epoch"], epochs.get(key["key_id"], 0))
    return _choose(epochs, key_id, "managed key", "key_id")


def _ckks_context(capabilities: Mapping[str, Any], profile: str | None) -> Any:
    contexts = {c["profile_name"]: c for c in capabilities["ckks_profiles"]}
    return _choose(contexts, profile, "CKKS context", "ckks_profile")[1]


def _choose(
    offered: Mapping[str, Any], name: str | None, what: str, argument: str
) -> tuple[str, Any]:
    if name is None and len(offered) == 1:
        [name] = offered
    if name is None or name not in offered:
        names = ", ".join(sorted(offered)) or "none"
        raise ValueError(f"choose a {what} with `{argument}`; the service offers: {names}")
    return name, offered[name]
