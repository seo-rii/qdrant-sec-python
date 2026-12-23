"""Asyncio client of the qdrant-sec v2 service."""

import asyncio
import threading
from collections.abc import AsyncIterator, Iterable, Mapping, Sequence
from types import TracebackType
from typing import Any

import qdrant_sec as binding

from qdrant_client.sec.client import (
    DistanceLike,
    ExportPages,
    FieldKind,
    PathLike,
    PrivateCollection,
    SecClient,
)
from qdrant_client.sec.filters import FilterLike
from qdrant_client.sec.types import (
    CollectionInfo,
    Export,
    ExportStatus,
    KeyRotation,
    OperationInfo,
    PrivateHit,
    Recovery,
    RetrieveResult,
    SearchQuery,
    SearchResult,
    SecRecord,
    Vector,
    WriteResult,
)

__all__ = ["AsyncExportPages", "AsyncPrivateCollection", "AsyncSecClient"]


class AsyncSecClient:
    """``SecClient`` for asyncio: the same arguments, methods and results.

    The binding releases the GIL while it works, so every call runs in a worker thread of the
    event loop's default executor and other tasks go on. Cancelling a call stops waiting for
    it but does not take the request back; ``get_operation`` tells what became of it.
    """

    def __init__(self, url: str, *, tenant_id: str, **options: Any) -> None:
        self._sync = SecClient(url, tenant_id=tenant_id, **options)

    @property
    def tenant_id(self) -> str:
        return self._sync.tenant_id

    @property
    def sync(self) -> SecClient:
        """The synchronous client underneath."""
        return self._sync

    async def capabilities(self) -> dict[str, Any]:
        """See ``SecClient.capabilities``."""
        return await asyncio.to_thread(self._sync.capabilities)

    async def create_managed_collection(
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
        """See ``SecClient.create_managed_collection``."""
        return await asyncio.to_thread(
            self._sync.create_managed_collection,
            display_name,
            size,
            distance,
            public_fields=public_fields,
            limits=limits,
            key_id=key_id,
            records=records,
            source=source,
            request_id=request_id,
        )

    async def create_trusted_ckks_collection(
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
        """See ``SecClient.create_trusted_ckks_collection``."""
        return await asyncio.to_thread(
            self._sync.create_trusted_ckks_collection,
            display_name,
            size,
            distance,
            owner=owner,
            plaintext_ingest=plaintext_ingest,
            result_mask=result_mask,
            ckks_profile=ckks_profile,
            public_fields=public_fields,
            limits=limits,
            key_id=key_id,
            records=records,
            source=source,
            request_id=request_id,
        )

    async def create_client_ckks_collection(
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
        """See ``SecClient.create_client_ckks_collection``."""
        return await asyncio.to_thread(
            self._sync.create_client_ckks_collection,
            owner,
            context,
            display_name,
            size,
            distance,
            public_fields=public_fields,
            limits=limits,
            request_id=request_id,
        )

    async def create_private_collection(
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
    ) -> "AsyncPrivateCollection":
        """See ``SecClient.create_private_collection``."""
        collection = await asyncio.to_thread(
            self._sync.create_private_collection,
            owner,
            display_name,
            size,
            distance,
            capacity=capacity,
            state_dir=state_dir,
            max_payload_bytes=max_payload_bytes,
            limit=limit,
            ids_hidden=ids_hidden,
            params=params,
            limits=limits,
        )
        return AsyncPrivateCollection(collection)

    async def open_private_collection(
        self, owner: binding.OwnerKeys, collection_id: str, *, state_dir: PathLike
    ) -> "AsyncPrivateCollection":
        """See ``SecClient.open_private_collection``."""
        collection = await asyncio.to_thread(
            self._sync.open_private_collection, owner, collection_id, state_dir=state_dir
        )
        return AsyncPrivateCollection(collection)

    async def get_collection(self, collection_id: str) -> CollectionInfo:
        """See ``SecClient.get_collection``."""
        return await asyncio.to_thread(self._sync.get_collection, collection_id)

    async def delete_collection(
        self, collection_id: str, *, request_id: str | None = None
    ) -> None:
        """See ``SecClient.delete_collection``."""
        await asyncio.to_thread(self._sync.delete_collection, collection_id, request_id=request_id)

    async def rotate_key(
        self, collection_id: str, *, request_id: str | None = None
    ) -> KeyRotation:
        """See ``SecClient.rotate_key``."""
        return await asyncio.to_thread(self._sync.rotate_key, collection_id, request_id=request_id)

    async def upsert(
        self,
        collection_id: str,
        records: Sequence[SecRecord],
        *,
        expected_access_revision: int | None = None,
        request_id: str | None = None,
    ) -> WriteResult:
        """See ``SecClient.upsert``."""
        return await asyncio.to_thread(
            self._sync.upsert,
            collection_id,
            records,
            expected_access_revision=expected_access_revision,
            request_id=request_id,
        )

    async def upsert_encrypted(
        self,
        collection_id: str,
        records: Sequence[SecRecord],
        *,
        owner: binding.OwnerKeys,
        encryptor: binding.LocalCkksEncryptor,
        expected_access_revision: int | None = None,
        request_id: str | None = None,
    ) -> WriteResult:
        """See ``SecClient.upsert_encrypted``."""
        return await asyncio.to_thread(
            self._sync.upsert_encrypted,
            collection_id,
            records,
            owner=owner,
            encryptor=encryptor,
            expected_access_revision=expected_access_revision,
            request_id=request_id,
        )

    async def retrieve(
        self,
        collection_id: str,
        ids: Sequence[str],
        *,
        decrypt: bool = False,
        owner: binding.OwnerKeys | None = None,
        revision: int | None = None,
    ) -> RetrieveResult:
        """See ``SecClient.retrieve``."""
        return await asyncio.to_thread(
            self._sync.retrieve,
            collection_id,
            ids,
            decrypt=decrypt,
            owner=owner,
            revision=revision,
        )

    async def delete(
        self,
        collection_id: str,
        ids: Sequence[str],
        *,
        expected_access_revision: int | None = None,
        request_id: str | None = None,
    ) -> WriteResult:
        """See ``SecClient.delete``."""
        return await asyncio.to_thread(
            self._sync.delete,
            collection_id,
            ids,
            expected_access_revision=expected_access_revision,
            request_id=request_id,
        )

    async def search(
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
        """See ``SecClient.search``."""
        return await asyncio.to_thread(
            self._sync.search,
            collection_id,
            vector,
            limit,
            filter=filter,
            with_public=with_public,
            revision=revision,
            request_id=request_id,
        )

    async def search_batch(
        self,
        collection_id: str,
        queries: Sequence[SearchQuery],
        *,
        revision: int | None = None,
    ) -> list[SearchResult]:
        """See ``SecClient.search_batch``."""
        return await asyncio.to_thread(
            self._sync.search_batch, collection_id, queries, revision=revision
        )

    async def search_encrypted(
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
        """See ``SecClient.search_encrypted``."""
        return await asyncio.to_thread(
            self._sync.search_encrypted,
            collection_id,
            vector,
            limit,
            owner=owner,
            encryptor=encryptor,
            filter=filter,
            with_public=with_public,
            revision=revision,
            validity=validity,
            request_id=request_id,
        )

    async def ckks_encryptor(
        self,
        worker: PathLike,
        worker_sha256: str,
        collection_id: str,
        *,
        work_dir: PathLike,
    ) -> binding.LocalCkksEncryptor:
        """See ``SecClient.ckks_encryptor``."""
        return await asyncio.to_thread(
            self._sync.ckks_encryptor, worker, worker_sha256, collection_id, work_dir=work_dir
        )

    async def export(
        self, collection_id: str, *, revision: int | None = None, request_id: str | None = None
    ) -> Export:
        """See ``SecClient.export``."""
        return await asyncio.to_thread(
            self._sync.export, collection_id, revision=revision, request_id=request_id
        )

    def export_pages(
        self, collection_id: str, *, revision: int | None = None, request_id: str | None = None
    ) -> "AsyncExportPages":
        """See ``SecClient.export_pages``. The export starts when the block is entered.

        >>> async with client.export_pages(collection_id) as pages:      # doctest: +SKIP
        ...     async for items in pages:
        ...         store(items)
        """
        return AsyncExportPages(self._sync, collection_id, revision, request_id)

    async def get_export(self, collection_id: str, export_id: str) -> ExportStatus:
        """See ``SecClient.get_export``."""
        return await asyncio.to_thread(self._sync.get_export, collection_id, export_id)

    async def get_operation(
        self, request_id: str, collection_id: str | None = None
    ) -> OperationInfo:
        """See ``SecClient.get_operation``."""
        return await asyncio.to_thread(self._sync.get_operation, request_id, collection_id)


class AsyncExportPages:
    """``ExportPages`` for asyncio: an async context manager and async iterator."""

    def __init__(
        self,
        client: SecClient,
        collection_id: str,
        revision: int | None,
        request_id: str | None,
    ) -> None:
        self._client = client
        self._collection_id = collection_id
        self._revision = revision
        self._request_id = request_id
        self._pages: ExportPages | None = None

    def _entered(self) -> ExportPages:
        if self._pages is None:
            raise RuntimeError("use `async with` on the export first")
        return self._pages

    @property
    def export_id(self) -> str:
        return self._entered().export_id

    @property
    def manifest(self) -> Mapping[str, Any]:
        """The signed export manifest."""
        return self._entered().manifest

    async def next_page(self) -> list[Mapping[str, Any]] | None:
        """The next items, or ``None`` after the last ones."""
        return await asyncio.to_thread(self._entered().next_page)

    async def finish(self) -> Mapping[str, Any]:
        """See ``ExportPages.finish``."""
        return await asyncio.to_thread(self._entered().finish)

    async def abort(self) -> None:
        """See ``ExportPages.abort``."""
        await asyncio.to_thread(self._entered().abort)

    async def __aiter__(self) -> AsyncIterator[list[Mapping[str, Any]]]:
        while (items := await self.next_page()) is not None:
            yield items

    async def __aenter__(self) -> "AsyncExportPages":
        # A cancelled start goes on in its thread. Whoever comes second, the thread or the
        # cancellation, gives the export up: it would keep a private collection frozen.
        lock = threading.Lock()
        cancelled = False
        started: ExportPages | None = None

        def start() -> ExportPages:
            nonlocal started
            pages = self._client.export_pages(
                self._collection_id, revision=self._revision, request_id=self._request_id
            )
            with lock:
                started = pages
                give_up = cancelled
            if give_up:
                _give_up(pages)
            return pages

        try:
            self._pages = await asyncio.to_thread(start)
        except asyncio.CancelledError:
            with lock:
                cancelled = True
                pages = started
            if pages is not None:
                asyncio.get_running_loop().run_in_executor(None, _give_up, pages)
            raise
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await asyncio.to_thread(self._entered().__exit__, exc_type, exc, traceback)


def _give_up(pages: ExportPages) -> None:
    try:
        pages.abort()
    except binding.SecError:
        pass  # The lease of the export runs out by itself.


class AsyncPrivateCollection:
    """``PrivateCollection`` for asyncio. Calls run one after the other."""

    def __init__(self, collection: PrivateCollection) -> None:
        self._sync = collection
        self._lock = asyncio.Lock()

    @property
    def collection_id(self) -> str:
        return self._sync.collection_id

    @property
    def manifest(self) -> Mapping[str, Any]:
        """The manifest signed by the owner."""
        return self._sync.manifest

    async def access_revision(self) -> int | None:
        """See ``PrivateCollection.access_revision``."""
        return await self._run(lambda: self._sync.access_revision)

    async def recovery_pending(self) -> bool:
        """See ``PrivateCollection.recovery_pending``."""
        return await self._run(lambda: self._sync.recovery_pending)

    async def bulk_build(self, records: Iterable[SecRecord]) -> WriteResult:
        """See ``PrivateCollection.bulk_build``."""
        return await self._run(self._sync.bulk_build, records)

    async def search(self, vector: Vector, limit: int = 10) -> list[PrivateHit]:
        """See ``PrivateCollection.search``."""
        return await self._run(self._sync.search, vector, limit)

    async def recover(self) -> Recovery:
        """See ``PrivateCollection.recover``."""
        return await self._run(self._sync.recover)

    async def take_recovered(self) -> Recovery | None:
        """See ``PrivateCollection.take_recovered``."""
        return await self._run(self._sync.take_recovered)

    async def check_head(self) -> None:
        """See ``PrivateCollection.check_head``."""
        await self._run(self._sync.check_head)

    async def abandon_unresolved(self) -> int:
        """See ``PrivateCollection.abandon_unresolved``."""
        return await self._run(self._sync.abandon_unresolved)

    async def close(self) -> None:
        """See ``PrivateCollection.close``."""
        await self._run(self._sync.close)

    async def _run(self, call: Any, *args: Any) -> Any:
        # Waiting here keeps the executor's threads free; the lock of the synchronous
        # collection still covers a call whose task was cancelled.
        async with self._lock:
            return await asyncio.to_thread(call, *args)

    async def __aenter__(self) -> "AsyncPrivateCollection":
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.close()
