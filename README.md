

<p align="center">
  <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://github.com/qdrant/qdrant/raw/master/docs/logo-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="https://github.com/qdrant/qdrant/raw/master/docs/logo-light.svg">
      <img height="100" alt="Qdrant" src="https://github.com/qdrant/qdrant/raw/master/docs/logo.svg">
  </picture>
</p>

<p align="center">
    <b>Python client library for <a href="https://github.com/seo-rii/qdrant-sec">qdrant-sec</a> and the <a href="https://github.com/qdrant/qdrant">Qdrant</a> vector search engine.</b>
</p>


<p align=center>
    <a href="https://api.qdrant.tech/"><img src="https://img.shields.io/badge/Docs-OpenAPI%203.0-success" alt="OpenAPI Docs"></a>
    <a href="https://github.com/qdrant/qdrant-client/blob/master/LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-success" alt="Apache 2.0 License"></a>
    <a href="https://qdrant.to/discord"><img src="https://img.shields.io/badge/Discord-Qdrant-5865F2.svg?logo=discord" alt="Discord"></a>
    <a href="https://qdrant.to/roadmap"><img src="https://img.shields.io/badge/Roadmap-2025-bc1439.svg" alt="Roadmap 2025"></a>
</p>

# qdrant-sec Python Client

Client library for [qdrant-sec](https://github.com/seo-rii/qdrant-sec) v2 and for the
[Qdrant](https://github.com/qdrant/qdrant) vector search engine. It is upstream `qdrant-client`
**1.20.1** plus one package, `qdrant_client.sec`; the import path stays `qdrant_client`. Install
this distribution instead of `qdrant-client`, since both provide the same Python package.

| You talk to | Use |
| --- | --- |
| the secure API of qdrant-sec v2 (`/sec/v1`) | [`qdrant_client.sec`](#qdrant-sec-v2) |
| ordinary collections through qdrant-sec (`/compat/qdrant`) | `QdrantClient`, see [below](#qdrantclient-through-qdrant-sec) |
| Qdrant itself (1.19 to 1.21) | `QdrantClient`, as with `qdrant-client` |
| a server of the discontinued qdrant-sec 1.x fork | [release 1.19.1.post0](#coming-from-119) of this client |

Library contains type definitions for all Qdrant API and allows to make both Sync and Async requests.

Client allows calls for all [Qdrant API methods](https://api.qdrant.tech/) directly.
It also provides some additional helper methods for frequently required operations, e.g. initial collection uploading.

See [QuickStart](https://qdrant.tech/documentation/quick-start/#create-collection) for more details!

## Installation

```bash
pip install git+https://github.com/seo-rii/qdrant-sec-python
```

`qdrant_client.sec` also needs the `qdrant_sec` module, the Python binding of the qdrant-sec Rust
SDK. It is built from source, which needs a Rust toolchain:

```bash
pip install 'qdrant-sec @ git+https://github.com/seo-rii/qdrant-sec#subdirectory=crates/sec-client-py'
```

## Features

- Type hints for all API methods
- Local mode - use same API without running server
- REST and gRPC support
- Typed sync and async clients for every security profile of qdrant-sec v2
- Minimal dependencies
- Extensive Test Coverage

## qdrant-sec v2

qdrant-sec v2 is a service in front of an unmodified Qdrant. `SecClient` (and `AsyncSecClient`,
with the same methods) speaks its API. Signatures, encryption, the private index and the recovery
of interrupted operations are those of the Rust SDK; nothing of it is implemented again in Python.
Everything the service returns is verified before you get it.

```python
from qdrant_client import models, sec

client = sec.SecClient(
    "https://sec.example.com",
    tenant_id="acme",
    token="...",
    # Printed by `qdrant-sec admin gen-authority-key`. Everything is verified against it.
    authority_key={"key_id": "authority-1", "alg": "ed25519", "public_key": "..."},
    # Remembers the newest state of each collection, to notice a rollback.
    head_freshness="/var/lib/myapp/sec-heads",
)
```

The profile of a collection decides what is protected from whom:

| Profile | Protection | Create, write, search |
| --- | --- | --- |
| `managed_payload` | `protected` text is encrypted at rest. The service holds the keys; vectors are plaintext in Qdrant | `create_managed_collection`, `upsert`, `search` |
| `trusted_ckks` | vectors are encrypted at rest and searched as ciphertexts. The service holds the key and sees scores and hits | `create_trusted_ckks_collection`, `upsert` / `upsert_encrypted`, `search` / `search_batch` / `search_encrypted` |
| `client_ckks_storage` | only the owner can read vectors and payloads. The service stores them and cannot search | `create_client_ckks_collection`, `upsert_encrypted`, `retrieve` |
| `private_ann_ids_hidden`, `private_ann_ids_visible` | only the owner can read records, queries and hits. The service sees sizes, times and random-looking accesses | `create_private_collection`, then `bulk_build` and `search` of the `PrivateCollection` |

Ids (except in private collections) and `public` fields are plaintext. What each profile does and
does not protect against is in the
[security model](https://github.com/seo-rii/qdrant-sec/blob/sec/docs/SECURITY_MODEL.md).

### Encrypted payloads

```python
docs = client.create_managed_collection(
    "docs", 384, models.Distance.COSINE, public_fields={"lang": "keyword", "year": "integer"}
)
client.upsert(
    docs.collection_id,
    [sec.SecRecord("doc-1", vector, protected={"body": "..."}, public={"lang": "ko", "year": 2024})],
)
result = client.search(
    docs.collection_id,
    query,
    limit=5,
    filter=models.Filter(
        must=[models.FieldCondition(key="lang", match=models.MatchValue(value="ko"))]
    ),
    with_public=True,
)
records = client.retrieve(docs.collection_id, [h.id for h in result.hits], decrypt=True).records
```

Vectors can be lists or numpy arrays. Filters are Qdrant filters over the public fields; a
condition that qdrant-sec cannot evaluate exactly raises `ValueError`. Methods take the collection
id, not the display name. `managed_payload` is searched in Qdrant, which follows the writes with a
short delay; `result.revision` tells which write a result includes. `retrieve` and the other
profiles are always up to date.

### Private search

```python
owner = sec.OwnerKeys.generate("owner-sign-1", "owner-data-1", 1, "owner.key")  # later: load()

with client.create_private_collection(
    owner, "private-docs", 384, "cosine", capacity=10_000, state_dir="private-docs.state",
    max_payload_bytes=1024,
) as private:
    private.bulk_build(sec.SecRecord(id, vector, payload=text.encode()) for id, vector, text in docs)
    hits = private.search(query, limit=10)

with client.open_private_collection(owner, collection_id, state_dir="private-docs.state") as private:
    ...
```

Back up the key file and the state directory: without them nobody can read the collection again.
See the [recovery guide](https://github.com/seo-rii/qdrant-sec/blob/sec/docs/RECOVERY.md).

### Vectors encrypted at the client

Local CKKS encryption runs the `openfhe-ckks-worker` executable of qdrant-sec, pinned by its digest.

```python
info = client.create_trusted_ckks_collection("ckks-docs", 384, "cosine", owner=owner)
encryptor = client.ckks_encryptor(worker_path, worker_sha256, info.collection_id, work_dir="ckks-public")
client.upsert_encrypted(info.collection_id, records, owner=owner, encryptor=encryptor)
client.search_encrypted(info.collection_id, query, 10, owner=owner, encryptor=encryptor)
```

For `client_ckks_storage` the owner makes the context: `openfhe-ckks-worker keygen`, then
`sec.ClientCkksContext.load(key_dir)` and `sec.LocalCkksEncryptor.start(...)`.

### Errors, retries, exports

Every failure is a `sec.SecError` with a stable `code` and a `message`. Requests are retried under
the same request id and applied at most once. If the outcome stays unknown (`OUTCOME_PENDING`,
`UNAVAILABLE`), ask `client.get_operation(request_id)`.

```python
with client.export_pages(info.collection_id) as pages:
    for items in pages:
        store(items)
# Only now is the export known to be complete and exactly what the service signed.
```

`client.raw` is the `qdrant_sec.Client` underneath, for requests in wire form.

### `QdrantClient` through qdrant-sec

The service can also stand in front of ordinary Qdrant collections (`[compat] passthrough`), each
tenant in a namespace of its own, and answers queries and reads of `managed_payload` collections by
their display name:

```python
client = QdrantClient(
    url="https://sec.example.com/compat/qdrant",
    auth_token_provider=lambda: token,  # sent as a bearer token; `api_key` is not accepted
    check_compatibility=False,          # the proxy has no version route
)
```

It is REST only and forwards an allowlist: collections, payload indexes, upsert, retrieve,
`query_points`, scroll, count, delete and payload changes. Anything else (batch and group queries,
facets, snapshots, cluster operations, ...) fails with `UNSUPPORTED_CAPABILITY`.

### Coming from 1.19

qdrant-sec v2 does not serve the protocols of the 1.x server fork, so this release does not have
them any more. `1.19.1.post0` still does, for servers that were not migrated yet:

```bash
pip install git+https://github.com/seo-rii/qdrant-sec-python@013e7cbb42905697ac499aaadaccf2c5a896632d
```

| 1.19.1.post0 | Now |
| --- | --- |
| `create_collection(encryption_config=...)` | `SecClient.create_managed_collection`, `create_trusted_ckks_collection` |
| `qdrant_client.crypto` CKKS query envelopes | `SecClient.search_encrypted` on `trusted_ckks`, whose key the service holds. v2 has no server-side search under a key that only the client holds |
| `qdrant_client.crypto` client payload envelopes | `SecRecord(payload=...)` with `upsert_encrypted`, or `sec.PayloadSealer` |
| `http.private_api`, `grpc_private_hnsw_oram`, `grpc_private_result_oram` | `SecClient.create_private_collection` |
| `export_payload_points`, crypto manifests | `SecClient.export`, `get_collection` |
| crypto migrations, runtime resource keys, key wrapping | `SecClient.rotate_key`; keys are part of the service's configuration |
| blind indexes | none; use public fields |

Existing data is moved with `qdrant-sec-migrate`. The
[migration guide](https://github.com/seo-rii/qdrant-sec/blob/sec/docs/MIGRATION.md) (Korean) also
says which collections have to stay on a 1.x server.

## Local mode

<p align="center">
  <!--- https://github.com/qdrant/qdrant-client/raw/master -->
  <img max-height="180" src="https://github.com/qdrant/qdrant-client/raw/master/docs/images/try-develop-deploy.png" alt="Qdrant">
</p>

Python client allows you to run same code in local mode without running Qdrant server.

Simply initialize client like this:

```python
from qdrant_client import QdrantClient

client = QdrantClient(":memory:")
# or
client = QdrantClient(path="path/to/db")  # Persists changes to disk
```

Local mode is useful for development, prototyping and testing.

- You can use it to run tests in your CI/CD pipeline.
- Run it in Colab or Jupyter Notebook, no extra dependencies required. See an [example](https://colab.research.google.com/drive/1Bz8RSVHwnNDaNtDwotfPj0w7AYzsdXZ-?usp=sharing)
- When you need to scale, simply switch to server mode.

## Connect to Qdrant server

To connect to Qdrant server, simply specify host and port:

```python
from qdrant_client import QdrantClient

client = QdrantClient(host="localhost", port=6333)
# or
client = QdrantClient(url="http://localhost:6333")
```

You can run Qdrant server locally with docker:

```bash
docker run -p 6333:6333 qdrant/qdrant:latest
```

See more launch options in [Qdrant repository](https://github.com/qdrant/qdrant#usage).


## Connect to Qdrant cloud

You can register and use [Qdrant Cloud](https://cloud.qdrant.io/) to get a free tier account with 1GB RAM.

Once you have your cluster and API key, you can connect to it like this:

```python
from qdrant_client import QdrantClient

qdrant_client = QdrantClient(
    url="https://xxxxxx-xxxxx-xxxxx-xxxx-xxxxxxxxx.us-east.aws.cloud.qdrant.io:6333",
    api_key="<your-api-key>",
)
```

## Inference API

Qdrant Client has Inference API that allows to seamlessly create embeddings and use them in Qdrant.
Inference API can be used locally with FastEmbed or remotely with models available in Qdrant Cloud.

### Local Inference with FastEmbed

```
pip install qdrant-client[fastembed]
```

FastEmbed is a library for creating fast vector embeddings on CPU. It is based on ONNX Runtime and allows to run inference both on CPU and GPU.

Qdrant Client can use FastEmbed to create embeddings and upload them to Qdrant. This allows to simplify API and make it more intuitive.

```python
from qdrant_client import QdrantClient, models

# running qdrant in local mode suitable for experiments
client = QdrantClient(":memory:")  # or QdrantClient(path="path/to/db") for local mode and persistent storage

model_name = "sentence-transformers/all-MiniLM-L6-v2"
payload = [
    {"document": "Qdrant has Langchain integrations", "source": "Langchain-docs", },
    {"document": "Qdrant also has Llama Index integrations", "source": "LlamaIndex-docs"},
]
docs = [models.Document(text=data["document"], model=model_name) for data in payload]
ids = [42, 2]

client.create_collection(
    "demo_collection",
    vectors_config=models.VectorParams(
        size=client.get_embedding_size(model_name), distance=models.Distance.COSINE)
)

client.upload_collection(
    collection_name="demo_collection",
    vectors=docs,
    ids=ids,
    payload=payload,
)

search_result = client.query_points(
    collection_name="demo_collection",
    query=models.Document(text="This is a query document", model=model_name)
).points
print(search_result)
```

FastEmbed can also utilise GPU for faster embeddings. To enable GPU support, install

```bash
pip install 'qdrant-client[fastembed-gpu]'
```

In order to set GPU, extend documents from the previous example with `options`.
```python
models.Document(text="To be computed on GPU", model=model_name, options={"cuda": True})
```

> Note: `fastembed-gpu` and `fastembed` are mutually exclusive. You can only install one of them.
>
> If you previously installed `fastembed`, you might need to start from a fresh environment to install `fastembed-gpu`.

### Remote inference with Qdrant Cloud

Qdrant Cloud provides a set of predefined models that can be used for inference without a need to install any additional libraries or host models locally. (Currently available only on paid plans.)

Inference API is the same as in the local mode, but the client has to be instantiated with `cloud_inference=True`:

```python
from qdrant_client import QdrantClient
client = QdrantClient(
    url="https://xxxxxx-xxxxx-xxxxx-xxxx-xxxxxxxxx.us-east.aws.cloud.qdrant.io:6333",
    api_key="<your-api-key>",
    cloud_inference=True,  # Enable remote inference
)
```

> Note: remote inference requires images to be provided as base64 encoded strings or urls

## Examples


Create a new collection
```python
from qdrant_client.models import Distance, VectorParams

client.create_collection(
    collection_name="my_collection",
    vectors_config=VectorParams(size=100, distance=Distance.COSINE),
)
```

Insert vectors into a collection

```python
import numpy as np

from qdrant_client.models import PointStruct

vectors = np.random.rand(100, 100)
# NOTE: consider splitting the data into chunks to avoid hitting the server's payload size limit
# or use `upload_collection` or `upload_points` methods which handle this for you
# WARNING: uploading points one-by-one is not recommended due to requests overhead
client.upsert(
    collection_name="my_collection",
    points=[
        PointStruct(
            id=idx,
            vector=vector.tolist(),
            payload={"color": "red", "rand_number": idx % 10}
        )
        for idx, vector in enumerate(vectors)
    ]
)
```

Search for similar vectors

```python
query_vector = np.random.rand(100)
hits = client.query_points(
    collection_name="my_collection",
    query=query_vector,
    limit=5  # Return 5 closest points
)
```

Search for similar vectors with filtering condition

```python
from qdrant_client.models import Filter, FieldCondition, Range

hits = client.query_points(
    collection_name="my_collection",
    query=query_vector,
    query_filter=Filter(
        must=[  # These conditions are required for search results
            FieldCondition(
                key='rand_number',  # Condition based on values of `rand_number` field.
                range=Range(
                    gte=3  # Select only those results where `rand_number` >= 3
                )
            )
        ]
    ),
    limit=5  # Return 5 closest points
)
```

See more examples in our [Documentation](https://qdrant.tech/documentation/)!

### gRPC

To enable (typically, much faster) collection uploading with gRPC, use the following initialization:

```python
from qdrant_client import QdrantClient

client = QdrantClient(host="localhost", grpc_port=6334, prefer_grpc=True)
```


## Async client

Starting from version 1.6.1, all python client methods are available in async version.

To use it, just import `AsyncQdrantClient` instead of `QdrantClient`:

```python
import asyncio

import numpy as np

from qdrant_client import AsyncQdrantClient, models


async def main():
    # Your async code using QdrantClient might be put here
    client = AsyncQdrantClient(url="http://localhost:6333")

    await client.create_collection(
        collection_name="my_collection",
        vectors_config=models.VectorParams(size=10, distance=models.Distance.COSINE),
    )

    await client.upsert(
        collection_name="my_collection",
        points=[
            models.PointStruct(
                id=i,
                vector=np.random.rand(10).tolist(),
            )
            for i in range(100)
        ],
    )

    res = await client.query_points(
        collection_name="my_collection",
        query=np.random.rand(10).tolist(),  # type: ignore
        limit=10,
    )

    print(res)

asyncio.run(main())
```

Both, gRPC and REST API are supported in async mode.
More examples can be found [here](./tests/test_async_qdrant_client.py).

### Development

This project uses git hooks to run code formatters.

Set up hooks with `pre-commit install` before making contributions.
