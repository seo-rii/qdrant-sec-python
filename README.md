

<p align="center">
  <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://github.com/qdrant/qdrant/raw/master/docs/logo-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="https://github.com/qdrant/qdrant/raw/master/docs/logo-light.svg">
      <img height="100" alt="Qdrant" src="https://github.com/qdrant/qdrant/raw/master/docs/logo.svg">
  </picture>
</p>

<p align="center">
    <b>Python client library for <a href="https://github.com/seo-rii/qdrant-sec">qdrant-sec</a>, the encrypted Qdrant fork.</b>
</p>


<p align=center>
    <a href="https://pypi.org/project/qdrant-sec-python/"><img src="https://badge.fury.io/py/qdrant-sec-python.svg" alt="PyPI version" height="18"></a>
    <a href="https://api.qdrant.tech/"><img src="https://img.shields.io/badge/Docs-OpenAPI%203.0-success" alt="OpenAPI Docs"></a>
    <a href="https://github.com/qdrant/qdrant-client/blob/master/LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-success" alt="Apache 2.0 License"></a>
    <a href="https://qdrant.to/discord"><img src="https://img.shields.io/badge/Discord-Qdrant-5865F2.svg?logo=discord" alt="Discord"></a>
    <a href="https://qdrant.to/roadmap"><img src="https://img.shields.io/badge/Roadmap-2025-bc1439.svg" alt="Roadmap 2025"></a>
</p>

# qdrant-sec Python Client

Client library and SDK for [qdrant-sec](https://github.com/seo-rii/qdrant-sec), the encrypted Qdrant fork.
It is a drop-in fork of `qdrant-client`; the Python import path remains `qdrant_client`.

This revision includes upstream `qdrant-client` **1.19.1** (`cf747f4b`) and
qdrant-sec public protocols through **`615d88480`**. Install this distribution
instead of `qdrant-client`, since both provide the same Python package.

Library contains type definitions for all Qdrant API and allows to make both Sync and Async requests.

Client allows calls for all [Qdrant API methods](https://api.qdrant.tech/) directly.
It also provides some additional helper methods for frequently required operations, e.g. initial collection uploading.

See [QuickStart](https://qdrant.tech/documentation/quick-start/#create-collection) for more details!

## Installation

```
pip install qdrant-sec-python
```

## Features

- Type hints for all API methods
- Local mode - use same API without running server
- REST and gRPC support
- qdrant-sec collection encryption config, crypto manifests, migrations, audited encrypted payload export, runtime resource-key administration, and CKKS encrypted query envelopes
- Optional zero-trust CKKS helpers for OpenFHE encrypted client queries
- Typed private HNSW/result ORAM APIs, V2 mutation enrollment and append, external recovery, and audit logs
- Client payload signatures, exact-match blind indexes, and local resource-key wrapping
- Minimal dependencies
- Extensive Test Coverage

## qdrant-sec zero-trust CKKS queries

The base package does not require OpenFHE. For zero-trust encrypted vector queries, install the OpenFHE Python wrapper in the environment that creates query ciphertexts:

```bash
pip install openfhe
```

Then configure the helper with the same serialized OpenFHE public material that qdrant-sec uses for the vector provider:

```python
from qdrant_client.crypto import (
    CkksEncryptedQueryConfig,
    CkksPublicMaterial,
    OpenFheCkksQueryEncryptor,
    build_ckks_encrypted_query_vector,
)

material = CkksPublicMaterial(
    crypto_context=serialized_openfhe_context,
    public_key=serialized_openfhe_public_key,
)
config = CkksEncryptedQueryConfig(
    collection_id=manifest.stable_crypto_id,
    vector_name="embedding",
    key_id="tenant-a:vector",
    rk_id="tenant-a/vector-v1",
    rk_epoch=1,
    context_digest=material.context_digest_b64url,
    slots=3,  # Logical vector dimension, not the OpenFHE packing capacity.
    signature_key_id="tenant-a/query-signing-v1",
)
encryptor = OpenFheCkksQueryEncryptor(crypto_context=crypto_context, public_key=public_key)
query_vector = build_ckks_encrypted_query_vector(
    [0.12, 0.34, 0.56],
    config=config,
    encryptor=encryptor,
    signer=query_signing_key,
)
```

`signer` can be any object with `sign(message: bytes) -> bytes` or a callable returning a 64-byte Ed25519 signature. If your OpenFHE build exposes a different ciphertext serialization hook, pass `serializer=...` to `OpenFheCkksQueryEncryptor`.

Pass `query_vector` directly to `client.query_points(collection_name, query=query_vector,
using="embedding")`. An unnamed vector uses `vector_name=""` in the signed config.
The context/public-key bytes and `CkksParameters` must match the server exactly.

## Private ORAM, recovery, and audit APIs

Both clients expose the typed REST APIs through `client.http.private_api`:

```python
from qdrant_client import QdrantClient, models

client = QdrantClient(url="http://localhost:6333", api_key="...")
signed_manifest = client.http.private_api.get_private_hnsw_manifest("docs", "embedding").result
session = client.http.private_api.open_private_hnsw_session(
    "docs", "embedding",
    models.OpenPrivateHnswSessionRequest(
        client_id="reader-1",
        desired_epoch=signed_manifest.manifest.index_epoch,
        fixed_budget=True,
        result_privacy=models.ResultPrivacyMode.IDS_VISIBLE,
    ),
).result
# Read and verify paths, then commit signed bucket updates using your ORAM client state.
client.http.private_api.close_private_hnsw_session("docs", "embedding", session.session_id)
client.close()
```

`AsyncQdrantClient` provides the same methods with `await`. These transport APIs
cover private HNSW and result ORAM manifests, buckets, sessions, reads, and commits;
V2 mutation enrollment, read/append/status; external recovery uploads and commit;
and `get_audit_logs`. V2 unsigned 64-bit fields are encoded as canonical decimal
strings as required by the server. The models and HTTP mocks are checked against
published server fixtures.

The v1 gRPC services are available through `client.grpc_private_hnsw_oram` and
`client.grpc_private_result_oram`, using request classes in `qdrant_client.grpc`.
V2 mutation and external recovery use REST. ORAM encryption, proof verification,
signed writebacks, and durable client state remain the caller's responsibility;
these methods do not implement a client-side ORAM search engine.

Encrypted collection creation uses REST even when `prefer_grpc=True`: qdrant-sec's
legacy `encryption_json` field and upstream 1.19's `payload` field share protobuf
tag 19. Ordinary upstream operations retain their configured transport. Local
mode rejects encryption settings because it has no encryption implementation.

## Client payload and resource-key helpers

```bash
pip install 'qdrant-sec-python[crypto]'
```

`qdrant_client.crypto` exposes `ClientPayloadConfig`,
`build_client_payload_envelope`, `verify_client_payload_envelope`, and
`client_payload_blind_index_token`. The envelope builder signs caller-encrypted
AES-GCM ciphertext; the caller supplies the encryption/AAD convention and fresh
nonce. Signature verification also checks the expected collection, point, field,
resource-key epoch, and signing-key identity.

`ResourceKeyWrapConfig`, `wrap_resource_key`, `unwrap_resource_key`, and
`rewrap_resource_key` implement the server's AES-256-GCM resource-key material
format locally. The optional `crypto` extra supplies `cryptography` for Ed25519
and AES-GCM; OpenFHE is installed separately. Canonical messages and cryptographic
results are tested against the server's published payload, blind-index, CKKS,
and resource-key rotation vectors.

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
