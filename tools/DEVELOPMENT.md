# Client update checklist

For breaking changes:

* [ ] Create a new branch from the branch of upcoming release.
  * E.g. `git checkout v0.7.0 && git pull && git checkout -b v0.7.0-my-changees`

For fixes:

* [ ] Create a new branch from `dev`

---

* [ ] Create python virtual environment and install dependencies
  * Install pyenv https://github.com/pyenv/pyenv#automatic-installer
  * Install system pyenv dependencies https://github.com/pyenv/pyenv/wiki#suggested-build-environment
  * `pyenv install 3.10.10` - install python 3.10.10
  * `pyenv local 3.10.10` - set python version
  * `pip install grpcio==1.59.3` - install grpcio
  * `pip install grpcio-tools==1.59.3` - install grpcio-tools
  * `pip install virtualenv` - install venv manager
  * `virtualenv venv` - create virtual env
  * `source venv/bin/activate` - enter venv
  * `pip install poetry` - install package manager
  * `poetry install` - install all dependencies
* [ ] (MacOS) make sure to have `gnu-sed` installed and aliased to `sed`: `brew install gnu-sed`. Instructions to set alias can be found via `brew info gnu-sed`
* [ ] Generate REST code: `bash -x tools/generate_rest_client.sh` - will automatically fetch openapi from `qdrant:dev`.
* [ ] Generate gRPC code: `bash -x tools/generate_grpc_client.sh` - will automatically fetch proto from `qdrant:dev`.
* [ ] Populate inspection cache: `bash -x tools/populate_inspection_cache.sh`

---

* [ ] Check that tests are passing: see `tests/integration-tests.sh`
* [ ] Write new tests, if required
* [ ] Create PR into parent branch

## Maintaining the fork

This repository is upstream `qdrant-client` plus `qdrant_client/sec`, `tests/sec`, the workflow
`qdrant-sec-tests.yml`, the README, the package metadata and one fix in `conversions/conversion.py` for
Pydantic 1 (shard key placements). Nothing else differs, so that an upstream release can be merged
as it is:

* [ ] `git merge v1.x.y` of https://github.com/qdrant/qdrant-client. Only `name`, `version` and the
  other metadata in `pyproject.toml` conflict; the version is `1.x.y.post0`.
* [ ] `importlib.metadata.version("qdrant-client")` is `"qdrant-sec-python"` here, also in new code.
* [ ] Do not change generated or upstream files for qdrant-sec.

`qdrant_client/sec` only gives types and Python conventions to the `qdrant_sec` binding
(`crates/sec-client-py` of [qdrant-sec](https://github.com/seo-rii/qdrant-sec)). Protocol, crypto and
recovery belong into the Rust SDK. `AsyncSecClient` is written by hand; a test compares it with
`SecClient`.

```bash
# In a checkout of qdrant-sec
cargo build --release --locked -p sec-service --bin qdrant-sec
# Here
pip install -e . ../qdrant-sec/crates/sec-client-py pytest pytest-asyncio pytest-timeout
QDRANT_SEC_BIN=../qdrant-sec/target/release/qdrant-sec python -m pytest tests/sec
```

`tests/sec/conftest.py` lists the variables that add the CKKS profiles and the Qdrant proxy. After
a change of the API of the service, update `QDRANT_SEC_REF` in the workflow.
