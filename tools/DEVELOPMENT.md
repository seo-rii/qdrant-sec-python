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

## qdrant-sec protocol maintenance

The checked-in `qdrant_client/proto` directory is an overlay of upstream Qdrant
and qdrant-sec public protocols. Regenerate it with
`PYTHON_BIN=python3.12 bash tools/generate_grpc_client.sh`; the pinned compiler
supports Python 3.10–3.12. Review server schema changes before editing this
input. Do not copy the server's entire schema over the overlay: upstream
`CreateCollection.payload` and qdrant-sec `encryption_json` both use field 19.
Encrypted collection creation therefore uses REST.

The REST generator checks for security extensions before replacing any files
and preserves the manually maintained `sec_models.py` and `private_api.py`.
The server's published OpenAPI currently omits administrative and V2 protocols;
an incomplete generated client is rejected instead of overwriting the working
client. Maintain those contracts against committed Rust handlers and fixtures.

Run the independent security protocol checks with:

```bash
python -m pip install -e '.[crypto]' pytest pytest-asyncio pytest-timeout pytest-mock
python -m pytest -q tests/crypto tests/http tests/conversions tests/test_qdrant_sec_client.py tests/test_private_grpc.py
```

The protocol CI also tests Pydantic 1 with protobuf 3.20 and current Pydantic 2.
Mocks and published vectors verify the wire formats without a live server or
OpenFHE installation; deployment-specific ORAM state/proof workflows and a real
OpenFHE bridge require separate integration testing.
