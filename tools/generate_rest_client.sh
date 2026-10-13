#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TEMP_ENV=$(mktemp -d)
QDRANT_PATH=$(mktemp -d)
GENERATOR_PATH=$(mktemp -d)
VENV_DIR="$TEMP_ENV/rest_generator_venv"

PYTHON_BIN=""

if [[ "$(python --version 2>&1 | awk '{print $2}')" == "3.10.10" ]]; then
    PYTHON_BIN="python"
elif [[ "$(python3 --version 2>&1 | awk '{print $2}')" == "3.10.10" ]]; then
    PYTHON_BIN="python3"
elif [[ "$(python3.10 --version 2>&1 | awk '{print $2}')" == "3.10.10" ]]; then
    PYTHON_BIN="python3.10"
fi

if [[ -z "$PYTHON_BIN" ]]; then
    echo "Error: No suitable Python 3.10.10 installation found among {python, python3, python3.10}" >&2
    exit 1
fi

trap 'rm -rf "$TEMP_ENV"; rm -rf "$QDRANT_PATH"; rm -rf "$GENERATOR_PATH"' EXIT

"$PYTHON_BIN" -m venv "$VENV_DIR"
source "$VENV_DIR/bin/activate"

if ! command -v poetry &>/dev/null; then
    echo "Installing poetry in virtualenv..."
    "$VENV_DIR/bin/python" -m pip install --upgrade pip
    pip install poetry
fi

cd "$PROJECT_ROOT"
poetry install

cd "$QDRANT_PATH"
QDRANT_REPO="${QDRANT_REPO:-https://github.com/seo-rii/qdrant-sec.git}"
QDRANT_BRANCH="${QDRANT_BRANCH:-sec}"
git clone --sparse --filter=blob:none --depth=1 --branch "$QDRANT_BRANCH" "$QDRANT_REPO"

cd "$(basename "$QDRANT_REPO" .git)"
git sparse-checkout add docs/redoc/master

OPENAPI_PATH="$(pwd)/docs/redoc/master/openapi.json"

if [ ! -f "$OPENAPI_PATH" ]; then
  echo "Failed to get OpenAPI spec from qdrant-sec"
  exit 1
fi

cd "$GENERATOR_PATH"
git clone git@github.com:qdrant/pydantic_openapi_v3.git
cd pydantic_openapi_v3

poetry install

cp "$OPENAPI_PATH" openapi-qdrant.yaml

INPUT_YAML="openapi-qdrant.yaml" ROOT_PACKAGE_NAME="qdrant_client" IMPORT_NAME="qdrant_client.http" PACKAGE_NAME=qdrant_openapi_client bash -x scripts/model_data_generator.sh

# The published server OpenAPI omits some qdrant-sec administrative contracts.
# Validate before replacing any files, so regeneration cannot erase support.
OUTPUT_DIR="$GENERATOR_PATH/pydantic_openapi_v3/scripts/output/qdrant_openapi_client"
"$VENV_DIR/bin/python" - "$OUTPUT_DIR" <<'PY'
from pathlib import Path
import sys

output = Path(sys.argv[1])
required = {
    "models/models.py": ["class CollectionEncryptionConfig", "class CkksEncryptedQueryVector", "class RuntimeResourceKeyGenerateRequest"],
    "api/collections_api.py": ["def get_collection_crypto_manifest", "def apply_crypto_migration_plan"],
    "api/points_api.py": ["def export_payload_points"],
    "api/service_api.py": ["def generate_runtime_resource_key"],
}
missing = [
    f"{path}: {symbol}"
    for path, symbols in required.items()
    for symbol in symbols
    if not (output / path).is_file() or symbol not in (output / path).read_text()
]
if missing:
    sys.exit("Generated OpenAPI client lacks qdrant-sec extensions; existing files preserved:\n" + "\n".join(missing))
PY

# Hand-maintained protocols are not described in the server's OpenAPI.
cp "$PROJECT_ROOT/qdrant_client/http/models/sec_models.py" "$OUTPUT_DIR/models/sec_models.py"
cp "$PROJECT_ROOT/qdrant_client/http/api/private_api.py" "$OUTPUT_DIR/api/private_api.py"
"$VENV_DIR/bin/python" - "$OUTPUT_DIR" <<'PY'
from pathlib import Path
import sys

output = Path(sys.argv[1])
models = output / "models/__init__.py"
models.write_text(models.read_text() + "\nfrom .sec_models import *\n")
api = output / "api_client.py"
text = api.read_text()
text = "from qdrant_client.http.api.private_api import AsyncPrivateApi, SyncPrivateApi\n" + text
for mode in ("Sync", "Async"):
    old = f"self.points_api = {mode}PointsApi(self.client)"
    if old not in text:
        sys.exit("Unrecognized API generator output; existing files preserved")
    text = text.replace(old, old + f"\n        self.private_api = {mode}PrivateApi(self.client)")
api.write_text(text)
PY
cp -R "$OUTPUT_DIR/." "${PROJECT_ROOT}/qdrant_client/http/"

deactivate
