#!/usr/bin/env bash

# Generate from the reviewed, checked-in protocol overlay. qdrant-sec and
# upstream Qdrant assign different meanings to CreateCollection field 19;
# replacing these schemas wholesale with either server would break the other.
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-python3}"
TEMP_ENV=$(mktemp -d)
trap 'rm -rf "$TEMP_ENV"' EXIT

"$PYTHON_BIN" -m venv "$TEMP_ENV/venv"
VENV_BIN="$TEMP_ENV/venv/bin"
"$VENV_BIN/python" -m pip install 'grpcio-tools==1.62.0' 'mypy-protobuf==3.3.0'

cd "$PROJECT_ROOT"
PATH="$VENV_BIN:$PATH" "$VENV_BIN/python" -m grpc_tools.protoc \
  --proto_path=qdrant_client/proto/ \
  qdrant_client/proto/*.proto \
  --python_out=qdrant_client/grpc \
  --grpc_python_out=qdrant_client/grpc \
  --mypy_out=qdrant_client/grpc

"$VENV_BIN/python" - <<'PY'
from pathlib import Path
import re

for path in Path("qdrant_client/grpc").glob("*_pb2*.py"):
    text = path.read_text()
    path.write_text(re.sub(r"^import (\w*)_pb2", r"from . import \1_pb2", text, flags=re.M))
PY
