"""Fixtures of the ``qdrant_client.sec`` tests.

The tests need the ``qdrant_sec`` module; without it they are not collected. Tests against a
service start one of their own from ``QDRANT_SEC_BIN`` (a ``qdrant-sec`` executable, in-memory
store). ``SEC_OPENFHE_WORKER`` (an ``openfhe-ckks-worker`` executable) adds the CKKS profiles
and ``QDRANT_SEC_QDRANT_URL`` (a Qdrant for the tests, with ``QDRANT_SEC_QDRANT_API_KEY``) the
Qdrant proxy. What is not set is skipped, unless ``QDRANT_SEC_REQUIRED`` lists it
(``service,ckks,qdrant``).
"""

import hashlib
import importlib.util
import json
import os
import secrets
import socket
import subprocess
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

import httpx
import pytest

REQUIRED = set(filter(None, os.environ.get("QDRANT_SEC_REQUIRED", "").split(",")))
if importlib.util.find_spec("qdrant_sec") is None and not REQUIRED:
    collect_ignore_glob = ["test_*.py"]

TENANT = "tenant-a"
CKKS_PROFILE = "ckks-v2-n8192-d2-s50"


@dataclass(frozen=True)
class Service:
    url: str
    token: str
    authority_key: dict[str, str]
    worker: str | None
    has_qdrant: bool

    def options(self, **options: Any) -> dict[str, Any]:
        return {
            "url": self.url,
            "tenant_id": TENANT,
            "token": self.token,
            "authority_key": self.authority_key,
            "no_proxy": True,
            **options,
        }


def _missing(part: str, variable: str) -> NoReturn:
    if part in REQUIRED:
        pytest.fail(f"QDRANT_SEC_REQUIRED names {part}, but {variable} is not set")
    pytest.skip(f"{variable} is not set")


@pytest.fixture(scope="session")
def service(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Service]:
    executable = os.environ.get("QDRANT_SEC_BIN")
    if not executable:
        _missing("service", "QDRANT_SEC_BIN")
    work = tmp_path_factory.mktemp("qdrant-sec")

    def admin(*args: str) -> str:
        run = subprocess.run([executable, "admin", *args], check=True, stdout=subprocess.PIPE)
        return run.stdout.decode()

    authority = json.loads(
        admin(
            "gen-authority-key",
            "--out",
            str(work / "authority.key"),
            "--key-id",
            "authority-1",
        )
    )
    for epoch in (1, 2):
        admin("gen-managed-key", "--out", str(work / f"managed-{epoch}.key"))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    token = secrets.token_hex(16)
    permissions = [
        *("create", "write_data", "search", "read_ciphertext", "managed_decrypt"),
        *("export", "restore", "rotate_key", "delete"),
    ]
    config = f"""
dev_mode = true
[listen]
rest = "127.0.0.1:{port}"
[database]
backend = "mem"
[authority]
key_id = "authority-1"
signing_key_file = "{work}/authority.key"
[audit]
path = "{work}/audit.log"
[[auth.tokens]]
token_sha256 = "{hashlib.sha256(token.encode()).hexdigest()}"
tenant_id = "{TENANT}"
subject = "python-tests"
permissions = {json.dumps(permissions)}
"""
    for epoch in (1, 2):
        config += f"""
[[managed_keys]]
key_id = "managed-1"
key_epoch = {epoch}
file = "{work}/managed-{epoch}.key"
"""
    worker = os.environ.get("SEC_OPENFHE_WORKER") or None
    if worker:
        keygen(worker, work / "ckks-service")
        config += f"""
[ckks]
worker_path = "{worker}"
worker_sha256 = "{hashlib.sha256(Path(worker).read_bytes()).hexdigest()}"
[[ckks.contexts]]
key_dir = "{work}/ckks-service"
"""
    qdrant = os.environ.get("QDRANT_SEC_QDRANT_URL")
    if qdrant:
        config += f"""
[qdrant]
url = "{qdrant}"
[compat]
passthrough = true
"""
        if api_key := os.environ.get("QDRANT_SEC_QDRANT_API_KEY"):
            key_file = work / "qdrant-api-key"
            key_file.touch(0o600)
            key_file.write_text(api_key)
            config = config.replace("[compat]", f'api_key_file = "{key_file}"\n[compat]')
    (work / "service.toml").write_text(config)

    log = work / "service.log"
    with log.open("wb") as out:
        process = subprocess.Popen(
            [executable, "serve", "--config", str(work / "service.toml")],
            stdout=out,
            stderr=subprocess.STDOUT,
        )
    try:
        url = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + 60
        while not _healthy(url):
            if process.poll() is not None or time.monotonic() > deadline:
                pytest.fail(f"the service did not start:\n{log.read_text()[-4000:]}")
            time.sleep(0.1)
        yield Service(url, token, authority, worker, bool(qdrant))
    finally:
        process.terminate()
        process.wait(timeout=30)


def _healthy(url: str) -> bool:
    try:
        return httpx.get(f"{url}/healthz", trust_env=False).status_code == 200
    except httpx.TransportError:
        return False


def keygen(worker: str, key_dir: Path) -> None:
    subprocess.run(
        [worker, "keygen", "--profile", CKKS_PROFILE, "--key-dir", str(key_dir)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


@pytest.fixture
def worker(service: Service) -> str:
    if service.worker is None:
        _missing("ckks", "SEC_OPENFHE_WORKER")
    return service.worker


@pytest.fixture
def qdrant_service(service: Service) -> Service:
    if not service.has_qdrant:
        _missing("qdrant", "QDRANT_SEC_QDRANT_URL")
    return service
