"""Shared fixtures for the test suite."""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import time
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def pg():
    if not shutil.which("docker"):
        pytest.skip("docker not installed")
    if subprocess.run(["docker", "info"], capture_output=True).returncode:
        pytest.skip("docker daemon unavailable")
    name = "oculi-pgstorage-" + uuid.uuid4().hex[:8]
    image = os.environ.get("OCULI_PG_IMAGE", "postgres:16")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = int(probe.getsockname()[1])
    subprocess.run(
        ["docker", "run", "-d", "--name", name,
         "-e", "POSTGRES_PASSWORD=oculi-test",
         "-e", "POSTGRES_DB=oculi",
         "-p", f"127.0.0.1:{port}:5432", image],
        check=True, capture_output=True)
    try:
        for _ in range(60):
            r = subprocess.run(
                ["docker", "exec", name, "psql", "-U", "postgres",
                 "-d", "oculi", "-c", "SELECT 1"], capture_output=True)
            if r.returncode == 0:
                break
            import time
            time.sleep(1)
        schema = (ROOT / "enterprise/postgres/schema.sql").read_bytes()
        result = subprocess.run(
            ["docker", "exec", "-i", name, "psql", "-v", "ON_ERROR_STOP=1",
             "-U", "postgres", "-d", "oculi"],
            input=schema, capture_output=True)
        if result.returncode:
            pytest.fail(result.stderr.decode())
        role = subprocess.run(
            ["docker", "exec", "-i", name, "psql", "-v", "ON_ERROR_STOP=1",
             "-U", "postgres", "-d", "oculi"],
            input=(
                "CREATE ROLE oculi_login LOGIN PASSWORD 'oculi-test' "
                "IN ROLE oculi_app;\n"
            ).encode(), capture_output=True)
        if role.returncode:
            pytest.fail(role.stderr.decode())
        yield (f"postgresql://postgres:oculi-test@127.0.0.1:{port}/oculi",
               f"postgresql://oculi_login:oculi-test@127.0.0.1:{port}/oculi")
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)

