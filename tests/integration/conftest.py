"""Fixtures for the Pillar integration suite.

The suite runs the real stack in Docker: the agent's FastAPI app, the PHP WAF
sensor in front of a fake cPanel web root, and a mock abuse.ch feed server.
Tests talk to the containers over HTTP and to the shared ``/home`` volume
through :class:`ContainerFS`.

Design rules:

* **Skip, never fail, without Docker.** A missing ``docker`` binary, a stopped
  daemon or a Compose v1 CLI skips the whole directory with a clear reason.
* **One stack per session.** ``docker compose up -d --wait`` runs once; the
  teardown in ``finally`` removes the containers and volumes even when a test
  fails, so nothing is left running.
* **No host filesystem assumptions.** ``/home`` lives in a named volume, so
  every file assertion goes through :class:`ContainerFS`.
"""

from __future__ import annotations

import os
import posixpath
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest

HERE = Path(__file__).resolve().parent
COMPOSE_FILE = HERE / "docker-compose.yml"

#: Must match the default in ``docker-compose.yml``.
DEFAULT_TOKEN = "integration-token-0123456789abcdef"

AGENT_PORT = 8410
SHIM_PORT = 8411
PHP_PORT = 8080
PHP_MONITOR_PORT = 8081
FEEDS_PORT = 9000

#: Set to ``1`` to skip the suite even when Docker is available.
SKIP_ENV = "PILLAR_SKIP_INTEGRATION"

#: Where the agent keeps its state inside the container.
STATE_DIR = "/var/lib/pillar"
DB_PATH = f"{STATE_DIR}/pillar.db"
QUARANTINE_DIR = f"{STATE_DIR}/quarantine"
YARA_RULES_DIR = f"{STATE_DIR}/yara-rules"

#: The fake cPanel web root the PHP container serves.
DOCROOT = "/home/alice/public_html"


# ---------------------------------------------------------------------------
# docker plumbing
# ---------------------------------------------------------------------------


def _docker_problem() -> str | None:
    """Return why Docker is unusable, or ``None`` when it is usable."""
    if os.environ.get(SKIP_ENV) == "1":
        return f"{SKIP_ENV}=1 is set"
    if shutil.which("docker") is None:
        return "the `docker` executable is not on PATH"
    try:
        info = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return f"`docker info` could not run: {exc}"
    if info.returncode != 0:
        detail = (info.stderr or info.stdout).strip().splitlines()
        return "the Docker daemon is not reachable" + (f": {detail[-1]}" if detail else "")
    try:
        compose = subprocess.run(
            ["docker", "compose", "version", "--short"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return f"`docker compose version` could not run: {exc}"
    if compose.returncode != 0:
        return "Docker Compose v2 is not available (`docker compose` failed)"
    return None


def _compose(*args: str, timeout: int = 300, check: bool = True) -> subprocess.CompletedProcess:
    """Run ``docker compose`` against this directory's compose file."""
    cmd = ["docker", "compose", "-f", str(COMPOSE_FILE), *args]
    proc = subprocess.run(
        cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"{' '.join(cmd)} failed with exit code {proc.returncode}\n"
            f"--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}"
        )
    return proc


def _compose_up(attempts: int = 4) -> None:
    """``docker compose up -d --wait``, retrying a transient port conflict.

    A previous run can leave a published port in ``TIME_WAIT`` on the host, and
    Docker's port proxy then refuses to bind it. The conflict clears within a
    few seconds, so retry rather than fail the whole suite.
    """
    last: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            _compose("up", "-d", "--wait", "--wait-timeout", "180", timeout=600)
            return
        except RuntimeError as exc:
            last = exc
            if "ports are not available" not in str(exc) or attempt == attempts:
                raise
            time.sleep(5 * attempt)
    raise last  # pragma: no cover - unreachable, the loop either returns or raises


def _wait_for_http(url: str, *, timeout: float = 60.0, label: str = "") -> None:
    """Poll ``url`` until it answers with a non-5xx status."""
    deadline = time.monotonic() + timeout
    last = "no attempt made"
    while time.monotonic() < deadline:
        try:
            response = httpx.get(url, timeout=5.0)
        except httpx.HTTPError as exc:
            last = f"{type(exc).__name__}: {exc}"
        else:
            if response.status_code < 500:
                return
            last = f"HTTP {response.status_code}"
        time.sleep(0.5)
    raise RuntimeError(f"{label or url} did not become ready within {timeout:.0f}s ({last})")


class ContainerFS:
    """Read/write access to a directory inside a service container.

    ``/home`` is a named volume, so the host cannot see it. Every operation
    shells out to ``docker compose exec``. Byte comparisons use ``sha256sum``
    rather than piping binary data through the Docker CLI.
    """

    def __init__(self, service: str = "agent", root: str = "/home") -> None:
        self.service = service
        self.root = root

    def path(self, relative: str) -> str:
        """Absolute POSIX path inside the container.

        ``posixpath`` is used explicitly: the tests run on Windows, where
        ``pathlib.Path`` would produce backslashes the container cannot use.
        """
        return posixpath.join(self.root, relative.lstrip("/"))

    def _exec(
        self,
        *args: str,
        check: bool = True,
        input_bytes: bytes | None = None,
        timeout: int = 120,
    ) -> subprocess.CompletedProcess:
        cmd = ["docker", "compose", "-f", str(COMPOSE_FILE), "exec", "-T", self.service, *args]
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout, input=input_bytes)
        if check and proc.returncode != 0:
            raise RuntimeError(
                f"exec in {self.service} failed ({proc.returncode}): {' '.join(args)}\n"
                f"--- stdout ---\n{proc.stdout.decode('utf-8', 'replace')}\n"
                f"--- stderr ---\n{proc.stderr.decode('utf-8', 'replace')}"
            )
        return proc

    def exists(self, relative: str) -> bool:
        return self._exec("test", "-e", self.path(relative), check=False).returncode == 0

    def is_dir(self, relative: str) -> bool:
        return self._exec("test", "-d", self.path(relative), check=False).returncode == 0

    def read_text(self, relative: str) -> str:
        return self._exec("cat", self.path(relative)).stdout.decode("utf-8")

    def write_text(self, relative: str, content: str) -> None:
        self.write_bytes(relative, content.encode("utf-8"))

    def write_bytes(self, relative: str, content: bytes) -> None:
        target = self.path(relative)
        self._exec("mkdir", "-p", posixpath.dirname(target))
        self._exec("sh", "-c", f"cat > {target}", input_bytes=content)

    def sha256(self, relative: str) -> str:
        out = self._exec("sha256sum", self.path(relative)).stdout.decode("utf-8")
        return out.split()[0].strip().lower()

    def remove(self, relative: str) -> None:
        self._exec("rm", "-rf", self.path(relative), check=False)

    def listdir(self, relative: str = "") -> list[str]:
        out = self._exec("ls", "-1", self.path(relative)).stdout.decode("utf-8")
        return [line for line in out.splitlines() if line.strip()]


@dataclass
class Stack:
    """Handles for the running integration stack."""

    token: str
    agent_url: str
    shim_url: str
    php_url: str
    php_monitor_url: str
    feeds_url: str
    home: ContainerFS

    # --- HTTP clients ---

    def agent(self, *, auth: bool = True, timeout: float = 30.0) -> httpx.Client:
        """An HTTP client for the agent, authenticated unless told otherwise."""
        headers = {"Authorization": f"Bearer {self.token}"} if auth else {}
        return httpx.Client(base_url=self.agent_url, headers=headers, timeout=timeout)

    def shim(self, timeout: float = 30.0) -> httpx.Client:
        return httpx.Client(base_url=self.shim_url, timeout=timeout)

    def php(self, *, monitor: bool = False, timeout: float = 30.0) -> httpx.Client:
        base = self.php_monitor_url if monitor else self.php_url
        return httpx.Client(base_url=base, timeout=timeout)

    # --- container commands ---

    def exec_in(
        self,
        service: str,
        *args: str,
        check: bool = True,
        input_bytes: bytes | None = None,
        timeout: int = 120,
    ) -> subprocess.CompletedProcess:
        """Run a command inside a service container."""
        cmd = ["docker", "compose", "-f", str(COMPOSE_FILE), "exec", "-T", service, *args]
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout, input=input_bytes)
        if check and proc.returncode != 0:
            raise RuntimeError(
                f"exec in {service} failed ({proc.returncode}): {' '.join(args)}\n"
                f"--- stdout ---\n{proc.stdout.decode('utf-8', 'replace')}\n"
                f"--- stderr ---\n{proc.stderr.decode('utf-8', 'replace')}"
            )
        return proc

    def pillar(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        """Run the ``pillar`` CLI inside the agent container."""
        return self.exec_in("agent", "pillar", *args, check=check)

    def python(self, code: str, check: bool = True) -> subprocess.CompletedProcess:
        """Run a Python snippet inside the agent container."""
        return self.exec_in("agent", "python", "-c", code, check=check)

    def logs(self, service: str, tail: int = 200) -> str:
        proc = _compose("logs", "--no-color", "--tail", str(tail), service, check=False)
        return proc.stdout + proc.stderr

    # --- state helpers ---

    def clear_waf_events(self) -> None:
        """Delete every recorded WAF event so a test can assert on its own."""
        self.python(
            "import sqlite3;"
            f"c = sqlite3.connect({DB_PATH!r});"
            "c.execute('DELETE FROM waf_events');"
            "c.commit();"
            "c.close()"
        )

    def clear_findings(self, path_prefix: str | None = None) -> None:
        """Delete findings, optionally only those under ``path_prefix``."""
        if path_prefix is None:
            sql = "DELETE FROM findings"
            args: tuple[str, ...] = ()
        else:
            sql = "DELETE FROM findings WHERE path LIKE ?"
            args = (f"{path_prefix}%",)
        self.python(
            "import sqlite3;"
            f"c = sqlite3.connect({DB_PATH!r});"
            f"c.execute({sql!r}, {args!r});"
            "c.commit();"
            "c.close()"
        )

    def waf_events(self) -> list[dict]:
        with self.agent() as client:
            response = client.get("/waf/events", params={"limit": 1000})
            response.raise_for_status()
            return response.json()["events"]

    def findings(self, **params: object) -> list[dict]:
        with self.agent() as client:
            response = client.get("/findings", params=params)
            response.raise_for_status()
            return response.json()["findings"]

    def quarantine_records(self, *, include_restored: bool = False) -> list[dict]:
        with self.agent() as client:
            response = client.get("/quarantine", params={"include_restored": include_restored})
            response.raise_for_status()
            return response.json()["records"]

    def scan(self, path: str, mode: str = "detect-only") -> dict:
        with self.agent() as client:
            response = client.post("/scan", json={"path": path, "mode": mode})
            response.raise_for_status()
            return response.json()


# ---------------------------------------------------------------------------
# session fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def stack() -> Stack:
    """Bring the stack up once, wait for health, and always tear it down."""
    problem = _docker_problem()
    if problem is not None:
        pytest.skip(f"integration stack unavailable: {problem}")

    token = os.environ.get("PILLAR_API_TOKEN", DEFAULT_TOKEN)
    up_error: Exception | None = None
    try:
        _compose("build", timeout=1800)
        _compose_up()
    except Exception as exc:  # noqa: BLE001 - re-raised as a failure after teardown
        up_error = exc

    if up_error is not None:
        logs = _compose("logs", "--no-color", "--tail", "80", check=False)
        _compose("down", "-v", "--remove-orphans", check=False)
        pytest.fail(
            f"could not start the integration stack: {up_error}\n"
            f"--- compose logs ---\n{logs.stdout}\n{logs.stderr}"
        )

    running = Stack(
        token=token,
        agent_url=f"http://127.0.0.1:{AGENT_PORT}",
        shim_url=f"http://127.0.0.1:{SHIM_PORT}",
        php_url=f"http://127.0.0.1:{PHP_PORT}",
        php_monitor_url=f"http://127.0.0.1:{PHP_MONITOR_PORT}",
        feeds_url=f"http://127.0.0.1:{FEEDS_PORT}",
        home=ContainerFS("agent", "/home"),
    )

    try:
        _wait_for_http(f"{running.agent_url}/health", label="agent /health")
        _wait_for_http(f"{running.shim_url}/__shim/health", label="agent shim")
        _wait_for_http(f"{running.php_url}/__health", label="php block-mode server")
        _wait_for_http(f"{running.php_monitor_url}/__health", label="php monitor-mode server")
        _wait_for_http(f"{running.feeds_url}/health", label="mock feed server")

        # Warm the detector so the sensor's 1s ML timeout is not spent on the
        # first model load.
        with running.agent() as client:
            client.post("/waf/inspect", json={"params": {"q": "warmup"}})

        yield running
    finally:
        _compose("down", "-v", "--remove-orphans", check=False)


@pytest.fixture(scope="session")
def api_token(stack: Stack) -> str:
    """The bearer token the agent and the PHP sensor share."""
    return stack.token


@pytest.fixture(scope="session")
def agent_url(stack: Stack) -> str:
    """Base URL of the agent's REST API."""
    return stack.agent_url


@pytest.fixture(scope="session")
def php_url(stack: Stack) -> str:
    """Base URL of the PHP sensor in block mode."""
    return stack.php_url


@pytest.fixture(scope="session")
def php_monitor_url(stack: Stack) -> str:
    """Base URL of the PHP sensor in monitor mode."""
    return stack.php_monitor_url


@pytest.fixture(scope="session")
def home_dir(stack: Stack) -> ContainerFS:
    """The fake cPanel ``/home`` tree, shared by the agent and PHP containers."""
    return stack.home


@pytest.fixture()
def agent(stack: Stack) -> httpx.Client:
    """Authenticated agent client, closed after the test."""
    with stack.agent() as client:
        yield client


@pytest.fixture()
def anon_agent(stack: Stack) -> httpx.Client:
    """Unauthenticated agent client, closed after the test."""
    with stack.agent(auth=False) as client:
        yield client


@pytest.fixture()
def php(stack: Stack) -> httpx.Client:
    """PHP sensor client in block mode, closed after the test."""
    with stack.php() as client:
        yield client


@pytest.fixture()
def php_monitor(stack: Stack) -> httpx.Client:
    """PHP sensor client in monitor mode, closed after the test."""
    with stack.php(monitor=True) as client:
        yield client


# ---------------------------------------------------------------------------
# helpers shared by the test modules
# ---------------------------------------------------------------------------


def verdicts_by_path(scan_response: dict) -> dict[str, str]:
    """Map ``path -> verdict`` from a ``POST /scan`` response."""
    return {row["path"]: row["verdict"] for row in scan_response["results"]}


def reasons_by_path(scan_response: dict) -> dict[str, list[str]]:
    """Map ``path -> reasons`` from a ``POST /scan`` response."""
    return {row["path"]: row["reasons"] for row in scan_response["results"]}


def parse_cli_scan(output: str) -> tuple[dict[str, str], dict[str, int]]:
    """Parse ``pillar scan`` output into per-path verdicts and summary counts.

    The CLI only prints non-clean results, so the returned verdict map is
    partial by design; the summary counts cover every scanned file.
    """
    verdicts: dict[str, str] = {}
    counts: dict[str, int] = {}
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and "]" in stripped:
            verdict, _, path = stripped[1:].partition("]")
            verdict = verdict.strip().lower()
            if verdict in {"clean", "suspicious", "malicious"} and path.strip():
                verdicts[path.strip()] = verdict
        elif stripped.startswith("Scanned:"):
            for part in stripped.split("|"):
                key, _, value = part.partition(":")
                key = key.strip().lower()
                if key in {"clean", "suspicious", "malicious"}:
                    try:
                        counts[key] = int(value.strip())
                    except ValueError:
                        continue
    return verdicts, counts
