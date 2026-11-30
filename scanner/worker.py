"""One-shot GitHub Actions worker for private NEKRONEX Event Studio JAR scans.

The workflow input is only a fresh, one-run opaque worker reference. File bytes are fetched at run
 time over the authenticated Edge Function worker endpoint, scanned in the
 ephemeral runner, then a minimal verdict is posted back. No file or signed
 URL is sent in workflow inputs, logs, artifacts, or caches.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit
from typing import Any

try:  # Support both direct script execution and package-based unit tests.
    from .jar_validator import ScanRejected, validate_event_jar
except ImportError:  # pragma: no cover - exercised by the GitHub Actions entrypoint
    from jar_validator import ScanRejected, validate_event_jar

MAX_BYTES = 128 * 1024 * 1024
CHUNK_BYTES = 1024 * 1024
# Base64-encoded standard EICAR test string. It is generated only in a temporary
# directory to verify ClamAV signatures; it is never uploaded or committed.
EICAR_B64 = "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo="


class WorkerError(Exception):
    pass


def _request_json(url: str, token: str, payload: dict[str, Any], timeout: int = 30) -> tuple[int, dict[str, Any]]:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=raw,
        headers={
            "content-type": "application/json",
            "x-nekronex-worker-token": token,
            "cache-control": "no-store",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(32 * 1024)
            try:
                parsed = json.loads(body.decode("utf-8")) if body else {}
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = {}
            return response.status, parsed if isinstance(parsed, dict) else {}
    except urllib.error.HTTPError as exc:
        body = exc.read(8 * 1024)
        try:
            parsed = json.loads(body.decode("utf-8")) if body else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed = {}
        return exc.code, parsed if isinstance(parsed, dict) else {}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise WorkerError("The private scanner endpoint could not be reached") from exc


def download_quarantine_asset(endpoint: str, token: str, worker_ref: str, destination: Path) -> tuple[str, int, str, list[dict[str, Any]]]:
    raw = json.dumps({"action": "worker-download", "workerRef": worker_ref}, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        endpoint,
        data=raw,
        headers={
            "content-type": "application/json",
            "x-nekronex-worker-token": token,
            "cache-control": "no-store",
        },
        method="POST",
    )
    digest = hashlib.sha256()
    total = 0
    try:
        with urllib.request.urlopen(request, timeout=150) as response:
            if response.status != 200:
                raise WorkerError("The quarantine download was rejected")
            declared = response.headers.get("content-length", "")
            expected_sha = response.headers.get("x-nekronex-sha256", "").lower()
            loader = response.headers.get("x-nekronex-loader", "").lower()
            mime = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            raw_part_sizes = response.headers.get("x-nekronex-part-sizes", "")
            try:
                part_sizes = [int(value) for value in raw_part_sizes.split(",")]
            except ValueError as exc:
                raise WorkerError("The quarantine download has invalid part boundaries") from exc
            if not 1 <= len(part_sizes) <= 4 or any(size < 1 or size > 40 * 1024 * 1024 for size in part_sizes):
                raise WorkerError("The quarantine download has invalid part boundaries")
            if not declared.isdecimal() or not (1 <= int(declared) <= MAX_BYTES):
                raise WorkerError("The quarantine download has an invalid size")
            expected_bytes = int(declared)
            if sum(part_sizes) != expected_bytes:
                raise WorkerError("The quarantine part boundaries do not match the declared file size")
            if len(expected_sha) != 64 or any(ch not in "0123456789abcdef" for ch in expected_sha):
                raise WorkerError("The quarantine download has an invalid SHA-256 header")
            if loader not in {"fabric", "forge", "neoforge", "quilt"} or mime != "application/java-archive":
                raise WorkerError("The quarantine download metadata is invalid")
            part_digests = [hashlib.sha256() for _ in part_sizes]
            part_index = 0
            part_remaining = part_sizes[0]
            with destination.open("xb") as output:
                while True:
                    chunk = response.read(CHUNK_BYTES)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > expected_bytes or total > MAX_BYTES:
                        raise WorkerError("The quarantine download exceeded its declared size")
                    digest.update(chunk)
                    output.write(chunk)
                    cursor = 0
                    while cursor < len(chunk):
                        if part_index >= len(part_digests):
                            raise WorkerError("The quarantine download exceeded its part boundaries")
                        take = min(part_remaining, len(chunk) - cursor)
                        part_digests[part_index].update(chunk[cursor:cursor + take])
                        cursor += take
                        part_remaining -= take
                        if part_remaining == 0:
                            part_index += 1
                            if part_index < len(part_sizes):
                                part_remaining = part_sizes[part_index]
                output.flush()
                os.fsync(output.fileno())
            actual_sha = digest.hexdigest()
            if total != expected_bytes or actual_sha != expected_sha or part_index != len(part_sizes):
                raise WorkerError("The quarantine file failed its length or SHA-256 check")
            part_hashes = [{"part_index": index, "sha256": item.hexdigest()} for index, item in enumerate(part_digests)]
            return actual_sha, total, loader, part_hashes
    except urllib.error.HTTPError as exc:
        if exc.code in {401, 403, 404, 409, 422}:
            raise WorkerError("The quarantine download was not authorized or is no longer pending") from exc
        raise WorkerError("The quarantine download failed") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise WorkerError("The quarantine download failed") from exc


def _run_checked(command: list[str], timeout: int, generic_error: str) -> subprocess.CompletedProcess[str]:
    # Never pass the worker bearer token or private endpoint URL to ClamAV
    # subprocesses. The Python process uses them only for the authenticated
    # Edge Function requests; antivirus binaries receive a minimal clean env.
    child_env = {key: value for key, value in os.environ.items()
                 if key not in {"NEKRONEX_EVENT_WORKER_TOKEN", "NEKRONEX_EVENT_FUNCTION_URL"}}
    try:
        result = subprocess.run(command, check=False, capture_output=True, text=True, timeout=timeout, env=child_env)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WorkerError(generic_error) from exc
    return result


def update_signatures(database_dir: Path) -> None:
    freshclam = shutil.which("freshclam")
    if not freshclam:
        raise WorkerError("ClamAV signature updater is not installed")
    database_dir.mkdir(parents=True, exist_ok=True)
    # Use a minimal runner-owned config instead of the distro service config,
    # whose DatabaseOwner may point to the system clamav account. The runner
    # user owns this ephemeral/cache directory and freshclam writes directly.
    config_path = database_dir.parent / "nekronex-freshclam.conf"
    config_path.write_text(
        f"DatabaseDirectory {database_dir}\n"
        "DatabaseMirror database.clamav.net\n"
        "Checks 6\n",
        encoding="utf-8",
    )
    try:
        result = _run_checked(
            [freshclam, f"--config-file={config_path}", "--stdout", "--quiet"],
            timeout=900,
            generic_error="ClamAV signature update timed out or failed",
        )
    finally:
        config_path.unlink(missing_ok=True)
    if result.returncode != 0:
        # Never surface raw updater output: it may include mirror/network details.
        raise WorkerError("ClamAV signatures could not be updated")
    if not list(database_dir.glob("*.cvd")) and not list(database_dir.glob("*.cld")):
        raise WorkerError("ClamAV signature database is missing")


def read_clamav_versions() -> tuple[str, str]:
    clamscan = shutil.which("clamscan")
    if not clamscan:
        raise WorkerError("ClamAV scanner is not installed")
    result = _run_checked([clamscan, "--version"], timeout=10, generic_error="ClamAV version check failed")
    if result.returncode != 0:
        raise WorkerError("ClamAV version check failed")
    line = (result.stdout or result.stderr).strip().splitlines()[0] if (result.stdout or result.stderr).strip() else ""
    if not line.startswith("ClamAV "):
        raise WorkerError("ClamAV returned an unexpected version string")
    version = line.removeprefix("ClamAV ").strip()
    engine, separator, signatures = version.partition("/")
    if not engine or not separator or not signatures:
        raise WorkerError("ClamAV signature version is unavailable")
    return engine[:80], signatures[:120]


def run_eicar_self_test(database_dir: Path) -> None:
    clamscan = shutil.which("clamscan")
    if not clamscan:
        raise WorkerError("ClamAV scanner is not installed")
    payload = base64.b64decode(EICAR_B64, validate=True)
    with tempfile.NamedTemporaryFile(prefix="nekronex-clamav-selftest-", suffix=".txt", delete=False) as stream:
        path = Path(stream.name)
        stream.write(payload)
    try:
        result = _run_checked(
            [clamscan, "--database", str(database_dir), "--infected", "--no-summary", "--stdout", str(path)],
            timeout=90,
            generic_error="ClamAV self-test failed",
        )
        report = (result.stdout or "") + (result.stderr or "")
        if result.returncode != 1 or "Eicar-Test-Signature FOUND" not in report:
            raise WorkerError("ClamAV EICAR self-test did not produce the expected signature")
    finally:
        path.unlink(missing_ok=True)


def scan_file(path: Path, database_dir: Path) -> str:
    clamscan = shutil.which("clamscan")
    if not clamscan:
        raise WorkerError("ClamAV scanner is not installed")
    command = [
        clamscan,
        "--database", str(database_dir),
        "--infected", "--no-summary", "--stdout",
        "--max-filesize=200M", "--max-scansize=450M", "--max-files=55000",
        "--max-recursion=16", "--alert-encrypted=yes", "--scan-archive=yes",
        str(path),
    ]
    result = _run_checked(command, timeout=1200, generic_error="ClamAV scan timed out or failed")
    if result.returncode == 0:
        return "clean"
    if result.returncode == 1:
        return "infected"
    # Do not include raw ClamAV output or detected paths/signatures in logs.
    raise WorkerError("ClamAV could not complete the scan")


def post_result(endpoint: str, token: str, worker_ref: str, payload: dict[str, Any]) -> dict[str, Any]:
    body = {"action": "worker-result", "workerRef": worker_ref, **payload}
    status, response = _request_json(endpoint, token, body)
    if status not in {200, 202} or response.get("accepted") is not True:
        raise WorkerError("Supabase did not accept the scanner result")
    return response


def validate_worker_configuration(endpoint: str, token: str) -> None:
    parsed_endpoint = urlsplit(endpoint)
    if (parsed_endpoint.scheme != "https" or parsed_endpoint.hostname != "wxkuqkdntlgfqftxpgou.supabase.co"
            or parsed_endpoint.path != "/functions/v1/nekronex-event-asset"
            or parsed_endpoint.username or parsed_endpoint.password or parsed_endpoint.port
            or parsed_endpoint.query or parsed_endpoint.fragment or len(token) < 32):
        raise WorkerError("The private scanner endpoint configuration is missing")


def run_worker(worker_ref: str) -> int:
    endpoint = os.environ.get("NEKRONEX_EVENT_FUNCTION_URL", "").strip()
    token = os.environ.get("NEKRONEX_EVENT_WORKER_TOKEN", "")
    validate_worker_configuration(endpoint, token)
    if not (len(worker_ref) == 36 and worker_ref.count("-") == 4 and all(ch in "0123456789abcdefABCDEF-" for ch in worker_ref)):
        raise WorkerError("The one-run worker reference is invalid")

    runner_temp = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir()))
    runner_temp.mkdir(parents=True, exist_ok=True)
    database_dir = runner_temp / "nekronex-clamav-db"
    with tempfile.TemporaryDirectory(prefix="nekronex-event-scan-", dir=runner_temp) as temporary:
        jar_path = Path(temporary) / "quarantined-event-asset.jar"
        result_payload: dict[str, Any] = {"verdict": "error"}
        try:
            sha256, byte_count, loader, part_hashes = download_quarantine_asset(endpoint, token, worker_ref, jar_path)
            common = {
                "sha256": sha256,
                "bytes": byte_count,
                "loader": loader,
                "detectedMime": "application/java-archive",
                "parts": part_hashes,
            }
            try:
                validate_event_jar(str(jar_path), loader)
            except ScanRejected:
                result_payload = {**common, "verdict": "rejected"}
                accepted = post_result(endpoint, token, worker_ref, result_payload)
                print(f"NEKRONEX scan completed: verdict={accepted.get('status', 'rejected')}")
                return 0

            update_signatures(database_dir)
            engine, signatures = read_clamav_versions()
            run_eicar_self_test(database_dir)
            verdict = scan_file(jar_path, database_dir)
            result_payload = {
                **common,
                "verdict": verdict,
                "engineVersion": engine,
                "signatureVersion": signatures,
            }
            accepted = post_result(endpoint, token, worker_ref, result_payload)
            print(f"NEKRONEX scan completed: verdict={accepted.get('status', verdict)}")
            return 0
        except Exception as exc:
            # Report a fail-closed transient error where possible; raw exception
            # messages are intentionally not written to public workflow logs.
            try:
                post_result(endpoint, token, worker_ref, {"verdict": "error"})
            except Exception:
                pass
            print(f"NEKRONEX scan failed: {type(exc).__name__}", file=sys.stderr)
            return 2


def main() -> int:
    parser = argparse.ArgumentParser(description="Run one private NEKRONEX Event Studio JAR scan")
    parser.add_argument("--asset-ref", required=True)
    args = parser.parse_args()
    try:
        return run_worker(args.asset_ref)
    except WorkerError as exc:
        print(f"NEKRONEX scan failed: {type(exc).__name__}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
