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
import time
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


SAFE_ERROR_STAGES = {
    "configuration", "download", "jar_validation", "signature_update",
    "engine_version", "eicar_self_test", "virus_scan", "result_report",
}

SAFE_ERROR_CODES = {
    "WORKER_ERROR", "CONFIG_INVALID", "ENDPOINT_UNREACHABLE", "DOWNLOAD_FAILED",
    "DOWNLOAD_INVALID_METADATA", "DOWNLOAD_HASH_MISMATCH", "JAR_REJECTED",
    "CVDUPDATE_NOT_INSTALLED", "CVDUPDATE_CONFIG_FAILED", "CVDUPDATE_TIMEOUT",
    "CVDUPDATE_RATE_LIMITED", "CVDUPDATE_BLOCKED", "CVDUPDATE_DNS",
    "CVDUPDATE_EXIT_NONZERO", "CLAMAV_DATABASE_MISSING", "CLAMAV_NOT_INSTALLED",
    "CLAMAV_VERSION_FAILED", "EICAR_SELF_TEST_FAILED", "CLAMAV_SCAN_FAILED",
    "CLAMAV_SCAN_TIMEOUT", "RESULT_REJECTED", "UNEXPECTED_WORKER_ERROR",
}


class WorkerError(Exception):
    """Safe worker failure carrying only a server-allow-listed diagnostic code."""

    def __init__(self, message: str, code: str = "WORKER_ERROR") -> None:
        super().__init__(message)
        self.code = code if code in SAFE_ERROR_CODES else "WORKER_ERROR"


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
        raise WorkerError("The private scanner endpoint could not be reached", "ENDPOINT_UNREACHABLE") from exc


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
                raise WorkerError("The quarantine download was rejected", "DOWNLOAD_FAILED")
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
            raise WorkerError("The quarantine download was not authorized or is no longer pending", "DOWNLOAD_FAILED") from exc
        raise WorkerError("The quarantine download failed", "DOWNLOAD_FAILED") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise WorkerError("The quarantine download failed", "DOWNLOAD_FAILED") from exc


def _run_checked(command: list[str], timeout: int, generic_error: str, error_code: str = "WORKER_ERROR") -> subprocess.CompletedProcess[str]:
    # Never pass the worker bearer token or private endpoint URL to ClamAV
    # subprocesses. The Python process uses them only for the authenticated
    # Edge Function requests; antivirus binaries receive a minimal clean env.
    child_env = {key: value for key, value in os.environ.items()
                 if key not in {"NEKRONEX_EVENT_WORKER_TOKEN", "NEKRONEX_EVENT_FUNCTION_URL"}}
    try:
        result = subprocess.run(command, check=False, capture_output=True, text=True, timeout=timeout, env=child_env)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WorkerError(generic_error, error_code) from exc
    return result


def _signature_update_failure_code(result: subprocess.CompletedProcess[str]) -> str:
    # Translate updater output to a small allow-list. Never print mirror URLs,
    # response bodies, local paths, or arbitrary subprocess output in Actions.
    output = ((result.stdout or "") + "\n" + (result.stderr or "")).lower()
    if "429" in output or "too many requests" in output or "cooldown" in output or "cool-down" in output:
        return "CVDUPDATE_RATE_LIMITED"
    if "403" in output or "forbidden" in output or "blocked" in output:
        return "CVDUPDATE_BLOCKED"
    if "dns" in output or "servfail" in output or "name or service not known" in output or "temporary failure in name resolution" in output:
        return "CVDUPDATE_DNS"
    if "timed out" in output or "timeout" in output:
        return "CVDUPDATE_TIMEOUT"
    return "CVDUPDATE_EXIT_NONZERO"


def _daily_signature_header(path: Path) -> tuple[int, int] | None:
    """Read the official 512-byte CVD/CLD header, not the mutable file mtime."""
    try:
        with path.open("rb") as stream:
            header = stream.read(512).decode("ascii").strip("\x00 ")
        fields = header.split(":")
        if len(fields) != 9 or fields[0] != "ClamAV-VDB":
            return None
        version, built_at = int(fields[2]), int(fields[8])
        return (version, built_at) if version > 0 and built_at > 0 else None
    except (OSError, UnicodeError, ValueError):
        return None


def _has_recent_core_signatures(database_dir: Path, max_age_seconds: int = 48 * 60 * 60) -> bool:
    # main is intentionally long-lived. The daily database, not a refreshed
    # cache timestamp, proves freshness. ClamAV still validates files on load.
    if not any((database_dir / f"main.{ext}").is_file() for ext in ("cvd", "cld")):
        return False
    daily = [database_dir / f"daily.{ext}" for ext in ("cvd", "cld")]
    headers = [_daily_signature_header(path) for path in daily if path.is_file()]
    if len(headers) != 1 or headers[0] is None:
        return False
    age = time.time() - headers[0][1]
    return 0 <= age <= max_age_seconds


def _verified_system_signatures(database_dir: Path, system_dir: Path = Path("/var/lib/clamav")) -> Path | None:
    """Cold-cache recovery using only installed, signed official CVD files.
    Never download via an alternate URL or bypass the real EICAR test.
    """
    sigtool = shutil.which("sigtool")
    if not sigtool or not _has_recent_core_signatures(system_dir):
        return None
    required = [system_dir / name for name in ("main.cvd", "daily.cvd")]
    if not all(path.is_file() and not path.is_symlink() for path in required):
        return None
    bytecode = system_dir / "bytecode.cvd"
    if not bytecode.is_file() or bytecode.is_symlink():
        return None
    files = required + [bytecode]
    # The runner-owned staging directory is distinct from the CVD-Update cache.
    staged = Path(tempfile.mkdtemp(prefix="nekronex-clamav-system-", dir=database_dir.parent))
    accepted = False
    try:
        for path in files:
            destination = staged / path.name
            shutil.copy2(path, destination)
            result = _run_checked([sigtool, "--info", str(destination)], 90,
                                  "System database verification failed", "CLAMAV_DATABASE_MISSING")
            if result.returncode != 0 or "Verification OK" not in (result.stdout or ""):
                return None
        if _has_recent_core_signatures(staged):
            print("NEKRONEX using recent verified system CVD signatures; EICAR still required", file=sys.stderr)
            accepted = True
            return staged
        return None
    except (OSError, WorkerError):
        return None
    finally:
        # Unsuccessful staging must not be consumed or cached.
        if not accepted:
            shutil.rmtree(staged, ignore_errors=True)


def _update_cvd_signatures(database_dir: Path) -> None:
    cvd = shutil.which("cvd")
    if not cvd:
        raise WorkerError("Cisco Talos cvdupdate is not installed", "CVDUPDATE_NOT_INSTALLED")
    database_dir.mkdir(parents=True, exist_ok=True)

    # cvdupdate uses DNS version checks and retains state/cooldown in
    # $HOME/.cvdupdate. GitHub Actions caches that state together with the
    # CVD database, avoiding cold downloads from shared cloud runner IPs.
    configured = _run_checked(
        [cvd, "config", "set", "--dbdir", str(database_dir)],
        timeout=30,
        generic_error="CVD-Update configuration failed",
        error_code="CVDUPDATE_CONFIG_FAILED",
    )
    if configured.returncode != 0:
        raise WorkerError("ClamAV database configuration failed", "CVDUPDATE_CONFIG_FAILED")

    result = _run_checked(
        [cvd, "update"],
        timeout=900,
        generic_error="CVD-Update update timed out",
        error_code="CVDUPDATE_TIMEOUT",
    )
    if result.returncode != 0:
        failure_code = _signature_update_failure_code(result)
        # A temporary CDN/DNS cooldown must not discard an already validated,
        # recent database. EICAR is still run after this function, so an unusable
        # cache cannot produce a CLEAN verdict.
        if _has_recent_core_signatures(database_dir):
            print(f"NEKRONEX CVD-Update deferred ({failure_code}); using recent cached signatures", file=sys.stderr)
        else:
            raise WorkerError("ClamAV signature update failed", failure_code)

    if not _has_recent_core_signatures(database_dir):
        raise WorkerError("ClamAV core signature database is missing, invalid or stale", "CLAMAV_DATABASE_MISSING")


def update_signatures(database_dir: Path) -> Path:
    database_dir.mkdir(parents=True, exist_ok=True)
    try:
        _update_cvd_signatures(database_dir)
        return database_dir
    except WorkerError as exc:
        # Only use a previously verified, genuinely current official database.
        # A download failure without such a database still fails closed.
        if _has_recent_core_signatures(database_dir):
            print(f"NEKRONEX CVD-Update deferred ({exc.code}); using recent cached signatures", file=sys.stderr)
            return database_dir
        fallback = _verified_system_signatures(database_dir)
        if fallback is not None:
            return fallback
        raise


def read_clamav_versions(database_dir: Path) -> tuple[str, str]:
    clamscan = shutil.which("clamscan")
    if not clamscan:
        raise WorkerError("ClamAV scanner is not installed", "CLAMAV_NOT_INSTALLED")
    result = _run_checked([clamscan, "--database", str(database_dir), "--version"], timeout=10, generic_error="ClamAV version check failed", error_code="CLAMAV_VERSION_FAILED")
    if result.returncode != 0:
        raise WorkerError("ClamAV version check failed", "CLAMAV_VERSION_FAILED")
    line = (result.stdout or result.stderr).strip().splitlines()[0] if (result.stdout or result.stderr).strip() else ""
    if not line.startswith("ClamAV "):
        raise WorkerError("ClamAV returned an unexpected version string", "CLAMAV_VERSION_FAILED")
    version = line.removeprefix("ClamAV ").strip()
    engine = version.partition("/")[0]
    if not engine:
        raise WorkerError("ClamAV signature version is unavailable", "CLAMAV_VERSION_FAILED")
    daily = next((header for ext in ("cvd", "cld")
                  if (header := _daily_signature_header(database_dir / f"daily.{ext}")) is not None), None)
    if daily is None:
        raise WorkerError("ClamAV signature version is unavailable", "CLAMAV_VERSION_FAILED")
    return engine[:80], str(daily[0])


def run_eicar_self_test(database_dir: Path) -> None:
    clamscan = shutil.which("clamscan")
    if not clamscan:
        raise WorkerError("ClamAV scanner is not installed", "CLAMAV_NOT_INSTALLED")
    payload = base64.b64decode(EICAR_B64, validate=True)
    with tempfile.NamedTemporaryFile(prefix="nekronex-clamav-selftest-", suffix=".txt", delete=False) as stream:
        path = Path(stream.name)
        stream.write(payload)
    try:
        result = _run_checked(
            [clamscan, "--database", str(database_dir), "--infected", "--no-summary", "--stdout", str(path)],
            timeout=90,
            generic_error="ClamAV self-test failed",
            error_code="EICAR_SELF_TEST_FAILED",
        )
        report = (result.stdout or "") + (result.stderr or "")
        if result.returncode != 1 or "Eicar-Test-Signature FOUND" not in report:
            raise WorkerError("ClamAV EICAR self-test did not produce the expected signature", "EICAR_SELF_TEST_FAILED")
    finally:
        path.unlink(missing_ok=True)


def scan_file(path: Path, database_dir: Path) -> str:
    clamscan = shutil.which("clamscan")
    if not clamscan:
        raise WorkerError("ClamAV scanner is not installed", "CLAMAV_NOT_INSTALLED")
    command = [
        clamscan,
        "--database", str(database_dir),
        "--infected", "--no-summary", "--stdout",
        "--max-filesize=200M", "--max-scansize=450M", "--max-files=55000",
        "--max-recursion=16", "--alert-encrypted=yes", "--scan-archive=yes",
        str(path),
    ]
    result = _run_checked(command, timeout=1200, generic_error="ClamAV scan timed out or failed", error_code="CLAMAV_SCAN_TIMEOUT")
    if result.returncode == 0:
        return "clean"
    if result.returncode == 1:
        return "infected"
    # Do not include raw ClamAV output or detected paths/signatures in logs.
    raise WorkerError("ClamAV could not complete the scan", "CLAMAV_SCAN_FAILED")


def post_result(endpoint: str, token: str, worker_ref: str, payload: dict[str, Any]) -> dict[str, Any]:
    body = {"action": "worker-result", "workerRef": worker_ref, **payload}
    status, response = _request_json(endpoint, token, body)
    if status not in {200, 202} or response.get("accepted") is not True:
        raise WorkerError("Supabase did not accept the scanner result", "RESULT_REJECTED")
    return response


def validate_worker_configuration(endpoint: str, token: str) -> None:
    parsed_endpoint = urlsplit(endpoint)
    if (parsed_endpoint.scheme != "https" or parsed_endpoint.hostname != "wxkuqkdntlgfqftxpgou.supabase.co"
            or parsed_endpoint.path != "/functions/v1/nekronex-event-asset"
            or parsed_endpoint.username or parsed_endpoint.password or parsed_endpoint.port
            or parsed_endpoint.query or parsed_endpoint.fragment or len(token) < 32):
        raise WorkerError("The private scanner endpoint configuration is missing", "CONFIG_INVALID")


def run_healthcheck() -> int:
    """Validate the cached ClamAV engine and signatures without a user JAR."""
    runner_temp = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir()))
    runner_temp.mkdir(parents=True, exist_ok=True)
    database_dir = runner_temp / "nekronex-clamav-db"
    stage = "signature_update"
    try:
        database_dir = update_signatures(database_dir)
        stage = "engine_version"
        engine, signatures = read_clamav_versions(database_dir)
        stage = "eicar_self_test"
        run_eicar_self_test(database_dir)
        print(f"NEKRONEX scanner health passed: engine={engine}; signatures={signatures}")
        return 0
    except Exception as exc:
        code = exc.code if isinstance(exc, WorkerError) else "UNEXPECTED_WORKER_ERROR"
        safe_stage = stage if stage in SAFE_ERROR_STAGES else "configuration"
        print(f"NEKRONEX scanner health failed: stage={safe_stage}; code={code}", file=sys.stderr)
        return 2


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
        stage = "download"
        try:
            sha256, byte_count, loader, part_hashes = download_quarantine_asset(endpoint, token, worker_ref, jar_path)
            common = {
                "sha256": sha256,
                "bytes": byte_count,
                "loader": loader,
                "detectedMime": "application/java-archive",
                "parts": part_hashes,
            }
            stage = "jar_validation"
            try:
                validate_event_jar(str(jar_path), loader)
            except ScanRejected:
                result_payload = {**common, "verdict": "rejected"}
                stage = "result_report"
                accepted = post_result(endpoint, token, worker_ref, result_payload)
                print(f"NEKRONEX scan completed: verdict={accepted.get('status', 'rejected')}")
                return 0

            stage = "signature_update"
            database_dir = update_signatures(database_dir)
            stage = "engine_version"
            engine, signatures = read_clamav_versions(database_dir)
            stage = "eicar_self_test"
            run_eicar_self_test(database_dir)
            stage = "virus_scan"
            verdict = scan_file(jar_path, database_dir)
            result_payload = {
                **common,
                "verdict": verdict,
                "engineVersion": engine,
                "signatureVersion": signatures,
            }
            stage = "result_report"
            accepted = post_result(endpoint, token, worker_ref, result_payload)
            print(f"NEKRONEX scan completed: verdict={accepted.get('status', verdict)}")
            return 0
        except Exception as exc:
            # Report only a fixed stage/code pair; never send raw exceptions,
            # paths, JAR names, URLs, worker references or subprocess output.
            code = exc.code if isinstance(exc, WorkerError) else "UNEXPECTED_WORKER_ERROR"
            safe_stage = stage if stage in SAFE_ERROR_STAGES else "result_report"
            try:
                post_result(endpoint, token, worker_ref, {
                    "verdict": "error",
                    "errorStage": safe_stage,
                    "errorCode": code,
                })
            except Exception:
                pass
            print(f"NEKRONEX scan failed: stage={safe_stage}; code={code}", file=sys.stderr)
            return 2


def main() -> int:
    parser = argparse.ArgumentParser(description="Run one private NEKRONEX Event Studio JAR scan")
    parser.add_argument("--asset-ref")
    parser.add_argument("--healthcheck", action="store_true", help="Validate ClamAV signatures and EICAR without downloading a JAR")
    args = parser.parse_args()
    if args.healthcheck:
        return run_healthcheck()
    if not args.asset_ref:
        parser.error("--asset-ref is required unless --healthcheck is selected")
    try:
        return run_worker(args.asset_ref)
    except WorkerError as exc:
        print(f"NEKRONEX scan failed: stage=configuration; code={exc.code}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
