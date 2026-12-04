from __future__ import annotations

import hashlib
import io
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from scanner.worker import WorkerError, download_quarantine_asset, update_signatures, run_eicar_self_test, validate_worker_configuration


class FakeResponse(io.BytesIO):
    status = 200

    def __init__(self, payload: bytes, headers: dict[str, str]):
        super().__init__(payload)
        self.headers = headers

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()


class WorkerTests(unittest.TestCase):
    def test_worker_configuration_accepts_only_exact_supabase_function_url(self):
        validate_worker_configuration(
            "https://wxkuqkdntlgfqftxpgou.supabase.co/functions/v1/nekronex-event-asset",
            "a" * 48,
        )

    def test_worker_configuration_rejects_external_host_and_query_string(self):
        for endpoint in (
            "https://attacker.example/functions/v1/nekronex-event-asset",
            "https://wxkuqkdntlgfqftxpgou.supabase.co/functions/v1/nekronex-event-asset?redirect=1",
            "http://wxkuqkdntlgfqftxpgou.supabase.co/functions/v1/nekronex-event-asset",
            "https://wxkuqkdntlgfqftxpgou.supabase.co.evil.example/functions/v1/nekronex-event-asset",
            "https://other-project.supabase.co/functions/v1/nekronex-event-asset",
        ):
            with self.subTest(endpoint=endpoint), self.assertRaises(WorkerError):
                validate_worker_configuration(endpoint, "a" * 48)

    def test_download_hashes_entire_jar_and_each_storage_part(self):
        payload = b"A" * (1024 * 1024 + 7) + b"B" * 19
        part_sizes = [1024 * 1024, 26]
        response = FakeResponse(payload, {
            "content-length": str(len(payload)),
            "content-type": "application/java-archive",
            "x-nekronex-sha256": hashlib.sha256(payload).hexdigest(),
            "x-nekronex-loader": "fabric",
            "x-nekronex-part-sizes": ",".join(map(str, part_sizes)),
        })
        with tempfile.TemporaryDirectory() as temp_dir:
            destination = Path(temp_dir) / "asset.jar"
            with patch("scanner.worker.urllib.request.urlopen", return_value=response):
                sha256, size, loader, parts = download_quarantine_asset(
                    "https://wxkuqkdntlgfqftxpgou.supabase.co/functions/v1/nekronex-event-asset",
                    "a" * 48,
                    "b1234567-1234-1234-1234-123456789012",
                    destination,
                )
            self.assertEqual(sha256, hashlib.sha256(payload).hexdigest())
            self.assertEqual(size, len(payload))
            self.assertEqual(loader, "fabric")
            self.assertEqual(destination.read_bytes(), payload)
            self.assertEqual(parts, [
                {"part_index": 0, "sha256": hashlib.sha256(payload[:part_sizes[0]]).hexdigest()},
                {"part_index": 1, "sha256": hashlib.sha256(payload[part_sizes[0]:]).hexdigest()},
            ])

    def test_download_rejects_part_sizes_that_do_not_add_up(self):
        payload = b"NEKRONEX-JAR"
        response = FakeResponse(payload, {
            "content-length": str(len(payload)),
            "content-type": "application/java-archive",
            "x-nekronex-sha256": hashlib.sha256(payload).hexdigest(),
            "x-nekronex-loader": "forge",
            "x-nekronex-part-sizes": "1,2",
        })
        with tempfile.TemporaryDirectory() as temp_dir:
            destination = Path(temp_dir) / "asset.jar"
            with patch("scanner.worker.urllib.request.urlopen", return_value=response):
                with self.assertRaises(WorkerError):
                    download_quarantine_asset(
                        "https://wxkuqkdntlgfqftxpgou.supabase.co/functions/v1/nekronex-event-asset",
                        "a" * 48,
                        "b1234567-1234-1234-1234-123456789012",
                        destination,
                    )

    def test_cvdupdate_configures_persistent_database_and_requires_core_signatures(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            database_dir = Path(temp_dir) / "nekronex-clamav-db"
            calls = []

            def fake_run(command, **kwargs):
                calls.append(command)
                if command[1] == "update":
                    database_dir.mkdir(parents=True, exist_ok=True)
                    (database_dir / "main.cvd").write_bytes(b"main-signature-fixture")
                    (database_dir / "daily.cvd").write_bytes((f"ClamAV-VDB:fixture:28198:100:90:md5:sig:builder:{int(time.time())}".ljust(512).encode("ascii")))
                return type("Result", (), {"returncode": 0, "stdout": "up to date", "stderr": ""})()

            with patch("scanner.worker.shutil.which", return_value="/venv/bin/cvd"), patch("scanner.worker._run_checked", side_effect=fake_run):
                update_signatures(database_dir)

            self.assertEqual(calls[0], ["/venv/bin/cvd", "config", "set", "--dbdir", str(database_dir)])
            self.assertEqual(calls[1], ["/venv/bin/cvd", "update"])

    @patch("scanner.worker._verified_system_signatures", return_value=None)
    def test_cvdupdate_fails_closed_when_main_or_daily_database_is_missing(self, _fallback):
        with tempfile.TemporaryDirectory() as temp_dir:
            database_dir = Path(temp_dir) / "nekronex-clamav-db"

            def fake_run(command, **kwargs):
                if command[1] == "update":
                    database_dir.mkdir(parents=True, exist_ok=True)
                    (database_dir / "main.cvd").write_bytes(b"main-signature-fixture")
                return type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})()

            with patch("scanner.worker.shutil.which", return_value="/venv/bin/cvd"), patch("scanner.worker._run_checked", side_effect=fake_run):
                with self.assertRaises(WorkerError):
                    update_signatures(database_dir)

    def test_cvdupdate_rate_limit_uses_recent_cached_signatures(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            database_dir = Path(temp_dir) / "nekronex-clamav-db"
            database_dir.mkdir(parents=True)
            (database_dir / "main.cvd").write_bytes(b"main-signature-fixture")
            (database_dir / "daily.cvd").write_bytes((f"ClamAV-VDB:fixture:28198:100:90:md5:sig:builder:{int(time.time())}".ljust(512).encode("ascii")))

            def fake_run(command, **kwargs):
                if command[1] == "update":
                    return type("Result", (), {"returncode": 1, "stdout": "", "stderr": "HTTP 429 Too Many Requests"})()
                return type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})()

            with patch("scanner.worker.shutil.which", return_value="/venv/bin/cvd"), patch("scanner.worker._run_checked", side_effect=fake_run):
                update_signatures(database_dir)

    @patch("scanner.worker._verified_system_signatures", return_value=None)
    def test_cvdupdate_rate_limit_without_cache_fails_closed(self, _fallback):
        with tempfile.TemporaryDirectory() as temp_dir:
            database_dir = Path(temp_dir) / "nekronex-clamav-db"

            def fake_run(command, **kwargs):
                if command[1] == "update":
                    return type("Result", (), {"returncode": 1, "stdout": "", "stderr": "HTTP 429 Too Many Requests"})()
                return type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})()

            with patch("scanner.worker.shutil.which", return_value="/venv/bin/cvd"), patch("scanner.worker._run_checked", side_effect=fake_run):
                with self.assertRaises(WorkerError) as context:
                    update_signatures(database_dir)
            self.assertEqual(context.exception.code, "CVDUPDATE_RATE_LIMITED")

    def test_old_daily_header_is_rejected_despite_recent_mtime(self):
        from scanner.worker import _has_recent_core_signatures
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "main.cvd").write_bytes(b"main")
            (root / "daily.cvd").write_bytes(f"ClamAV-VDB:fixture:28198:100:90:md5:sig:builder:{int(time.time()) - 72*3600}".ljust(512).encode("ascii"))
            self.assertFalse(_has_recent_core_signatures(root))

    def test_fallback_uses_only_verified_system_cvd(self):
        from scanner.worker import _verified_system_signatures
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            system = root / "system"
            system.mkdir()
            (system / "main.cvd").write_bytes(b"main")
            (system / "bytecode.cvd").write_bytes(b"bytecode")
            (system / "daily.cvd").write_bytes(f"ClamAV-VDB:fixture:28198:100:90:md5:sig:builder:{int(time.time())}".ljust(512).encode("ascii"))
            with patch("scanner.worker.shutil.which", return_value="/usr/bin/sigtool"), patch(
                "scanner.worker._run_checked", return_value=type("Result", (), {"returncode": 0, "stdout": "Verification OK.", "stderr": ""})()
            ):
                result = _verified_system_signatures(root / "cache", system)
                self.assertIsNotNone(result)
                self.assertTrue((result / "daily.cvd").is_file())
            with patch("scanner.worker.shutil.which", return_value="/usr/bin/sigtool"), patch(
                "scanner.worker._run_checked", return_value=type("Result", (), {"returncode": 1, "stdout": "Verification failed.", "stderr": ""})()
            ):
                self.assertIsNone(_verified_system_signatures(root / "cache", system))

    @patch("scanner.worker._verified_system_signatures")
    @patch("scanner.worker._update_cvd_signatures", side_effect=WorkerError("download failed", "CVDUPDATE_RATE_LIMITED"))
    def test_cold_cache_recovery_selects_verified_directory(self, _update, fallback):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fallback.return_value = root / "verified"
            self.assertEqual(update_signatures(root / "cache"), root / "verified")

    def test_reported_daily_version_comes_from_selected_database(self):
        from scanner.worker import read_clamav_versions
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "daily.cvd").write_bytes(f"ClamAV-VDB:fixture:28198:100:90:md5:sig:builder:{int(time.time())}".ljust(512).encode("ascii"))
            with patch("scanner.worker.shutil.which", return_value="/usr/bin/clamscan"), patch(
                "scanner.worker._run_checked", return_value=type("Result", (), {"returncode": 0, "stdout": "ClamAV 1.5.4/12345", "stderr": ""})()
            ) as run:
                self.assertEqual(read_clamav_versions(root), ("1.5.4", "28198"))
                self.assertEqual(run.call_args.args[0], ["/usr/bin/clamscan", "--database", str(root), "--version"])

    def test_cvdupdate_failure_classifier_returns_only_fixed_codes(self):
        from scanner.worker import _signature_update_failure_code
        for output, expected in (
            ("HTTP 429 Too Many Requests", "CVDUPDATE_RATE_LIMITED"),
            ("403 Forbidden", "CVDUPDATE_BLOCKED"),
            ("temporary failure in name resolution", "CVDUPDATE_DNS"),
            ("connection timeout", "CVDUPDATE_TIMEOUT"),
            ("arbitrary private mirror response", "CVDUPDATE_EXIT_NONZERO"),
        ):
            result = type("Result", (), {"returncode": 7, "stdout": "", "stderr": output})()
            self.assertEqual(_signature_update_failure_code(result), expected)

    def test_worker_reports_only_allowlisted_scanner_diagnostics(self):
        from scanner.worker import run_worker
        captured = {}
        def capture_result(endpoint, token, worker_ref, payload):
            captured.update(payload)
            return {"accepted": True, "status": "error"}

        with tempfile.TemporaryDirectory() as temp_dir, patch.dict("os.environ", {
            "NEKRONEX_EVENT_FUNCTION_URL": "https://wxkuqkdntlgfqftxpgou.supabase.co/functions/v1/nekronex-event-asset",
            "NEKRONEX_EVENT_WORKER_TOKEN": "a" * 48,
            "RUNNER_TEMP": temp_dir,
        }, clear=True), patch("scanner.worker.download_quarantine_asset", return_value=("b" * 64, 12, "fabric", [])), patch(
            "scanner.worker.validate_event_jar"
        ), patch("scanner.worker.update_signatures", side_effect=WorkerError("private details must not escape", "CVDUPDATE_RATE_LIMITED")), patch(
            "scanner.worker.post_result", side_effect=capture_result
        ):
            self.assertEqual(run_worker("b1234567-1234-1234-1234-123456789012"), 2)

        self.assertEqual(captured.get("verdict"), "error")
        self.assertEqual(captured.get("errorStage"), "signature_update")
        self.assertEqual(captured.get("errorCode"), "CVDUPDATE_RATE_LIMITED")
        self.assertNotIn("private details", repr(captured))

    def test_worker_error_rejects_unknown_diagnostic_codes(self):
        error = WorkerError("do not expose", "UNSAFE_RAW_ERROR")
        self.assertEqual(error.code, "WORKER_ERROR")

    def test_eicar_self_test_requires_exact_eicar_signature(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch("scanner.worker.shutil.which", return_value="/usr/bin/clamscan"), patch(
                "scanner.worker._run_checked",
                return_value=type("Result", (), {"returncode": 1, "stdout": "file: Eicar-Test-Signature FOUND", "stderr": ""})(),
            ):
                run_eicar_self_test(Path(temp_dir))
            with patch("scanner.worker.shutil.which", return_value="/usr/bin/clamscan"), patch(
                "scanner.worker._run_checked",
                return_value=type("Result", (), {"returncode": 1, "stdout": "file: Generic-Test-Signature FOUND", "stderr": ""})(),
            ):
                with self.assertRaises(WorkerError):
                    run_eicar_self_test(Path(temp_dir))

    def test_healthcheck_runs_signature_version_and_eicar_stages(self):
        from scanner.worker import run_healthcheck
        with patch("scanner.worker.update_signatures") as update, patch(
            "scanner.worker.read_clamav_versions", return_value=("1.5.4", "28197")
        ), patch("scanner.worker.run_eicar_self_test") as eicar:
            self.assertEqual(run_healthcheck(), 0)
        update.assert_called_once()
        eicar.assert_called_once()

    def test_clamav_subprocesses_never_receive_worker_secrets(self):
        fake_result = type("Result", (), {"returncode": 0, "stdout": "ok", "stderr": ""})()
        with patch.dict("os.environ", {
            "NEKRONEX_EVENT_WORKER_TOKEN": "secret-worker-token-fixture",
            "NEKRONEX_EVENT_FUNCTION_URL": "https://wxkuqkdntlgfqftxpgou.supabase.co/functions/v1/nekronex-event-asset",
            "PATH": "/usr/bin",
        }, clear=True), patch("scanner.worker.subprocess.run", return_value=fake_result) as run:
            from scanner.worker import _run_checked
            _run_checked(["clamscan", "--version"], timeout=5, generic_error="test")
            child_env = run.call_args.kwargs["env"]
            self.assertNotIn("NEKRONEX_EVENT_WORKER_TOKEN", child_env)
            self.assertNotIn("NEKRONEX_EVENT_FUNCTION_URL", child_env)
            self.assertIn("PATH", child_env)


if __name__ == "__main__":
    unittest.main()
