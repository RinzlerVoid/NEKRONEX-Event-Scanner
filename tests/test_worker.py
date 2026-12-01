from __future__ import annotations

import hashlib
import io
import tempfile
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
                    (database_dir / "daily.cvd").write_bytes(b"daily-signature-fixture")
                return type("Result", (), {"returncode": 0, "stdout": "up to date", "stderr": ""})()

            with patch("scanner.worker.shutil.which", return_value="/venv/bin/cvd"), patch("scanner.worker._run_checked", side_effect=fake_run):
                update_signatures(database_dir)

            self.assertEqual(calls[0], ["/venv/bin/cvd", "config", "set", "--dbs-directory", str(database_dir)])
            self.assertEqual(calls[1], ["/venv/bin/cvd", "update"])

    def test_cvdupdate_fails_closed_when_main_or_daily_database_is_missing(self):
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
            (database_dir / "daily.cvd").write_bytes(b"daily-signature-fixture")

            def fake_run(command, **kwargs):
                if command[1] == "update":
                    return type("Result", (), {"returncode": 1, "stdout": "", "stderr": "HTTP 429 Too Many Requests"})()
                return type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})()

            with patch("scanner.worker.shutil.which", return_value="/venv/bin/cvd"), patch("scanner.worker._run_checked", side_effect=fake_run):
                update_signatures(database_dir)

    def test_cvdupdate_rate_limit_without_cache_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            database_dir = Path(temp_dir) / "nekronex-clamav-db"

            def fake_run(command, **kwargs):
                if command[1] == "update":
                    return type("Result", (), {"returncode": 1, "stdout": "", "stderr": "HTTP 429 Too Many Requests"})()
                return type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})()

            with patch("scanner.worker.shutil.which", return_value="/venv/bin/cvd"), patch("scanner.worker._run_checked", side_effect=fake_run):
                with self.assertRaisesRegex(WorkerError, "CVDUPDATE_RATE_LIMITED"):
                    update_signatures(database_dir)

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
