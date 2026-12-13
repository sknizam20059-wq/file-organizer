import io
import os
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "test-module-secret-key-for-tests-only")
os.environ.setdefault("APP_PASSWORD", "test-module-password")

from app import create_app, get_category, is_sensitive


class FileOrganizerTests(unittest.TestCase):
    def setUp(self):
        self.temp_root = tempfile.TemporaryDirectory()
        self.scan_root = tempfile.TemporaryDirectory()
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret-key-for-unit-tests-32-bytes",
                "APP_PASSWORD": "test-password-for-unit-tests",
                "SESSION_COOKIE_SECURE": False,
                "MAX_CONTENT_LENGTH": 1024 * 1024,
                "TEMP_DIR": self.temp_root.name,
                "SCAN_ROOTS": {"TEST:": self.scan_root.name},
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_root.cleanup()
        self.scan_root.cleanup()

    def sign_in(self):
        page = self.client.get("/login")
        with self.client.session_transaction() as browser_session:
            token = browser_session["_csrf_token"]
        response = self.client.post(
            "/login",
            data={"password": "test-password-for-unit-tests", "_csrf_token": token},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)

    def upload(self, files):
        self.sign_in()
        with self.client.session_transaction() as browser_session:
            token = browser_session["_csrf_token"]
        return self.client.post(
            "/organize",
            data={
                "_csrf_token": token,
                "files": [
                    (io.BytesIO(contents), filename)
                    for filename, contents in files
                ],
            },
            content_type="multipart/form-data",
        )

    def test_authentication_is_required_for_organizer(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.location)

    def test_organizes_upload_and_skips_sensitive_and_incomplete_files(self):
        response = self.upload(
            [
                ("photo.JPG", b"photo"),
                ("notes.txt", b"notes"),
                ("api-key.txt", b"secret"),
                ("download.crdownload", b"partial"),
                ("photo.jpg", b"duplicate"),
            ]
        )
        try:
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.mimetype, "application/zip")
            with zipfile.ZipFile(io.BytesIO(response.data)) as archive:
                self.assertEqual(
                    set(archive.namelist()),
                    {
                        "Photos/photo.JPG",
                        "Photos/photo (1).jpg",
                        "Documents/notes.txt",
                        "Organizer report.txt",
                    },
                )
                report = archive.read("Organizer report.txt").decode()
                self.assertIn("Sensitive files skipped: 1", report)
                self.assertIn("Incomplete downloads skipped: 1", report)
                self.assertIn("Duplicate files (identical contents):", report)
                self.assertIn("Duplicates are reported, not removed.", report)
        finally:
            response.close()
        self.assertEqual(list(Path(self.temp_root.name).iterdir()), [])

    def test_reports_duplicate_files_and_identical_folder_trees_without_removing(self):
        response = self.upload(
            [
                ("TripA/photos/same.jpg", b"identical photo"),
                ("TripB/photos/same.jpg", b"identical photo"),
                ("extra-copy.jpg", b"identical photo"),
                ("TripA/notes.txt", b"Trip A"),
                ("TripB/notes.txt", b"Trip B"),
            ]
        )
        try:
            with zipfile.ZipFile(io.BytesIO(response.data)) as archive:
                names = archive.namelist()
                self.assertEqual(
                    sum(name.startswith("Photos/") for name in names),
                    3,
                )
                self.assertEqual(
                    sum(name.startswith("Documents/") for name in names),
                    2,
                )
                report = archive.read("Organizer report.txt").decode()
                self.assertIn("TripA/photos/same.jpg", report)
                self.assertIn("TripB/photos/same.jpg", report)
                self.assertIn("extra-copy.jpg", report)
                self.assertIn("TripA/photos", report)
                self.assertIn("TripB/photos", report)
                self.assertNotIn("TripA\n  TripB", report)
        finally:
            response.close()

    def test_folders_with_different_file_contents_are_not_duplicates(self):
        response = self.upload(
            [
                ("TripA/notes.txt", b"Trip A"),
                ("TripB/notes.txt", b"Trip B"),
            ]
        )
        try:
            with zipfile.ZipFile(io.BytesIO(response.data)) as archive:
                report = archive.read("Organizer report.txt").decode()
                self.assertIn(
                    "Duplicate folders (same relative paths and file contents):\nNone found.",
                    report.replace("\r\n", "\n"),
                )
        finally:
            response.close()

    def test_archive_names_cannot_escape_category_directories(self):
        response = self.upload([("../../outside.txt", b"safe")])
        with zipfile.ZipFile(io.BytesIO(response.data)) as archive:
            self.assertEqual(archive.namelist(), ["Documents/outside.txt", "Organizer report.txt"])
        response.close()

    def test_get_category_matches_existing_rules(self):
        self.assertEqual(get_category("music.FLAC"), "Music")
        self.assertEqual(get_category("unknown.xyz"), "Others")
        self.assertEqual(get_category("extensionless"), "Executables")

    def test_sensitive_detection_matches_existing_rules(self):
        self.assertTrue(is_sensitive(".env.production"))
        self.assertTrue(is_sensitive("private-key.pem"))
        self.assertFalse(is_sensitive("normal-document.txt"))

    def test_health_endpoint_does_not_require_login(self):
        response = self.client.get("/healthz")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json, {"status": "ok"})

    def test_rejects_oversized_upload(self):
        response = self.upload([("large.txt", b"x" * (1024 * 1024))])
        self.assertEqual(response.status_code, 413)

    def test_drive_scan_reports_duplicate_files_and_folders_read_only(self):
        root = Path(self.scan_root.name)
        (root / "SetA" / "nested").mkdir(parents=True)
        (root / "SetB" / "nested").mkdir(parents=True)
        (root / "SetA" / "nested" / "same.txt").write_bytes(b"identical")
        (root / "SetB" / "nested" / "same.txt").write_bytes(b"identical")
        (root / "unique.bin").write_bytes(b"unique")

        self.sign_in()
        with self.client.session_transaction() as browser_session:
            token = browser_session["_csrf_token"]
        response = self.client.post(
            "/drive-scan",
            data={"_csrf_token": token, "drive": "TEST:"},
        )
        self.assertEqual(response.status_code, 202)
        job_id = response.json["job_id"]

        for _ in range(100):
            status = self.client.get(f"/drive-scan/{job_id}")
            if status.json["state"] != "running":
                break
            time.sleep(0.01)

        self.assertEqual(status.json["state"], "completed")
        self.assertEqual(status.json["files_scanned"], 3)
        self.assertEqual(status.json["duplicate_file_groups"], 1)
        self.assertGreaterEqual(status.json["duplicate_folders"], 4)
        report = self.client.get(f"/drive-scan/{job_id}/report")
        self.assertEqual(report.status_code, 200)
        report_text = report.data.decode()
        self.assertIn("SetA/nested/same.txt", report_text)
        self.assertIn("SetB/nested/same.txt", report_text)
        self.assertIn("The scan was read-only.", report_text)
        self.assertEqual((root / "SetA" / "nested" / "same.txt").read_bytes(), b"identical")
        report.close()
        self.assertFalse(
            any(
                path.name.startswith("file-organizer-scan-")
                for path in Path(self.temp_root.name).iterdir()
            )
        )

    def test_drive_scan_requires_a_configured_drive(self):
        self.sign_in()
        with self.client.session_transaction() as browser_session:
            token = browser_session["_csrf_token"]
        response = self.client.post(
            "/drive-scan",
            data={"_csrf_token": token, "drive": "Z:"},
        )
        self.assertEqual(response.status_code, 400)

    def test_unlimited_upload_configuration_disables_request_limit(self):
        with patch.dict(os.environ, {"MAX_UPLOAD_BYTES": "0"}):
            app = create_app(
                {
                    "TESTING": True,
                    "SECRET_KEY": "test-secret-key-for-unit-tests-32-bytes",
                    "APP_PASSWORD": "test-password-for-unit-tests",
                }
            )
        self.assertIsNone(app.config["MAX_CONTENT_LENGTH"])


if __name__ == "__main__":
    unittest.main()
