import io
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

os.environ.setdefault("SECRET_KEY", "test-module-secret-key-for-tests-only")
os.environ.setdefault("APP_PASSWORD", "test-module-password")

from app import create_app, get_category, is_sensitive


class FileOrganizerTests(unittest.TestCase):
    def setUp(self):
        self.temp_root = tempfile.TemporaryDirectory()
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret-key-for-unit-tests-32-bytes",
                "APP_PASSWORD": "test-password-for-unit-tests",
                "SESSION_COOKIE_SECURE": False,
                "MAX_CONTENT_LENGTH": 1024 * 1024,
                "TEMP_DIR": self.temp_root.name,
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_root.cleanup()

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
        finally:
            response.close()
        self.assertEqual(list(Path(self.temp_root.name).iterdir()), [])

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


if __name__ == "__main__":
    unittest.main()
