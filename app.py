import hashlib
import io
import hmac
import json
import os
import re
import secrets
import shutil
import tempfile
import zipfile
from collections import Counter
from datetime import timedelta
from pathlib import Path

from flask import (
    Flask,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename


CATEGORY_EXTENSIONS = {
    "Videos": {".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm", ".m4v", ".3gp"},
    "Photos": {
        ".jpg", ".jpeg", ".jpe", ".png", ".gif", ".bmp", ".webp", ".heic",
        ".heif", ".tif", ".tiff", ".jfif", ".ico", ".svg", ".raw",
    },
    "PDF": {".pdf"},
    "Documents": {
        ".doc", ".docx", ".dot", ".dotx", ".xls", ".xlsx", ".xlsm", ".xlsb",
        ".ods", ".csv", ".ppt", ".pptx", ".pptm", ".odp", ".odt", ".txt",
        ".rtf", ".epub", ".mobi", ".pkt",
    },
    "Calendar": {".ics"},
    "Torrents": {".torrent"},
    "Music": {".mp3", ".wav", ".aac", ".flac", ".m4a", ".ogg", ".opus", ".wma"},
    "Archives": {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz"},
    "Apps": {".exe", ".msi", ".apk", ".msix", ".msixbundle", ".appx", ".bat", ".cmd", ".run"},
    "Packages": {".deb", ".rpm"},
    "Disk Images": {".iso", ".img", ".bin", ".dmg"},
    "Virtual Machines": {".vbox-extpack"},
    "Code": {
        ".html", ".htm", ".css", ".js", ".json", ".xml", ".py", ".java", ".cs",
        ".cpp", ".c", ".php", ".sql", ".yaml", ".yml", ".md",
    },
    "Fonts": {".ttf", ".otf", ".woff", ".woff2"},
}
INCOMPLETE_EXTENSIONS = {".part", ".crdownload", ".tmp", ".download", ".partial"}
SENSITIVE_EXTENSIONS = {".pem", ".key", ".pfx", ".p12", ".ppk", ".jks"}
SENSITIVE_NAME = re.compile(
    r"credential|secret|password|passwd|token|private[-_ ]?key|api[-_ ]?key|^\.env($|\.)",
    re.IGNORECASE,
)
CATEGORY_NAMES = set(CATEGORY_EXTENSIONS) | {"Executables", "Others"}


def get_category(filename):
    extension = Path(filename).suffix.lower()
    if not extension:
        return "Executables"
    for category, extensions in CATEGORY_EXTENSIONS.items():
        if extension in extensions:
            return category
    return "Others"


def is_sensitive(filename):
    return bool(
        SENSITIVE_NAME.search(filename)
        or Path(filename).suffix.lower() in SENSITIVE_EXTENSIONS
    )


def get_unique_name(filename, reserved):
    name = filename
    base, extension = os.path.splitext(filename)
    number = 1
    while name.casefold() in reserved:
        name = f"{base} ({number}){extension}"
        number += 1
    reserved.add(name.casefold())
    return name


def get_safe_upload_path(filename):
    normalized = (filename or "").replace("\\", "/").lstrip("/")
    parts = [
        secure_filename(part)
        for part in normalized.split("/")
        if part not in {"", ".", ".."}
    ]
    return Path(*parts) if parts and parts[-1] else None


def hash_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def find_duplicates(files):
    files_by_hash = {}
    folder_contents = {}

    for file_info in files:
        relative_path = file_info["relative_path"]
        digest = file_info["sha256"]
        files_by_hash.setdefault(digest, []).append(relative_path.as_posix())

        parts = relative_path.parts
        for depth in range(1, len(parts)):
            folder_path = Path(*parts[:depth]).as_posix()
            path_inside_folder = Path(*parts[depth:]).as_posix()
            folder_contents.setdefault(folder_path, []).append(
                (path_inside_folder, digest)
            )

    duplicate_files = [
        paths for paths in files_by_hash.values() if len(paths) > 1
    ]
    duplicate_folders = {}
    for folder_path, contents in folder_contents.items():
        signature = json.dumps(sorted(contents), separators=(",", ":"))
        duplicate_folders.setdefault(signature, []).append(folder_path)

    return (
        duplicate_files,
        [
            paths
            for paths in duplicate_folders.values()
            if len(paths) > 1
        ],
    )


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        APP_PASSWORD=os.environ.get("APP_PASSWORD"),
        MAX_CONTENT_LENGTH=int(os.environ.get("MAX_UPLOAD_BYTES", 25 * 1024 * 1024)),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "true").lower()
        == "true",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        TEMP_DIR=None,
    )
    if test_config:
        app.config.update(test_config)
    if not app.config["SECRET_KEY"] or not app.config["APP_PASSWORD"]:
        raise RuntimeError("Set both SECRET_KEY and APP_PASSWORD before starting the app.")
    if len(app.config["SECRET_KEY"]) < 32:
        raise RuntimeError("SECRET_KEY must be at least 32 characters.")
    if len(app.config["APP_PASSWORD"]) < 16:
        raise RuntimeError("APP_PASSWORD must be at least 16 characters.")

    @app.before_request
    def require_login():
        if request.endpoint in {"login", "health"}:
            return None
        if not session.get("authenticated"):
            return redirect(url_for("login"))
        return None

    @app.context_processor
    def expose_csrf_token():
        def csrf_token():
            token = session.get("_csrf_token")
            if token is None:
                token = secrets.token_urlsafe(32)
                session["_csrf_token"] = token
            return token

        return {"csrf_token": csrf_token}

    def validate_csrf():
        expected = session.get("_csrf_token")
        supplied = request.form.get("_csrf_token", "")
        if not expected or not hmac.compare_digest(expected, supplied):
            abort(400, description="The form expired. Reload the page and try again.")

    @app.get("/healthz")
    def health():
        return {"status": "ok"}

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            validate_csrf()
            supplied = request.form.get("password", "")
            if hmac.compare_digest(app.config["APP_PASSWORD"], supplied):
                session.clear()
                session["authenticated"] = True
                session.permanent = True
                return redirect(url_for("index"))
            flash("Incorrect password.", "error")
        return render_template("login.html")

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.post("/organize")
    def organize():
        validate_csrf()
        uploads = [item for item in request.files.getlist("files") if item.filename]
        if not uploads:
            flash("Choose at least one file or folder to organize.", "error")
            return redirect(url_for("index"))

        temp_dir = tempfile.TemporaryDirectory(
            prefix="file-organizer-",
            dir=app.config["TEMP_DIR"],
        )
        try:
            root = Path(temp_dir.name)
            uploads_dir = root / "uploads"
            uploads_dir.mkdir()
            organized_dir = root / "files"
            organized_dir.mkdir()
            counts = Counter()
            reserved = {}
            uploaded_files = []

            for upload in uploads:
                relative_path = get_safe_upload_path(upload.filename)
                if relative_path is None:
                    counts["Invalid names skipped"] += 1
                    continue
                original_name = relative_path.name
                if Path(original_name).suffix.lower() in INCOMPLETE_EXTENSIONS:
                    counts["Incomplete downloads skipped"] += 1
                    continue
                if is_sensitive(original_name):
                    counts["Sensitive files skipped"] += 1
                    continue

                source_path = uploads_dir / relative_path
                source_path.parent.mkdir(parents=True, exist_ok=True)
                upload.save(source_path)
                uploaded_files.append(
                    {
                        "relative_path": relative_path,
                        "source_path": source_path,
                        "sha256": hash_file(source_path),
                        "filename": original_name,
                    }
                )

            duplicate_files, duplicate_folders = find_duplicates(uploaded_files)
            for file_info in uploaded_files:
                original_name = file_info["filename"]
                category = get_category(original_name)
                category_dir = organized_dir / category
                category_dir.mkdir(exist_ok=True)
                safe_name = secure_filename(original_name)
                if not safe_name:
                    safe_name = "uploaded-file" + Path(original_name).suffix
                category_reserved = reserved.setdefault(category, set())
                zip_name = get_unique_name(safe_name, category_reserved)
                category_file = category_dir / zip_name
                shutil.copyfile(file_info["source_path"], category_file)
                counts[category] += 1

            report_lines = ["File Organizer report", ""]
            report_lines.append(f"Files organized: {sum(counts[name] for name in CATEGORY_NAMES)}")
            report_lines.append(
                f"Sensitive files skipped: {counts['Sensitive files skipped']}"
            )
            report_lines.append(
                f"Incomplete downloads skipped: {counts['Incomplete downloads skipped']}"
            )
            report_lines.append(f"Invalid filenames skipped: {counts['Invalid names skipped']}")
            report_lines.append("")
            report_lines.append("Files organized by category:")
            for category in sorted(CATEGORY_NAMES):
                if counts[category]:
                    report_lines.append(f"{category}: {counts[category]}")
            report_lines.extend(["", "Duplicate files (identical contents):"])
            if duplicate_files:
                for group_number, paths in enumerate(duplicate_files, start=1):
                    report_lines.append(f"Group {group_number}:")
                    report_lines.extend(f"  {path}" for path in sorted(paths))
            else:
                report_lines.append("None found.")
            report_lines.extend(
                [
                    "",
                    "Duplicate folders (same relative paths and file contents):",
                ]
            )
            if duplicate_folders:
                for group_number, paths in enumerate(duplicate_folders, start=1):
                    report_lines.append(f"Group {group_number}:")
                    report_lines.extend(f"  {path}" for path in sorted(paths))
            else:
                report_lines.append("None found.")
            report_lines.extend(["", "Duplicates are reported, not removed."])
            (root / "Organizer report.txt").write_text(
                "\n".join(report_lines) + "\n",
                encoding="utf-8",
            )

            archive_buffer = io.BytesIO()
            with zipfile.ZipFile(
                archive_buffer,
                mode="w",
                compression=zipfile.ZIP_DEFLATED,
            ) as archive:
                for file_path in organized_dir.rglob("*"):
                    if file_path.is_file():
                        archive.write(file_path, file_path.relative_to(organized_dir))
                archive.write(root / "Organizer report.txt", "Organizer report.txt")

            archive_buffer.seek(0)
            response = send_file(
                archive_buffer,
                mimetype="application/zip",
                as_attachment=True,
                download_name="organized-files.zip",
            )
            response.call_on_close(archive_buffer.close)
            return response
        finally:
            temp_dir.cleanup()

    @app.post("/logout")
    def logout():
        validate_csrf()
        session.clear()
        return redirect(url_for("login"))

    @app.errorhandler(RequestEntityTooLarge)
    def upload_too_large(_error):
        return render_template(
            "error.html",
            message="The upload exceeds the configured size limit.",
        ), 413

    return app


app = create_app()
