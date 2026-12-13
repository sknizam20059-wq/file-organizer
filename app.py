import hashlib
import io
import hmac
import json
import os
import re
import secrets
import sqlite3
import shutil
import tempfile
import threading
import uuid
import zipfile
from collections import Counter
from datetime import timedelta
from pathlib import Path

from flask import (
    Flask,
    Response,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    session,
    stream_with_context,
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
    upload_limit_value = os.environ.get("MAX_UPLOAD_BYTES", str(25 * 1024 * 1024))
    upload_limit = int(upload_limit_value)
    if upload_limit < 0:
        raise RuntimeError("MAX_UPLOAD_BYTES must be zero or a positive byte count.")
    scan_roots = json.loads(os.environ.get("SCAN_ROOTS_JSON", "{}"))
    if not isinstance(scan_roots, dict) or any(
        not isinstance(label, str) or not isinstance(path, str)
        for label, path in scan_roots.items()
    ):
        raise RuntimeError("SCAN_ROOTS_JSON must be a JSON object of drive labels and paths.")

    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        APP_PASSWORD=os.environ.get("APP_PASSWORD"),
        MAX_CONTENT_LENGTH=upload_limit or None,
        SCAN_ROOTS=scan_roots,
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

    scan_jobs = {}
    scan_jobs_lock = threading.Lock()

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
        scan_drives = [
            label
            for label, path in app.config["SCAN_ROOTS"].items()
            if Path(path).is_dir()
        ]
        return render_template(
            "index.html",
            scan_drives=scan_drives,
            upload_limit=app.config["MAX_CONTENT_LENGTH"],
        )

    def run_drive_scan(job_id, drive, root):
        signatures_by_path = {}
        incomplete_directories = set()
        job = scan_jobs[job_id]
        temp_dir = job["temp_dir"]
        errors = []
        error_count = 0

        def record_error(message):
            nonlocal error_count
            error_count += 1
            if len(errors) < 100:
                errors.append(message)

        def on_walk_error(error):
            error_path = Path(error.filename) if error.filename else root
            incomplete_directories.add(error_path)
            record_error(str(error))

        try:
            database_path = Path(temp_dir.name) / "scan.sqlite3"
            connection = sqlite3.connect(database_path)
            connection.execute(
                "CREATE TABLE files (digest TEXT NOT NULL, path TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE folders (signature TEXT NOT NULL, path TEXT NOT NULL)"
            )

            for current, directories, filenames in os.walk(
                root,
                topdown=False,
                onerror=on_walk_error,
                followlinks=False,
            ):
                current_path = Path(current)
                directories[:] = [
                    name
                    for name in directories
                    if not (current_path / name).is_symlink()
                ]
                directory_entries = []
                incomplete = current_path in incomplete_directories

                for name in sorted(filenames):
                    file_path = current_path / name
                    if file_path.is_symlink():
                        continue
                    try:
                        file_size = file_path.stat().st_size
                        digest = hash_file(file_path)
                    except OSError as error:
                        record_error(f"{file_path}: {error}")
                        incomplete = True
                        continue

                    relative_path = file_path.relative_to(root).as_posix()
                    connection.execute(
                        "INSERT INTO files (digest, path) VALUES (?, ?)",
                        (digest, relative_path),
                    )
                    directory_entries.append(("file", name, digest))
                    with scan_jobs_lock:
                        job["files_scanned"] += 1
                        job["bytes_scanned"] += file_size

                for name in sorted(directories):
                    child_path = current_path / name
                    child_signature = signatures_by_path.pop(child_path, None)
                    if child_signature is None:
                        if child_path in incomplete_directories or child_path.exists():
                            incomplete = True
                        continue
                    directory_entries.append(("directory", name, child_signature))

                if incomplete:
                    incomplete_directories.add(current_path)
                    continue

                signature_data = json.dumps(
                    directory_entries,
                    ensure_ascii=True,
                    separators=(",", ":"),
                ).encode("utf-8")
                signature = hashlib.sha256(signature_data).hexdigest()
                signatures_by_path[current_path] = signature
                if current_path != root:
                    relative_directory = current_path.relative_to(root).as_posix()
                    connection.execute(
                        "INSERT INTO folders (signature, path) VALUES (?, ?)",
                        (signature, relative_directory),
                    )

            connection.execute("CREATE INDEX files_by_digest ON files (digest)")
            connection.execute(
                "CREATE INDEX folders_by_signature ON folders (signature)"
            )
            connection.commit()
            duplicate_file_groups = connection.execute(
                """
                SELECT COUNT(*)
                FROM (
                    SELECT digest FROM files GROUP BY digest HAVING COUNT(*) > 1
                )
                """
            ).fetchone()[0]
            duplicate_files = connection.execute(
                """
                SELECT COALESCE(SUM(file_count), 0)
                FROM (
                    SELECT COUNT(*) AS file_count
                    FROM files GROUP BY digest HAVING COUNT(*) > 1
                )
                """
            ).fetchone()[0]
            duplicate_folders = connection.execute(
                """
                SELECT COALESCE(SUM(folder_count), 0)
                FROM (
                    SELECT COUNT(*) AS folder_count
                    FROM folders GROUP BY signature HAVING COUNT(*) > 1
                )
                """
            ).fetchone()[0]
            report_path = Path(temp_dir.name) / "duplicate-report.txt"
            with report_path.open("w", encoding="utf-8") as report:
                report.write(
                    f"Duplicate scan report for {drive}\n\n"
                    f"Files scanned: {job['files_scanned']}\n"
                    f"Data read: {job['bytes_scanned']} bytes\n"
                    f"Read errors or inaccessible paths: {error_count}\n"
                    f"Duplicate file groups: {duplicate_file_groups}\n"
                    f"Duplicate files in those groups: {duplicate_files}\n"
                    f"Duplicate folders: {duplicate_folders}\n\n"
                    "Duplicate files (identical contents):\n"
                )
                file_group_number = 0
                for (digest,) in connection.execute(
                    """
                    SELECT digest FROM files GROUP BY digest
                    HAVING COUNT(*) > 1 ORDER BY digest
                    """
                ):
                    file_group_number += 1
                    report.write(f"Group {file_group_number}:\n")
                    for (path,) in connection.execute(
                        "SELECT path FROM files WHERE digest = ? ORDER BY path",
                        (digest,),
                    ):
                        report.write(f"  {path}\n")
                if file_group_number == 0:
                    report.write("None found.\n")

                report.write(
                    "\nDuplicate folders "
                    "(same relative paths and file contents):\n"
                )
                folder_group_number = 0
                for (signature,) in connection.execute(
                    """
                    SELECT signature FROM folders GROUP BY signature
                    HAVING COUNT(*) > 1 ORDER BY signature
                    """
                ):
                    folder_group_number += 1
                    report.write(f"Group {folder_group_number}:\n")
                    for (path,) in connection.execute(
                        "SELECT path FROM folders WHERE signature = ? ORDER BY path",
                        (signature,),
                    ):
                        report.write(f"  {path}\n")
                if folder_group_number == 0:
                    report.write("None found.\n")

                report.write(
                    "\nThe scan was read-only. No files or folders were changed.\n"
                )
                if errors:
                    report.write("\nFirst read errors:\n")
                    report.writelines(f"  {error}\n" for error in errors)
            connection.close()

            with scan_jobs_lock:
                job.update(
                    {
                        "state": "completed",
                        "duplicate_file_groups": duplicate_file_groups,
                        "duplicate_files": duplicate_files,
                        "duplicate_folders": duplicate_folders,
                        "read_errors": error_count,
                        "report_path": str(report_path),
                    }
                )
        except Exception as error:
            with scan_jobs_lock:
                job.update({"state": "failed", "error": str(error)})
            temp_dir.cleanup()

    @app.post("/drive-scan")
    def start_drive_scan():
        validate_csrf()
        drive = request.form.get("drive", "")
        configured_root = app.config["SCAN_ROOTS"].get(drive)
        if not configured_root:
            abort(400, description="Choose one of the configured drives.")
        root = Path(configured_root)
        if not root.is_dir():
            abort(400, description=f"Drive {drive} is unavailable to the container.")

        with scan_jobs_lock:
            if any(job["state"] == "running" for job in scan_jobs.values()):
                return {"error": "A drive scan is already running."}, 409
            job_id = uuid.uuid4().hex
            temp_dir = tempfile.TemporaryDirectory(
                prefix="file-organizer-scan-",
                dir=app.config["TEMP_DIR"],
            )
            scan_jobs[job_id] = {
                "drive": drive,
                "state": "running",
                "files_scanned": 0,
                "bytes_scanned": 0,
                "temp_dir": temp_dir,
            }

        threading.Thread(
            target=run_drive_scan,
            args=(job_id, drive, root),
            daemon=True,
        ).start()
        return {"job_id": job_id}, 202

    @app.get("/drive-scan/<job_id>")
    def get_drive_scan_status(job_id):
        with scan_jobs_lock:
            job = scan_jobs.get(job_id)
            if job is None:
                abort(404)
            return {
                key: value
                for key, value in job.items()
                if key not in {"temp_dir", "report_path"}
            }

    @app.get("/drive-scan/<job_id>/report")
    def download_drive_scan_report(job_id):
        with scan_jobs_lock:
            job = scan_jobs.get(job_id)
            if job is None:
                abort(404)
            if job["state"] != "completed":
                abort(409, description="The drive scan has not completed.")
            report_path = job["report_path"]
            temp_dir = job["temp_dir"]
            drive = secure_filename(job["drive"])
            job["state"] = "report_downloaded"

        def stream_report():
            try:
                with Path(report_path).open("rb") as report:
                    while True:
                        chunk = report.read(64 * 1024)
                        if not chunk:
                            break
                        yield chunk
            finally:
                temp_dir.cleanup()

        response = Response(
            stream_with_context(stream_report()),
            mimetype="text/plain; charset=utf-8",
        )
        response.headers["Content-Disposition"] = (
            f'attachment; filename="duplicate-report-{drive}.txt"'
        )
        return response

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
