# File Organizer

Organize local files with the Windows PowerShell tool, or run the password-protected web app in Docker and download organized files as a ZIP.

## Windows desktop/console version

Keep `File Organizer.bat` and `File Organizer.ps1` in the same folder, then double-click the `.bat` file.

Choose the organizer's folder, browse for a folder or drive, or enter a path. You can optionally include subfolders. The script previews planned moves and only proceeds after you type `MOVE`.

Sensitive-looking files and incomplete downloads are left in place. Files with unrecognized extensions are moved to `Others`. Duplicate destination names get a numbered suffix.

The organizer uses PowerShell included with Windows. No third-party modules are required.

## Run the web app with Docker

The web app accepts multiple files or a folder and returns a ZIP grouped by file type. Its report identifies byte-identical files and duplicate uploaded folders (matching relative file paths and contents); duplicates are reported, not deleted. It does not keep an organized archive for later access. Uploaded files are held in a per-request temporary directory and removed after the archive is created; the download is then served from memory. The default total upload limit is 25 MB. Files with credential-like names/extensions and incomplete-download extensions are excluded.

From PowerShell, set an app password of at least 16 characters and generate a random session secret, then start the app:

```powershell
$env:APP_PASSWORD = Read-Host "Choose a strong app password"
$env:SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(32))"
docker compose up --build
```

Open [http://localhost:8080](http://localhost:8080) and sign in with the password you chose. For local HTTP, Compose disables secure-only cookies. Keep the session secret private, and do not upload files you are not comfortable sending to the server.

To change the upload limit, set `MAX_UPLOAD_BYTES` before starting Compose. The default is `26214400` bytes (25 MiB).

## Host it online

The included [Render blueprint](./render.yaml) is a starter deployment using the Dockerfile. Create a Render account, connect this repository, and deploy the blueprint. Enter a strong `APP_PASSWORD` when prompted; Render generates the `SECRET_KEY`. The app uses HTTPS-only session cookies when hosted.

Uploads are transmitted to the hosting provider and processed by the app. The app removes its temporary request files after the download response closes, but this is not a guarantee about provider-level logs, backups, or infrastructure. Do not upload sensitive files. The app is designed for private personal use, not as a public file-sharing service.

## Run tests

```powershell
python -m pip install "Flask>=3.1,<4"
python -m unittest
```
