# File Organizer

A Windows file organizer with a batch launcher and a PowerShell script.

## Run

Keep `File Organizer.bat` and `File Organizer.ps1` in the same folder, then double-click the `.bat` file.

Choose the organizer's folder, browse for a folder or drive, or enter a path. You can optionally include subfolders. The script previews planned moves and only proceeds after you type `MOVE`.

Sensitive-looking files and incomplete downloads are left in place. Files with unrecognized extensions are moved to `Others`. Duplicate destination names get a numbered suffix.

The organizer uses PowerShell included with Windows. No third-party modules are required.
