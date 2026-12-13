$ErrorActionPreference = 'Stop'

$scriptFile = [IO.Path]::GetFullPath($PSCommandPath)
$launcherFile = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'File Organizer.bat'))
$categoryNames = @(
    'Apps', 'Archives', 'Calendar', 'Code', 'Documents', 'Disk Images',
    'Executables', 'Fonts', 'Music', 'Others', 'Packages', 'PDF', 'Photos',
    'Torrents', 'Videos', 'Virtual Machines'
)

function Get-Category {
    param([IO.FileInfo]$File)

    $extension = $File.Extension.ToLowerInvariant()
    switch -CaseSensitive ($extension) {
        { $_ -in '.mp4', '.mkv', '.avi', '.mov', '.wmv', '.flv', '.webm', '.m4v', '.3gp' } { return 'Videos' }
        { $_ -in '.jpg', '.jpeg', '.jpe', '.png', '.gif', '.bmp', '.webp', '.heic', '.heif', '.tif', '.tiff', '.jfif', '.ico', '.svg', '.raw' } { return 'Photos' }
        '.pdf' { return 'PDF' }
        { $_ -in '.doc', '.docx', '.dot', '.dotx', '.xls', '.xlsx', '.xlsm', '.xlsb', '.ods', '.csv', '.ppt', '.pptx', '.pptm', '.odp', '.odt', '.txt', '.rtf', '.epub', '.mobi', '.pkt' } { return 'Documents' }
        '.ics' { return 'Calendar' }
        '.torrent' { return 'Torrents' }
        { $_ -in '.mp3', '.wav', '.aac', '.flac', '.m4a', '.ogg', '.opus', '.wma' } { return 'Music' }
        { $_ -in '.zip', '.rar', '.7z', '.tar', '.gz', '.bz2', '.xz' } { return 'Archives' }
        { $_ -in '.exe', '.msi', '.apk', '.msix', '.msixbundle', '.appx', '.bat', '.cmd', '.run' } { return 'Apps' }
        { $_ -in '.deb', '.rpm' } { return 'Packages' }
        { $_ -in '.iso', '.img', '.bin', '.dmg' } { return 'Disk Images' }
        '.vbox-extpack' { return 'Virtual Machines' }
        { $_ -in '.html', '.htm', '.css', '.js', '.json', '.xml', '.py', '.java', '.cs', '.cpp', '.c', '.php', '.sql', '.yaml', '.yml', '.md' } { return 'Code' }
        { $_ -in '.ttf', '.otf', '.woff', '.woff2' } { return 'Fonts' }
        { [string]::IsNullOrEmpty($_) } { return 'Executables' }
        default { return 'Others' }
    }
}

function Test-SensitiveFile {
    param([IO.FileInfo]$File)

    if ($File.Name -match '(?i)(credential|secret|password|passwd|token|private[-_ ]?key|api[-_ ]?key)') {
        return $true
    }

    if ($File.Extension -match '(?i)^\.(pem|key|pfx|p12|ppk|jks)$') {
        return $true
    }

    return $File.Name -match '(?i)^\.env($|\.)'
}

function Get-FreeDestination {
    param(
        [string]$Directory,
        [IO.FileInfo]$File,
        [Collections.Generic.HashSet[string]]$Reserved
    )

    $destination = Join-Path $Directory $File.Name
    $number = 1
    while ([IO.File]::Exists($destination) -or $Reserved.Contains($destination)) {
        $destination = Join-Path $Directory ('{0} ({1}){2}' -f $File.BaseName, $number, $File.Extension)
        $number++
    }
    [void]$Reserved.Add($destination)
    return $destination
}

function Select-TargetFolder {
    Write-Host ''
    Write-Host 'Choose the folder to organize:'
    Write-Host '  1. Folder containing this organizer'
    Write-Host '  2. Browse to a folder or drive'
    Write-Host '  3. Enter a folder path'

    while ($true) {
        $selection = Read-Host 'Choose 1, 2, or 3 (Q to quit)'
        switch ($selection.Trim().ToLowerInvariant()) {
            '1' { return (Get-Item -LiteralPath $PSScriptRoot).FullName }
            '2' {
                try {
                    Add-Type -AssemblyName System.Windows.Forms
                    $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
                    $dialog.Description = 'Select the folder to organize'
                    $dialog.ShowNewFolderButton = $false
                    if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
                        return $dialog.SelectedPath
                    }
                    Write-Host 'No folder selected.'
                }
                catch {
                    Write-Host ('Folder picker could not be opened: {0}' -f $_.Exception.Message) -ForegroundColor Yellow
                    Write-Host 'Choose option 3 to enter a folder path instead.'
                }
            }
            '3' {
                $path = (Read-Host 'Enter or paste the full folder path').Trim().Trim('"')
                if (Test-Path -LiteralPath $path -PathType Container) {
                    return (Get-Item -LiteralPath $path).FullName
                }
                Write-Host 'That folder does not exist. Please try again.' -ForegroundColor Yellow
            }
            'q' { return $null }
            default { Write-Host 'Enter 1, 2, 3, or Q.' -ForegroundColor Yellow }
        }
    }
}

try {
    $target = Select-TargetFolder
    if (-not $target) {
        Write-Host 'Canceled.'
        exit 0
    }
    $target = [IO.Path]::GetFullPath($target)

    Write-Host ''
    Write-Host ('Target: {0}' -f $target)
    $recursiveAnswer = Read-Host 'Include files in subfolders too? (y/N)'
    $recursive = $recursiveAnswer -match '^(?i)y(es)?$'

    if ($recursive) {
        $allFiles = @(Get-ChildItem -LiteralPath $target -File -Recurse -Force)
        $files = @(
            foreach ($file in $allFiles) {
                $relative = $file.FullName.Substring($target.TrimEnd('\').Length).TrimStart('\')
                $firstFolder = ($relative -split '[\\/]')[0]
                if ($relative -notmatch '[\\/]' -or $categoryNames -notcontains $firstFolder) {
                    $file
                }
            }
        )
    }
    else {
        $files = @(Get-ChildItem -LiteralPath $target -File -Force)
    }

    $plan = @()
    $protected = @()
    $incomplete = @()
    $reserved = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $incompleteExtensions = @('.part', '.crdownload', '.tmp', '.download', '.partial')

    foreach ($file in $files) {
        if ([string]::Equals($file.FullName, $scriptFile, [StringComparison]::OrdinalIgnoreCase) -or
            [string]::Equals($file.FullName, $launcherFile, [StringComparison]::OrdinalIgnoreCase)) {
            continue
        }

        if ($incompleteExtensions -contains $file.Extension.ToLowerInvariant()) {
            $incomplete += $file
            continue
        }

        if (Test-SensitiveFile -File $file) {
            $protected += $file
            continue
        }

        $category = Get-Category -File $file
        $destinationDirectory = Join-Path $target $category
        $destination = Get-FreeDestination -Directory $destinationDirectory -File $file -Reserved $reserved
        $plan += [PSCustomObject]@{
            Source = $file.FullName
            Destination = $destination
            Category = $category
        }
    }

    Write-Host ''
    Write-Host ('Preview: {0} file(s) to move; {1} sensitive file(s) protected; {2} incomplete download(s) skipped.' -f $plan.Count, $protected.Count, $incomplete.Count)
    if ($plan.Count -gt 0) {
        foreach ($item in $plan) {
            Write-Host ('  {0}  ->  {1}' -f $item.Source, $item.Destination)
        }
    }
    else {
        Write-Host 'No files need organizing.'
    }

    if ($protected.Count -gt 0) {
        Write-Host ''
        Write-Host 'Protected sensitive files (left in place):' -ForegroundColor Yellow
        foreach ($file in $protected) {
            Write-Host ('  {0}' -f $file.FullName)
        }
    }

    if ($incomplete.Count -gt 0) {
        Write-Host ''
        Write-Host 'Incomplete downloads (left in place):' -ForegroundColor Yellow
        foreach ($file in $incomplete) {
            Write-Host ('  {0}' -f $file.FullName)
        }
    }

    if ($plan.Count -eq 0) {
        exit 0
    }

    Write-Host ''
    Write-Host 'Review the preview. Type MOVE to proceed; anything else cancels.'
    if ((Read-Host 'Confirmation') -cne 'MOVE') {
        Write-Host 'Canceled; no files were moved.'
        exit 0
    }

    $moved = @()
    $errors = @()
    foreach ($item in $plan) {
        try {
            $destinationDirectory = Split-Path -Parent $item.Destination
            if (-not (Test-Path -LiteralPath $destinationDirectory -PathType Container)) {
                [void](New-Item -ItemType Directory -Path $destinationDirectory)
            }

            $sourceFile = Get-Item -LiteralPath $item.Source
            $reserved.Remove($item.Destination) | Out-Null
            $destination = Get-FreeDestination -Directory $destinationDirectory -File $sourceFile -Reserved $reserved
            [IO.File]::Move($item.Source, $destination)
            $moved += [PSCustomObject]@{ Category = $item.Category; Source = $item.Source; Destination = $destination }
        }
        catch {
            $errors += [PSCustomObject]@{ Source = $item.Source; Message = $_.Exception.Message }
        }
    }

    Write-Host ''
    Write-Host ('Moved: {0} | Protected: {1} | Incomplete: {2} | Errors: {3}' -f $moved.Count, $protected.Count, $incomplete.Count, $errors.Count)
    if ($moved.Count -gt 0) {
        Write-Host 'Moved by category:'
        $moved | Group-Object Category | Sort-Object Name | ForEach-Object {
            Write-Host ('  {0}: {1}' -f $_.Name, $_.Count)
        }
    }
    if ($errors.Count -gt 0) {
        Write-Host ''
        Write-Host 'Files that could not be moved:' -ForegroundColor Red
        foreach ($errorItem in $errors) {
            Write-Host ('  {0} -- {1}' -f $errorItem.Source, $errorItem.Message) -ForegroundColor Red
        }
    }
}
catch {
    Write-Host ('Organizer failed: {0}' -f $_.Exception.Message) -ForegroundColor Red
    exit 1
}
