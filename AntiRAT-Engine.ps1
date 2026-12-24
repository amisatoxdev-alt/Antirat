$ErrorActionPreference = 'SilentlyContinue'
$Root = Join-Path $env:ProgramData 'AmiSatoxDev-AntiRAT'
$Quarantine = Join-Path $Root 'Quarantine'
$Log = Join-Path $Root 'Cleanup.log'
New-Item -ItemType Directory -Force -Path $Quarantine | Out-Null

function Write-Log([string]$Text) {
    $line = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $Text"
    $line | Tee-Object -FilePath $Log -Append
}
function Banner {
    Clear-Host
    Write-Host @"
    _    _   _ _____ ____      _  _____ ___  __  __
   / \  | \ | |_   _/ ___|    / \|_   _/ _ \|  \/  |
  / _ \ |  \| | | | \___ \   / _ \ | || | | | |\/| |
 / ___ \| |\  | | |  ___) | / ___ \| || |_| | |  | |
/_/   \_\_| \_| |_| |____/ /_/   \_\_| \___/|_|  |_|
"@ -ForegroundColor Cyan
    Write-Host '          AMISATOXDEV-OG AntiRAT CLI v2.1' -ForegroundColor White
    Write-Host '     detect  |  inspect  |  quarantine  |  report' -ForegroundColor DarkCyan
    Write-Host ''
}
function Get-Candidates {
    $roots = @($env:APPDATA, $env:LOCALAPPDATA, $env:TEMP, $env:ProgramData, (Join-Path $env:USERPROFILE 'Downloads')) |
        Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
    $hits = @{}
    foreach ($r in $roots) {
        Write-Host "Scanning $r ..." -ForegroundColor DarkGray
        Get-ChildItem -LiteralPath $r -Force -File -Recurse -ErrorAction SilentlyContinue |
          Where-Object {
            $_.Name -match '^(svchost|scvhost|svch0st|rnicrosoft|microsoft|client-build)([-_. ].*)?\.(exe|dll|bat|cmd|ps1|vbs|js)$' -or
            $_.FullName -match '(?i)\\(rnicrosoft|client-build)(\\|$)'
          } | ForEach-Object {
            $hits[$_.FullName.ToLowerInvariant()] = $_
          }
    }
    return @($hits.Values)
}
function Get-PathProcesses([string]$Target) {
    Get-CimInstance Win32_Process | Where-Object {
        $_.ExecutablePath -and ($_.ExecutablePath -ieq $Target)
    }
}
function Remove-ExactRunReferences([string]$Target) {
    $runKeys = @(
      'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
      'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
      'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
      'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
      'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
      'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    foreach ($key in $runKeys) {
        if (Test-Path $key) {
            $props = Get-ItemProperty -Path $key
            foreach ($prop in $props.PSObject.Properties) {
                if ($prop.Name -notmatch '^PS' -and [string]$prop.Value -match [regex]::Escape($Target)) {
                    Remove-ItemProperty -Path $key -Name $prop.Name -Force
                    Write-Log "Removed Run value '$($prop.Name)' referencing exact target: $Target"
                }
            }
        }
    }
    # Remove only shortcuts/scripts in Startup folders that reference this exact path.
    $startupFolders = @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) |
      Where-Object { $_ -and (Test-Path $_) }
    foreach ($folder in $startupFolders) {
        Get-ChildItem -LiteralPath $folder -Force -File | ForEach-Object {
            $f = $_
            $references = $false
            if ($f.Extension -in '.bat','.cmd','.ps1','.vbs','.js') {
                $references = (Get-Content -LiteralPath $f.FullName -Raw -ErrorAction SilentlyContinue) -match [regex]::Escape($Target)
            } elseif ($f.Extension -eq '.lnk') {
                try {
                    $shell = New-Object -ComObject WScript.Shell
                    $shortcut = $shell.CreateShortcut($f.FullName)
                    $references = (($shortcut.TargetPath + ' ' + $shortcut.Arguments) -match [regex]::Escape($Target))
                } catch {}
            }
            if ($references) {
                $dest = Join-Path $Quarantine ($f.Name + '.' + [guid]::NewGuid().ToString('N') + '.startup')
                Move-Item -LiteralPath $f.FullName -Destination $dest -Force
                Write-Log "Quarantined Startup item referencing exact target: $($f.FullName)"
            }
        }
    }
}
function Clean-One($item) {
    $path = $item.FullName
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return }
    $resolved = (Resolve-Path -LiteralPath $path).Path
    $winSystem = @((Join-Path $env:windir 'System32\svchost.exe'),(Join-Path $env:windir 'SysWOW64\svchost.exe'))
    if ($winSystem -contains $resolved) {
        Write-Log "BLOCKED protected Windows svchost path: $resolved"
        return
    }
    $sig = (Get-AuthenticodeSignature -LiteralPath $resolved).Status.ToString()
    $hash = (Get-FileHash -LiteralPath $resolved -Algorithm SHA256).Hash
    Write-Host ''
    Write-Host "Candidate: $resolved" -ForegroundColor Yellow
    Write-Host "Signature: $sig | SHA256: $hash" -ForegroundColor Gray
    Write-Host 'This is a name/path heuristic, not a malware verdict.' -ForegroundColor DarkYellow
    $answer = Read-Host 'Quarantine this exact file and remove persistence pointing to it? [y/N]'
    if ($answer -notmatch '^(y|yes)$') { Write-Log "Skipped: $resolved"; return }

    # Stop only processes whose executable path exactly matches the confirmed candidate.
    $procs = @(Get-PathProcesses $resolved)
    foreach ($proc in $procs) {
        Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
        Write-Log "Stopped PID $($proc.ProcessId) for exact path $resolved"
    }

    Remove-ExactRunReferences $resolved

    # Quarantine the file (reversible) rather than permanently deleting it.
    $dest = Join-Path $Quarantine (([IO.Path]::GetFileName($resolved)) + '.' + [guid]::NewGuid().ToString('N') + '.quarantined')
    try {
        Move-Item -LiteralPath $resolved -Destination $dest -Force -ErrorAction Stop
        Write-Log "QUARANTINED $resolved -> $dest"
        Write-Host "Quarantined: $dest" -ForegroundColor Green
    } catch {
        Write-Log "FAILED to quarantine $resolved : $($_.Exception.Message)"
        Write-Host "Could not quarantine. File may be locked or protected." -ForegroundColor Red
    }
}
function Scan-And-Clean {
    Write-Host 'Searching common user-writable locations for lookalike names...' -ForegroundColor Cyan
    $items = @(Get-Candidates)
    if ($items.Count -eq 0) {
        Write-Host 'No filename/path matches found.' -ForegroundColor Green
        Write-Log 'Scan complete: no heuristic filename/path matches.'
        return
    }
    Write-Host "`nFound $($items.Count) candidate(s):" -ForegroundColor Yellow
    $i = 0
    foreach ($it in $items) { $i++; Write-Host ("[{0}] {1}" -f $i,$it.FullName) }
    Write-Log "Scan found $($items.Count) candidate(s)."
    Write-Host "`nReview each candidate. Only exact confirmed files are processed." -ForegroundColor DarkCyan
    foreach ($it in $items) { Clean-One $it }
    Write-Host "`nScan/cleanup pass complete. See $Log" -ForegroundColor Green
}
function Defender-Scan {
    try {
        Write-Host 'Updating Microsoft Defender signatures...' -ForegroundColor Cyan
        Update-MpSignature
        Write-Host 'Starting Microsoft Defender full scan...' -ForegroundColor Cyan
        Start-MpScan -ScanType FullScan
        Write-Log 'Requested Microsoft Defender full scan.'
        Write-Host 'Defender full scan started. It may continue in the background.' -ForegroundColor Green
    } catch {
        Write-Log "Defender error: $($_.Exception.Message)"
        Write-Host "Defender command failed: $($_.Exception.Message)" -ForegroundColor Red
    }
}

do {
    Banner
    Write-Host '[1] Scan + targeted cleanup' -ForegroundColor White
    Write-Host '[2] Microsoft Defender full scan'
    Write-Host '[3] Open cleanup log'
    Write-Host '[4] Open quarantine folder'
    Write-Host '[5] Restart Windows'
    Write-Host '[6] Exit'
    $choice = Read-Host "`nSelect"
    switch ($choice) {
      '1' { Scan-And-Clean; Read-Host 'Press Enter to continue' | Out-Null }
      '2' { Defender-Scan; Read-Host 'Press Enter to continue' | Out-Null }
      '3' { if (Test-Path $Log) { notepad.exe $Log } else { Write-Host 'No log yet.'; Start-Sleep 1 } }
      '4' { Start-Process explorer.exe $Quarantine }
      '5' {
          $confirm = Read-Host 'Restart this computer now? Type RESTART to confirm'
          if ($confirm -ceq 'RESTART') { Write-Log 'User confirmed restart.'; Restart-Computer -Force }
      }
      '6' { break }
      default { Write-Host 'Invalid option.' -ForegroundColor Yellow; Start-Sleep 1 }
    }
} while ($choice -ne '6')
