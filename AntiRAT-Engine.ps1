# AMISATOXDEV-OG AntiRAT CLI v2.2
# Audit-first defensive scanner. No bulk deletion.
$ErrorActionPreference = 'SilentlyContinue'
$Base = Join-Path $env:ProgramData 'AmiSatoxDev-AntiRAT'
$Quarantine = Join-Path $Base 'Quarantine'
$Log = Join-Path $Base 'AntiRAT-v2.2.log'
New-Item -ItemType Directory -Force -Path $Quarantine | Out-Null

function Log([string]$m) {
  $s = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $m"
  $s | Tee-Object -FilePath $Log -Append
}
function Header {
  Clear-Host
  Write-Host @'
   _    _   _ _____ ____      _  _____ ___  __  __
  / \  | \ | |_   _/ ___|    / \|_   _/ _ \|  \/  |
 / _ \ |  \| | | | \___ \   / _ \ | || | | | |\/| |
/ ___ \| |\  | | |  ___) | / ___ \| || |_| | |  | |
/_/   \_\_| \_| |_| |____/ /_/   \_\_| \___/|_|  |_|
'@ -ForegroundColor Cyan
  Write-Host '          AMISATOXDEV-OG AntiRAT CLI v2.2' -ForegroundColor White
  Write-Host '  Startup audit + precise svchost impersonation checks' -ForegroundColor DarkCyan
  Write-Host ''
}
function Normalize-Path([string]$p) {
  if ([string]::IsNullOrWhiteSpace($p)) { return $null }
  $p = [Environment]::ExpandEnvironmentVariables($p.Trim().Trim('"'))
  try { return [IO.Path]::GetFullPath($p) } catch { return $null }
}
function Extract-ExePath([string]$command) {
  if ([string]::IsNullOrWhiteSpace($command)) { return $null }
  $c = [Environment]::ExpandEnvironmentVariables($command.Trim())
  if ($c -match '^\s*"([^"]+\.exe)"') { return Normalize-Path $matches[1] }
  if ($c -match '^\s*(.+?\.exe)(?:\s|$)') { return Normalize-Path $matches[1].Trim('"') }
  return $null
}
function Is-OfficialSvchost([string]$p) {
  if (!$p) { return $false }
  $allowed = @((Join-Path $env:windir 'System32\svchost.exe'),(Join-Path $env:windir 'SysWOW64\svchost.exe'))
  foreach ($a in $allowed) { if ($p -ieq $a) { return $true } }
  return $false
}
function Get-Signature([string]$p) {
  if (!(Test-Path -LiteralPath $p -PathType Leaf)) { return 'Missing' }
  try { return (Get-AuthenticodeSignature -LiteralPath $p).Status.ToString() } catch { return 'Unknown' }
}
$script:Findings = [System.Collections.Generic.List[object]]::new()
function Add-Finding($kind,$name,$command,$path,$source,$risk,$detail) {
  $script:Findings.Add([pscustomobject]@{
    Kind=$kind; Name=$name; Command=$command; Path=$path; Source=$source
    Risk=$risk; Signature=(if($path){Get-Signature $path}else{'N/A'}); Detail=$detail
  }) | Out-Null
}
function Scan-RunningProcesses {
  Write-Host '[1/5] Checking running svchost.exe processes...' -ForegroundColor Cyan
  Get-CimInstance Win32_Process | Where-Object { $_.Name -match '(?i)^(svchost|scvhost|svch0st)\.exe$' } | ForEach-Object {
    $p = Normalize-Path $_.ExecutablePath
    if ($_.Name -ieq 'svchost.exe' -and (Is-OfficialSvchost $p)) {
      Log "Protected expected Windows svchost.exe PID=$($_.ProcessId) Path=$p"
    } else {
      Add-Finding 'Process' $_.Name $_.CommandLine $p "PID $($_.ProcessId)" 'HIGH' 'svchost lookalike or unexpected executable path'
    }
  }
}
function Scan-RunKeys {
  Write-Host '[2/5] Auditing Run/RunOnce registry startup keys...' -ForegroundColor Cyan
  $keys = @(
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKU:\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Run'
  )
  foreach ($k in $keys) {
    if (Test-Path $k) {
      $props = Get-ItemProperty $k
      foreach ($prop in $props.PSObject.Properties) {
        if ($prop.Name -match '^PS') { continue }
        $cmd = [string]$prop.Value
        $path = Extract-ExePath $cmd
        $leaf = if($path){[IO.Path]::GetFileName($path)}else{''}
        $badName = $leaf -match '(?i)^(svchost|scvhost|svch0st)\.exe$'
        $userWritable = $path -match "(?i)\\(AppData|Temp|Downloads|ProgramData)\\"
        $sig = if($path){Get-Signature $path}else{'Unknown'}
        if ($badName -and !(Is-OfficialSvchost $path)) {
          Add-Finding 'Registry startup' $prop.Name $cmd $path $k 'HIGH' 'svchost-like executable referenced by startup'
        } elseif ($userWritable -and $sig -ne 'Valid') {
          Add-Finding 'Registry startup' $prop.Name $cmd $path $k 'REVIEW' 'Startup command points to user-writable path; signature is not Valid'
        }
      }
    }
  }
}
function Scan-StartupFolders {
  Write-Host '[3/5] Auditing Startup folders...' -ForegroundColor Cyan
  $folders = @([Environment]::GetFolderPath('Startup'),[Environment]::GetFolderPath('CommonStartup')) | Where-Object { $_ -and (Test-Path $_) }
  foreach ($folder in $folders) {
    Get-ChildItem -LiteralPath $folder -Force -File | ForEach-Object {
      $f=$_
      $cmd=$f.FullName
      if ($f.Extension -eq '.lnk') {
        try { $w=New-Object -ComObject WScript.Shell; $l=$w.CreateShortcut($f.FullName); $cmd=$l.TargetPath+' '+$l.Arguments } catch {}
      } elseif ($f.Extension -in '.bat','.cmd','.ps1','.vbs','.js') {
        $cmd=Get-Content -LiteralPath $f.FullName -Raw
      }
      $p=Extract-ExePath $cmd
      if (($p -and ([IO.Path]::GetFileName($p) -match '(?i)^(svchost|scvhost|svch0st)\.exe$') -and !(Is-OfficialSvchost $p)) -or
          ($p -match "(?i)\\(AppData|Temp|Downloads)\\") ) {
        Add-Finding 'Startup folder' $f.Name $cmd $p $folder 'REVIEW' 'Startup item points to a user-writable or svchost-like path'
      }
    }
  }
}
function Scan-TasksAndServices {
  Write-Host '[4/5] Auditing scheduled tasks and services...' -ForegroundColor Cyan
  Get-ScheduledTask | ForEach-Object {
    $task=$_
    foreach($a in $task.Actions) {
      $cmd=[string]$a.Execute+' '+[string]$a.Arguments
      $p=Extract-ExePath $cmd
      if (($p -and ([IO.Path]::GetFileName($p) -match '(?i)^(svchost|scvhost|svch0st)\.exe$') -and !(Is-OfficialSvchost $p)) -or
          ($p -match "(?i)\\(AppData|Temp|Downloads)\\") ) {
        Add-Finding 'Scheduled task' ($task.TaskPath+$task.TaskName) $cmd $p 'Task Scheduler' 'REVIEW' 'Task action points to user-writable or svchost-like path'
      }
    }
  }
  Get-CimInstance Win32_Service | ForEach-Object {
    $cmd=[string]$_.PathName
    $p=Extract-ExePath $cmd
    if (($p -and ([IO.Path]::GetFileName($p) -match '(?i)^(svchost|scvhost|svch0st)\.exe$') -and !(Is-OfficialSvchost $p)) -or
        ($p -match "(?i)\\(AppData|Temp|Downloads)\\") ) {
      Add-Finding 'Service' $_.Name $cmd $p 'Windows Services' 'REVIEW' 'Service executable path is unusual; do not auto-remove service'
    }
  }
}
function Scan-Filesystem {
  Write-Host '[5/5] Searching common writable folders for fake svchost names...' -ForegroundColor Cyan
  $roots=@($env:APPDATA,$env:LOCALAPPDATA,$env:TEMP,$env:ProgramData,(Join-Path $env:USERPROFILE 'Downloads')) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique
  foreach($r in $roots) {
    Get-ChildItem -LiteralPath $r -Filter 'svchost.exe' -File -Force -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
      $p=Normalize-Path $_.FullName
      if (!(Is-OfficialSvchost $p)) {
        Add-Finding 'File' $_.Name '' $p $r 'HIGH' 'svchost.exe found outside the two standard Windows locations'
      }
    }
    Get-ChildItem -LiteralPath $r -Directory -Force -ErrorAction SilentlyContinue |
      Where-Object { $_.Name -match '(?i)^(rnicrosoft|client-build)$' } |
      ForEach-Object { Log "Review-only folder name match: $($_.FullName) (folder name alone is not malware evidence)" }
  }
}
function Show-Findings {
  if ($script:Findings.Count -eq 0) { Write-Host 'No suspicious startup/process/file matches found.' -ForegroundColor Green; return }
  Write-Host "`nFindings: $($script:Findings.Count)" -ForegroundColor Yellow
  $i=0
  foreach($f in $script:Findings) {
    $i++
    Write-Host "`n[$i] $($f.Risk) | $($f.Kind) | $($f.Name)" -ForegroundColor Yellow
    Write-Host "    Path: $($f.Path)"
    Write-Host "    Source: $($f.Source)"
    Write-Host "    Signature: $($f.Signature)"
    Write-Host "    Detail: $($f.Detail)"
  }
}
function Save-Report {
  "===== AntiRAT v2.2 scan $(Get-Date) =====" | Out-File $Log -Append -Encoding utf8
  $script:Findings | Format-List * | Out-String | Out-File $Log -Append -Encoding utf8
  Log "Scan complete. Findings=$($script:Findings.Count)."
  Write-Host "`nReport: $Log" -ForegroundColor Green
}
function Quarantine-Finding {
  Show-Findings
  if(!$script:Findings.Count){return}
  $n=Read-Host "`nEnter finding number to inspect/quarantine (0 cancels)"
  if($n -notmatch '^\d+$' -or [int]$n -lt 1 -or [int]$n -gt $script:Findings.Count){return}
  $f=$script:Findings[[int]$n-1]
  if(!$f.Path -or !(Test-Path -LiteralPath $f.Path -PathType Leaf)){Write-Host 'No existing exact file path to quarantine.' -ForegroundColor Yellow;return}
  if(Is-OfficialSvchost (Normalize-Path $f.Path)){Write-Host 'Protected Windows svchost path. Blocked.' -ForegroundColor Red;return}
  $sig=Get-Signature $f.Path
  Write-Host "Selected exact file: $($f.Path)"
  Write-Host "Signature: $sig"
  Write-Host 'This tool cannot prove a file is malware. Verify the finding before proceeding.' -ForegroundColor Yellow
  $ok=Read-Host 'Type QUARANTINE to stop exact-path process and move this file into quarantine'
  if($ok -cne 'QUARANTINE'){return}
  $full=Normalize-Path $f.Path
  Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and ((Normalize-Path $_.ExecutablePath) -ieq $full) } | ForEach-Object {
    Stop-Process -Id $_.ProcessId -Force
    Log "Stopped process PID=$($_.ProcessId) exact path=$full"
  }
  $dest=Join-Path $Quarantine (([IO.Path]::GetFileName($full))+'.'+[guid]::NewGuid().ToString('N')+'.quarantined')
  try {
    Move-Item -LiteralPath $full -Destination $dest -Force -ErrorAction Stop
    Log "Quarantined exact file $full -> $dest"
    Write-Host "Quarantined: $dest" -ForegroundColor Green
    Write-Host 'Startup references are reported for manual review; unrelated entries were not removed.' -ForegroundColor Cyan
  } catch { Write-Host "Quarantine failed: $($_.Exception.Message)" -ForegroundColor Red }
}
do {
  Header
  Write-Host '[1] Full startup + process + file audit'
  Write-Host '[2] Review findings / quarantine selected exact file'
  Write-Host '[3] Open report'
  Write-Host '[4] Open quarantine folder'
  Write-Host '[5] Microsoft Defender full scan'
  Write-Host '[6] Restart Windows'
  Write-Host '[7] Exit'
  $c=Read-Host "`nSelect"
  switch($c) {
    '1' { $script:Findings.Clear(); Scan-RunningProcesses; Scan-RunKeys; Scan-StartupFolders; Scan-TasksAndServices; Scan-Filesystem; Save-Report; Show-Findings; Read-Host 'Press Enter' | Out-Null }
    '2' { Quarantine-Finding; Read-Host 'Press Enter' | Out-Null }
    '3' { if(Test-Path $Log){notepad.exe $Log}else{Write-Host 'No report yet.';Start-Sleep 1} }
    '4' { Start-Process explorer.exe $Quarantine }
    '5' { try{Update-MpSignature;Start-MpScan -ScanType FullScan;Log 'Defender full scan requested.';Write-Host 'Defender scan started.' -ForegroundColor Green}catch{Write-Host $_.Exception.Message -ForegroundColor Red};Read-Host 'Press Enter'|Out-Null }
    '6' { $r=Read-Host 'Type RESTART to confirm'; if($r -ceq 'RESTART'){Log 'User confirmed restart';Restart-Computer -Force} }
    '7' { break }
    default { Write-Host 'Invalid choice';Start-Sleep 1 }
  }
} while($c -ne '7')
