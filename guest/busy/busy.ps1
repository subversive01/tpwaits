<#
busy.ps1 -- make the lab's Windows server do ordinary work, so that the memory tool's signals can be counted
on a machine that is not idle. Harmless. Written by the tool's session; nobody edits it in the lab.

WHAT IT DOES
  First boot of a disk (there is no C:\busy\setup-done.txt yet):
    turns on two roles that are already in this Windows image's own store, the web server (IIS, with ASP.NET 4)
    and the name server (DNS). Nothing is downloaded: the machine has no network device. It puts two small
    pages into the web server's folder and one zone, busy.test, with ten made-up names into the name server.
    Then it writes WDT-BUSY-SETUP-DONE to the serial port and powers the machine off, so the disk can be kept.
  Every later boot:
    starts five small jobs, each a PowerShell process of its own, that go round and round:
      web     asks the web server on 127.0.0.1 for the two pages
      names   asks the name server on 127.0.0.1 for one of the ten names
      wmi     asks Windows for its list of services and of programs
      files   writes twenty small files in C:\busy\work, hashes them, packs them into a zip, removes them
      events  reads the last twenty lines of the System log and writes one line into the Application log
    It also makes three scheduled tasks that run "cmd /c ver" once a minute, starts one performance counter
    log, and keeps one timer and one folder watcher of its own. When every job has gone round three times
    (or after 40 minutes) it writes what is running and then WDT-READY BUSY. One minute later it starts a
    quick scan of Windows' own virus scanner, and it writes one line a minute for as long as the machine runs.

WHAT IT DOES NOT DO
  It reaches nothing outside the machine: the only address it uses is 127.0.0.1. It starts no program that is
  not part of Windows. It opens no other program's memory, makes no thread in another program, changes no
  security setting and no account, and writes only under C:\busy and C:\inetpub\wwwroot, plus what the two
  roles, the task scheduler, the counter log and the event log write for themselves.

Only the main process writes to the serial port. A job says how it is doing in C:\busy\counts\NAME.txt:
two numbers, how often it went round and how often that went well.
#>
param([string]$Job = 'main')

$ErrorActionPreference = 'Stop'
$Root = 'C:\busy'
$Counts = Join-Path $Root 'counts'
$Work = Join-Path $Root 'work'
$Jobs = @('web', 'names', 'wmi', 'files', 'events')

function Say([string[]]$Lines) {
  try { Add-Content -Path (Join-Path $Root 'log.txt') -Value $Lines } catch {}
  for ($attempt = 0; $attempt -lt 5; $attempt++) {
    try {
      $port = New-Object System.IO.Ports.SerialPort 'COM1', 115200, ([System.IO.Ports.Parity]::None), 8, ([System.IO.Ports.StopBits]::One)
      $port.WriteTimeout = 5000
      $port.Open()
      try { foreach ($line in $Lines) { $port.WriteLine($line) } } finally { $port.Close() }
      return
    } catch { Start-Sleep -Seconds 1 }
  }
}

function One-Line($Thing) {
  return ("$Thing").Trim().Replace("`r", ' ').Replace("`n", ' ')
}

function Quiet([string]$Command) {
  # A Windows command whose output is not wanted. Returns its exit code.
  & "$env:SystemRoot\System32\cmd.exe" /c "$Command >nul 2>&1"
  return $LASTEXITCODE
}

# ---------------------------------------------------------------- the first boot: the two roles

function Setup {
  $featuresFile = Join-Path $Root 'features.txt'
  if (-not (Test-Path $featuresFile)) {
    Say @('WDT-BUSY setup: turning on the web server and the name server from the image''s own store')
    Import-Module ServerManager
    $restart = $false
    foreach ($name in @('Web-Server', 'Web-Asp-Net45', 'DNS', 'RSAT-DNS-Server')) {
      try {
        $result = Install-WindowsFeature -Name $name
        $line = "WDT-BUSY setup: $name success=$($result.Success) restart=$($result.RestartNeeded)"
        if ("$($result.RestartNeeded)" -eq 'Yes') { $restart = $true }
      } catch {
        $line = "WDT-BUSY setup: $name NOT turned on: " + (One-Line $_)
      }
      Add-Content -Path $featuresFile -Value $line
      Say @($line)
    }
    if ($restart) {
      Say @('WDT-BUSY setup: restarting once, as a role asks')
      & "$env:SystemRoot\System32\shutdown.exe" /r /t 5
      return
    }
  }

  try {
    $site = "$env:SystemDrive\inetpub\wwwroot"
    Copy-Item -Path (Join-Path $PSScriptRoot 'busy.html') -Destination (Join-Path $site 'busy.html') -Force
    Copy-Item -Path (Join-Path $PSScriptRoot 'busy.aspx') -Destination (Join-Path $site 'busy.aspx') -Force
    Say @('WDT-BUSY setup: the two pages are in the web server''s folder')
  } catch {
    Say @('WDT-BUSY setup: the pages were NOT put in place: ' + (One-Line $_))
  }

  try {
    foreach ($wait in 1..30) {
      if ("$((Get-Service -Name DNS -ErrorAction SilentlyContinue).Status)" -eq 'Running') { break }
      Start-Sleep -Seconds 2
    }
    Import-Module DnsServer
    if (-not (Get-DnsServerZone -Name 'busy.test' -ErrorAction SilentlyContinue)) {
      Add-DnsServerPrimaryZone -Name 'busy.test' -ZoneFile 'busy.test.dns'
    }
    foreach ($n in 1..10) {
      try { Add-DnsServerResourceRecordA -ZoneName 'busy.test' -Name "host$n" -IPv4Address "10.0.0.$n" } catch {}
    }
    Say @('WDT-BUSY setup: the zone busy.test is in the name server')
  } catch {
    Say @('WDT-BUSY setup: the zone was NOT made: ' + (One-Line $_))
  }

  Set-Content -Path (Join-Path $Root 'setup-done.txt') -Value 'done'
  Say @('WDT-BUSY-SETUP-DONE')
  & "$env:SystemRoot\System32\shutdown.exe" /s /t 5
}

# ---------------------------------------------------------------- the five jobs

function Go-Round([string]$Name, [int]$Pause, [scriptblock]$Body) {
  $passes = 0
  $good = 0
  while ($true) {
    $passes++
    try { & $Body; $good++ } catch {
      try { Set-Content -Path (Join-Path $Counts "$Name-last-error.txt") -Value (One-Line $_) } catch {}
    }
    try {
      # written beside the file and moved into place, so the main process never reads it half written
      Set-Content -Path (Join-Path $Counts "$Name.new") -Value "$passes $good"
      Move-Item -Path (Join-Path $Counts "$Name.new") -Destination (Join-Path $Counts "$Name.txt") -Force
    } catch {}
    Start-Sleep -Seconds $Pause
  }
}

function Run-Job([string]$Name) {
  switch ($Name) {
    'web' {
      $client = New-Object System.Net.WebClient
      $client.Proxy = $null
      Go-Round 'web' 2 {
        $plain = $client.DownloadString('http://127.0.0.1/busy.html')
        $page = $client.DownloadString('http://127.0.0.1/busy.aspx')
        if ($plain -notmatch 'busy' -or $page -notmatch 'busy') { throw 'a page did not come back as written' }
      }
    }
    'names' {
      Go-Round 'names' 2 {
        $n = Get-Random -Minimum 1 -Maximum 11
        $answer = Resolve-DnsName -Name "host$n.busy.test" -Server 127.0.0.1 -Type A -DnsOnly -ErrorAction Stop
        if (-not $answer) { throw 'no answer' }
      }
    }
    'wmi' {
      Go-Round 'wmi' 10 {
        $services = @(Get-CimInstance -ClassName Win32_Service).Count
        $programs = @(Get-CimInstance -ClassName Win32_Process).Count
        if ($services -lt 1 -or $programs -lt 1) { throw 'an empty list' }
      }
    }
    'files' {
      $folder = Join-Path $Work "files-$PID"
      Go-Round 'files' 10 {
        New-Item -ItemType Directory -Force -Path $folder | Out-Null
        foreach ($n in 1..20) {
          $text = ('line ' + (Get-Random) + "`r`n") * (Get-Random -Minimum 100 -Maximum 2000)
          Set-Content -Path (Join-Path $folder "file$n.txt") -Value $text
        }
        $hashes = @(Get-ChildItem -Path $folder -Filter *.txt | Get-FileHash -Algorithm SHA256)
        Compress-Archive -Path (Join-Path $folder '*.txt') -DestinationPath (Join-Path $Work "files-$PID.zip") -Force
        Remove-Item -Path $folder -Recurse -Force
        if ($hashes.Count -ne 20) { throw 'not twenty files' }
      }
    }
    'events' {
      Go-Round 'events' 15 {
        $lines = @(Get-WinEvent -LogName System -MaxEvents 20)
        if ((Quiet 'eventcreate /T INFORMATION /ID 100 /L APPLICATION /SO busy /D "busy"') -ne 0) { throw 'the line was not written' }
        if ($lines.Count -lt 1) { throw 'an empty log' }
      }
    }
    default { throw "no such job: $Name" }
  }
}

# ---------------------------------------------------------------- every later boot: the main process

function Job-Counts {
  $words = @()
  $slowest = 1000000
  foreach ($name in $Jobs) {
    $passes = 0
    $good = 0
    try {
      $parts = ("" + (Get-Content -Path (Join-Path $Counts "$name.txt") -ErrorAction Stop | Select-Object -First 1)).Split(' ')
      $passes = [int]$parts[0]
      $good = [int]$parts[1]
    } catch {}
    if ($passes -lt $slowest) { $slowest = $passes }
    $words += "$name=$good/$passes"
  }
  return @{ Text = ($words -join ' '); Slowest = $slowest }
}

function Programs-Line {
  $groups = Get-Process | Group-Object -Property ProcessName | Sort-Object -Property Name
  return 'WDT-BUSY programs ' + (($groups | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' ')
}

function Main {
  Get-ChildItem -Path $Counts -Filter *.txt -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
  Say @('WDT-BUSY run: starting')

  $shell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  foreach ($name in $Jobs) {
    try {
      Start-Process -FilePath $shell -WindowStyle Hidden -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-Job', $name) | Out-Null
      Say @("WDT-BUSY run: job $name started")
    } catch {
      Say @("WDT-BUSY run: job $name NOT started: " + (One-Line $_))
    }
  }

  $made = 0
  foreach ($n in 1..3) {
    if ((Quiet "schtasks /create /tn busy-$n /sc minute /mo 1 /ru SYSTEM /tr ""cmd.exe /c ver"" /f") -eq 0) { $made++ }
  }
  Say @("WDT-BUSY run: scheduled tasks made: $made of 3")

  Quiet "logman create counter busy-counters -c ""\Processor(_Total)\% Processor Time"" ""\Memory\Available MBytes"" -si 5 -f csv -o $Root\counters" | Out-Null
  $started = Quiet 'logman start busy-counters'
  Say @("WDT-BUSY run: counter log exit code $started")

  try {
    $timer = New-Object System.Timers.Timer 10000
    Register-ObjectEvent -InputObject $timer -EventName Elapsed -SourceIdentifier 'busy-timer' -Action { $global:BusyTicks++ } | Out-Null
    $timer.Start()
    $watcher = New-Object System.IO.FileSystemWatcher $Work
    $watcher.IncludeSubdirectories = $true
    Register-ObjectEvent -InputObject $watcher -EventName Created -SourceIdentifier 'busy-watcher' -Action { $global:BusyFiles++ } | Out-Null
    $watcher.EnableRaisingEvents = $true
    Say @('WDT-BUSY run: timer and folder watcher started')
  } catch {
    Say @('WDT-BUSY run: timer or folder watcher NOT started: ' + (One-Line $_))
  }

  $deadline = (Get-Date).AddMinutes(40)
  while ((Get-Date) -lt $deadline) {
    if ((Job-Counts).Slowest -ge 3) { break }
    Wait-Event -SourceIdentifier 'busy-nothing' -Timeout 10 | Out-Null
  }
  $atReady = Job-Counts
  Say @("WDT-BUSY counts at ready (went well/went round): $($atReady.Text)", (Programs-Line))
  if ($atReady.Slowest -lt 3) { Say @('WDT-BUSY note: not every job went round three times in 40 minutes') }
  Say @('WDT-READY BUSY')

  $minute = 0
  while ($true) {
    Wait-Event -SourceIdentifier 'busy-nothing' -Timeout 60 | Out-Null
    $minute++
    if ($minute -eq 1) {
      $scanner = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
      try {
        if (-not (Test-Path $scanner)) { throw 'the scanner is not on this machine' }
        Start-Process -FilePath $scanner -WindowStyle Hidden -ArgumentList @('-Scan', '-ScanType', '1') | Out-Null
        Say @('WDT-BUSY scan started')
      } catch {
        Say @('WDT-BUSY scan NOT started: ' + (One-Line $_))
      }
    }
    $lines = @("WDT-BUSY minute $minute counts: $((Job-Counts).Text) | own timer $global:BusyTicks, own watcher $global:BusyFiles")
    if ($minute % 5 -eq 0) { $lines += (Programs-Line) }
    Say $lines
  }
}

# ---------------------------------------------------------------- start

$global:BusyTicks = 0
$global:BusyFiles = 0
try {
  New-Item -ItemType Directory -Force -Path $Root, $Counts, $Work | Out-Null
  if ($Job -ne 'main') {
    Run-Job $Job
  } elseif (-not (Test-Path (Join-Path $Root 'setup-done.txt'))) {
    Setup
  } else {
    Main
  }
} catch {
  $message = "WDT-FAIL busy $Job " + (One-Line $_)
  if ($Job -eq 'main') { Say @($message) } else {
    try { Set-Content -Path (Join-Path $Counts "$Job-failed.txt") -Value $message } catch {}
  }
  exit 1
}
