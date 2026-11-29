# Poke-Radar.ps1 (v2) -- elevated PS 5.1, leave running in its OWN window. Ctrl+C to stop.
# Usage: .\Poke-Radar.ps1 -Mine 1234,5678   (PIDs of YOUR working shells; their children are tagged MINE, not alerted)
# v2 adds: live tail of setupapi.dev.log (who is installing drivers, from where), USB enumeration alerts,
#          automatic evidence copy + SHA256 of any NEW or CHANGED driver file, new-service type awareness.
param([int[]]$Mine = @(), [int]$PollMs = 1000, [string]$Log = "C:\DriverAudit\Radar\radar.csv", [string]$Evidence = "C:\PokeBall_Quarantine\radar")
New-Item -ItemType Directory -Path (Split-Path $Log),$Evidence -Force | Out-Null
Start-Service CryptSvc -ErrorAction SilentlyContinue
$ownRoots = @($Mine) + @($PID)
$svcRoot  = 'HKLM:\SYSTEM\CurrentControlSet\Services'
$runKeys  = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
$oddPath  = '\\(Temp|AppData|ProgramData|Users\\Public|Downloads|Recycle)'
$lol      = '^(powershell|pwsh|cmd|rundll32|regsvr32|mshta|wscript|cscript|bitsadmin|certutil|wmic|msiexec|installutil|schtasks)\.exe$'
$critical = 'svchost.exe','lsass.exe','services.exe','csrss.exe','smss.exe','wininit.exe','winlogon.exe'
$sigCache = @{}

function Alert($level,$what,$detail) {
    $t = Get-Date -Format 'HH:mm:ss.fff'
    $c = switch ($level) { 'HIGH' {'Red'} 'WARN' {'Yellow'} 'MINE' {'DarkCyan'} default {'DarkGray'} }
    Write-Host "[$t] $level  $what  $detail" -ForegroundColor $c
    [PSCustomObject]@{Time=$t;Level=$level;What=$what;Detail=$detail} | Export-Csv $Log -Append -NoTypeInformation
}
function Get-Sig($path) {
    if (-not $sigCache.ContainsKey($path)) { $sigCache[$path] = Get-AuthenticodeSignature -LiteralPath $path }
    return $sigCache[$path]
}
function Capture-File($path) {      # evidence copy + hash, never executes anything
    try {
        $h = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLower()
        $dest = Join-Path $Evidence ("{0}_{1}.quar" -f (Get-Date -Format 'yyyyMMdd_HHmmss'), [IO.Path]::GetFileName($path))
        Copy-Item -LiteralPath $path -Destination $dest -Force
        $s = Get-Sig $path
        return "sha256=$h sig=$($s.Status) copy=$dest"
    } catch { return "capture-failed: $_" }
}

# ---------- baselines ----------
$seen = @{}
$procs = Get-CimInstance Win32_Process
foreach ($p in $procs) { $seen["$($p.ProcessId)|$($p.CreationDate.Ticks)"] = 1 }
$procs | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine |
    Export-Csv "$Log.baseline_processes.csv" -NoTypeInformation
$svcBase  = @{}; Get-ChildItem $svcRoot | ForEach-Object { $svcBase[$_.PSChildName] = 1 }
$drvBase  = @{}; Get-ChildItem "$env:SystemRoot\System32\drivers\*.sys" -ErrorAction SilentlyContinue | ForEach-Object { $drvBase[$_.Name] = $_.LastWriteTimeUtc.Ticks }
$infBase  = @{}; Get-ChildItem "$env:SystemRoot\INF\oem*.inf" -ErrorAction SilentlyContinue | ForEach-Object { $infBase[$_.Name] = 1 }
$rootBase = @{}; Get-ChildItem Cert:\LocalMachine\Root | ForEach-Object { $rootBase[$_.Thumbprint] = 1 }
$runBase  = @{}; foreach ($k in $runKeys) { if (Test-Path $k) { (Get-Item $k).Property | ForEach-Object { $runBase["$k|$_"] = 1 } } }
$usbBase  = @{}; Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\USB' -ErrorAction SilentlyContinue | ForEach-Object { $d = $_.PSChildName
              Get-ChildItem $_.PSPath -ErrorAction SilentlyContinue | ForEach-Object { $usbBase["$d\$($_.PSChildName)"] = 1 } }
$sf = "$env:SystemRoot\INF\setupapi.dev.log"; $sfPos = if (Test-Path $sf) { (Get-Item $sf).Length } else { 0 }
$lastEvt  = 0
Write-Host "RADAR ARMED. Baseline: $($procs.Count) processes, $($svcBase.Count) service keys, $($drvBase.Count) drivers, $($rootBase.Count) root certs, $($usbBase.Count) USB instances." -ForegroundColor Green

$tick = 0
while ($true) {
    Start-Sleep -Milliseconds $PollMs; $tick++

    # ---------- new processes ----------
    $cur = Get-CimInstance Win32_Process
    $ppid = @{}; $pname = @{}
    foreach ($p in $cur) { $ppid[[int]$p.ProcessId] = [int]$p.ParentProcessId; $pname[[int]$p.ProcessId] = $p.Name }
    foreach ($p in $cur) {
        $k = "$($p.ProcessId)|$($p.CreationDate.Ticks)"
        if ($seen[$k]) { continue }; $seen[$k] = 1

        $isMine = $false; $x = [int]$p.ProcessId
        for ($i = 0; $i -lt 12 -and $x; $i++) { if ($ownRoots -contains $x) { $isMine = $true; break }; $x = $ppid[$x] }

        $score = 0; $flags = @(); $path = $p.ExecutablePath; $name = $p.Name.ToLower()
        $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction SilentlyContinue
        $owner = if ($o -and $o.User) { "$($o.Domain)\$($o.User)" } else { "?" }
        if ($owner -match 'SYSTEM$') { $score += 1; $flags += 'SYSTEM' }
        if (-not $path) { $score += 2; $flags += 'NO-PATH' }
        else {
            if ($path -match $oddPath) { $score += 2; $flags += 'ODD-PATH' }
            $sig = Get-Sig $path
            if ($sig.Status -ne 'Valid') { $score += 3; $flags += "SIG-$($sig.Status)" }
            elseif ($sig.SignerCertificate.Subject -notmatch 'O=Microsoft') { $score += 1; $flags += 'NON-MS' }
            if ($critical -contains $name -and $path -notlike "$env:SystemRoot\System32\*") { $score += 5; $flags += 'MASQUERADE' }
        }
        if ($name -match $lol) { $score += 1; $flags += 'LOLBIN' }
        $par = $pname[[int]$p.ParentProcessId]
        if (-not $par) { $score += 1; $flags += 'ORPHAN' }
        if ($name -eq 'svchost.exe' -and $par -ne 'services.exe') { $score += 4; $flags += 'BAD-PARENT' }
        if ($name -eq 'lsass.exe' -and $par -ne 'wininit.exe')    { $score += 4; $flags += 'BAD-PARENT' }

        $level = if ($isMine) {'MINE'} elseif ($score -ge 4) {'HIGH'} elseif ($score -ge 2) {'WARN'} else {'INFO'}
        Alert $level "PROC $($p.Name) pid=$($p.ProcessId) parent=$par($($p.ParentProcessId)) owner=$owner" "[$($flags -join ',')] $path | $($p.CommandLine)"
        if ($level -eq 'HIGH' -and $path -and (Test-Path -LiteralPath $path)) { Alert 'HIGH' "  captured $($p.Name)" (Capture-File $path) }
    }

    # ---------- persistence / driver / trust / install-trail changes (every 5 ticks) ----------
    if ($tick % 5 -eq 0) {
        foreach ($s in Get-ChildItem $svcRoot) {
            if (-not $svcBase[$s.PSChildName]) {
                $svcBase[$s.PSChildName] = 1
                $pr = Get-ItemProperty $s.PSPath
                $lvl = if ($pr.Type -in 1,2,8) {'HIGH'} else {'WARN'}
                Alert $lvl "NEW SERVICE KEY $($s.PSChildName)" "Type=$($pr.Type) Start=$($pr.Start) Image=$($pr.ImagePath)"
            }
        }
        foreach ($f in Get-ChildItem "$env:SystemRoot\System32\drivers\*.sys" -ErrorAction SilentlyContinue) {
            $isNew = -not $drvBase.ContainsKey($f.Name)
            if ($isNew -or $drvBase[$f.Name] -ne $f.LastWriteTimeUtc.Ticks) {
                $drvBase[$f.Name] = $f.LastWriteTimeUtc.Ticks
                $what = if ($isNew) { "NEW DRIVER FILE $($f.Name)" } else { "DRIVER FILE MODIFIED $($f.Name)" }
                Alert 'HIGH' $what ($f.FullName + ' ' + (Capture-File $f.FullName))
            }
        }
        foreach ($f in Get-ChildItem "$env:SystemRoot\INF\oem*.inf" -ErrorAction SilentlyContinue) {
            if (-not $infBase[$f.Name]) { $infBase[$f.Name] = 1; Alert 'HIGH' "NEW DRIVER PACKAGE $($f.Name)" $f.FullName }
        }
        foreach ($c in Get-ChildItem Cert:\LocalMachine\Root) {
            if (-not $rootBase[$c.Thumbprint]) { $rootBase[$c.Thumbprint] = 1; Alert 'HIGH' "NEW ROOT CERT" "$($c.Subject) thumb=$($c.Thumbprint)" }
        }
        foreach ($k in $runKeys) { if (Test-Path $k) { (Get-Item $k).Property | ForEach-Object {
            if (-not $runBase["$k|$_"]) { $runBase["$k|$_"] = 1; Alert 'WARN' "NEW RUN ENTRY" "$k : $_" } } } }

        # USB devices being enumerated (phones, flash drives, anything that triggers driver installs)
        foreach ($dev in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\USB' -ErrorAction SilentlyContinue) {
            foreach ($inst in Get-ChildItem $dev.PSPath -ErrorAction SilentlyContinue) {
                $key = "$($dev.PSChildName)\$($inst.PSChildName)"
                if (-not $usbBase[$key]) { $usbBase[$key] = 1; $pp = Get-ItemProperty $inst.PSPath -ErrorAction SilentlyContinue
                    Alert 'WARN' "NEW USB DEVICE" "$key desc=$($pp.DeviceDesc) service=$($pp.Service)" } } }

        # live tail of the driver-install log: shows WHAT is being installed and FROM WHERE
        if (Test-Path $sf) {
            $len = (Get-Item $sf).Length
            if ($len -lt $sfPos) { $sfPos = 0 }                      # log rotated
            if ($len -gt $sfPos) {
                try { $fs = [IO.File]::Open($sf,'Open','Read','ReadWrite'); [void]$fs.Seek($sfPos,'Begin')
                      $sr = New-Object IO.StreamReader($fs); $txt = $sr.ReadToEnd(); $sr.Close(); $sfPos = $len
                      foreach ($ln in ($txt -split "`r?`n")) { if ($ln -match 'Import Driver Package|oem\d+\.inf|Section start|[A-Za-z]:\\[^\]]+\.inf') { if ($ln -notmatch 'Section start' ) { Alert 'WARN' 'SETUPAPI' $ln.Trim() } } }
                } catch {} } }

        try {
            Get-WinEvent -FilterHashtable @{LogName='System';Id=7045} -MaxEvents 5 -ErrorAction Stop | Where-Object { $_.RecordId -gt $lastEvt } |
                Sort-Object RecordId | ForEach-Object {
                    if ($lastEvt -ne 0) { Alert 'HIGH' "EVT7045 service installed" ($_.Message -replace "\s+",' ') }
                    $lastEvt = [math]::Max($lastEvt,$_.RecordId) }
        } catch {}
    }
}
