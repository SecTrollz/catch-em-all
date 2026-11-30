#Requires -Version 5.1
<#
.SYNOPSIS
Checks Windows drivers, installed programs, certificates and network settings.
.NOTES
PokeHunt v3. Run without arguments for the guided menu.
Reports are saved locally. Only an explicitly confirmed change alters driver settings.

MIT License

Copyright (c) 2026 Evan Saurage

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
#>
[CmdletBinding()]
param(
    [ValidateSet('menu','scan','review','apply','report','network','undo','radar','capture','status','doctor','help')]
    [string]$Command = 'menu',
    [string]$Out = 'C:\DriverAudit\PokeDex',
    [string]$Quarantine = 'C:\PokeBall_Quarantine',
    [string]$LolDrivers, [string]$KnownGood, [string]$KnownGoodCerts, [string]$MakeKnownGood,
    [ValidateRange(1,1440)][int]$ClusterMinutes = 20,
    [switch]$Fresh, [switch]$Plain, [switch]$Pause, [switch]$LoadOnly,
    [int[]]$Mine = @()
)
$ErrorActionPreference = 'Stop'
$script:StopRequested = $false
$script:Cache = @{}
$script:Scan = $null

function Say([string]$Text = '', [string]$Color = '') {
    if ($Color -and -not $Plain) { Write-Host $Text -ForegroundColor $Color }
    else { Write-Host $Text }
}
function Clear-Screen {}
function Ask-Key([string]$Prompt, [string[]]$Valid, [string]$Default = '') {
    while ($true) {
        if ($Prompt) { Say $Prompt }
        if ($Host.Name -eq 'ConsoleHost' -and -not [Console]::IsInputRedirected) {
            $key = [Console]::ReadKey($true)
            $answer = switch ($key.Key) {
                'Enter' { $Default }
                'Escape' {
                    if ('M' -in $Valid) { return 'M' }
                    if ('N' -in $Valid -and 'Y' -in $Valid -and $Valid.Count -eq 2) { return 'N' }
                    return 'Q'
                }
                default { [string]$key.KeyChar }
            }
        } else {
            $answer = Read-Host
            if ($null -eq $answer) {
                if ('M' -in $Valid) { return 'M' }
                return 'Q'
            }
            if (-not $answer.Trim()) { $answer = $Default }
        }
        if ($answer -in $Valid) { return $answer.ToUpperInvariant() }
        Say "Choose one of $($Valid -join ', ')." 'Yellow'
    }
}
function Wait-Enter([string]$Text) { [void](Ask-Key $Text @('ENTER','Q') 'ENTER') }
function Get-Leaf([string]$Path) {
    return ($Path -split '[\\/]')[-1]
}
function Get-Base([string]$Path) {
    $leaf = Get-Leaf $Path
    $dot = $leaf.LastIndexOf('.')
    if ($dot -gt 0) { return $leaf.Substring(0,$dot) }
    return $leaf
}
function Get-Dir([string]$Path) {
    $separator = $Path.LastIndexOfAny([char[]]@('\','/'))
    if ($separator -lt 0) { return '' }
    if ($separator -eq 0 -or ($separator -eq 2 -and $Path[1] -eq ':')) {
        return $Path.Substring(0,$separator + 1)
    }
    return $Path.Substring(0,$separator)
}
function Test-Stop {
    if ($Host.Name -eq 'ConsoleHost' -and -not [Console]::IsInputRedirected) {
        while ([Console]::KeyAvailable) {
            if ([Console]::ReadKey($true).Key -eq 'Escape') { $script:StopRequested = $true }
        }
    }
    return $script:StopRequested
}
function Write-AtomicText([string]$Path, [string]$Text) {
    $temp = "$Path.tmp"
    [IO.File]::WriteAllText($temp,$Text,[Text.UTF8Encoding]::new($false))
    if ([IO.File]::Exists($Path)) { [IO.File]::Replace($temp,$Path,"$Path.bak") }
    else { [IO.File]::Move($temp,$Path) }
}
function Get-StrHash([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}
function Read-Json([string]$Path) {
    if (Test-Path -LiteralPath $Path) { Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json }
}
function Show-Problem([string]$Task, $ErrorRecord) {
    Say "Could not $Task. $($ErrorRecord.Exception.Message)" 'Yellow'
    if ($Out -and (Test-Path -LiteralPath $Out)) {
        try { Add-Content -LiteralPath (Join-Path $Out 'errors.log') -Value "$(Get-Date -Format o) $Task :: $ErrorRecord" } catch {}
    }
}
# First-run guidance

function Show-PokeHuntGuide {
    Say 'How PokeHunt works' 'Cyan'
    Say '1. Check this PC. PokeHunt looks at drivers, installed software, and settings that affect what Windows trusts.'
    Say '2. Review one item at a time. Each question tells you what PokeHunt found, why it came up, and what your answer means.'
    Say '3. Decide whether to make any changes. Checking and answering questions leave your drivers and settings in place. Any proposed fix is shown separately before you confirm it.'
    Say ''
    Say 'Choose "I recognize it" when you remember the item. If the name and publisher disagree, PokeHunt may also ask where it came from. For example, you might remember installing a Proton app, but the file might be signed by a different company.'
    Say 'Choose "I do not recognize it" or "I am not sure" whenever that is what you know. You can go back and change an answer, or return to the menu and continue later.'
}

function Get-PokeHuntMenuAction([bool]$HasScan, [int]$QuestionsLeft, [bool]$ScanInterrupted) {
    # Returns an action for the main dispatcher. The caller owns scan and review state.
    while ($true) {
        Clear-Screen
        Say 'PokeHunt' 'Cyan'
        if ($ScanInterrupted) {
            Say 'The last check stopped early. Start the check again to refresh the results. Your saved answers are kept.'
            $primary = 'scan'
            $label = 'Run the check again'
        } elseif (-not $HasScan) {
            Say 'Start with a check. PokeHunt will tell you when it needs your help.'
            $primary = 'scan'
            $label = 'Check this PC'
        } elseif ($QuestionsLeft -gt 0) {
            Say "Questions left: $QuestionsLeft. You can answer one now and come back later."
            $primary = 'review'
            $label = 'Continue reviewing'
        } else {
            Say 'You have answered all the questions from the last check.'
            $primary = 'report'
            $label = 'See what the check found'
        }
        Say ''
        Say "[Enter] $label" 'White'
        if ($HasScan) { Say '[O] More options, including changing an answer' }
        Say '[H] How this works'
        Say '[Q] Quit'
        $keys = @('ENTER','H','Q')
        if ($HasScan) { $keys += 'O' }
        switch (Ask-Key '' $keys 'ENTER') {
            'ENTER' { return $primary }
            'O' { return 'options' }
            'Q' { return 'quit' }
            'H' { Clear-Screen; Show-PokeHuntGuide; Wait-Enter 'Press Enter to return to the menu.' }
        }
    }
}
# ---------- helpers ----------
if (-not ('RegLW' -as [type])) {
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public class RegLW {
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] static extern int RegOpenKeyEx(IntPtr h, string s, int o, int sam, out IntPtr r);
  [DllImport("advapi32.dll")] static extern int RegQueryInfoKey(IntPtr h, IntPtr a, IntPtr b, IntPtr c, IntPtr d, IntPtr e, IntPtr f, IntPtr g, IntPtr i, IntPtr j, IntPtr k, out long lw);
  [DllImport("advapi32.dll")] static extern int RegCloseKey(IntPtr h);
  public static long Get(string sub) {
    IntPtr r; if (RegOpenKeyEx(new IntPtr(-2147483646), sub, 0, 0x20019, out r) != 0) return 0;
    long lw; int rc = RegQueryInfoKey(r, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out lw);
    RegCloseKey(r); return rc == 0 ? lw : 0; }
}
'@ }
function LW($sub) { $v = [RegLW]::Get($sub); if ($v) { [DateTime]::FromFileTimeUtc($v) } }
function Load-Hashes($p) {
    $h = New-Object 'System.Collections.Generic.HashSet[string]'
    if ($p -and (Test-Path $p)) { foreach ($m in [regex]::Matches((Get-Content $p -Raw),'(?i)\b[0-9a-f]{64}\b')) { [void]$h.Add($m.Value.ToLower()) } }
    return ,$h }
function Resolve-DrvPath($p) {
    if (-not $p) { return $null }
    $p = ([Environment]::ExpandEnvironmentVariables($p)).Trim().Trim('"') -replace '^\\\?\?\\',''
    $p = $p -replace '^\\SystemRoot', $env:SystemRoot
    if ($p -match '^(?i)system32') { $p = Join-Path $env:SystemRoot $p }
    if ($p -match '(?i)^(.+?\.sys)(?:["\s]|$)') { $p = $Matches[1] }
    return $p
}
function Get-PeStamp($b) {
    try { $pe = [BitConverter]::ToInt32($b,0x3C); [DateTimeOffset]::FromUnixTimeSeconds([int64][BitConverter]::ToUInt32($b,$pe+8)).UtcDateTime } catch { $null } }
function Get-PeImports($b) {      # names of imported functions, parsed from the raw bytes (nothing is executed)
    $res = New-Object System.Collections.Generic.List[string]
    try {
        $pe = [BitConverter]::ToInt32($b,0x3C)
        if ([BitConverter]::ToUInt32($b,$pe) -ne 0x4550) { return $res }
        $nsec = [BitConverter]::ToUInt16($b,$pe+6); $optSize = [BitConverter]::ToUInt16($b,$pe+20)
        $opt = $pe + 24; $magic = [BitConverter]::ToUInt16($b,$opt); $is64 = ($magic -eq 0x20b)
        $dd = if ($is64) { $opt + 112 } else { $opt + 96 }
        $impRva = [BitConverter]::ToUInt32($b,$dd+8); if (-not $impRva) { return $res }
        $secTab = $opt + $optSize; $secs = @()
        for ($i = 0; $i -lt $nsec; $i++) { $o = $secTab + 40*$i
            $secs += [PSCustomObject]@{ VS=[BitConverter]::ToUInt32($b,$o+8); VA=[BitConverter]::ToUInt32($b,$o+12); RS=[BitConverter]::ToUInt32($b,$o+16); Raw=[BitConverter]::ToUInt32($b,$o+20) } }
        $r2o = { param($rva) foreach ($s in $secs) { if ($rva -ge $s.VA -and $rva -lt ($s.VA + [Math]::Max($s.VS,$s.RS))) { return [int]($rva - $s.VA + $s.Raw) } } return -1 }
        $rstr = { param($o) $e = $o; while ($e -lt $b.Length -and $b[$e] -ne 0) { $e++ }; [Text.Encoding]::ASCII.GetString($b,$o,$e-$o) }
        $d = & $r2o $impRva; $guard = 0
        while ($d -ge 0 -and $d + 20 -le $b.Length -and $guard++ -lt 200) {
            $oft = [BitConverter]::ToUInt32($b,$d); $nm = [BitConverter]::ToUInt32($b,$d+12); $ft = [BitConverter]::ToUInt32($b,$d+16)
            if (-not $nm -and -not $ft) { break }
            $t = & $r2o $(if ($oft) { $oft } else { $ft }); $step = if ($is64) { 8 } else { 4 }; $n = 0
            while ($t -ge 0 -and $t + $step -le $b.Length -and $n++ -lt 3000) {
                $v = if ($is64) { [BitConverter]::ToInt64($b,$t) } else { [BitConverter]::ToInt32($b,$t) }
                if ($v -eq 0) { break }
                if ($v -gt 0) { $no = & $r2o $v; if ($no -ge 0) { [void]$res.Add((& $rstr ($no+2))) } }
                $t += $step }
            $d += 20 }
    } catch {}
    return $res }

$impCats = [ordered]@{
  'PHYS-MEM'    = 'MmMapIoSpace|MmCopyMemory|MmGetPhysicalAddress|ZwMapViewOfSection'
  'PROC-ACCESS' = 'ZwTerminateProcess|PsLookupProcessByProcessId|ZwOpenProcess|KeStackAttachProcess|MmCopyVirtualMemory'
  'CALLBACKS'   = 'PsSetCreateProcessNotifyRoutine|PsSetLoadImageNotifyRoutine|PsSetCreateThreadNotifyRoutine|ObRegisterCallbacks|CmRegisterCallback'
  'NET-FILTER'  = 'FwpsCalloutRegister|NdisFRegisterFilterDriver|NdisRegisterProtocol|TdiRegister'
  'LOAD-CODE'   = 'ZwLoadDriver|ZwSetSystemInformation'
}

function Collect-DriverInventory {
    $bcd = @(Get-OptionalCheck 'read Windows boot settings' { bcdedit /enum '{current}' 2>&1 }) -join "`n"
    $dbg = @(Get-OptionalCheck 'read Windows debug settings' { bcdedit /dbgsettings 2>&1 }) -join "`n"
    $sb = try { Confirm-SecureBootUEFI } catch { 'n/a' }
    $trust = [ordered]@{
      BootState        = (Get-CimInstance Win32_ComputerSystem).BootupState
      TestSigning      = [bool]($bcd -match '(?im)^\s*testsigning\s+Yes')
      NoIntegrityChecks= [bool]($bcd -match '(?im)^\s*nointegritychecks\s+Yes')
      KernelDebugOn    = [bool]($bcd -match '(?im)^\s*debug\s+Yes')
      SecureBoot       = $sb
      HVCI             = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -ErrorAction SilentlyContinue).Enabled
      VulnDriverBlocklist = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -ErrorAction SilentlyContinue).VulnerableDriverBlocklistEnable }
    # ---------- 2. lineage evidence sources ----------
    Say "Reading Windows driver installation history."
    $ev7045 = @{}; $all7045 = @()
    try { foreach ($e in (Get-WinEvent -FilterHashtable @{LogName='System';Id=7045} -ErrorAction Stop)) {
        $acct = try { $e.UserId.Translate([Security.Principal.NTAccount]).Value } catch { [string]$e.UserId }
        $r = [PSCustomObject]@{ Time=$e.TimeCreated.ToUniversalTime(); Service=[string]$e.Properties[0].Value; Image=[string]$e.Properties[1].Value; Account=$acct }
        $all7045 += $r; $ev7045[$r.Service.ToLower()] = $r } } catch {}

    $setup = @()
    foreach ($f in Get-ChildItem "$env:SystemRoot\INF\setupapi.dev*.log" -ErrorAction SilentlyContinue) {
        $cur = $null
        foreach ($ln in (Get-Content -LiteralPath $f.FullName)) {
            if (Test-Stop) { return }
            if ($ln -match '^>>>\s+\[(.+)\]\s*$') { if ($cur -and ($cur.Oem -or $cur.Src)) { $setup += $cur }
                $cur = [PSCustomObject]@{ Title=$Matches[1]; Time=$null; Oem=$null; Src=$null } }
            elseif ($cur) {
                if (-not $cur.Time -and $ln -match '^>>>\s+Section start (\d{4})/(\d\d)/(\d\d) (\d\d):(\d\d):(\d\d)') {
                    $cur.Time = ([datetime]::new([int]$Matches[1],[int]$Matches[2],[int]$Matches[3],[int]$Matches[4],[int]$Matches[5],[int]$Matches[6],[DateTimeKind]::Local)).ToUniversalTime() }
                if (-not $cur.Oem -and $ln -match '(oem\d+\.inf)') { $cur.Oem = $Matches[1].ToLower() }
                if (-not $cur.Src -and $ln -match '([A-Za-z]:\\[^\]\r\n]+?\.inf)') { $cur.Src = $Matches[1] } } }
        if ($cur -and ($cur.Oem -or $cur.Src)) { $setup += $cur } }
    $setupByOem = @{}; foreach ($s in ($setup | Where-Object { $_.Oem -and $_.Time } | Sort-Object Time)) { if (-not $setupByOem.ContainsKey($s.Oem)) { $setupByOem[$s.Oem] = $s } }

    $usb = @()
    foreach ($dev in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\USB' -ErrorAction SilentlyContinue) {
        foreach ($inst in Get-ChildItem $dev.PSPath -ErrorAction SilentlyContinue) {
            $p = Get-ItemProperty $inst.PSPath -ErrorAction SilentlyContinue
            $usb += [PSCustomObject]@{ Time=(LW ($inst.Name -replace '^HKEY_LOCAL_MACHINE\\','')); Dev=$dev.PSChildName; Desc=[string]$p.DeviceDesc; Service=[string]$p.Service } } }
    $certs = @()
    foreach ($c in Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue) {
        $certs += [PSCustomObject]@{ Time=(LW "SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates\$($c.Thumbprint)"); Subject=$c.Subject; Thumb=$c.Thumbprint } }
    $pf = @(Get-ChildItem "$env:SystemRoot\Prefetch\*.pf" -ErrorAction SilentlyContinue | ForEach-Object { [PSCustomObject]@{ Time=$_.LastWriteTimeUtc; Name=$_.Name } })

    # ---------- 3. driver inventory: services + third-party driver-store packages ----------
    Write-Host "Inventorying drivers..." -ForegroundColor Cyan
    $pkgs = @(Get-OptionalCheck 'list driver-store packages' { Get-WindowsDriver -Online -All | Where-Object { -not $_.Inbox } })
    $pkgBySys = @{}
    $targets = [ordered]@{}
    $registeredPaths = @{}
    foreach ($d in @(Get-OptionalCheck 'list registered driver services' { Get-CimInstance Win32_SystemDriver })) {
        $p = Resolve-DrvPath $d.PathName
        if ($p) { $registeredPaths[$p] = $true }
        $targets['svc:' + $d.Name] = [pscustomobject]@{
            Name=$d.Name; Svc=$d.Name; Path=$p; State=$d.State; Start=$d.StartMode; Pkg=$null
        }
    }
    foreach ($pk in $pkgs) {
        if (Test-Stop) { return }
        $dir = Get-Dir $pk.OriginalFileName
        if (-not $dir) { $script:Skipped += "locate driver package $($pk.Driver)"; continue }
        foreach ($file in @(Get-OptionalCheck "list driver package $($pk.Driver) in $dir" {
            Get-ChildItem -LiteralPath $dir -Filter '*.sys' -File -Force
        })) {
            $pkgBySys[$file.Name] = $pk
            if (-not $targets.Contains($file.FullName) -and -not $registeredPaths.ContainsKey($file.FullName)) {
                $targets[$file.FullName] = [pscustomobject]@{
                    Name=$file.BaseName; Svc=$null; Path=$file.FullName; State='(store only)'; Start='(store only)'; Pkg=$pk
                }
            }
        }
    }
    foreach ($file in @(Get-OptionalCheck 'list files in the Windows drivers folder' {
        Get-ChildItem -LiteralPath "$env:SystemRoot\System32\drivers" -Filter '*.sys' -File -Force
    })) {
        if (-not $targets.Contains($file.FullName) -and -not $registeredPaths.ContainsKey($file.FullName)) {
            $targets[$file.FullName] = [pscustomobject]@{
                Name=$file.BaseName; Svc=$null; Path=$file.FullName; State='(file only)'; Start='(file only)'; Pkg=$null
            }
        }
    }
    foreach ($t in $targets.Values) {
        if ($t.Path -and -not $t.Pkg) {
            $leaf = Get-Leaf $t.Path
            if ($pkgBySys.ContainsKey($leaf)) { $t.Pkg = $pkgBySys[$leaf] }
        }
    }

    $devices = @{}
    foreach ($device in @(Get-OptionalCheck 'link drivers to devices' { Get-CimInstance Win32_PnPEntity })) {
        if ($device.Service -and $device.Name) { $devices[$device.Service] = $device.Name }
    }
    $roots = @{}
    foreach ($certificate in $certs) { if ($certificate.Time) { $roots[$certificate.Thumb] = $certificate.Time } }
    $items = New-Object System.Collections.ArrayList; $n = 0
    foreach ($t in $targets.Values) { try {
        if (Test-Stop) { return }
        $n++; if ($n % 25 -eq 0) { Write-Progress -Activity "Scoring" -Status "$n / $($targets.Count)" -PercentComplete (100*$n/$targets.Count) }
        $exists = $t.Path -and (Test-Path -LiteralPath $t.Path -PathType Leaf -ErrorAction Stop)
        $sig=$null;$hash=$null;$ver=$null;$pe=$null;$imps=@();$bytes=$null;$facts=$null
        if ($exists) {
            $facts = Get-FileFacts $t.Path
            $sig = $facts.Signature
            $hash = $facts.Hash
            $ver = $facts.Version
            $bytes = $facts.Bytes }
        if ($bytes) { $pe = Get-PeStamp $bytes }
        $subj = if ($sig -and $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "" }
        $msSigned = ($sig.Status -eq 'Valid') -and ($subj -match '(?:^|,\s*)O=Microsoft Corporation(?:,|$)' -and $subj -notmatch 'CN=Microsoft Windows Hardware Compatibility Publisher')
        $dir = if ($t.Path) { Get-Dir $t.Path } else { "" }
        $okDir = ($dir -like "$env:SystemRoot\System32\drivers*") -or ($dir -like "$env:SystemRoot\System32\DriverStore\FileRepository*")
        $score = 0; $why = @(); $cats = @()

        if (-not $exists)                          { $score += 5; $why += 'FILE-MISSING' }
        if ($exists -and $sig.Status -ne 'Valid')  { if ($sigEngineOk) { $score += 4; $why += "SIG-$($sig.Status)" } else { $score += 1; $why += 'SIG-UNVERIFIABLE' } }
        if ($exists -and -not $msSigned)           { $score += 1; $why += 'NON-MS-SIGNER' }
        if ($exists -and -not $okDir)              { $score += 2; $why += 'ODD-PATH' }
        if ($exists -and -not $ver.CompanyName)    { $score += 1; $why += 'NO-COMPANY' }
        if ($pe -and ($pe -gt (Get-Date).AddDays(1) -or $pe.Year -lt 1996)) { $score += 2; $why += 'BAD-PE-TIME' }
        if (-not $msSigned -and $t.Start -in 'Boot','System') { $score += 1; $why += 'EARLY-START' }
        if ($hash -and $lol.Contains($hash))       { $score += 10; $why += 'LOLDRIVER-HASH' }
        if ($bytes -and -not $msSigned) {
            $imps = Get-PeImports $bytes
            foreach ($c in $impCats.Keys) { if ($imps | Where-Object { $_ -match $impCats[$c] }) { $cats += $c } }
            if ($cats -contains 'PHYS-MEM')   { $score += 2 }
            if ($cats -contains 'LOAD-CODE')  { $score += 2 }
            if ($cats -contains 'PROC-ACCESS'){ $score += 1 }
            if ($cats -contains 'CALLBACKS')  { $score += 1 }
            if ($cats -contains 'NET-FILTER') { $score += 1 }
            if (($cats -contains 'PHYS-MEM') -and ($cats -contains 'PROC-ACCESS')) { $score += 2; $why += 'BYOVD-SHAPE' }
            if ($cats) { $why += ('IMPORTS:' + ($cats -join '+')) } }
        if ($good.Count -gt 0 -and $hash) {
            if ($good.Contains($hash) -and -not $lol.Contains($hash)) { $score = 0; $why = @('KNOWN-GOOD') }
            elseif ($msSigned -and $okDir) { $score += 2; $why += 'MS-FILE-NOT-IN-BASELINE' } }
        $allowed = [bool]($hash -and $allow.Contains($hash))

        # install-time evidence
        $times = @(); $evid = @(); $installer = $null; $srcInf = $null
        if ($t.Svc) {
            $lw = LW "SYSTEM\CurrentControlSet\Services\$($t.Svc)"; if ($lw) { $times += $lw; $evid += "service-key written $($lw.ToString('u'))" }
            $e = $ev7045[$t.Svc.ToLower()]; if ($e) { $times += $e.Time; $installer = $e.Account; $evid += "event7045 $($e.Time.ToString('u')) by $($e.Account) image=$($e.Image)" } }
        if ($t.Pkg) {
            $oem = ([string]$t.Pkg.Driver).ToLower()
            $idv = (Get-ItemProperty "HKLM:\SYSTEM\DriverDatabase\DriverInfFiles\$oem" -ErrorAction SilentlyContinue).'(default)'
            if ($idv) { $pkgId = @($idv)[0]; $lw = LW "SYSTEM\DriverDatabase\DriverPackages\$pkgId"; if ($lw) { $times += $lw; $evid += "driver-package written $($lw.ToString('u')) ($oem)" } }
            $s = $setupByOem[$oem]; if ($s) { if ($s.Time) { $times += $s.Time }; $srcInf = $s.Src; $evid += "setupapi $($s.Time.ToString('u')) '$($s.Title)' src=$($s.Src)" } }
        if ($exists) { $ct = (Get-Item -LiteralPath $t.Path).CreationTimeUtc; $times += $ct; $evid += "file created $($ct.ToString('u'))" }
        $inst = $times | Sort-Object | Select-Object -First 1
        if (-not $msSigned -and $sig.SignerCertificate -and $sig.SignerCertificate.Subject -eq $sig.SignerCertificate.Issuer -and $sigEngineOk) {
            $score += 6
            $why += 'SELF-SIGNED'
        }
        if (-not $msSigned -and $facts.Root -and $roots.ContainsKey($facts.Root) -and $inst -and
            [Math]::Abs(($roots[$facts.Root] - $inst).TotalHours) -lt 36) {
            $score += 6
            $why += 'SIGNED-BY-NEW-ROOT'
            $evid += "certificate root $($facts.Root) registry write $($roots[$facts.Root])"
        }

        [void]$items.Add([PSCustomObject]@{
            Score=$score; Why=($why -join ','); Name=$t.Name; State=$t.State; Start=$t.Start; Signer=$subj; SigStatus=$sig.Status
            Company=$ver.CompanyName; Dir=$dir; File=$t.Path; PEstamp=$pe; SHA256=$hash
            Svc=$t.Svc; Pkg=$(if ($t.Pkg) { $t.Pkg.Driver }); Provider=$(if ($t.Pkg) { $t.Pkg.ProviderName }); Class=$(if ($t.Pkg) { $t.Pkg.ClassName })
            Imports=($cats -join '+'); InstallTime=$inst; Installer=$installer; SourceInf=$srcInf; Evidence=($evid -join ' ; '); Allowed=$allowed; Device=$(if ($t.Svc) { $devices[$t.Svc] }); ScanError='' }) } catch {
            if ('read some driver files' -notin $script:Skipped) { $script:Skipped += 'read some driver files' }
            [void]$items.Add([pscustomobject]@{
                Score=5; Why='DRIVER-CHECK-INCOMPLETE'; Name=$t.Name; State=$t.State; Start=$t.Start
                Signer=''; SigStatus='Unchecked'; Company=''; Dir=(Get-Dir $t.Path); File=$t.Path
                PEstamp=$null; SHA256=''; Svc=$t.Svc; Pkg=$t.Pkg.Driver; Provider=$t.Pkg.ProviderName; Class=$t.Pkg.ClassName
                Imports=''; InstallTime=$null; Installer=''; SourceInf=''; Evidence=''; Allowed=$false
                Device=$(if ($t.Svc) { $devices[$t.Svc] }); ScanError=$_.Exception.Message
            })
            Show-Problem "check driver $($t.Name) ($($t.Path))" $_
        }
    }
    return [PSCustomObject]@{ Drivers=@($items.ToArray()); Trust=$trust; Setup=$setup; Events=$all7045; Usb=$usb; Prefetch=$pf; Certs=$certs; BootText="$bcd`n$dbg" }
}

# Names are hints. A valid signature must independently identify the publisher.
$script:Brands = @(
    @('Proton VPN','proton(?:vpn|mail|drive)?','Proton (?:AG|Technologies AG)','protonvpn','VPN'),
    @('NordVPN','nord(?:vpn|lynx|layer|security)','Nord Security|NordVPN|Tefincom','nordvpn','VPN'),
    @('ExpressVPN','expressvpn','Express VPN|Express Technologies|Kape','expressvpn','VPN'),
    @('Mullvad','mullvad','Mullvad|Amagicom','mullvad','VPN'),
    @('WireGuard','wireguard|wintun','WireGuard','wireguard','VPN'),
    @('OpenVPN','openvpn|ovpn|tapwindows|wintap','OpenVPN|Fox-IT','openvpn','VPN'),
    @('Tailscale','tailscale','Tailscale','tailscale','VPN'),
    @('ZeroTier','zerotier','ZeroTier','zerotier','VPN'),
    @('Cloudflare WARP','cloudflare|warp','Cloudflare','cloudflare','VPN'),
    @('Surfshark','surfshark','Surfshark','surfshark','VPN'),
    @('CyberGhost','cyberghost','CyberGhost|Kape','cyberghost','VPN'),
    @('Private Internet Access','privateinternetaccess|piavpn','Private Internet Access|London Trust|Kape','privateinternetaccess','VPN'),
    @('Cisco AnyConnect','anyconnect','Cisco','anyconnect','VPN'),
    @('Fortinet','forticlient|fortinet','Fortinet','forticlient','VPN'),
    @('GlobalProtect','globalprotect','Palo Alto Networks','globalprotect','VPN'),
    @('TeamViewer','teamviewer','TeamViewer','teamviewer','Remote'),
    @('AnyDesk','anydesk','AnyDesk','anydesk','Remote'),
    @('RustDesk','rustdesk','RustDesk|Purslane','rustdesk','Remote'),
    @('Splashtop','splashtop','Splashtop','splashtop','Remote'),
    @('ScreenConnect','screenconnect|connectwise','ConnectWise|Elsinore','screenconnect','Remote'),
    @('Malwarebytes','malwarebytes|mbam\w*','Malwarebytes','malwarebytes','Security'),
    @('Kaspersky','kaspersky|klif|klflt|kneps','Kaspersky(?: Lab)?','kaspersky','Security'),
    @('Bitdefender','bitdefender|trufos','Bitdefender','bitdefender','Security'),
    @('Avast','avast|avg|aswsp','Avast|AVG|Gen Digital','avast','Security'),
    @('Norton','norton|symantec','Norton|Symantec|Gen Digital','symantec','Security'),
    @('McAfee','mcafee|trellix|mfe\w*','McAfee|Trellix','mcafee','Security'),
    @('CrowdStrike','crowdstrike|csagent','CrowdStrike','crowdstrike','Security'),
    @('Sophos','sophos','Sophos','sophos','Security'),
    @('Google Chrome','google|chrome','Google','chrome','App'),
    @('Mozilla Firefox','mozilla|firefox','Mozilla(?: Corporation)?','firefox','App'),
    @('Discord','discord','Discord','discord','App'),
    @('Spotify','spotify','Spotify','spotify','App'),
    @('VLC','vlc|videolan','VideoLAN','videolan','App'),
    @('Hamachi','hamachi|logmein','LogMeIn|GoTo','logmein','VPN'),
    @('Npcap / Wireshark','npcap|winpcap|wireshark','Nmap|Insecure.Com|Riverbed|Wireshark|CACE','wireshark','Net'),
    @('VirtualBox','virtualbox|vbox\w*','Oracle|Oracle Corporation|innotek','virtualbox','Virt'),
    @('VMware','vmware|vmci|vmx86|vmnet\w*','VMware','vmware','Virt'),
    @('Docker','docker','Docker','docker','Virt'),
    @('BlueStacks','bluestacks','BlueStack|BlueStack Systems','bluestacks','Virt'),
    @('Parsec','parsec','Parsec','parsec','Remote'),
    @('UltraViewer','ultraviewer','DucFabulous|UltraViewer','ultraviewer','Remote'),
    @('ESET','eset|ehdrv|epfw\w*|eamonm','ESET','eset','Security'),
    @('VeraCrypt','veracrypt|truecrypt','IDRIX|VeraCrypt|TrueCrypt','veracrypt','Security'),
    @('Easy Anti-Cheat','easyanticheat|eac\w*','Epic Games|Kamu','easyanticheat','Game'),
    @('BattlEye','battleye|beservice|bedaisy','BattlEye Innovations|BattlEye','battleye','Game'),
    @('Riot Vanguard','vanguard|vgk|vgc','Riot Games','vanguard','Game'),
    @('Steam','steam|valve','Valve|Valve Corp\.','steam','App'),
    @('Realtek','realtek|rtl\d+\w*|rtwlan\w*|rtkvhd\w*','Realtek Semiconductor Corp\.|Realtek','realtek','Hardware'),
    @('Intel','intel','Intel|Intel Corporation','intel','Hardware'),
    @('NVIDIA','nvidia|nvlddmkm|nvvad\w*|nvpcf|geforce','NVIDIA|NVIDIA Corporation','nvidia','Hardware'),
    @('AMD','amd|radeon|atikmdag|amdkmdag|amdppm','Advanced Micro Devices|AMD|ATI Technologies','amd','Hardware'),
    @('Logitech','logitech|lghub\w*','Logitech','logitech','Hardware'),
    @('Razer','razer|rzudd|rzdev','Razer','razer','Hardware'),
    @('Corsair','corsair','Corsair','corsair','Hardware'),
    @('SteelSeries','steelseries','SteelSeries','steelseries','Hardware'),
    @('ASUS','asus|asustek|armoury|asio\w*|atkex\w*','ASUSTeK Computer|ASUS','asustek','Hardware'),
    @('MSI','msi|rtcore\d+','Micro-Star International|MSI','msi','Hardware'),
    @('Gigabyte','gigabyte|gdrv\w*','GIGA-BYTE TECHNOLOGY|Gigabyte','gigabyte','Hardware'),
    @('Dell','dell|dbutil\w*','Dell','dell','Hardware'),
    @('HP','hp|hewlett|packard','HP|HP Inc|Hewlett-Packard','hewlett','Hardware'),
    @('Lenovo','lenovo|thinkpad','Lenovo','lenovo','Hardware'),
    @('Samsung','samsung','Samsung Electronics|Samsung','samsung','Hardware'),
    @('Qualcomm / Atheros','qualcomm|qcom\w*|atheros','Qualcomm|Qualcomm Atheros','qualcomm','Hardware'),
    @('Broadcom','broadcom|bcm\w+','Broadcom','broadcom','Hardware'),
    @('MediaTek / Ralink','mediatek|mtk\w*|ralink','MediaTek|Ralink','mediatek','Hardware'),
    @('Apple','apple|itunes|aapl\w*|mobiledevice','Apple','itunes','App'),
    @('Adobe','adobe|acrobat|photoshop','Adobe','photoshop','App'),
    @('Zoom','zoom','Zoom Video Communications','zoom','App'),
    @('WhatsApp','whatsapp','WhatsApp','whatsapp','App'),
    @('WinRAR','winrar|rarlab','win\.rar GmbH|win\.rar|RARLAB','winrar','App'),
    @('CCleaner','ccleaner','Piriform|Gen Digital|Avast','ccleaner','App'),
    @('uTorrent','utorrent|bittorrent','BitTorrent|Rainberry','utorrent','App'),
    @('Microsoft','microsoft','Microsoft Corporation','microsoft','Windows')
)
$script:InboxNames = 'ntfs','tcpip','ndis','http','afd','fltmgr','ci','volmgr','partmgr','disk','classpnp','acpi','pci','usbhub','kbdclass','mouclass','storport','wdf01000','netio','dxgkrnl','fvevol','stornvme'
function Get-Org([string]$Subject) {
    foreach ($field in 'O','CN') {
        $match = [regex]::Match($Subject, '(?:^|,\s*)' + $field + '=(?:"([^"]+)"|([^,]+))')
        if ($match.Success) { return ($match.Groups[1].Value + $match.Groups[2].Value).Trim() }
    }
    return ''
}
function Get-Tokens([string]$Text) {
    [regex]::Matches($Text.ToLowerInvariant(),'[a-z0-9]+') | ForEach-Object { $_.Value }
}
function Test-OneEdit([string]$Left,[string]$Right) {
    if ($Left.Length -gt $Right.Length) { $swap = $Left; $Left = $Right; $Right = $swap }
    if ($Left -eq $Right -or ($Right.Length - $Left.Length) -gt 1) { return $false }
    if ($Left.Length -eq $Right.Length) {
        $changes = 0
        for ($i = 0; $i -lt $Left.Length; $i++) { if ($Left[$i] -ne $Right[$i]) { $changes++ } }
        return $changes -eq 1
    }
    for ($i = 0; $i -lt $Right.Length; $i++) { if ($Right.Remove($i,1) -eq $Left) { return $true } }
    return $false
}
function Find-Brand([string]$Text) {
    $tokens = @(Get-Tokens $Text)
    $compact = ($tokens -join '')
    foreach ($brand in $script:Brands) {
        if ($tokens -match ('^(?:' + $brand[1] + ')$') -or $compact -match ('^(?:' + $brand[1] + ')$')) {
            return [pscustomobject]@{ Name=$brand[0]; Publisher=$brand[2]; Kind=$brand[4]; Lookalike=$false }
        }
    }
    foreach ($token in $tokens) {
        if ($token.Length -lt 6) { continue }
        $normalized = $token.Replace('0','o').Replace('3','e').Replace('5','s').Replace('7','t')
        foreach ($brand in $script:Brands) {
            if ($brand[3].Length -ge 6 -and ($normalized.Replace('1','i') -eq $brand[3] -or $normalized.Replace('1','l') -eq $brand[3] -or (Test-OneEdit $token $brand[3]))) {
                return [pscustomobject]@{ Name=$brand[0]; Publisher=$brand[2]; Kind=$brand[4]; Lookalike=$true }
            }
        }
    }
}
function Test-BrandSigner($Brand,[string]$Subject) {
    $org = (Get-Org $Subject) -replace ',?\s+(Inc\.?|LLC|Ltd\.?|GmbH)$',''
    return $org -match ('^(?:' + $Brand.Publisher + ')$')
}
function Get-FileFacts([string]$Path) {
    $item = Get-Item -LiteralPath $Path
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    $key = "$Path|$hash"
    if ($item.Extension -ne '.sys' -and $script:Cache.ContainsKey($key)) { return $script:Cache[$key] }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    $bytes = $null
    if ($item.Length -le 30MB -and $item.Extension -eq '.sys') { $bytes = [IO.File]::ReadAllBytes($Path) }
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $hash) { throw 'The file changed during the check. Run the check again.' }
    $root = ''
    $signer = $signature.SignerCertificate
    if ($signature.Status -eq 'Valid' -and $signer -and $item.Extension -eq '.sys') {
        $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
        try {
            $chain.ChainPolicy.RevocationMode = 'NoCheck'
            if ($chain.Build($signer) -and $chain.ChainElements.Count -gt 1) {
                $root = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate.Thumbprint
            }
        } finally { $chain.Dispose() }
    }
    $facts = [pscustomobject]@{ Hash=$hash; Signature=$signature; Version=$item.VersionInfo; Root=$root }
    $script:Cache[$key] = $facts
    return [pscustomobject]@{ Hash=$hash; Signature=$signature; Version=$item.VersionInfo; Root=$root; Bytes=$bytes }
}
function New-Thing([string]$Kind,[string]$Name,[string]$Identity,[string]$Evidence,[string]$Why,[bool]$SourceQuestion=$false) {
    [pscustomobject]@{
        Key=(Get-StrHash "$Kind|${Identity}|$Evidence|$Why")
        Kind=$Kind; Name=$Name; Why=$Why; SourceQuestion=$SourceQuestion
        File=''; SHA256=''; Svc=''; Start=''; Score=0; Details=$Evidence; Sort=1
    }
}
function Get-ProgramInventory {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object DisplayName
}
function Analyze-Programs($Programs) {
    foreach ($program in $Programs) {
        if (Test-Stop) { return }
        $name = $program.DisplayName
        $brand = Find-Brand $name
        if (-not $brand -or $brand.Kind -notin 'VPN','Remote','Security','App') { continue }
        $file = ''
        if ($program.DisplayIcon -match '^\s*"?([^"]+?\.exe)(?:"|,|$)') {
            $file = [Environment]::ExpandEnvironmentVariables($Matches[1])
        }
        $facts = $null
        if ($file -match '^[A-Za-z]:\\' -and (Test-Path -LiteralPath $file -PathType Leaf)) {
            try { $facts = Get-FileFacts $file } catch { Show-Problem "check the publisher of $name" $_ }
        }
        $subject = [string]$facts.Signature.SignerCertificate.Subject
        $reason = ''; $priority = 2
        if ($facts -and $facts.Signature.Status -eq 'Valid' -and (Test-BrandSigner $brand $subject)) { continue }
        if ($facts -and $facts.Signature.Status -eq 'Valid') {
            $reason = "Windows verified the publisher as $(Get-Org $subject). The name resembles $($brand.Name), which uses a different publisher."
            $priority = 4
        } elseif ($brand.Lookalike) {
            $reason = "Its spelling resembles $($brand.Name). I could not verify that it came from that publisher."
            $priority = 3
        } elseif ($facts -and $script:SigEngineOk) {
            $reason = "Windows could not verify the publisher of the file this program lists."
        } elseif ($program.Publisher -and -not (Test-BrandSigner $brand ("O=" + $program.Publisher))) {
            $reason = "The installed program lists $($program.Publisher) as its maker. Its name resembles $($brand.Name)."
        }
        if ($reason) {
            $thing = New-Thing 'Program' $name $program.PSPath "$file | $($facts.Hash) | $subject | $($program.DisplayVersion)" $reason $true
            $thing.Sort = $priority
            $thing
        }
    }
}

function Analyze-Drivers($Drivers,$Programs) {
    foreach ($row in $Drivers) {
        if (Test-Stop) { return }
        $strong = Find-Brand "$($row.Company) $($row.Provider)"
        $brand = $strong
        if (-not $brand) { $brand = Find-Brand "$($row.Name)" }
        $leaf = Get-Base $row.File
        $source = $false
        $reason = ''
        $priority = 2
        $microsoft = $row.SigStatus -eq 'Valid' -and (Get-Org $row.Signer) -eq 'Microsoft Corporation' -and $row.Signer -notmatch 'CN=Microsoft Windows Hardware Compatibility Publisher'
        if ($row.Why -eq 'DRIVER-CHECK-INCOMPLETE') {
            $reason = "This driver could not be fully checked. $($row.ScanError)"
            $priority = 3
        } elseif ($row.Why -match 'LOLDRIVER-HASH') {
            $reason = 'This exact file matches a known vulnerable or malicious driver on your reference list.'
            $priority = 5
        } elseif ($row.SigStatus -eq 'HashMismatch' -and $script:SigEngineOk) {
            $reason = 'Windows says the file does not match its signature.'
            $priority = 5
        } elseif ($row.Why -match 'SIGNED-BY-NEW-ROOT') {
            $reason = 'The trusted certificate behind this driver was added around the same time as the driver appeared. That timing merits a closer look.'
            $priority = 4
        } elseif ($row.Why -match 'SELF-SIGNED') {
            $reason = 'The file was signed with a certificate issued by the publisher itself.'
            $priority = 4
        } elseif (-not $microsoft -and $leaf -in $script:InboxNames -and $row.SHA256) {
            $reason = "It uses the name of a Windows driver. Windows did not verify Microsoft as its publisher."
            $priority = 4
        } elseif ($brand -and ($brand.Lookalike -or ($strong -and $row.SigStatus -eq 'Valid' -and $row.Signer -notmatch 'CN=Microsoft Windows Hardware Compatibility Publisher')) -and -not ($row.SigStatus -eq 'Valid' -and (Test-BrandSigner $brand $row.Signer))) {
            $reason = "It looks like part of $($brand.Name)."
            if ($row.SigStatus -eq 'Valid') { $reason += " The verified publisher is $(Get-Org $row.Signer)." }
            else { $reason += ' Its publisher could not be verified.' }
            $source = $true
            $priority = if ($brand.Lookalike -or $brand.Kind -in 'VPN','Remote','Security','App','Windows') { 4 } else { 2 }
        } elseif ($row.Why -match 'FILE-MISSING') {
            $reason = 'Windows has an entry for this driver, but its file could not be located.'
        } elseif ($row.State -eq '(file only)' -and -not $microsoft -and $row.Why -notmatch 'KNOWN-GOOD') {
            $reason = 'This file is in the Windows drivers folder, but this scan did not find a registered driver service or an inventoried package for it.'
        } elseif ($script:SigEngineOk -and $row.SigStatus -ne 'Valid' -and $row.SHA256) {
            $reason = "Windows could not verify this driver's signature."
            $priority = 3
        } elseif ($row.Why -match 'MS-FILE-NOT-IN-BASELINE') {
            $reason = 'This Windows driver differs from the reference copy you supplied.'
        } elseif ($row.Why -match 'BYOVD-SHAPE' -and $row.SigStatus -eq 'Valid') {
            $org = Get-Org $row.Signer
            $expected = ($brand -and (Test-BrandSigner $brand $row.Signer) -and $brand.Kind -in 'Security','Game','Hardware') -or
                ($org -and @($Programs | Where-Object { $_.Publisher -eq $org }).Count -gt 0)
            if (-not $expected -and -not $row.Device) { $reason = 'This driver can access memory and other programs. Its purpose could not be matched to installed software.' }
        } elseif ($row.Why -match 'ODD-PATH' -and $row.Why -notmatch 'KNOWN-GOOD') {
            $reason = 'This driver is outside the usual Windows driver folders.'
        }
        if (-not $reason) { continue }
        $displayName = $row.Name
        $fileName = Get-Leaf $row.File
        if ($fileName -and $row.Name -ne $fileName -and $row.Name -ne $leaf) {
            $displayName = "$displayName [$fileName]"
        }
        $thing = New-Thing 'Driver' $displayName "$($row.Svc)|$($row.File)" "$($row.SHA256)|$($row.Signer)|$($row.Why)" $reason $source
        $thing.File = $row.File; $thing.SHA256 = $row.SHA256; $thing.Svc = $row.Svc; $thing.Start = $row.Start
        $thing.Score = $row.Score; $thing.Sort = $priority
        $thing.Details = "Device: $($row.Device)`nFile: $($row.File)`nPublisher: $($row.Signer) ($($row.SigStatus))`nSHA256: $($row.SHA256)`n$($row.Evidence)`n$($row.Why)"
        $thing
    }
}
function Get-OptionalCheck([string]$Name,[scriptblock]$Check) {
    try { & $Check } catch { $script:Skipped += $Name; Show-Problem $Name $_ }
}
function Analyze-Certs {
    $baseline = Load-HashesOfLength $KnownGoodCerts 40
    $osInstall = (Get-CimInstance Win32_OperatingSystem).InstallDate
    $knownBad = 'superfish|edellroot|dsdtestprovider|privdog|komodia'
    $interceptors = 'fiddler|charles proxy|burp|portswigger|mitmproxy|mkcert|zscaler|netskope|fortinet|kaspersky|bitdefender|webroot|proxy'
    foreach ($store in 'LocalMachine\Root','CurrentUser\Root','LocalMachine\TrustedPublisher') {
        $certs = @(Get-OptionalCheck "read $store certificates" { Get-ChildItem -LiteralPath "Cert:\$store" })
        foreach ($cert in $certs) {
            if (Test-Stop) { return }
            $name = Get-Org $cert.Subject
            if (-not $name) { $name = $cert.Subject }
            $reason = ''; $priority = 2
            if ($cert.Subject -match $knownBad -or $cert.Issuer -match $knownBad) {
                $reason = 'This matches a certificate name associated with past secure-traffic interception incidents.'
                $priority = 4
            } elseif ($store -like '*\Root' -and $cert.HasPrivateKey) {
                $reason = 'This PC holds the private key for a trusted authority. Software with access to the key could impersonate websites or publishers.'
                $priority = 4
            } elseif ($baseline.Contains($cert.Thumbprint.ToLowerInvariant())) { continue }
            elseif ($cert.Subject -match $interceptors -or $cert.Issuer -match $interceptors) {
                $reason = 'This certificate may have been installed by software that inspects secure connections. A work network or antivirus may have set it up.'
                if ($store -eq 'LocalMachine\Root' -and $osInstall) {
                    $added = LW "SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates\$($cert.Thumbprint)"
                    if ($added -and $added -gt $osInstall.ToUniversalTime().AddDays(3)) { $reason += ' It appeared after Windows was set up.' }
                }
            } elseif ($baseline.Count -gt 0) { $reason = 'This certificate is outside the trusted reference list you supplied.' }
            if ($reason) {
                $thing = New-Thing 'Certificate' $name "$store|$($cert.Thumbprint)" "$($cert.Subject) | $($cert.Issuer)" $reason
                $thing.Sort = $priority
                $thing
            }
        }
    }
}
function Load-HashesOfLength([string]$Path,[int]$Length) {
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    if ($Path) {
        $content = [string](Get-Content -LiteralPath $Path -Raw)
        foreach ($match in [regex]::Matches($content,"(?i)\b[a-f0-9]{$Length}\b")) {
            [void]$set.Add($match.Value.ToLowerInvariant())
        }
    }
    return ,$set
}
function Get-ListenerDescription([int]$Port,$Listeners,$Processes,[bool]$Complete) {
    if (-not $Complete) { return 'Windows did not provide a complete list of local listeners.' }
    $owners = @($Listeners | Where-Object {
        $_.LocalPort -eq $Port -and $_.LocalAddress -in '127.0.0.1','::1','0.0.0.0','::'
    } | Select-Object -ExpandProperty OwningProcess -Unique)
    if (-not $owners.Count) { return "No program was listening locally on port $Port at the time of the check." }
    $names = foreach ($owner in $owners) {
        if ($Processes.ContainsKey([int]$owner)) { $Processes[[int]$owner].Name }
        else { "process $owner" }
    }
    return "Local listener on port ${Port}: $($names -join ', ')."
}
function Analyze-Network {
    $adapters = @(Get-OptionalCheck 'list network adapters' { Get-NetAdapter -IncludeHidden })
    $dns = @(Get-OptionalCheck 'read DNS settings' { Get-DnsClientServerAddress })
    $listeners = @()
    $listenerCheck = $false
    try {
        $listeners = @(Get-NetTCPConnection -State Listen)
        $listeners += @(Get-NetUDPEndpoint | Where-Object LocalPort -eq 53)
        $listenerCheck = $true
    } catch { $script:Skipped += 'list local listeners'; Show-Problem 'list local listeners' $_ }
    $processes = @{}
    foreach ($process in @(Get-OptionalCheck 'identify local listeners' { Get-CimInstance Win32_Process })) {
        $processes[[int]$process.ProcessId] = $process
    }
    foreach ($adapter in $adapters) {
        $description = $adapter.InterfaceDescription
        if ($description -match 'Kernel Debug|KM-TEST') {
            New-Thing 'Network' $adapter.Name "$($adapter.InterfaceGuid)" $description 'This is a software adapter commonly used for Windows debugging or testing.'
        } elseif ($adapter.Virtual -and $description -notmatch '^(Microsoft|WAN Miniport|Hyper-V|Bluetooth|Wi-Fi Direct)') {
            $maker = Find-Brand "$description"
            if (-not $maker) { New-Thing 'Network' $adapter.Name "$($adapter.InterfaceGuid)" $description 'This is a software network adapter. VPNs and virtual machines can create these.' }
        }
    }

    $trusted = '8.8.8.8','8.8.4.4','1.1.1.1','1.0.0.1','9.9.9.9','149.112.112.112','208.67.222.222','208.67.220.220','2606:4700:4700::1111','2001:4860:4860::8888','2620:fe::fe'
    foreach ($row in $dns) {
        if (Test-Stop) { return }
        $adapter = $adapters | Where-Object InterfaceIndex -eq $row.InterfaceIndex | Select-Object -First 1
        if (-not $adapter.InterfaceGuid) { continue }
        $family = if ("$($row.AddressFamily)" -match '23|IPv6') { 'Tcpip6' } else { 'Tcpip' }
        $settings = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$family\Parameters\Interfaces\$($adapter.InterfaceGuid)" -ErrorAction SilentlyContinue
        $manual = [bool]$settings.NameServer
        foreach ($server in $row.ServerAddresses) {
            $reason = ''
            if ($server -match '^(127\.|::1$)') {
                $reason = 'This connection sends website lookups to software on this PC. A VPN, security app, or DNS tool may have set this up.'
                $reason += ' ' + (Get-ListenerDescription 53 $listeners $processes $listenerCheck)
            } elseif ($manual -and $server -notin $trusted -and $server -notmatch '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fe80:|f[cd])') {
                $reason = "Website lookups were manually set to $server. Check whether you or your IT support chose this server."
            }
            if ($reason) { New-Thing 'Network' "Website lookups on $($row.InterfaceAlias)" "$($adapter.InterfaceGuid)|$family" $server $reason }
        }
    }
    $inetKeys = @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings')
    $inetKeys += @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue |
        Where-Object PSChildName -match '^S-1-5-21-(?:\d+-){3}\d+$' |
        ForEach-Object { "$($_.PSPath)\Software\Microsoft\Windows\CurrentVersion\Internet Settings" })
    $inetKeys += 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'
    foreach ($key in $inetKeys) {
        $inet = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
        if (($inet.ProxyEnable -eq 1 -and $inet.ProxyServer) -or $inet.AutoConfigURL) {
            New-Thing 'Network' 'Browser proxy' $key "$($inet.ProxyServer) | $($inet.AutoConfigURL)" 'Windows has settings that send browser traffic through a proxy. This can be part of a work network or an app you installed.'
        }
    }
    foreach ($scope in 'Machine','User') {
        foreach ($variable in 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY') {
            $value = [Environment]::GetEnvironmentVariable($variable,$scope)
            if ($value) {
                # Proxy URLs can include a password. Keep credentials out of the report.
                $display = $value -replace '(?<=://)[^/@]+@','[credentials removed]@'
                New-Thing 'Network' "$scope proxy variable" "$scope|$variable" "$variable=$display" 'Command-line programs may use this proxy to connect to the internet.'
            }
        }
    }
    $winHttp = @(Get-OptionalCheck 'read the system proxy' { netsh winhttp show proxy }) -join "`n"
    if ($winHttp -match '(?im)^\s*Proxy Server\(s\)\s*:\s*(.+)$') {
        New-Thing 'Network' 'System proxy' 'winhttp' $Matches[1] 'Windows services are configured to send traffic through a proxy.'
    }
    $hosts = @(Get-OptionalCheck 'read the Windows hosts file' { Get-Content -LiteralPath "$env:SystemRoot\System32\drivers\etc\hosts" })
    $interesting = @($hosts | Where-Object { ($_ -replace '#.*$','') -match '(?i)\s\S*(?:windowsupdate|microsoft\.com|protonvpn|malwarebytes|paypal|virustotal)\S*' })
    if ($interesting.Count) {
        New-Thing 'Network' 'Website address overrides' 'hosts' ($interesting -join "`n") 'The Windows hosts file overrides addresses for software, security, or payment sites.'
    }
    $nrpt = @(Get-OptionalCheck 'read DNS routing rules' { Get-DnsClientNrptRule | Where-Object NameServers })
    if ($nrpt.Count) {
        New-Thing 'Network' 'Special website lookup rules' 'nrpt' (($nrpt | ForEach-Object { "$($_.Namespace) $($_.NameServers)" }) -join "`n") 'Some website lookups are sent to specific servers. A VPN or workplace may have configured this.'
    }
    if (Get-Command Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue) {
        $doh = @(Get-OptionalCheck 'read encrypted DNS settings' { Get-DnsClientDohServerAddress | Where-Object { $_.AutoUpgrade -and $_.ServerAddress -notin $trusted } })
        foreach ($entry in $doh) {
            New-Thing 'Network' 'Encrypted DNS provider' 'doh' "$($entry.ServerAddress) $($entry.DohTemplate)" 'Windows can use this server for encrypted website lookups. Check whether you chose this provider.'
        }
    }
}

function Save-State {
    Write-AtomicText (Join-Path $Out 'state.json') ($script:State | ConvertTo-Json -Depth 8)
}
function Load-State {
    $saved = Read-Json (Join-Path $Out 'state.json')
    $script:State = @{ Answers=@{}; Actions=@{} }
    if ($saved) {
        foreach ($field in 'Answers','Actions') {
            foreach ($property in $saved.$field.PSObject.Properties) {
                $script:State[$field][$property.Name] = $property.Value
            }
        }
    }
    $script:Scan = Read-Json (Join-Path $Out 'scan.json')
}
function Invoke-Scan {
    $script:StopRequested = $false
    $script:Skipped = @()
    if ($Fresh) { $script:Cache.Clear() }
    $marker = Join-Path $Out 'scan-in-progress'
    Write-AtomicText $marker (Get-Date -Format o)
    Say 'Checking this PC. Press Esc to stop. Your saved answers are kept.'
    $lol = Load-HashesOfLength $LolDrivers 64
    $good = Load-HashesOfLength $KnownGood 64
    $allow = Load-Hashes (Join-Path $Out 'allowlist.txt')
    if ($LolDrivers -and -not $lol.Count) { Say 'The vulnerable-driver list contained no SHA-256 hashes.' 'Yellow' }
    if ($KnownGood -and -not $good.Count) { Say 'The driver reference list contained no SHA-256 hashes.' 'Yellow' }
    $script:SigEngineOk = $false
    try { $script:SigEngineOk = (Get-AuthenticodeSignature -LiteralPath "$env:SystemRoot\System32\ntoskrnl.exe").Status -eq 'Valid' } catch {}
    $sigEngineOk = $script:SigEngineOk
    if (-not $sigEngineOk) { Say 'Windows could not verify its own signature. Some signature checks will be inconclusive.' 'Yellow' }
    $inventory = Collect-DriverInventory
    if ($script:StopRequested) { Say 'Check stopped. Run it again from the menu.'; return $false }
    if (-not $inventory -or -not @($inventory.Drivers).Count) { throw 'Windows returned no driver records.' }
    $programs = @(Get-OptionalCheck 'list installed programs' { Get-ProgramInventory })
    $findings = @(
        Analyze-Drivers $inventory.Drivers $programs
        Get-OptionalCheck 'check program publishers' { Analyze-Programs $programs }
        Get-OptionalCheck 'check trusted certificates' { Analyze-Certs }
        Get-OptionalCheck 'check network settings' { Analyze-Network }
        $bootReasons = @{
            TestSigning='Windows is configured to allow test-signed drivers.'
            NoIntegrityChecks='Windows is configured to skip driver integrity checks.'
            KernelDebugOn='Windows kernel debugging is enabled.'
        }
        foreach ($setting in $bootReasons.Keys) {
            if ($inventory.Trust[$setting]) {
                $title = switch ($setting) {
                    TestSigning { 'Windows driver test mode' }
                    NoIntegrityChecks { 'Windows driver integrity checks' }
                    KernelDebugOn { 'Windows kernel debugging' }
                }
                New-Thing 'Windows' $title $setting 'Boot configuration' $bootReasons[$setting]
            }
        }
    )
    if ($script:StopRequested) { Say 'Check stopped. Run it again from the menu.'; return $false }

    $drivers = @($inventory.Drivers | Sort-Object Score -Descending)
    Write-AtomicText (Join-Path $Out 'all_pokemon.csv') (($drivers | ConvertTo-Csv -NoTypeInformation) -join "`r`n")
    Write-AtomicText (Join-Path $Out 'bcd_debug.txt') $inventory.BootText
    $coverage = @(
        foreach ($driver in $drivers) {
            if ($driver.Why -eq 'DRIVER-CHECK-INCOMPLETE' -or $driver.Why -match '(^|,)FILE-MISSING(,|$)') {
                $category = 'Unchecked driver'
                $detail = if ($driver.ScanError) { $driver.ScanError } else { 'The driver file could not be located.' }
            } elseif ($driver.State -eq '(file only)') {
                $category = 'File only'
                $detail = 'No registered driver service or inventoried package was found for this path.'
            } else { continue }
            [pscustomobject]@{
                Category=$category; Name=$driver.Name; Path=$driver.File; State=$driver.State; Detail=$detail
            }
        }
        foreach ($check in ($script:Skipped | Select-Object -Unique)) {
            if ($check -match '^list driver package (\S+) in (.+)$') {
                [pscustomobject]@{
                    Category='Driver Store coverage gap'; Name=$Matches[1]; Path=$Matches[2]; State=''
                    Detail='The package folder could not be fully listed. See errors.log for the error.'
                }
            } elseif ($check -match '^locate driver package (.+)$') {
                [pscustomobject]@{
                    Category='Driver Store coverage gap'; Name=$Matches[1]; Path=''; State=''
                    Detail='Windows did not supply a usable package folder.'
                }
            } elseif ($check -in 'list registered driver services','list driver-store packages','list files in the Windows drivers folder') {
                [pscustomobject]@{
                    Category='Driver inventory coverage gap'; Name=$check; Path=''; State=''
                    Detail='This source could not be fully listed. See errors.log for the error.'
                }
            }
        }
    )
    $coverageCsv = if ($coverage.Count) {
        ($coverage | Sort-Object Category,Name | ConvertTo-Csv -NoTypeInformation) -join "`r`n"
    } else {
        '"Category","Name","Path","State","Detail"'
    }
    Write-AtomicText (Join-Path $Out 'driver_coverage.csv') $coverageCsv
    $network = @($findings | Where-Object Kind -eq 'Network')
    Write-AtomicText (Join-Path $Out 'network_trust.txt') (($network | ForEach-Object { "$($_.Name)`n$($_.Why)`n$($_.Details)`n" }) -join "`n")
    $dossiers = Join-Path $Out 'dossiers'
    [void](New-Item -ItemType Directory -Path $dossiers -Force)
    $groups = New-Object System.Collections.ArrayList
    $group = $null
    foreach ($driver in ($drivers | Where-Object { $_.Score -ge 2 -and $_.InstallTime } | Sort-Object InstallTime)) {
        if (-not $group -or ($driver.InstallTime - $group.End).TotalMinutes -gt $ClusterMinutes) {
            $group = @{ Start=$driver.InstallTime; End=$driver.InstallTime; Items=@() }
            [void]$groups.Add($group)
        }
        $group.End = $driver.InstallTime
        $group.Items += $driver
    }
    $groupNumber = 0
    foreach ($group in $groups) {
        $groupNumber++
        $nearby = @($inventory.Events) + @($inventory.Setup) + @($inventory.Usb) + @($inventory.Prefetch) + @($inventory.Certs)
        $nearby = @($nearby | Where-Object { $_.Time -and $_.Time -ge $group.Start.AddMinutes(-10) -and $_.Time -le $group.End.AddMinutes(10) })
        $text = @("Driver installation evidence from $($group.Start) to $($group.End)", '',
            ($group.Items | Select-Object Name,File,Signer,Evidence | Format-List | Out-String),
            'Nearby events (timing alone does not establish a connection)',
            ($nearby | Select-Object -First 40 | ForEach-Object { "$($_.Time)  $($_.Service) $($_.Title) $($_.Dev) $($_.Name) $($_.Subject) $($_.Src)" }))
        Write-AtomicText (Join-Path $dossiers ("cluster_{0:D3}.txt" -f $groupNumber)) ($text -join "`r`n")
    }
    $scan = [pscustomobject]@{
        Time=(Get-Date -Format o); DriverCount=$drivers.Count; SignatureChecks=$sigEngineOk
        DriverCoverageCount=$coverage.Count
        Skipped=@($script:Skipped | Where-Object { $_ } | Select-Object -Unique)
        Findings=@($findings | Sort-Object -Property @{Expression='Sort';Descending=$true},Name)
    }
    $info = @{
        Version='3'; RunUtc=[datetime]::UtcNow.ToString('o'); Host=$env:COMPUTERNAME
        ScriptSha256=(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
        SignatureEngineOk=$sigEngineOk; Drivers=$drivers.Count; Findings=$findings.Count
        Trust=$inventory.Trust; IncompleteChecks=$scan.Skipped
    }
    Write-AtomicText (Join-Path $Out 'run_info.json') ($info | ConvertTo-Json -Depth 6)
    $checksums = foreach ($name in 'all_pokemon.csv','driver_coverage.csv','bcd_debug.txt','network_trust.txt','run_info.json') {
        '{0}  {1}' -f (Get-FileHash -LiteralPath (Join-Path $Out $name) -Algorithm SHA256).Hash.ToLowerInvariant(),$name
    }
    Write-AtomicText (Join-Path $Out 'SHA256SUMS.txt') ($checksums -join "`r`n")
    Write-AtomicText (Join-Path $Out 'scan.json') ($scan | ConvertTo-Json -Depth 8)
    $script:Scan = $scan
    Remove-Item -LiteralPath $marker -Force
    Say "Checked $($drivers.Count) driver records. $(@($scan.Findings).Count) items to review." 'Green'
    Say "Driver coverage: $($coverage.Count) entries in driver_coverage.csv."
    if ($scan.Skipped.Count) { Say "Some checks could not finish. See $Out\errors.log." 'Yellow' }
    return $true
}
function Get-Pending {
    if ($script:Scan) { $script:Scan.Findings | Where-Object { -not $script:State.Answers.ContainsKey($_.Key) } }
}
function Invoke-Review([switch]$IncludeAnswered) {
    if (-not $script:Scan) { Say 'Check this PC first.'; return }
    $items = @(if ($IncludeAnswered) { $script:Scan.Findings } else { Get-Pending })
    if (-not $items.Count) { Say 'There are no questions waiting for an answer.'; return }
    $index = 0
    :questions while ($index -lt $items.Count) {
        $item = $items[$index]
        $prior = $script:State.Answers[$item.Key]
        Say ''
        Say "Question $($index + 1) of $($items.Count)  |  $($item.Name)" 'Cyan'
        Say $item.Why
        if ($prior) { Say "Saved answer: $($prior.Answer). Press Enter to keep it." }
        Say '[Y] I recognize it  [N] I do not recognize it  [U] I am not sure'
        Say '[D] Details  [B] Back  [S] Skip  [M] Menu'
        $choice = Ask-Key '' @('Y','N','U','D','B','S','M') 'S'
        switch ($choice) {
            'M' { return }
            'D' { Say $item.Details; continue questions }
            'B' { $index = [Math]::Max(0,$index - 1); continue questions }
            'S' { $index++; continue questions }
        }
        $source = ''
        if ($choice -eq 'Y' -and $item.SourceQuestion) {
            Say 'Where did you get it?'
            Say '[O] Official website or app store  [E] Somewhere else  [U] I am not sure  [B] Back'
            $source = Ask-Key '' @('O','E','U','B') 'U'
            if ($source -eq 'B') { continue }
            if ($source -eq 'Q') { return }
        }
        if ($choice -eq 'Q') { return }
        $answer = switch ($choice) { 'Y' {'I recognize it'} 'N' {'I do not recognize it'} 'U' {'I am not sure'} }
        $script:State.Answers[$item.Key] = [pscustomobject]@{ Answer=$answer; Choice=$choice; Source=$source; Time=(Get-Date -Format o) }
        Save-State
        Say 'Answer saved.'
        if ($item.SourceQuestion) { Say 'The publisher concern stays on the report.' }
        $index++
    }
}
function Show-Report([switch]$NetworkOnly) {
    if (-not $script:Scan) { Say 'Check this PC first.'; return }
    $scanDate = ([datetimeoffset]$script:Scan.Time).ToLocalTime()
    Say "Last check: $($scanDate.ToString('g')). Driver records: $($script:Scan.DriverCount)."
    if ($null -ne $script:Scan.DriverCoverageCount -and -not $NetworkOnly) {
        Say "Driver coverage: $($script:Scan.DriverCoverageCount) entries in $(Join-Path $Out 'driver_coverage.csv')."
    }
    if (-not $script:Scan.SignatureChecks) { Say 'Some signature results were inconclusive.' 'Yellow' }
    $skipped = @($script:Scan.Skipped | Where-Object { $_ } | Select-Object -Unique)
    if ($skipped.Count) { Say "Incomplete checks: $($skipped -join ', ')." 'Yellow' }
    foreach ($item in $script:Scan.Findings) {
        if ($NetworkOnly -and $item.Kind -ne 'Network') { continue }
        $answer = $script:State.Answers[$item.Key]
        Say ''
        Say $item.Name 'Cyan'
        Say $item.Why
        if ($answer) { Say $answer.Answer }
    }
    Say ''
    Say "Reports are saved in $Out."
}

function Get-DriverService($Record) {
    if ($Record.Svc -notmatch '^[^\\/]+$' -or $Record.SHA256 -notmatch '^[a-f0-9]{64}$') {
        throw 'The saved driver record is incomplete.'
    }
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$($Record.Svc)"
    $live = Get-ItemProperty -LiteralPath $key
    if ([int]$live.Type -notin 1,2,8) { throw 'This entry is no longer a driver service.' }
    $liveFile = Resolve-DrvPath $live.ImagePath
    if (-not $liveFile -or [IO.Path]::GetFullPath($liveFile) -ne [IO.Path]::GetFullPath($Record.File)) {
        throw 'The service now points to a different driver. Run a new check.'
    }
    if ((Get-FileHash -LiteralPath $liveFile -Algorithm SHA256).Hash -ne $Record.SHA256) {
        throw 'The driver file changed. Run a new check.'
    }
    if ($null -eq $live.Start -or [int]$live.Start -notin 0,1,2,3,4) { throw 'The current driver start setting could not be verified.' }
    $identity = Get-StrHash "$($live.Type)|$($live.Group)|$($live.ObjectName)|$($live.ServiceSidType)|$($live.DependOnService -join ',')|$($live.DependOnGroup -join ',')"
    [pscustomobject]@{ Key=$key; Start=[int]$live.Start; ImagePath=[string]$live.ImagePath; Identity=$identity }
}
function Save-VerifiedCopy($Record) {
    if ($Record.SHA256 -notmatch '^[a-f0-9]{64}$') { throw 'No verified file hash is available.' }
    [void](New-Item -ItemType Directory -Path $Quarantine -Force)
    $dest = Join-Path $Quarantine "$($Record.SHA256).sys.quar"
    if (-not [IO.File]::Exists($dest)) {
        $temp = Join-Path $Quarantine (([guid]::NewGuid().ToString()) + '.tmp')
        try {
            [IO.File]::Copy($Record.File,$temp,$false)
            if ((Get-FileHash -LiteralPath $temp -Algorithm SHA256).Hash -ne $Record.SHA256) {
                throw 'The evidence copy did not match the scan.'
            }
            try { [IO.File]::Move($temp,$dest) }
            catch { if (-not [IO.File]::Exists($dest)) { throw } }
        } finally {
            if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
        }
    }
    if ((Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash -ne $Record.SHA256) {
        throw 'An existing evidence copy has a different hash.'
    }
    return $dest
}
function Invoke-Apply {
    if (-not $script:Scan -or (Test-Path -LiteralPath (Join-Path $Out 'scan-in-progress'))) {
        Say 'Finish a fresh check before applying changes.'; return
    }
    $offered = 0
    foreach ($item in $script:Scan.Findings) {
        $answer = $script:State.Answers[$item.Key]
        if ($item.Kind -ne 'Driver' -or -not $item.File -or -not $item.SHA256 -or
            ($answer.Choice -ne 'N' -and $answer.Source -ne 'E' -and -not ($answer -and $item.Sort -ge 5))) { continue }
        $offered++
        Say ''
        Say $item.Name 'Cyan'
        Say $item.Why
        Say '[C] Save a verified copy  [S] Skip  [M] Menu'
        $choice = Ask-Key '' @('C','S','M') 'S'
        if ($choice -in 'M','Q') { return }
        if ($choice -ne 'C') { continue }
        try {
            $dest = Save-VerifiedCopy $item
            Say "Copy verified and saved in $dest."
            if (-not $item.Svc -or $item.Start -in 'Boot','System') { continue }
            $live = Get-DriverService $item
            if ($live.Start -notin 2,3) { Say 'Only automatic or on-demand drivers can be disabled here.'; continue }
            if (@($script:State.Actions.Values | Where-Object { $_.Svc -eq $item.Svc -and $_.Status -ne 'Undone' }).Count) {
                Say 'An earlier change is recorded for this service. Review it under Undo.'; continue
            }
            Say 'Disable this driver on future starts? This can stop the device or program using it from working.'
            if ((Ask-Key '[Y] Disable  [N] Keep enabled' @('Y','N') 'N') -ne 'Y') { continue }
            $action = [pscustomobject]@{
                Svc=$item.Svc; File=$item.File; SHA256=$item.SHA256; PreviousStart=$live.Start
                ImagePath=$live.ImagePath; Identity=$live.Identity; Copy=$dest; Status='Prepared'; Time=(Get-Date -Format o)
            }
            $id = [guid]::NewGuid().ToString()
            $script:State.Actions[$id] = $action
            Save-State
            $current = Get-DriverService $action
            if ($current.Start -ne $action.PreviousStart -or $current.ImagePath -cne $action.ImagePath -or $current.Identity -ne $action.Identity) {
                $action.Status = 'Undone'
                Save-State
                throw 'The service changed while you were deciding.'
            }
            Set-ItemProperty -LiteralPath $current.Key -Name Start -Value 4 -ErrorAction Stop
            $action.Status = 'Applied'
            Save-State
            Say 'Disabled for future starts. You can reverse this in Undo.'
        } catch { Show-Problem "finish the requested action for $($item.Name)" $_ }
    }
    if (-not $offered) { Say 'No reviewed drivers are eligible for an evidence copy here.' }
}
function Invoke-Undo {
    foreach ($action in @($script:State.Actions.Values | Sort-Object Time -Descending)) {
        if ($action.Status -eq 'Undone') { continue }
        try {
            $live = Get-DriverService $action
            if ($live.ImagePath -cne $action.ImagePath -or $live.Identity -ne $action.Identity) { throw 'The service configuration changed.' }
            if ($live.Start -eq $action.PreviousStart) {
                if ($action.Status -in 'Prepared','Restoring') {
                    $action.Status = 'Undone'
                    Save-State
                    Say "$($action.Svc) already has its previous start setting."
                } else { Say "$($action.Svc) was already restored or changed elsewhere." }
                continue
            }
            if ($live.Start -ne 4 -or $action.PreviousStart -notin 2,3) {
                throw 'The current start setting does not match the recorded change.'
            }
            if ($action.Status -eq 'Prepared') {
                Say 'An earlier disable stopped before completion was recorded. The service is currently disabled.'
            }
            if ((Ask-Key "Restore the previous start setting for $($action.Svc)? [Y/N]" @('Y','N') 'N') -ne 'Y') { continue }
            $action.Status = 'Restoring'
            Save-State
            $live = Get-DriverService $action
            if ($live.Start -ne 4 -or $live.ImagePath -cne $action.ImagePath -or $live.Identity -ne $action.Identity) { throw 'The service changed while you were deciding.' }
            Set-ItemProperty -LiteralPath $live.Key -Name Start -Value $action.PreviousStart -ErrorAction Stop
            $action.Status = 'Undone'
            Save-State
            Say "Restored $($action.Svc)."
        } catch { Show-Problem "restore $($action.Svc)" $_ }
    }
}

function Invoke-Radar {
    $script:StopRequested = $false
    $Log = Join-Path $Out 'radar.csv'
    $Evidence = Join-Path $Quarantine 'radar'
    $PollMs = 1000
    Say 'Watching for new activity. Press Esc to return to PokeHunt.'
    New-Item -ItemType Directory -Path (Split-Path $Log),$Evidence -Force | Out-Null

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
        if (-not $sigCache.ContainsKey($path)) { $sigCache[$path] = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction SilentlyContinue }
        return $sigCache[$path]
    }
    function Capture-File($path) {      # evidence copy + hash, never executes anything
        try {
            $h = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLower()
            $dest = Join-Path $Evidence ("{0}_{1}.quar" -f (Get-Date -Format 'yyyyMMdd_HHmmssfff'), (Get-Leaf $path))
            [IO.File]::Copy($path,$dest,$false)
            if ((Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash -ne $h) {
                return "capture-failed: copy hash differs at $dest"
            }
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
    while (-not (Test-Stop)) {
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
}

function Invoke-StringHunt {
    $csv = Join-Path $Out 'all_pokemon.csv'
    if (-not $script:Scan -or -not (Test-Path -LiteralPath $csv) -or
        (Test-Path -LiteralPath (Join-Path $Out 'scan-in-progress'))) { Say 'Finish checking this PC first.'; return }
    $script:StopRequested = $false
    $HuntRoots = @("$env:SystemRoot\System32\drivers","$env:SystemRoot\System32\DriverStore\FileRepository")
    $MaxMB = 40; $Share = 0.6; $MinHits = 2
    $rows = @(Import-Csv -LiteralPath $csv | Where-Object {
        $_.File -and (Test-Path -LiteralPath $_.File -PathType Leaf) -and
        (Get-Item -LiteralPath $_.File).Length -le $MaxMB * 1MB
    } | Sort-Object SHA256 -Unique)
    $hot = @($rows | Where-Object { [int]$_.Score -ge 4 })
    $cold = @($rows | Where-Object { [int]$_.Score -eq 0 -and $_.SigStatus -eq 'Valid' } | Select-Object -First 400)
    if (-not $hot.Count) { Say 'There are no high-scoring drivers to compare.'; return }
    if ($cold.Count -lt 20) { Say 'Few reference files were available. Similarity results may be noisy.' 'Yellow' }
    Say 'This compares shared text inside driver files. Matches are leads for review.'
    $L1  = [Text.Encoding]::GetEncoding(28591)
    $rxA = [regex]'[\x20-\x7E]{6,}'
    $rxW = [regex]'(?:[\x20-\x7E]\x00){6,}'

    function Read-Bytes($p) {
        $fs = [IO.File]::Open($p,'Open','Read','ReadWrite')
        try { $b = New-Object byte[] $fs.Length; $offset = 0
            while ($offset -lt $b.Length) {
                $count = $fs.Read($b,$offset,$b.Length - $offset)
                if (-not $count) { throw 'The file ended before all bytes were read.' }
                $offset += $count
            }
             return ,$b } finally { $fs.Close() }
    }
    function Get-Strs($p) {
        $set = New-Object 'System.Collections.Generic.HashSet[string]'
        try {
            $s = $L1.GetString((Read-Bytes $p))
            foreach ($m in $rxA.Matches($s)) { [void]$set.Add('A:' + $m.Value) }
            foreach ($m in $rxW.Matches($s)) { [void]$set.Add('W:' + ($m.Value -replace "`0",'')) }
        } catch { Write-Host "  unreadable: $p" -ForegroundColor DarkGray }
        return ,$set
    }

    # ---------- 2. STRINGS: shared among hot, minus clean baseline ----------
    Write-Host "Extracting strings from hot set..." -ForegroundColor Cyan
    $df = @{}
    foreach ($r in $hot) { if (Test-Stop) { return }; foreach ($x in (Get-Strs $r.File)) { $df[$x]++ } }

    Write-Host "Building clean baseline..." -ForegroundColor Cyan
    $base = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($r in $cold) { if (Test-Stop) { return }; foreach ($x in (Get-Strs $r.File)) { [void]$base.Add($x) } }

    $need = if ($hot.Count -ge 2) { [math]::Max(2,[math]::Ceiling($Share * $hot.Count)) } else { 1 }
    $sigs = @($df.GetEnumerator() |
        Where-Object { $_.Value -ge $need -and $_.Key.Length -ge 10 -and -not $base.Contains($_.Key) } |
        Sort-Object @{e={$_.Value};Descending=$true}, @{e={$_.Key.Length};Descending=$true} |
        Select-Object -First 200)
    $sigs | ForEach-Object { [PSCustomObject]@{ HotFiles=$_.Value; Str=$_.Key } } |
        Export-Csv "$out\signature_strings.csv" -NoTypeInformation
    Write-Host "Signature strings kept: $($sigs.Count)  (needed in >= $need hot files)" -ForegroundColor Green
    $sigs | Select-Object -First 25 | ForEach-Object { "{0,3}  {1}" -f $_.Value, $_.Key }

    # ---------- 3. HUNT: sweep disk for other files carrying them ----------
    $needles = @(foreach ($s in $sigs) {
        $v = $s.Key.Substring(2)
        if ($s.Key.StartsWith('W:')) { (($v.ToCharArray() | ForEach-Object { [string]$_ + [char]0 }) -join '') } else { $v }
    })
    if (-not @($needles).Count) { Say "No shared strings passed the report filters."; return }
    $files = @(Get-ChildItem -Path $HuntRoots -Recurse -File -Include *.sys -ErrorAction SilentlyContinue |
             Where-Object { $_.Length -le ($MaxMB * 1MB) })
    Write-Host "Hunting across $($files.Count) files..." -ForegroundColor Cyan
    $hits = New-Object System.Collections.ArrayList; $i = 0
    foreach ($f in $files) {
        if (Test-Stop) { Say "String hunt stopped."; return }
        $i++; if ($i % 50 -eq 0) { Write-Progress -Activity "Hunting" -Status "$i / $($files.Count)" -PercentComplete (100*$i/$files.Count) }
        try { $s = $L1.GetString((Read-Bytes $f.FullName)) } catch { continue }
        $n = 0; $ex = @()
        foreach ($nd in $needles) { if ($s.Contains($nd)) { $n++; if ($ex.Count -lt 3) { $ex += ($nd -replace "`0",'') } } }
        if ($n -ge $MinHits) {
            $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName
            [void]$hits.Add([PSCustomObject]@{ Hits=$n; Of=$needles.Count; File=$f.FullName; SigStatus=$sig.Status
                Signer=$(if($sig.SignerCertificate){$sig.SignerCertificate.Subject}); Examples=($ex -join ' | ') })
        }
    }
    $hits | Sort-Object Hits -Descending | Export-Csv "$out\hunt_hits.csv" -NoTypeInformation
    Write-Host "`n=== FILES MATCHING THE PATTERN ===" -ForegroundColor Red
    $hits | Sort-Object Hits -Descending | Format-Table Hits,Of,SigStatus,File -AutoSize
}

function Show-Doctor {
    Say "PowerShell $($PSVersionTable.PSVersion)"
    Say "Output folder: $Out"
    foreach ($name in 'Get-CimInstance','Get-AuthenticodeSignature','Get-WindowsDriver','Get-NetAdapter','bcdedit','netsh') {
        if (Get-Command $name -ErrorAction SilentlyContinue) { Say "$name available" }
        else { Say "$name unavailable" 'Yellow' }
    }
}
function Invoke-Menu {
    while ($true) {
        $pending = @(Get-Pending)
        $interrupted = Test-Path -LiteralPath (Join-Path $Out 'scan-in-progress')
        $choice = Get-PokeHuntMenuAction ([bool]$script:Scan) $pending.Count $interrupted
        try {
            switch ($choice) {
                'quit' { return }
                'scan' { if (Invoke-Scan) { Invoke-Review } }
                'review' { Invoke-Review }
                'report' { Show-Report; Wait-Enter 'Press Enter to return to the menu.' }
                'options' {
                    Say '[C] Check again  [R] Change an answer  [A] Review possible changes'
                    Say '[U] Undo a driver change  [N] Network results  [W] Watch live activity'
                    Say '[H] Look for similar files  [M] Menu'
                    switch (Ask-Key '' @('C','R','A','U','N','W','H','M') 'M') {
                        'C' { if (Invoke-Scan) { Invoke-Review } }
                        'R' { Invoke-Review -IncludeAnswered }
                        'A' { Invoke-Apply }
                        'U' { Invoke-Undo }
                        'N' { Show-Report -NetworkOnly }
                        'W' { Invoke-Radar }
                        'H' { Invoke-StringHunt }
                    }
                }
            }
        } catch { Show-Problem 'complete that step' $_ }
    }
}

if ($LoadOnly) { return }
if ($Command -eq 'help') { Show-PokeHuntGuide; return }
if ($env:OS -ne 'Windows_NT') { throw 'Run PokeHunt in Windows PowerShell on the PC you want to check.' }
if ($Command -eq 'doctor') { Show-Doctor; return }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Open Windows PowerShell as Administrator, then run StartPokeHunt.ps1 again. Administrator access lets the check read the full driver inventory.'
    }
} finally { $identity.Dispose() }
$Out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)
$Quarantine = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Quarantine)
[void](New-Item -ItemType Directory -Path $Out -Force)
$lock = $null
$machineLock = $null
$ownsMachineLock = $false
try {
    $machineLock = [Threading.Mutex]::new($false,'Global\PokeHunt-v3')
    try { $ownsMachineLock = $machineLock.WaitOne(0) }
    catch [Threading.AbandonedMutexException] { $ownsMachineLock = $true }
    if (-not $ownsMachineLock) { throw 'Another PokeHunt window is running. Close it and try again.' }
    try { $lock = [IO.File]::Open((Join-Path $Out 'pokehunt.lock'),'OpenOrCreate','ReadWrite','None') }
    catch { throw 'Could not open the workspace lock. Close any other PokeHunt window and confirm the output folder is writable.' }
    Load-State
    if ($MakeKnownGood) {
        $hashes = Get-ChildItem -LiteralPath $MakeKnownGood -Filter '*.sys' -File -Recurse |
            ForEach-Object { (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() } |
            Sort-Object -Unique
        Write-AtomicText (Join-Path $Out 'knowngood_hashes.txt') ($hashes -join "`r`n")
        Say "Saved the reference hashes in $Out."
        return
    }
    switch ($Command) {
        'menu' { Invoke-Menu }
        'scan' { [void](Invoke-Scan) }
        'review' { Invoke-Review -IncludeAnswered }
        'apply' { Invoke-Apply }
        'report' { Show-Report }
        'network' { Show-Report -NetworkOnly }
        'undo' { Invoke-Undo }
        'radar' { Invoke-Radar }
        'capture' { Invoke-StringHunt }
        'status' { Say "Check saved: $([bool]$script:Scan). Questions waiting: $(@(Get-Pending).Count)." }
    }
} catch {
    Show-Problem 'run PokeHunt' $_
    throw
} finally {
    if ($lock) { $lock.Dispose() }
    if ($ownsMachineLock) { $machineLock.ReleaseMutex() }
    if ($machineLock) { $machineLock.Dispose() }
    if ($Pause) { Wait-Enter 'Press Enter to close.' }
}
~/downloads $
