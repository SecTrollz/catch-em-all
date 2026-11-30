# PokeHunter.ps1 (v2.1) -- driver hunt + lineage tracing + "did you install this?" review. Elevated PS 5.1.
# Read-only except: output folder, quarantine COPIES, and (only when you answer N) disabling a non-boot service (reversible with -Undo).
# Writes C:\DriverAudit\PokeDex\all_pokemon.csv in the v1 column layout, so PokeBall-Capture.ps1 still works on it.
param(
  [string]$Out = "C:\DriverAudit\PokeDex",
  [string]$Quarantine = "C:\PokeBall_Quarantine",
  [string]$LolDrivers = "",      # LOLDrivers CSV/JSON export (any file containing SHA256 hashes)
  [string]$KnownGood = "",       # hash list from a CLEAN same-build install (see -MakeKnownGood)
  [string]$MakeKnownGood = "",   # on a CLEAN machine: folder of drivers to hash -> knowngood_hashes.txt, then exit
  [int]$ClusterMinutes = 20,
  [int]$MinScore = 2,            # candidates for review; use 1 to review every third-party driver
  [switch]$NoPrompt,             # report only, no questions, no changes
  [switch]$Undo                  # re-enable services this script disabled
)
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Run from an ELEVATED prompt." -ForegroundColor Red; return }
New-Item -ItemType Directory -Path $Out,$Quarantine,"$Out\dossiers" -Force | Out-Null
Start-Service CryptSvc -ErrorAction SilentlyContinue      # catalog signature checks need it (Safe Mode leaves it off)

if ($MakeKnownGood) {
    Get-ChildItem $MakeKnownGood -Recurse -File -Include *.sys -ErrorAction SilentlyContinue |
        ForEach-Object { (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower() } |
        Sort-Object -Unique | Set-Content "$Out\knowngood_hashes.txt"
    Write-Host "Wrote $Out\knowngood_hashes.txt -- copy it to the suspect machine and pass -KnownGood" -ForegroundColor Green; return }
if ($Undo) {
    Import-Csv "$Out\quarantine_manifest.csv" | Where-Object { $_.PrevStart -ne '' -and $_.Svc } | ForEach-Object {
        Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($_.Svc)" -Name Start -Value ([int]$_.PrevStart)
        Write-Host "restored $($_.Svc) Start=$($_.PrevStart)" }
    return }

# ---------- audit trail (v2.1) ----------
$runStamp = Get-Date -Format 'yyyyMMdd_HHmmss'
try { Start-Transcript -Path "$Out\runlog_$runStamp.txt" -Force | Out-Null } catch {}
$scriptSha = try { (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash } catch { 'unknown' }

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
    $p = $p.Trim('"') -replace '^\\\?\?\\',''
    $p = $p -replace '^\\SystemRoot', $env:SystemRoot
    if ($p -match '^(?i)system32') { $p = Join-Path $env:SystemRoot $p }
    return $p }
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

function Safe-Copy($src,$dest,$expected) {   # verified quarantine copy; never overwrites a different file
    try {
        $h1 = (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash
        if ($expected -and ($h1 -ne $expected)) { return 'CHANGED-SINCE-SCAN' }
        if (Test-Path -LiteralPath $dest) {
            if ((Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash -eq $h1) { return 'already-quarantined' }
            return 'DEST-EXISTS-DIFFERENT-HASH' }
        Copy-Item -LiteralPath $src -Destination $dest
        if ((Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash -ne $h1) {
            Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue; return 'COPY-HASH-MISMATCH' }
        try { Set-ItemProperty -LiteralPath $dest -Name IsReadOnly -Value $true } catch {}
        return 'verified'
    } catch { return "COPY-ERROR: $($_.Exception.Message)" } }

$impCats = [ordered]@{
  'PHYS-MEM'    = 'MmMapIoSpace|MmCopyMemory|MmGetPhysicalAddress|ZwMapViewOfSection'
  'PROC-ACCESS' = 'ZwTerminateProcess|PsLookupProcessByProcessId|ZwOpenProcess|KeStackAttachProcess|MmCopyVirtualMemory'
  'CALLBACKS'   = 'PsSetCreateProcessNotifyRoutine|PsSetLoadImageNotifyRoutine|PsSetCreateThreadNotifyRoutine|ObRegisterCallbacks|CmRegisterCallback'
  'NET-FILTER'  = 'FwpsCalloutRegister|NdisFRegisterFilterDriver|NdisRegisterProtocol|TdiRegister'
  'LOAD-CODE'   = 'ZwLoadDriver|ZwSetSystemInformation'
}
$lol  = Load-Hashes $LolDrivers
$good = Load-Hashes $KnownGood
$allow = Load-Hashes "$Out\allowlist.txt"
Write-Host "Hash lists: LOLDrivers=$($lol.Count)  known-good=$($good.Count)  your-allowlist=$($allow.Count)" -ForegroundColor DarkGray
if ($LolDrivers -and ($lol.Count -eq 0)) { Write-Host "WARNING: -LolDrivers given but no SHA256 hashes loaded (bad path or wrong file). LOLDRIVER-HASH check is OFF." -ForegroundColor Red }
if ($KnownGood  -and ($good.Count -eq 0)) { Write-Host "WARNING: -KnownGood given but no SHA256 hashes loaded (bad path or wrong file). Baseline check is OFF." -ForegroundColor Red }
# Is Windows' own signature engine working here? (Safe Mode often breaks catalog checks -> everything looks "unsigned")
$sigEngineOk = $true; $probe = "$env:SystemRoot\System32\ntoskrnl.exe"
if (Test-Path -LiteralPath $probe) { $sigEngineOk = ((Get-AuthenticodeSignature -LiteralPath $probe).Status -eq 'Valid') }
if (-not $sigEngineOk) { Write-Host "WARNING: signature engine can't even verify ntoskrnl.exe. SIG-* results are NOT evidence on this boot; downgrading them to SIG-UNVERIFIABLE (+1). Hashes and imports still count." -ForegroundColor Red }

# ---------- 1. trust / boot-config checks ----------
$bcd = (bcdedit /enum '{current}' 2>&1) -join "`n"; $dbg = (bcdedit /dbgsettings 2>&1) -join "`n"
$sb = try { Confirm-SecureBootUEFI } catch { 'n/a' }
$trust = [ordered]@{
  BootState        = (Get-CimInstance Win32_ComputerSystem).BootupState
  TestSigning      = [bool]($bcd -match '(?im)^\s*testsigning\s+Yes')
  NoIntegrityChecks= [bool]($bcd -match '(?im)^\s*nointegritychecks\s+Yes')
  KernelDebugOn    = [bool]($bcd -match '(?im)^\s*debug\s+Yes')
  SecureBoot       = $sb
  HVCI             = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -ErrorAction SilentlyContinue).Enabled
  VulnDriverBlocklist = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -ErrorAction SilentlyContinue).VulnerableDriverBlocklistEnable }
Write-Host "`n=== TRUST / BOOT CONFIG ===" -ForegroundColor Cyan
$trust.GetEnumerator() | ForEach-Object { $c = if (($_.Key -in 'TestSigning','NoIntegrityChecks','KernelDebugOn') -and $_.Value) {'Red'} else {'Gray'}; Write-Host ("  {0,-20} {1}" -f $_.Key,$_.Value) -ForegroundColor $c }
"--- bcdedit current ---`n$bcd`n--- dbgsettings ---`n$dbg" | Set-Content "$Out\bcd_debug.txt"

# ---------- 2. lineage evidence sources ----------
Write-Host "Reading lineage evidence (event 7045, setupapi log, registry times, USB, prefetch)..." -ForegroundColor Cyan
$ev7045 = @{}; $all7045 = @()
try { foreach ($e in (Get-WinEvent -FilterHashtable @{LogName='System';Id=7045} -ErrorAction Stop)) {
    $acct = try { $e.UserId.Translate([Security.Principal.NTAccount]).Value } catch { [string]$e.UserId }
    $r = [PSCustomObject]@{ Time=$e.TimeCreated.ToUniversalTime(); Service=[string]$e.Properties[0].Value; Image=[string]$e.Properties[1].Value; Account=$acct }
    $all7045 += $r; $ev7045[$r.Service.ToLower()] = $r } } catch {}

$setup = @()
foreach ($f in Get-ChildItem "$env:SystemRoot\INF\setupapi.dev*.log" -ErrorAction SilentlyContinue) {
    $cur = $null
    foreach ($ln in (Get-Content $f.FullName -ReadCount 0)) {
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
$pkgs = @(); try { $pkgs = @(Get-WindowsDriver -Online -All | Where-Object { -not $_.Inbox }) } catch {}
$pkgBySys = @{}
foreach ($pk in $pkgs) { $dir = Split-Path $pk.OriginalFileName -Parent
    if ($dir -and (Test-Path $dir)) { Get-ChildItem $dir -Filter *.sys -ErrorAction SilentlyContinue | ForEach-Object { $pkgBySys[$_.Name.ToLower()] = $pk } } }
$targets = [ordered]@{}
foreach ($d in Get-CimInstance Win32_SystemDriver) {
    $p = Resolve-DrvPath $d.PathName; $key = if ($p) { $p.ToLower() } else { 'svc:' + $d.Name.ToLower() }
    if (-not $targets.Contains($key)) { $targets[$key] = [PSCustomObject]@{ Name=$d.Name; Svc=$d.Name; Path=$p; State=$d.State; Start=$d.StartMode; Pkg=$null } } }
foreach ($pk in $pkgs) { $dir = Split-Path $pk.OriginalFileName -Parent
    if ($dir -and (Test-Path $dir)) { Get-ChildItem $dir -Filter *.sys -ErrorAction SilentlyContinue | ForEach-Object {
        $key = $_.FullName.ToLower()
        if (-not $targets.Contains($key)) { $targets[$key] = [PSCustomObject]@{ Name=$_.BaseName; Svc=$null; Path=$_.FullName; State='(store only)'; Start='(store only)'; Pkg=$null } } } } }
foreach ($t in $targets.Values) { if ($t.Path) { $k = [IO.Path]::GetFileName($t.Path).ToLower(); if ($pkgBySys.ContainsKey($k)) { $t.Pkg = $pkgBySys[$k] } } }

$items = New-Object System.Collections.ArrayList; $n = 0
foreach ($t in $targets.Values) { try {
    $n++; if ($n % 25 -eq 0) { Write-Progress -Activity "Scoring" -Status "$n / $($targets.Count)" -PercentComplete (100*$n/$targets.Count) }
    $exists = $t.Path -and (Test-Path -LiteralPath $t.Path)
    $sig=$null;$hash=$null;$ver=$null;$pe=$null;$imps=@();$bytes=$null
    if ($exists) {
        $sig = Get-AuthenticodeSignature -LiteralPath $t.Path
        $hash = (Get-FileHash -LiteralPath $t.Path -Algorithm SHA256).Hash.ToLower()
        $ver = (Get-Item -LiteralPath $t.Path).VersionInfo
        if ((Get-Item -LiteralPath $t.Path).Length -le 30MB) { try { $bytes = [IO.File]::ReadAllBytes($t.Path) } catch {} } }
    if ($bytes) { $pe = Get-PeStamp $bytes }
    $subj = if ($sig -and $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "" }
    $msSigned = ($sig.Status -eq 'Valid') -and ($subj -match 'O=Microsoft')
    $dir = if ($t.Path) { Split-Path $t.Path -Parent } else { "" }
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
        if ($good.Contains($hash)) { $score = 0; $why = @('KNOWN-GOOD') }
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

    [void]$items.Add([PSCustomObject]@{
        Score=$score; Why=($why -join ','); Name=$t.Name; State=$t.State; Start=$t.Start; Signer=$subj; SigStatus=$sig.Status
        Company=$ver.CompanyName; Dir=$dir; File=$t.Path; PEstamp=$pe; SHA256=$hash
        Svc=$t.Svc; Pkg=$(if ($t.Pkg) { $t.Pkg.Driver }); Provider=$(if ($t.Pkg) { $t.Pkg.ProviderName }); Class=$(if ($t.Pkg) { $t.Pkg.ClassName })
        Imports=($cats -join '+'); InstallTime=$inst; Installer=$installer; SourceInf=$srcInf; Evidence=($evid -join ' ; '); Allowed=$allowed }) } catch { Add-Content "$Out\errors.txt" ("{0} :: {1}" -f $t.Path, $_.Exception.Message) } }
$items | Sort-Object Score -Descending | Export-Csv "$Out\all_pokemon.csv" -NoTypeInformation
Write-Host "`n=== TOP SCORES ===" -ForegroundColor Red
$items | Sort-Object Score -Descending | Select-Object -First 15 | Format-Table Score,Name,Start,Why,Signer -AutoSize

# ---------- 4. network + trust-store artifacts ----------
$net = "$Out\network_trust.txt"
"--- netcfg network components (filters/protocols) ---" | Set-Content $net; (netcfg -s n 2>&1) | Add-Content $net
"--- DNS per adapter ---" | Add-Content $net; Get-DnsClientServerAddress | Format-Table InterfaceAlias,AddressFamily,ServerAddresses -AutoSize | Out-String | Add-Content $net
"--- WinHTTP proxy ---" | Add-Content $net; (netsh winhttp show proxy) | Add-Content $net
"--- hosts ---" | Add-Content $net; Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" | Where-Object { $_ -and $_ -notmatch '^\s*#' } | Add-Content $net
"--- newest root certs (by registry write time) ---" | Add-Content $net
$certs | Where-Object Time | Sort-Object Time -Descending | Select-Object -First 15 | Format-Table Time,Subject,Thumb -AutoSize | Out-String | Add-Content $net
try { netsh wfp show state file="$Out\wfp_state.xml" 2>&1 | Out-Null } catch {}

# ---------- 5. cluster candidates by install time / signer ----------
$cand = @($items | Where-Object { $_.Score -ge $MinScore -and -not $_.Allowed })
$dated = @($cand | Where-Object InstallTime | Sort-Object InstallTime); $undated = @($cand | Where-Object { -not $_.InstallTime })
$clusters = New-Object System.Collections.ArrayList; $cur = $null
foreach ($it in $dated) {
    if ($cur -and (($it.InstallTime - $cur.End).TotalMinutes -le $ClusterMinutes)) { $cur.Items += $it; $cur.End = $it.InstallTime }
    else { $cur = [PSCustomObject]@{ Start=$it.InstallTime; End=$it.InstallTime; Items=@($it) }; [void]$clusters.Add($cur) } }
if ($undated.Count) { [void]$clusters.Add([PSCustomObject]@{ Start=$null; End=$null; Items=$undated }) }
# merge clusters that share a non-Microsoft signer ("same author")
$merged = $true
while ($merged) { $merged = $false
    for ($i = 0; $i -lt $clusters.Count -and -not $merged; $i++) { for ($j = $i+1; $j -lt $clusters.Count -and -not $merged; $j++) {
        $a = @($clusters[$i].Items.Signer | Where-Object { $_ -and $_ -notmatch 'O=Microsoft' }); $b = @($clusters[$j].Items.Signer | Where-Object { $_ -and $_ -notmatch 'O=Microsoft' })
        if ($a.Count -and $b.Count -and (Compare-Object $a $b -IncludeEqual -ExcludeDifferent)) {
            $clusters[$i].Items += $clusters[$j].Items
            $clusters[$i].Start = (@($clusters[$i].Start,$clusters[$j].Start) | Where-Object { $_ } | Sort-Object | Select-Object -First 1)
            $clusters[$i].End   = (@($clusters[$i].End,$clusters[$j].End)     | Where-Object { $_ } | Sort-Object -Descending | Select-Object -First 1)
            $clusters.RemoveAt($j); $merged = $true } } } }
$clusters = @($clusters | Sort-Object { ($_.Items | Measure-Object Score -Maximum).Maximum } -Descending)
Write-Host "`n$($cand.Count) candidate drivers in $($clusters.Count) install cluster(s)." -ForegroundColor Yellow

function Quarantine-Item($it,$cid) {
    $dest = Join-Path $Quarantine "$($it.SHA256).sys.quar"
    $cp = Safe-Copy $it.File $dest $it.SHA256
    if ($cp -notin 'verified','already-quarantined') {
        Write-Host "   -> $($it.Name): NOT quarantined ($cp). Nothing changed for this item." -ForegroundColor Red
        Add-Content "$Out\errors.txt" "quarantine $($it.Name): $cp"; return }
    $prev = ''; $act = "copied ($cp)"
    if ($it.Svc -and $it.Start -notin 'Boot','System') {
        $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$($it.Svc)"
        $pv = if (Test-Path -LiteralPath $k) { Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue } else { $null }
        $curStart = if ($pv) { $pv.Start -as [int] } else { $null }
        if ($null -eq $curStart) {
            $act = "copied ($cp) -- Start not readable, service NOT touched"
        } elseif ($curStart -eq 4) {
            $act = "copied ($cp) -- service already disabled"
        } else {
            $prev = $curStart
            Set-ItemProperty -LiteralPath $k -Name Start -Value 4
            $act = "copied ($cp) + service disabled (was Start=$prev)"
        } }
    elseif ($it.Svc) { $act = 'copied ONLY (boot/system-start driver: remove OFFLINE, do not disable in place)' }
    [PSCustomObject]@{ Time=(Get-Date).ToUniversalTime().ToString('u'); Cluster=$cid; Name=$it.Name; Svc=$it.Svc; PrevStart=$prev; SHA256=$it.SHA256; Original=$it.File; Quarantined=$dest; Action=$act } |
        Export-Csv "$Out\quarantine_manifest.csv" -Append -NoTypeInformation
    Write-Host "   -> $($it.Name): $act" -ForegroundColor Magenta
    if ($it.Pkg) { Write-Host "      later removal (NOT run): pnputil /delete-driver $($it.Pkg) /uninstall /force" -ForegroundColor DarkGray } }

$cn = 0
foreach ($cl in $clusters) {
    $cn++
    $lo = if ($cl.Start) { $cl.Start.AddMinutes(-10) }; $hi = if ($cl.End) { $cl.End.AddMinutes(10) }
    $inWin = { param($t) $lo -and $t -and $t -ge $lo -and $t -le $hi }
    $near7045 = @($all7045 | Where-Object { & $inWin $_.Time })
    $nearSetup = @($setup   | Where-Object { (& $inWin $_.Time) -and ($_.Src -or $_.Oem) })
    $nearUsb  = @($usb      | Where-Object { & $inWin $_.Time })
    $nearCert = @($certs    | Where-Object { & $inWin $_.Time })
    $nearPf   = @($pf       | Where-Object { & $inWin $_.Time })
    $accts = @($cl.Items.Installer | Where-Object { $_ } | Sort-Object -Unique)
    $srcs  = @($cl.Items.SourceInf | Where-Object { $_ } | Sort-Object -Unique)

    $sb2 = New-Object System.Text.StringBuilder
    $local = if ($cl.Start) { $cl.Start.ToLocalTime().ToString('yyyy-MM-dd HH:mm') } else { 'unknown' }
    [void]$sb2.AppendLine("=== CLUSTER $cn of $($clusters.Count)  earliest evidence $(if ($cl.Start) { $cl.Start.ToString('u') } else { 'n/a' })  (local $local) ===")
    foreach ($it in ($cl.Items | Sort-Object Score -Descending)) {
        [void]$sb2.AppendLine("  * $($it.Name)  score=$($it.Score)  [$($it.Why)]")
        [void]$sb2.AppendLine("      file:    $($it.File)")
        [void]$sb2.AppendLine("      sha256:  $($it.SHA256)")
        [void]$sb2.AppendLine("      signer:  $($it.Signer) ($($it.SigStatus))   provider: $($it.Provider)   class: $($it.Class)   company: $($it.Company)")
        [void]$sb2.AppendLine("      start:   $($it.Start)  state: $($it.State)  svc: $($it.Svc)  pkg: $($it.Pkg)")
        [void]$sb2.AppendLine("      evidence: $($it.Evidence)") }
    [void]$sb2.AppendLine("  installed by account(s): $(if ($accts) { $accts -join ', ' } else { 'not recorded' })")
    [void]$sb2.AppendLine("  install source(s):       $(if ($srcs) { $srcs -join ', ' } else { 'not recorded' })")
    if ($nearSetup.Count) { [void]$sb2.AppendLine("  driver installs logged around then (setupapi): " + (($nearSetup | Select-Object -First 12 | ForEach-Object { "$($_.Oem) <- $($_.Src)" }) -join '; ')) }
    if ($nearUsb.Count)   { [void]$sb2.AppendLine("  USB devices seen around then: " + (($nearUsb | ForEach-Object { "$($_.Desc) [$($_.Dev)]" }) -join '; ')) }
    if ($nearPf.Count)    { [void]$sb2.AppendLine("  programs that ran around then: " + (($nearPf | Select-Object -First 15 | ForEach-Object { $_.Name }) -join ', ')) }
    if ($near7045.Count)  { [void]$sb2.AppendLine("  services installed around then: " + (($near7045 | ForEach-Object { "$($_.Service) <- $($_.Account)" }) -join '; ')) }
    if ($nearCert.Count)  { [void]$sb2.AppendLine("  ROOT CERTS added around then: " + (($nearCert | ForEach-Object { $_.Subject }) -join '; ')) }
    $text = $sb2.ToString(); $text | Set-Content "$Out\dossiers\cluster_$cn.txt"
    Write-Host ""; Write-Host $text -ForegroundColor White
    if ($NoPrompt) { continue }
    $ans = ''
    while ($ans -notin 'Y','N','U','S') { $ans = (Read-Host "Did YOU install these? [Y] yes mine  [N] no -> quarantine  [U] unsure, hold  [S] skip").ToUpper() }
    switch ($ans) {
        'Y' { foreach ($it in $cl.Items) { if ($it.SHA256) { Add-Content "$Out\allowlist.txt" $it.SHA256 } }; Write-Host "   allowlisted by hash." -ForegroundColor Green }
        'N' { foreach ($it in $cl.Items) { if ($it.File -and (Test-Path -LiteralPath $it.File)) { Quarantine-Item $it $cn } } }
        'U' { Add-Content "$Out\held.txt" ("cluster $cn : " + (($cl.Items | ForEach-Object { $_.Name }) -join ', ')); Write-Host "   held, nothing changed." -ForegroundColor Yellow }
        default { } } }
# ---------- evidence integrity (v2.1) ----------
$info = [ordered]@{ Version='2.1'; RunUtc=(Get-Date).ToUniversalTime().ToString('u'); Host=$env:COMPUTERNAME
    OS=(Get-CimInstance Win32_OperatingSystem).Version; ScriptSha256=$scriptSha; SignatureEngineOk=$sigEngineOk; Trust=$trust
    Drivers=$items.Count; Candidates=$cand.Count; Clusters=@($clusters).Count; LolHashes=$lol.Count; KnownGoodHashes=$good.Count
    Params=@{ MinScore=$MinScore; ClusterMinutes=$ClusterMinutes; NoPrompt=[bool]$NoPrompt } }
$info | ConvertTo-Json -Depth 5 | Set-Content "$Out\run_info.json"
Get-ChildItem $Out -File -Recurse | Where-Object { $_.Name -ne 'SHA256SUMS.txt' -and $_.Name -notlike 'runlog_*' } |
    ForEach-Object { "{0}  {1}" -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.FullName.Substring($Out.Length + 1) } |
    Set-Content "$Out\SHA256SUMS.txt"
try { Stop-Transcript | Out-Null } catch {}
Write-Host "`nDone. all_pokemon.csv, dossiers\, bcd_debug.txt, network_trust.txt, quarantine_manifest.csv, run_info.json, SHA256SUMS.txt, runlog_*.txt in $Out ; copies in $Quarantine" -ForegroundColor Green
