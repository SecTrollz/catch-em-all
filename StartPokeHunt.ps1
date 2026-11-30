#Requires -Version 5.1
<#
StartPokeHunt.ps1  (v3.0)  --  the ONE script you run. Everything else lives inside it.

  Right-click > Run with PowerShell   (it offers to reopen itself as Administrator)
  or:  powershell -ExecutionPolicy Bypass -File .\StartPokeHunt.ps1

It walks you through: check -> questions -> fix. You never pick an order. You can go back,
change answers, quit any time (Ctrl+C or Esc is safe), and run it again without harm.

Optional typed commands (like winget):
  .\StartPokeHunt.ps1 scan | review | apply | report | network | undo | radar | status | doctor | help

Safety promises: nothing is ever deleted. Files are COPIED to a safe box first and verified.
Every change is journaled and can be undone. Nothing found on this PC is ever executed.
Windows PowerShell 5.1, ASCII only, no Invoke-Expression, no downloads, no base64.
#>
[CmdletBinding()]
param(
    [Parameter(Position=0)][string]$Command = 'menu',
    [string]$Out        = 'C:\DriverAudit\PokeDex',
    [string]$Quarantine = 'C:\PokeBall_Quarantine',
    [string]$LolDrivers = '',          # optional: LOLDrivers export (any file containing SHA256 hashes)
    [string]$KnownGood  = '',          # optional: driver hashes from a CLEAN same-build PC
    [string]$KnownGoodCerts = '',      # optional: certificate thumbprints from a CLEAN same-build PC
    [string]$MakeKnownGood = '',       # on a CLEAN PC: folder of drivers -> knowngood_hashes.txt
    [int]$ClusterMinutes = 20,
    [switch]$Fresh,                    # ignore the speed-up cache
    [switch]$Plain,                    # no colors
    [switch]$Yes,                      # do not ask "are you sure" (CLI use)
    [switch]$RadarMode,                # internal: runs the radar window
    [int]$ParentPid = 0,               # internal
    [switch]$Pause,                    # internal: wait for a key before closing
    [switch]$LoadOnly                  # internal: for tests
)
$ErrorActionPreference = 'Stop'
$script:Version   = '3.0'
$script:ExitCode  = 0
$script:Colors    = (-not $Plain)
$script:Interactive = $false
$script:KeyQueue  = New-Object 'System.Collections.Generic.Queue[string]'
$script:StopRequested = $false
$script:TestStopAt = 0; $script:TestTick = 0
$script:LogPath   = Join-Path $Out 'errors.log'
$script:StatePath = Join-Path $Out 'state.json'
$script:ScanPath  = Join-Path $Out 'scan.clixml'
$script:CachePath = Join-Path $Out 'cache.clixml'
$script:LockPath  = Join-Path $Out 'pokehunt.lock'
$script:S = $null            # saved state (answers, actions, journal, settings)
$script:Items = @()          # analysed things
$script:D = @{}              # collected raw data
$script:Cache = @{}; $script:CacheDirty = 0
$script:SigEngineOk = $true
$script:ShowNerd = $false

# ------------------------------------------------------------------ screen helpers
function Get-Width { try { return [Math]::Max(50,[Math]::Min(96,[Console]::WindowWidth - 2)) } catch { return 78 } }
function Out-Line([string]$text,[string]$color='') {
    if ($color -and $script:Colors) { Write-Host $text -ForegroundColor $color } else { Write-Host $text } }
function Wrap-Text([string]$t,[int]$indent=0) {
    $res = New-Object System.Collections.Generic.List[string]
    $w = (Get-Width) - $indent; if ($w -lt 30) { $w = 30 }; $pad = ' ' * $indent
    foreach ($para in ($t -split "`n")) {
        $line = ''
        foreach ($word in ($para -split ' ')) {
            if ($line -and (($line.Length + $word.Length + 1) -gt $w)) { $res.Add($pad + $line); $line = $word }
            elseif ($line) { $line = "$line $word" } else { $line = $word } }
        $res.Add($pad + $line) }
    return $res }
function Say([string]$Text='',[string]$Color='',[int]$Indent=0) {
    if ($Text -eq '') { Out-Line '' ''; return }
    foreach ($l in (Wrap-Text $Text $Indent)) { Out-Line $l $Color } }
function Say-Rule([string]$ch='-') { Out-Line ($ch * (Get-Width)) 'DarkGray' }
function Level-Color([string]$l) { switch ($l) { 'BAD' {return 'Red'} 'ASK' {return 'Yellow'} 'OK' {return 'Green'} default {return 'Gray'} } }
function Level-Word([string]$l) { switch ($l) { 'BAD' {return '[!!] LOOKS WRONG'} 'ASK' {return '[?]  DO YOU RECOGNIZE THIS?'} 'OK' {return '[OK] LOOKS NORMAL'} default {return $l} } }
function Level-Rank([string]$l) { switch ($l) { 'BAD' {return 3} 'ASK' {return 2} 'OK' {return 1} default {return 0} } }
function Out-Tag([string]$level,[string]$extra='') {
    $txt = " $(Level-Word $level) "
    if ($script:Colors) { Write-Host $txt -NoNewline -BackgroundColor (Level-Color $level) -ForegroundColor Black; Write-Host " $extra" }
    else { Write-Host "$txt $extra" } }
function Clear-Screen { try { if ($script:Interactive) { Clear-Host } } catch {} }
function Fmt-When($dt) {
    if (-not $dt) { return 'unknown' }
    try {
        $l = ([datetime]$dt).ToLocalTime(); $span = (Get-Date) - $l; $d = $span.TotalDays
        $rel = if ($d -lt 0) { 'in the future?!' } elseif ($d -ge 60) { "$([int]($d/30)) months ago" } elseif ($d -ge 14) { "$([int]($d/7)) weeks ago" }
               elseif ($d -ge 2) { "$([int]$d) days ago" } elseif ($span.TotalHours -ge 2) { "$([int]$span.TotalHours) hours ago" }
               elseif ($span.TotalMinutes -ge 2) { "$([int]$span.TotalMinutes) minutes ago" } else { 'just now' }
        return "$($l.ToString('ddd d MMM yyyy, h:mm tt')) ($rel)"
    } catch { return 'unknown' } }
function Plural([int]$n,[string]$one,[string]$many='') { if ($n -eq 1) { return "$n $one" } if (-not $many) { $many = $one + 's' }; return "$n $many" }

# path helpers that understand both slash styles
function Get-Leaf([string]$p) { if (-not $p) { return '' }; return ($p -split '[\\/]')[-1] }
function Get-Base([string]$p) { $l = Get-Leaf $p; $i = $l.LastIndexOf('.'); if ($i -gt 0) { return $l.Substring(0,$i) } else { return $l } }
function Get-Dir([string]$p) { if (-not $p) { return '' }; $i = $p.LastIndexOfAny([char[]]@('\','/')); if ($i -gt 0) { return $p.Substring(0,$i) } else { return '' } }
# ------------------------------------------------------------------ logging + friendly errors
function Write-Log([string]$level,[string]$msg) {
    try { Add-Content -LiteralPath $script:LogPath -Value ("{0} {1} {2}" -f (Get-Date).ToString('s'),$level,$msg) } catch {} }
function Get-Friendly($err) {
    $ex = if ($err -is [System.Management.Automation.ErrorRecord]) { $err.Exception } else { $err }
    $m = "$($ex.Message)"; $t = $ex.GetType().FullName
    if ($ex -is [UnauthorizedAccessException] -or $m -match 'Access (to the path )?.*denied') { return "Windows said 'access denied'. Make sure PokeHunt was opened as Administrator." }
    if ($m -match 'not enough space|disk is full|There is not enough space') { return 'The disk is full. Free some space and run it again - your answers are safe.' }
    if ($m -match 'being used by another process') { return 'A file is in use by another program. Close other programs and try again.' }
    if ($t -match 'PipelineStopped|OperationCanceled') { return 'Stopped by you. Everything done so far is saved.' }
    if ($t -match 'Cim|Management' -or $m -match 'WMI|Invalid namespace|RPC server') { return "Windows' information service (WMI) is not answering. Restarting the PC usually fixes this." }
    if ($m -match 'cannot be found|does not exist|Cannot find path') { return "Something Windows normally has is missing here ($m)." }
    return "Unexpected: $m" }
function Show-Problem([string]$what,[string]$fix='',[string]$tech='') {
    Say "[PROBLEM] $what" 'Red'
    if ($fix) { Say "What to do: $fix" 'Yellow' 2 }
    Write-Log 'ERROR' "$what | $tech" }
function Invoke-Step([string]$Label,[scriptblock]$Do) {
    try { [void](& $Do); return $true }
    catch { $f = Get-Friendly $_; Say "   (skipped: $Label - $f)" 'DarkYellow'; Write-Log 'STEP' "$Label :: $($_.Exception.Message) :: $($_.InvocationInfo.PositionMessage -replace '\s+',' ')"
            if (-not $script:D.ContainsKey('Skipped')) { $script:D.Skipped = @() }; $script:D.Skipped += $Label; return $false } }

# ------------------------------------------------------------------ keyboard
function Test-Interactive { try { return (($Host.Name -eq 'ConsoleHost') -and (-not [Console]::IsInputRedirected)) } catch { return $false } }
function Read-Key {
    if ($script:KeyQueue.Count -gt 0) { return $script:KeyQueue.Dequeue() }
    if ($script:Interactive) {
        while ($true) {
            $k = [Console]::ReadKey($true)
            if ((($k.Modifiers -band [ConsoleModifiers]::Control) -ne 0) -and ($k.Key -eq [ConsoleKey]::C)) { return 'CTRL-C' }
            switch ($k.Key) { 'Enter' { return 'ENTER' } 'Escape' { return 'ESC' } 'Backspace' { return 'BACK' } 'LeftArrow' { return 'BACK' } }
            if ($k.KeyChar -and ([int]$k.KeyChar -ge 32)) { return ([string]$k.KeyChar).ToUpper() } } }
    $l = Read-Host
    if ($null -eq $l) { return 'EOF' }
    $l = $l.Trim(); if ($l -eq '') { return 'ENTER' }
    return $l.Substring(0,1).ToUpper() }
# Waits for one of the valid keys. ENTER -> $Default. ESC/CTRL-C -> M (menu) or Q if M not offered.
function Ask-Key([string]$Prompt,[string[]]$Valid,[string]$Default='') {
    $v = @($Valid | ForEach-Object { $_.ToUpper() })
    while ($true) {
        if ($Prompt) { Out-Line $Prompt 'White' }
        $k = Read-Key
        if ($k -eq 'EOF') { if ($v -contains 'M') { return 'M' }; if ($v -contains 'Q') { return 'Q' }; return $v[-1] }      # keyboard closed: always back out safely, never loop
        if ($k -eq 'ENTER' -and $Default) { return $Default.ToUpper() }
        if ($k -in 'ESC','CTRL-C') { if ($v -contains 'M') { return 'M' } if ($v -contains 'Q') { return 'Q' } }
        if ($v -contains $k) { return $k }
        Say "Please press one of: $($v -join ' ')" 'DarkYellow'; $Prompt = '' } }
function Wait-Enter([string]$msg='Press Enter to continue...') { Out-Line $msg 'DarkGray'; [void](Read-Key) }
function Confirm-YesNo([string]$q,[string]$default='N') {
    $suffix = if ($default -eq 'Y') { '[Y/n]' } else { '[y/N]' }
    $k = Ask-Key "$q $suffix" @('Y','N') $default; return ($k -eq 'Y') }

# Safe stop: poll for Esc / Ctrl+C / Q while a long job runs; the job stops at a safe point.
function Test-Stop {
    if ($script:TestStopAt -gt 0) { $script:TestTick++; if ($script:TestTick -ge $script:TestStopAt) { $script:StopRequested = $true } }
    if ($script:StopRequested) { return $true }
    if (-not $script:Interactive) { return $false }
    try { while ([Console]::KeyAvailable) { $k = [Console]::ReadKey($true)
            if ($k.Key -eq [ConsoleKey]::Escape -or $k.Key -eq [ConsoleKey]::Q -or ((($k.Modifiers -band [ConsoleModifiers]::Control) -ne 0) -and $k.Key -eq [ConsoleKey]::C)) { $script:StopRequested = $true } } } catch {}
    return $script:StopRequested }
function Show-Progress([string]$label,[int]$i,[int]$n,[string]$detail='') {
    if ($n -le 0) { return }
    if (-not $script:Interactive) { if (($i % 50) -eq 0 -or $i -eq $n) { Out-Line "  $label $i / $n" 'Gray' }; return }
    $w = 20; $f = [int]($w * $i / $n); $bar = ('#' * $f) + ('-' * ($w - $f))
    if ($detail.Length -gt 28) { $detail = $detail.Substring(0,28) }
    try { Write-Host ("`r  {0,-22} [{1}] {2,4}/{3,-4} {4,-28}" -f $label,$bar,$i,$n,$detail) -NoNewline } catch {}
    if ($i -ge $n) { Write-Host '' } }

# ------------------------------------------------------------------ saved state (atomic, with backup)
function ConvertTo-HashRec($o) {
    if ($null -eq $o) { return $null }
    if ($o -is [System.Management.Automation.PSCustomObject]) { $h = @{}; foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = ConvertTo-HashRec $p.Value }; return $h }
    if (($o -is [System.Collections.IEnumerable]) -and ($o -isnot [string]) -and ($o -isnot [System.Collections.IDictionary])) {
        $l = New-Object System.Collections.ArrayList; foreach ($x in $o) { [void]$l.Add((ConvertTo-HashRec $x)) }; return ,$l }
    return $o }
function Get-DefaultState { return @{ Version=3; Created=(Get-Date).ToUniversalTime().ToString('u'); Answers=@{}; Actions=@{}; Journal=(New-Object System.Collections.ArrayList)
        Scan=@{ Status='never'; Started=''; Finished=''; Count=0 }; RadarPid=0; Paths=@{ LolDrivers=''; KnownGood=''; KnownGoodCerts='' }; Prefs=@{ ShowNerd=$false } } }
function Write-AtomicText([string]$path,[string]$text) {
    $tmp = "$path.tmp"; Set-Content -LiteralPath $tmp -Value $text -Encoding UTF8
    if (Test-Path -LiteralPath $path) { try { [IO.File]::Replace($tmp,$path,"$path.bak",$true) } catch { Move-Item -LiteralPath $tmp -Destination $path -Force } }
    else { Move-Item -LiteralPath $tmp -Destination $path -Force } }
function Save-State { try { Write-AtomicText $script:StatePath ($script:S | ConvertTo-Json -Depth 8) } catch { Write-Log 'STATE' "save failed: $($_.Exception.Message)"; Say "(could not save your answers: $(Get-Friendly $_))" 'Red' } }
function Load-State {
    $script:S = $null
    foreach ($p in $script:StatePath,"$($script:StatePath).bak") {
        if (-not (Test-Path -LiteralPath $p)) { continue }
        try { $h = ConvertTo-HashRec ((Get-Content -LiteralPath $p -Raw) | ConvertFrom-Json)
              if ($h -and $h.Answers -ne $null) { $script:S = $h; if ($p -ne $script:StatePath) { Say 'Your saved answers file was damaged; I recovered the previous copy.' 'Yellow' }; break } }
        catch { Write-Log 'STATE' "unreadable $p : $($_.Exception.Message)"
                try { Move-Item -LiteralPath $p -Destination "$p.corrupt_$(Get-Date -Format yyyyMMdd_HHmmss)" -Force } catch {} } }
    if (-not $script:S) { $script:S = Get-DefaultState }
    $d = Get-DefaultState; foreach ($k in $d.Keys) { if (-not $script:S.ContainsKey($k) -or $null -eq $script:S[$k]) { $script:S[$k] = $d[$k] } }
    foreach ($k in $d.Paths.Keys) { if (-not $script:S.Paths.ContainsKey($k)) { $script:S.Paths[$k] = '' } }
    $script:ShowNerd = [bool]$script:S.Prefs.ShowNerd }
function Add-Journal([string]$key,[string]$step,[string]$detail='') {
    [void]$script:S.Journal.Add(@{ Time=(Get-Date).ToUniversalTime().ToString('u'); Key=$key; Step=$step; Detail=$detail })
    while ($script:S.Journal.Count -gt 300) { $script:S.Journal.RemoveAt(0) }
    Save-State }

# ------------------------------------------------------------------ one-instance lock
function Enter-Lock {
    if (Test-Path -LiteralPath $script:LockPath) {
        $old = 0; try { $old = [int](Get-Content -LiteralPath $script:LockPath -TotalCount 1) } catch {}
        if ($old -and $old -ne $PID) { $p = Get-Process -Id $old -ErrorAction SilentlyContinue
            if ($p -and ($p.ProcessName -match 'powershell|pwsh')) { throw "Another PokeHunt window is already open (process $old). Close it first, so two copies do not fight over the same files." } } }
    Set-Content -LiteralPath $script:LockPath -Value $PID }
function Exit-Lock { try { if ((Test-Path -LiteralPath $script:LockPath) -and ([int](Get-Content -LiteralPath $script:LockPath -TotalCount 1) -eq $PID)) { Remove-Item -LiteralPath $script:LockPath -Force } } catch {} }

# ================================================================== LOW-LEVEL HELPERS
if (-not ('RegLW' -as [type])) {
try { Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public class RegLW {
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] static extern int RegOpenKeyEx(IntPtr h, string s, int o, int sam, out IntPtr r);
  [DllImport("advapi32.dll")] static extern int RegQueryInfoKey(IntPtr h, IntPtr a, IntPtr b, IntPtr c, IntPtr d, IntPtr e, IntPtr f, IntPtr g, IntPtr i, IntPtr j, IntPtr k, out long lw);
  [DllImport("advapi32.dll")] static extern int RegCloseKey(IntPtr h);
  public static long Get(int hive, string sub) {
    IntPtr r; if (RegOpenKeyEx(new IntPtr(hive), sub, 0, 0x20019, out r) != 0) return 0;
    long lw; int rc = RegQueryInfoKey(r, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out lw);
    RegCloseKey(r); return rc == 0 ? lw : 0; }
}
'@ } catch {} }
if (-not ('PokeLev' -as [type])) {
try { Add-Type -TypeDefinition @'
public static class PokeLev {
  public static int D(string a, string b, int max) {
    if (a == b) return 0; int la = a.Length, lb = b.Length;
    if (System.Math.Abs(la - lb) > max) return max + 1;
    int[] p = new int[lb + 1], c = new int[lb + 1];
    for (int j = 0; j <= lb; j++) p[j] = j;
    for (int i = 1; i <= la; i++) { c[0] = i; int rowMin = c[0];
      for (int j = 1; j <= lb; j++) { int cost = (a[i-1] == b[j-1]) ? 0 : 1;
        c[j] = System.Math.Min(System.Math.Min(c[j-1] + 1, p[j] + 1), p[j-1] + cost); if (c[j] < rowMin) rowMin = c[j]; }
      if (rowMin > max) return max + 1; int[] t = p; p = c; c = t; }
    return p[lb]; }
}
'@ } catch {} }
function LW([string]$sub,[string]$hive='LM') {      # registry key last-write time (UTC) = a good "when did this appear" clue
    try { $h = if ($hive -eq 'CU') { -2147483647 } else { -2147483646 }; $v = [RegLW]::Get($h,$sub); if ($v) { return [DateTime]::FromFileTimeUtc($v) } } catch {}
    return $null }
function Lev([string]$a,[string]$b,[int]$max=2) { try { return [PokeLev]::D($a,$b,$max) } catch { return $max + 1 } }
function Load-HexSet([string]$p,[int]$len) {
    $h = New-Object 'System.Collections.Generic.HashSet[string]'
    if ($p -and (Test-Path -LiteralPath $p)) { foreach ($m in [regex]::Matches((Get-Content -LiteralPath $p -Raw),"(?i)\b[0-9a-f]{$len}\b")) { [void]$h.Add($m.Value.ToLower()) } }
    return ,$h }
function Resolve-DrvPath([string]$p) {
    if (-not $p) { return $null }
    $p = $p.Trim('"') -replace '^\\\?\?\\',''
    $p = $p -replace '^\\SystemRoot', $env:SystemRoot
    if ($p -match '^(?i)system32') { $p = Join-Path $env:SystemRoot $p }
    if ($p -match '^(?i)(.+?\.sys)\b') { $p = $Matches[1] }
    return $p }
function Get-PeStamp($b) { try { $pe = [BitConverter]::ToInt32($b,0x3C); return [DateTimeOffset]::FromUnixTimeSeconds([int64][BitConverter]::ToUInt32($b,$pe+8)).UtcDateTime } catch { return $null } }
function Get-PeImports($b) {      # names of imported functions, parsed from raw bytes (nothing is executed)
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
$script:ImpCats = [ordered]@{
  'PHYS-MEM'    = 'MmMapIoSpace|MmCopyMemory|MmGetPhysicalAddress|ZwMapViewOfSection'
  'PROC-ACCESS' = 'ZwTerminateProcess|PsLookupProcessByProcessId|ZwOpenProcess|KeStackAttachProcess|MmCopyVirtualMemory'
  'CALLBACKS'   = 'PsSetCreateProcessNotifyRoutine|PsSetLoadImageNotifyRoutine|PsSetCreateThreadNotifyRoutine|ObRegisterCallbacks|CmRegisterCallback'
  'NET-FILTER'  = 'FwpsCalloutRegister|NdisFRegisterFilterDriver|NdisRegisterProtocol|TdiRegister'
  'LOAD-CODE'   = 'ZwLoadDriver|ZwSetSystemInformation' }

# ------------------------------------------------------------------ per-file facts (cached: re-runs and resumes are fast)
function Load-Cache {
    $script:Cache = @{}
    if ($Fresh) { return }
    try { if (Test-Path -LiteralPath $script:CachePath) { $c = Import-Clixml -LiteralPath $script:CachePath; if ($c -is [hashtable]) { $script:Cache = $c } } }
    catch { Write-Log 'CACHE' "unreadable cache, starting fresh: $($_.Exception.Message)"; $script:Cache = @{} } }
function Save-Cache {
    try { $tmp = "$($script:CachePath).tmp"; $script:Cache | Export-Clixml -LiteralPath $tmp -Depth 4
          if (Test-Path -LiteralPath $script:CachePath) { Move-Item -LiteralPath $tmp -Destination $script:CachePath -Force } else { Move-Item -LiteralPath $tmp -Destination $script:CachePath }
          $script:CacheDirty = 0 } catch { Write-Log 'CACHE' "save failed: $($_.Exception.Message)" } }
function Get-FileFacts([string]$path) {
    if (-not $path) { return $null }
    $fi = $null; try { $fi = Get-Item -LiteralPath $path -ErrorAction Stop } catch { return $null }
    if ($fi.PSIsContainer) { return $null }
    $ck = '{0}|{1}|{2}|{3}' -f $path.ToLower(),$fi.Length,$fi.LastWriteTimeUtc.Ticks,[int]$script:SigEngineOk
    if ($script:Cache.ContainsKey($ck)) { return $script:Cache[$ck] }
    $f = [PSCustomObject]@{ Path=$path; Hash=''; SigStatus=''; Subject=''; Issuer=''; SelfSigned=$false; SignerThumb=''; RootThumb=''; RootSubject=''
                            Company=''; Product=''; Desc=''; Created=$null; Size=$fi.Length; PE=$null; Cats=@() }
    try { $f.Hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLower() } catch {}
    $sig = $null; try { $sig = Get-AuthenticodeSignature -LiteralPath $path } catch {}
    if ($sig) { $f.SigStatus = [string]$sig.Status
        if ($sig.SignerCertificate) { $c = $sig.SignerCertificate; $f.Subject = $c.Subject; $f.Issuer = $c.Issuer; $f.SelfSigned = ($c.Subject -eq $c.Issuer); $f.SignerThumb = $c.Thumbprint
            try { $ch = New-Object Security.Cryptography.X509Certificates.X509Chain; $ch.ChainPolicy.RevocationMode = 'NoCheck'; [void]$ch.Build($c)
                  if ($ch.ChainElements.Count -gt 0) { $r = $ch.ChainElements[$ch.ChainElements.Count-1].Certificate; $f.RootThumb = $r.Thumbprint; $f.RootSubject = $r.Subject } } catch {} } }
    try { $v = $fi.VersionInfo; $f.Company = [string]$v.CompanyName; $f.Product = [string]$v.ProductName; $f.Desc = [string]$v.FileDescription } catch {}
    try { $f.Created = $fi.CreationTimeUtc } catch {}
    $isMs = ($f.SigStatus -eq 'Valid') -and ($f.Subject -match 'O=Microsoft')
    if ($fi.Length -le 30MB) { try { $b = [IO.File]::ReadAllBytes($path); $f.PE = Get-PeStamp $b
            if (-not $isMs) { $imps = Get-PeImports $b; $cats = @(); foreach ($c2 in $script:ImpCats.Keys) { if ($imps | Where-Object { $_ -match $script:ImpCats[$c2] }) { $cats += $c2 } }; $f.Cats = $cats } } catch {} }
    $script:Cache[$ck] = $f; $script:CacheDirty++
    return $f }

# ================================================================== PRE-FLIGHT (plain-language error messages)
function Test-Admin { try { return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { return $false } }
function Invoke-Preflight {
    $r = New-Object System.Collections.ArrayList
    $add = { param($n,$ok,$msg,$fix,$fatal) [void]$r.Add([PSCustomObject]@{ Name=$n; Ok=$ok; Msg=$msg; Fix=$fix; Fatal=$fatal }) }
    & $add 'Windows' ($env:OS -eq 'Windows_NT') 'This tool only works on Windows.' 'Run it on the Windows PC you want to check.' $true
    & $add 'PowerShell version' ($PSVersionTable.PSVersion.Major -ge 5) "PowerShell $($PSVersionTable.PSVersion) is too old." 'Use Windows PowerShell 5.1 (it comes with Windows 10/11).' $true
    & $add 'Language mode' ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') 'PowerShell is locked down (Constrained Language Mode), so the checks cannot run.' 'Something (policy, AppLocker or malware) is restricting PowerShell. Try from a normal admin window or in Safe Mode.' $true
    & $add 'Administrator' (Test-Admin) 'PokeHunt was not opened as Administrator, so Windows hides things from it.' 'Press Y when asked to reopen as Administrator, or: Ctrl+Shift+Esc > File > Run new task > powershell > tick "Create this task with administrative privileges".' $true
    $wok = $false; try { New-Item -ItemType Directory -Path $Out,$Quarantine,(Join-Path $Out 'dossiers') -Force | Out-Null; $t = Join-Path $Out '.write_test'; Set-Content $t 'x'; Remove-Item $t -Force; $wok = $true } catch {}
    & $add 'Output folder' $wok "Cannot write to $Out." 'Pick another folder with  -Out D:\Folder  or free up the drive.' $true
    $free = $null; try { $free = (Get-PSDrive -Name ($Out.Substring(0,1)) -ErrorAction Stop).Free } catch {}
    if ($null -ne $free) { & $add 'Disk space' ($free -gt 300MB) "Only $([int]($free/1MB)) MB free on the output drive." 'Free some space (safe copies of files are stored here).' $false }
    $cimOk = $false; try { [void](Get-CimInstance Win32_OperatingSystem -ErrorAction Stop); $cimOk = $true } catch {}
    & $add 'Windows info service (WMI)' $cimOk 'Windows information service is not answering, so the driver list may be incomplete.' 'Restart the PC, then run again.' $false
    foreach ($tool in 'bcdedit','netcfg','netsh') { & $add "Tool: $tool" ([bool](Get-Command $tool -ErrorAction SilentlyContinue)) "$tool.exe was not found; that part of the check will be skipped." '' $false }
    $cs = $null; try { $cs = Get-Service CryptSvc -ErrorAction Stop; if ($cs.Status -ne 'Running') { Start-Service CryptSvc -ErrorAction SilentlyContinue; $cs.Refresh() } } catch {}
    & $add 'Signature service' ($cs -and $cs.Status -eq 'Running') 'Cryptographic Services is stopped (normal in Safe Mode). "Unsigned" results will be treated as unreliable.' 'A normal (non-Safe-Mode) start gives cleaner results.' $false
    return $r }
function Request-Elevation {
    Say 'I need Administrator rights to see everything on this PC.' 'Yellow'
    if (-not $script:Interactive) { return $false }
    if (-not (Confirm-YesNo 'Reopen as Administrator now?' 'Y')) { return $false }
    try {
        $a = @('-NoProfile','-ExecutionPolicy','Bypass','-File',('"{0}"' -f $PSCommandPath),$Command,'-Out',('"{0}"' -f $Out),'-Quarantine',('"{0}"' -f $Quarantine),'-Pause')
        Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList $a -Verb RunAs; return $true
    } catch { Show-Problem 'Could not reopen as Administrator.' 'Open Task Manager (Ctrl+Shift+Esc) > File > Run new task > type powershell > tick "Create this task with administrative privileges" > OK, then run this script again.' $_.Exception.Message; return $false } }

# ================================================================== COLLECTORS (each fills $script:D; each is wrapped by Invoke-Step)
function Collect-Boot {
    $bcd = (bcdedit /enum '{current}' 2>&1) -join "`n"; $dbg = (bcdedit /dbgsettings 2>&1) -join "`n"
    $sb = 'n/a'; try { $sb = Confirm-SecureBootUEFI } catch {}
    $os = Get-CimInstance Win32_OperatingSystem
    $script:D.OsInstall = $os.InstallDate
    $script:D.Boot = [ordered]@{
        BootState = (Get-CimInstance Win32_ComputerSystem).BootupState
        SafeMode = [bool]$env:SAFEBOOT_OPTION
        TestSigning = [bool]($bcd -match '(?im)^\s*testsigning\s+Yes')
        NoIntegrityChecks = [bool]($bcd -match '(?im)^\s*nointegritychecks\s+Yes')
        KernelDebugOn = [bool]($bcd -match '(?im)^\s*debug\s+Yes')
        SecureBoot = $sb
        HVCI = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -ErrorAction SilentlyContinue).Enabled
        VulnDriverBlocklist = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -ErrorAction SilentlyContinue).VulnerableDriverBlocklistEnable }
    "--- bcdedit current ---`n$bcd`n--- dbgsettings ---`n$dbg" | Set-Content (Join-Path $Out 'bcd_debug.txt') }
function Collect-Programs {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    $progs = New-Object System.Collections.ArrayList
    foreach ($p in (Get-ItemProperty $keys -ErrorAction SilentlyContinue)) {
        if (-not $p.DisplayName) { continue }
        $idt = $null; if ($p.InstallDate -match '^\d{8}$') { try { $idt = [datetime]::ParseExact($p.InstallDate,'yyyyMMdd',$null) } catch {} }
        [void]$progs.Add([PSCustomObject]@{ Name=[string]$p.DisplayName; Publisher=[string]$p.Publisher; Version=[string]$p.DisplayVersion; InstallDate=$idt
            Location=[string]$p.InstallLocation; Icon=[string]$p.DisplayIcon; Uninstall=[string]$p.UninstallString }) }
    $script:D.Programs = @($progs) }
function Collect-PnP {
    $svc = @{}; $inf = @{}
    foreach ($e in (Get-CimInstance Win32_PnPEntity -ErrorAction Stop)) { if ($e.Service -and $e.Name) { $k = ([string]$e.Service).ToLower(); if (-not $svc.ContainsKey($k)) { $svc[$k] = @() }; $svc[$k] += [string]$e.Name } }
    try { foreach ($d in (Get-CimInstance Win32_PnPSignedDriver -ErrorAction Stop)) { if ($d.InfName -and $d.DeviceName) { $k = ([string]$d.InfName).ToLower(); if (-not $inf.ContainsKey($k)) { $inf[$k] = @() }; $inf[$k] += [string]$d.DeviceName } } } catch {}
    $script:D.SvcDevices = $svc; $script:D.InfDevices = $inf }
function Collect-Lineage {
    $ev = @{}; $all = @()
    try { foreach ($e in (Get-WinEvent -FilterHashtable @{LogName='System';Id=7045} -ErrorAction Stop)) {
        $acct = try { $e.UserId.Translate([Security.Principal.NTAccount]).Value } catch { [string]$e.UserId }
        $r = [PSCustomObject]@{ Time=$e.TimeCreated.ToUniversalTime(); Service=[string]$e.Properties[0].Value; Image=[string]$e.Properties[1].Value; Account=$acct }
        $all += $r; $ev[$r.Service.ToLower()] = $r } } catch {}
    $script:D.Ev7045 = $ev; $script:D.All7045 = $all
    $setup = @()
    foreach ($f in (Get-ChildItem "$env:SystemRoot\INF\setupapi.dev*.log" -ErrorAction SilentlyContinue)) {
        if (Test-Stop) { break }
        $ck = "setup|$($f.FullName)|$($f.Length)|$($f.LastWriteTimeUtc.Ticks)"
        if ($script:Cache.ContainsKey($ck)) { $setup += $script:Cache[$ck]; continue }
        $part = @(); $cur = $null
        foreach ($ln in (Get-Content $f.FullName -ReadCount 0)) {
            if ($ln -match '^>>>\s+\[(.+)\]\s*$') { if ($cur -and ($cur.Oem -or $cur.Src)) { $part += $cur }
                $cur = [PSCustomObject]@{ Title=$Matches[1]; Time=$null; Oem=$null; Src=$null } }
            elseif ($cur) {
                if (-not $cur.Time -and $ln -match '^>>>\s+Section start (\d{4})/(\d\d)/(\d\d) (\d\d):(\d\d):(\d\d)') {
                    $cur.Time = ([datetime]::new([int]$Matches[1],[int]$Matches[2],[int]$Matches[3],[int]$Matches[4],[int]$Matches[5],[int]$Matches[6],[DateTimeKind]::Local)).ToUniversalTime() }
                if (-not $cur.Oem -and $ln -match '(oem\d+\.inf)') { $cur.Oem = $Matches[1].ToLower() }
                if (-not $cur.Src -and $ln -match '([A-Za-z]:\\[^\]\r\n]+?\.inf)') { $cur.Src = $Matches[1] } } }
        if ($cur -and ($cur.Oem -or $cur.Src)) { $part += $cur }
        $script:Cache[$ck] = $part; $script:CacheDirty++; $setup += $part }
    $script:D.Setup = $setup
    $by = @{}; foreach ($s in ($setup | Where-Object { $_.Oem -and $_.Time } | Sort-Object Time)) { if (-not $by.ContainsKey($s.Oem)) { $by[$s.Oem] = $s } }
    $script:D.SetupByOem = $by
    $usb = @()
    foreach ($dev in (Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\USB' -ErrorAction SilentlyContinue)) {
        foreach ($inst in (Get-ChildItem $dev.PSPath -ErrorAction SilentlyContinue)) {
            $p = Get-ItemProperty $inst.PSPath -ErrorAction SilentlyContinue
            $usb += [PSCustomObject]@{ Time=(LW ($inst.Name -replace '^HKEY_LOCAL_MACHINE\\','')); Dev=$dev.PSChildName; Desc=[string]$p.DeviceDesc; Service=[string]$p.Service } } }
    $script:D.Usb = $usb
    $script:D.Prefetch = @(Get-ChildItem "$env:SystemRoot\Prefetch\*.pf" -ErrorAction SilentlyContinue | ForEach-Object { [PSCustomObject]@{ Time=$_.LastWriteTimeUtc; Name=$_.Name } }) }
function Collect-DriverTargets {
    $pkgs = @(); try { $pkgs = @(Get-WindowsDriver -Online -All | Where-Object { -not $_.Inbox }) } catch { Say '   (driver-store packages could not be listed; checking installed drivers only)' 'DarkYellow' }
    $pkgBySys = @{}
    foreach ($pk in $pkgs) { $dir = Get-Dir $pk.OriginalFileName
        if ($dir -and (Test-Path $dir)) { Get-ChildItem $dir -Filter *.sys -ErrorAction SilentlyContinue | ForEach-Object { $pkgBySys[$_.Name.ToLower()] = $pk } } }
    $targets = [ordered]@{}
    foreach ($d in (Get-CimInstance Win32_SystemDriver)) {
        $p = Resolve-DrvPath $d.PathName; $key = if ($p) { $p.ToLower() } else { 'svc:' + $d.Name.ToLower() }
        if (-not $targets.Contains($key)) { $targets[$key] = [PSCustomObject]@{ Name=$d.Name; Svc=$d.Name; Path=$p; State=$d.State; Start=$d.StartMode; Pkg=$null; Display=$d.DisplayName; Desc=$d.Description } } }
    foreach ($pk in $pkgs) { $dir = Get-Dir $pk.OriginalFileName
        if ($dir -and (Test-Path $dir)) { Get-ChildItem $dir -Filter *.sys -ErrorAction SilentlyContinue | ForEach-Object {
            $key = $_.FullName.ToLower()
            if (-not $targets.Contains($key)) { $targets[$key] = [PSCustomObject]@{ Name=$_.BaseName; Svc=$null; Path=$_.FullName; State='(store only)'; Start='(store only)'; Pkg=$null; Display=''; Desc='' } } } } }
    foreach ($t in $targets.Values) { if ($t.Path) { $k = (Get-Leaf $t.Path).ToLower(); if ($pkgBySys.ContainsKey($k)) { $t.Pkg = $pkgBySys[$k] } } }
    $script:D.Targets = @($targets.Values) }

# --- certificates: every trusted-authority store that can be abused
function Collect-Certs {
    $list = New-Object System.Collections.ArrayList
    $stores = @( @{ Path='Cert:\LocalMachine\Root'; Name='LocalMachine\Root'; Hive='LM'; Sub='SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates' },
                 @{ Path='Cert:\CurrentUser\Root';  Name='CurrentUser\Root';  Hive='CU'; Sub='SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates' },
                 @{ Path='Cert:\LocalMachine\TrustedPublisher'; Name='LocalMachine\TrustedPublisher'; Hive='LM'; Sub='SOFTWARE\Microsoft\SystemCertificates\TrustedPublisher\Certificates' } )
    foreach ($st in $stores) {
        foreach ($c in (Get-ChildItem $st.Path -ErrorAction SilentlyContinue)) {
            $ks = 0; try { $ks = [int]$c.PublicKey.Key.KeySize } catch {}
            $hp = $false; try { $hp = [bool]$c.HasPrivateKey } catch {}
            [void]$list.Add([PSCustomObject]@{ Store=$st.Name; Thumb=$c.Thumbprint; Subject=$c.Subject; Issuer=$c.Issuer; NotBefore=$c.NotBefore; NotAfter=$c.NotAfter
                KeySize=$ks; SigAlg=[string]$c.SignatureAlgorithm.FriendlyName; HasPrivateKey=$hp; SelfSigned=($c.Subject -eq $c.Issuer)
                Added=(LW "$($st.Sub)\$($c.Thumbprint)" $st.Hive); Cert=$c }) } }
    $script:D.Certs = @($list)
    $pol = @{}
    foreach ($k in 'HKLM:\SOFTWARE\Policies\Microsoft\SystemCertificates\Root\Certificates','HKLM:\SOFTWARE\Policies\Microsoft\SystemCertificates\TrustedPublisher\Certificates') {
        foreach ($i in (Get-ChildItem $k -ErrorAction SilentlyContinue)) { $pol[$i.PSChildName.ToUpper()] = $true } }
    $script:D.PolicyCerts = $pol }

# --- network: adapters, DNS, proxy, hosts, loopback, listeners, filters
function Collect-Network {
    $N = [ordered]@{}
    $N.Adapters = @(); try { $N.Adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop) } catch { try { $N.Adapters = @(Get-NetAdapter -ErrorAction Stop) } catch {} }
    $N.Ips = @(); try { $N.Ips = @(Get-NetIPAddress -ErrorAction Stop) } catch {}
    $N.Dns = @(); try { $N.Dns = @(Get-DnsClientServerAddress -ErrorAction Stop) } catch {}
    $N.Gateways = @{}; try { foreach ($r in (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop)) { $N.Gateways[[int]$r.InterfaceIndex] = [string]$r.NextHop } } catch {}
    $N.StaticDns = @{}
    foreach ($a in $N.Adapters) { if (-not $a.InterfaceGuid) { continue }
        foreach ($fam in @(@{F=2;K='Tcpip'},@{F=23;K='Tcpip6'})) {
            $v = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($fam.K)\Parameters\Interfaces\$($a.InterfaceGuid)" -ErrorAction SilentlyContinue).NameServer
            if ($v) { $N.StaticDns["$([int]$a.InterfaceIndex)|$($fam.F)"] = [string]$v } } }
    $N.MacOverride = @{}; try { foreach ($p in (Get-NetAdapterAdvancedProperty -RegistryKeyword NetworkAddress -ErrorAction Stop)) { if ($p.RegistryValue -and "$($p.RegistryValue)".Trim()) { $N.MacOverride[$p.Name] = "$($p.RegistryValue)" } } } catch {}
    $N.Components = @(); try { $N.Components = @((netcfg -s n 2>&1) | ForEach-Object { "$_" }) } catch {}
    $N.WinHttp = ''; try { $N.WinHttp = ((netsh winhttp show proxy 2>&1) -join "`n") } catch {}
    # WinINET (per-user) proxies for the current user and every loaded user hive, plus policy and environment
    $inet = @(); $hives = @(@{ Who='current user'; Path='HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' })
    try { foreach ($u in (Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction Stop | Where-Object { $_.PSChildName -match '^S-1-5-21-\d+-\d+-\d+-\d+$' })) { $hives += @{ Who="user $($u.PSChildName)"; Path="Registry::HKEY_USERS\$($u.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Internet Settings" } } } catch {}
    $hives += @{ Who='whole PC (policy)'; Path='HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' }
    foreach ($h in $hives) { $p = Get-ItemProperty $h.Path -ErrorAction SilentlyContinue; if ($p) {
        $inet += [PSCustomObject]@{ Who=$h.Who; Path=$h.Path; Enabled=[int]$p.ProxyEnable; Server=[string]$p.ProxyServer; Override=[string]$p.ProxyOverride; Pac=[string]$p.AutoConfigURL; AutoDetect=$p.AutoDetect } } }
    $N.Inet = $inet
    $env = @(); foreach ($n in 'http_proxy','https_proxy','all_proxy','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY') { foreach ($sc in 'Machine','User') { $v = [Environment]::GetEnvironmentVariable($n,$sc); if ($v) { $env += [PSCustomObject]@{ Name=$n; Scope=$sc; Value=$v } } } }
    $N.EnvProxy = $env
    $N.Hosts = @(); try { $N.Hosts = @(Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" -ErrorAction Stop | Where-Object { $_ -and $_ -notmatch '^\s*#' -and $_.Trim() }) } catch {}
    $N.Nrpt = @(); try { $N.Nrpt = @(Get-DnsClientNrptRule -ErrorAction Stop) } catch {}
    $N.Doh = @(); try { $N.Doh = @(Get-DnsClientDohServerAddress -ErrorAction Stop) } catch {}
    $procs = @{}; try { foreach ($p in (Get-CimInstance Win32_Process)) { $procs[[int]$p.ProcessId] = $p } } catch {}
    $N.Procs = $procs
    $N.Listeners = @(); try { $N.Listeners = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalAddress -in '127.0.0.1','::1','0.0.0.0','::' }) } catch {}
    $N.Udp53 = @(); try { $N.Udp53 = @(Get-NetUDPEndpoint -LocalPort 53 -ErrorAction Stop) } catch {}
    $script:D.Net = $N
    $f = Join-Path $Out 'network_trust.txt'
    try { "--- netcfg network components ---" | Set-Content $f; $N.Components | Add-Content $f
          "--- DNS per adapter ---" | Add-Content $f; $N.Dns | Format-Table InterfaceAlias,AddressFamily,ServerAddresses -AutoSize | Out-String | Add-Content $f
          "--- WinHTTP proxy ---" | Add-Content $f; $N.WinHttp | Add-Content $f
          "--- hosts (non-comment lines) ---" | Add-Content $f; $N.Hosts | Add-Content $f
          "--- trusted root certificates (store, added, subject, thumbprint) ---" | Add-Content $f
          $script:D.Certs | Sort-Object Added -Descending | ForEach-Object { "{0} | {1} | {2} | {3}" -f $_.Store,$_.Added,$_.Subject,$_.Thumb } | Add-Content $f } catch {}
    try { netsh wfp show state file="$(Join-Path $Out 'wfp_state.xml')" 2>&1 | Out-Null } catch {} }

# ================================================================== DETECTION BRAIN
# Brand table: Name | whole-word regex for names/descriptions | regex the REAL maker's signature must match | kind | canonical spelling (typo check)
# Add your own lines here. "Kind" decides what is normal for it (a VPN may watch traffic; a game anti-cheat may read memory...).
$script:BrandRows = @(
 @('Proton','proton(vpn|mail|drive)?','Proton (AG|Technologies)','VPN','protonvpn'),
 @('NordVPN','nord(vpn|lynx|layer|security)','Nord|Tefincom','VPN','nordvpn'),
 @('ExpressVPN','expressvpn','Express ?VPN|Express Technologies|Kape','VPN','expressvpn'),
 @('Mullvad','mullvad','Mullvad|Amagicom','VPN','mullvad'),
 @('WireGuard','wireguard|wintun','WireGuard','VPN','wireguard'),
 @('OpenVPN','openvpn|ovpn|tapwindows|wintap','OpenVPN|Fox-IT','VPN','openvpn'),
 @('Tailscale','tailscale','Tailscale','VPN','tailscale'),
 @('ZeroTier','zerotier','ZeroTier','VPN','zerotier'),
 @('Cloudflare WARP','cloudflare|warp','Cloudflare','VPN','cloudflare'),
 @('Surfshark','surfshark','Surfshark','VPN','surfshark'),
 @('CyberGhost','cyberghost','CyberGhost|Kape','VPN','cyberghost'),
 @('Private Internet Access','privateinternetaccess|piavpn','Private Internet Access|London Trust|Kape','VPN',''),
 @('Hamachi','hamachi|logmein','LogMeIn|GoTo','VPN','logmein'),
 @('Cisco AnyConnect','anyconnect|cisco','Cisco','VPN','anyconnect'),
 @('Fortinet','forticlient|fortinet','Fortinet','VPN','forticlient'),
 @('GlobalProtect','globalprotect','Palo Alto','VPN','globalprotect'),
 @('Npcap / Wireshark','npcap|winpcap|wireshark','Nmap|Insecure|Riverbed|Wireshark|CACE','Net','wireshark'),
 @('VirtualBox','virtualbox|vbox\w*','Oracle|innotek','Virt','virtualbox'),
 @('VMware','vmware|vmci|vmx86|vmnet\w*','VMware','Virt','vmware'),
 @('Docker','docker','Docker','Virt','docker'),
 @('BlueStacks','bluestacks','BlueStack','Virt','bluestacks'),
 @('TeamViewer','teamviewer','TeamViewer','Remote','teamviewer'),
 @('AnyDesk','anydesk','AnyDesk','Remote','anydesk'),
 @('Parsec','parsec','Parsec','Remote',''),
 @('RustDesk','rustdesk','RustDesk|Purslane','Remote','rustdesk'),
 @('Splashtop','splashtop','Splashtop','Remote','splashtop'),
 @('ConnectWise ScreenConnect','screenconnect|connectwise','ConnectWise|Elsinore','Remote','screenconnect'),
 @('UltraViewer','ultraviewer','DucFabulous|UltraViewer','Remote','ultraviewer'),
 @('Malwarebytes','malwarebytes|mbam\w*','Malwarebytes','Security','malwarebytes'),
 @('Kaspersky','kaspersky|klif|klflt|kneps','Kaspersky','Security','kaspersky'),
 @('Bitdefender','bitdefender|bdfm\w*|bdfsfltr|trufos','Bitdefender','Security','bitdefender'),
 @('Avast / AVG','avast|avg|aswsp|aswvmm|aswsnx|aswarpot','AVAST|AVG|Gen Digital','Security',''),
 @('ESET','eset|ehdrv|epfw\w*|eamonm','ESET','Security',''),
 @('Norton / Symantec','norton|symantec|symevent|srtsp|symnets|bhdrvx','Symantec|Norton|Gen Digital','Security','symantec'),
 @('McAfee / Trellix','mcafee|mfe\w*|trellix','McAfee|Trellix','Security','mcafee'),
 @('CrowdStrike','crowdstrike|csagent','CrowdStrike','Security','crowdstrike'),
 @('Sophos','sophos','Sophos','Security','sophos'),
 @('Webroot','webroot|wrcore','Webroot|Carbonite|OpenText','Security','webroot'),
 @('Trend Micro','tmcomm|tmactmon|tmevtmgr|tmnciesc','Trend Micro','Security',''),
 @('VeraCrypt','veracrypt|truecrypt','IDRIX|VeraCrypt|TrueCrypt','Security','veracrypt'),
 @('Easy Anti-Cheat','easyanticheat|eac\w*','Epic Games|Kamu','Game','easyanticheat'),
 @('BattlEye','battleye|beservice|bedaisy','BattlEye','Game','battleye'),
 @('Riot Vanguard','vanguard|vgk|vgc','Riot Games','Game',''),
 @('Steam','steam|valve','Valve','App',''),
 @('Realtek','realtek|rtl\d+\w*|rtwlan\w*|rtkvhd\w*|rtk\w+','Realtek','Hardware','realtek'),
 @('Intel','intel','Intel','Hardware',''),
 @('NVIDIA','nvidia|nvlddmkm|nvvad\w*|nvpcf|geforce','NVIDIA','Hardware','nvidia'),
 @('AMD','amd|radeon|atikmdag|amdkmdag|amdppm','Advanced Micro Devices|AMD|ATI Technologies','Hardware',''),
 @('Logitech','logitech|lghub\w*','Logitech','Hardware','logitech'),
 @('Razer','razer|rzudd|rzdev','Razer','Hardware',''),
 @('Corsair','corsair','Corsair','Hardware','corsair'),
 @('SteelSeries','steelseries','SteelSeries','Hardware','steelseries'),
 @('ASUS','asus|asustek|armoury|asio\w*|atkex\w*','ASUSTeK|ASUS','Hardware',''),
 @('MSI','msi|rtcore\d+','Micro-Star|MSI','Hardware',''),
 @('Gigabyte','gigabyte|gdrv\w*','GIGA-BYTE|Gigabyte','Hardware','gigabyte'),
 @('Dell','dell|dbutil\w*','Dell','Hardware',''),
 @('HP','hp|hewlett|packard','HP Inc|Hewlett','Hardware',''),
 @('Lenovo','lenovo|thinkpad','Lenovo','Hardware','lenovo'),
 @('Samsung','samsung','Samsung','Hardware','samsung'),
 @('Qualcomm / Atheros','qualcomm|qcom\w*|atheros','Qualcomm|Atheros','Hardware','qualcomm'),
 @('Broadcom','broadcom|bcm\w+','Broadcom','Hardware','broadcom'),
 @('MediaTek / Ralink','mediatek|mtk\w*|ralink','MediaTek|Ralink','Hardware','mediatek'),
 @('Killer / Rivet','killer|rivet','Rivet|Intel|Killer','Hardware',''),
 @('Apple','apple|itunes|aapl\w*|mobiledevice','Apple','App',''),
 @('Google','google|chrome','Google','App',''),
 @('Mozilla Firefox','firefox|mozilla','Mozilla','App','firefox'),
 @('Adobe','adobe|acrobat|photoshop','Adobe','App','photoshop'),
 @('Zoom','zoom','Zoom Video','App',''),
 @('Discord','discord','Discord','App','discord'),
 @('Spotify','spotify','Spotify','App','spotify'),
 @('WhatsApp','whatsapp','WhatsApp','App','whatsapp'),
 @('VLC','vlc|videolan','VideoLAN','App','videolan'),
 @('WinRAR','winrar|rarlab','win\.rar|RARLAB','App','winrar'),
 @('CCleaner','ccleaner','Piriform|Gen Digital|Avast','App','ccleaner'),
 @('uTorrent','utorrent|bittorrent','BitTorrent|Rainberry','App','utorrent'),
 @('Acronis','acronis|snapman','Acronis','Hardware','acronis'),
 @('Veeam','veeam','Veeam','Hardware','veeam') )
$script:Brands = @(); foreach ($r in $script:BrandRows) {
    $script:Brands += [PSCustomObject]@{ N=$r[0]; Rx=(New-Object System.Text.RegularExpressions.Regex(('^(' + $r[1] + ')$'),'IgnoreCase')); S=$r[2]; K=$r[3]; C=$r[4] } }
$script:Impersonated = 'VPN','Remote','Security','App'        # kinds where a fake is a classic attack: a mismatch is treated as BAD
$script:NetFilterOk  = 'VPN','Security','Virt','Remote','Net'
$script:CertOk       = 'VPN','Security'
$script:DeepOk       = 'Security','Game','Hardware'
$script:CorpWords = 'inc|incorporated|llc|ltd|limited|gmbh|corp|corporation|co|company|ag|sa|bv|plc|oy|ab|kg|pte|pty|technologies|technology|software|systems|international|holdings|group|electronics|semiconductor|the'
$script:InboxNames = 'ntfs','tcpip','ndis','http','afd','fltmgr','ci','msfs','volmgr','partmgr','disk','classpnp','acpi','pci','usbhub','usbxhci','hdaudbus','kbdclass','mouclass','storport','wdf01000','netio','fwpkclnt','ksecdd','cng','msrpc','npfs','mup','rdbss','srv2','srvnet','tdx','wfplwfs','vwifibus','dxgkrnl','win32k','basicdisplay','bam','cdrom','volsnap','fvevol','rspndr','lltdio','ndiscap','nwifi','vwififlt','wanarp','ndproxy','bowser','mrxsmb','refs','exfat','fastfat','cdfs','udfs','pcw','wcifs','luafv','storahci','stornvme','mssmbios','monitor','umbus','hidusb','usbccgp','usbehci','usbohci','usbuhci','intelppm','amdppm','processr','vdrvroot','tpm','swenum','condrv','nsiproxy','pacer','mslldp','kdnic','ndisuio','tcpipreg','wmiacpi','rdpbus','rdpdr','tsusbhub'

function Get-Org([string]$subject) {
    if (-not $subject) { return '' }
    $m = [regex]::Match($subject,'(?:^|,\s*)O=(?:"([^"]+)"|([^,]+))')
    if ($m.Success) { if ($m.Groups[1].Success) { return $m.Groups[1].Value } else { return $m.Groups[2].Value.Trim() } }
    $m = [regex]::Match($subject,'CN=(?:"([^"]+)"|([^,]+))'); if ($m.Success) { if ($m.Groups[1].Success) { return $m.Groups[1].Value } else { return $m.Groups[2].Value.Trim() } }
    return '' }
function Get-CN([string]$subject) { $m = [regex]::Match("$subject",'CN=(?:"([^"]+)"|([^,]+))'); if ($m.Success) { if ($m.Groups[1].Success) { return $m.Groups[1].Value } else { return $m.Groups[2].Value.Trim() } }; return '' }
function Get-Core([string]$s) {
    if (-not $s) { return '' }
    $t = ($s.ToLower() -replace '[^a-z0-9]+',' ').Trim(); $t = [regex]::Replace($t,'\b(' + $script:CorpWords + ')\b',' ')
    return (($t -replace '\s+',' ').Trim()) }
function Test-SameOwner([string]$a,[string]$b) {
    $ca = Get-Core $a; $cb = Get-Core $b; if (-not $ca -or -not $cb) { return $false }
    if ($ca -eq $cb) { return $true }
    if ((" $ca ").Contains(" $cb ") -or (" $cb ").Contains(" $ca ")) { return $true }
    $fa = $ca.Split(' ')[0]; $fb = $cb.Split(' ')[0]
    return (($fa.Length -ge 4) -and ($fa -eq $fb)) }
function Find-Program([string[]]$names) {
    foreach ($p in @($script:D.Programs)) { foreach ($n in $names) { if ($n -and (($p.Publisher -and (Test-SameOwner $n $p.Publisher)) -or (Test-SameOwner $n $p.Name))) { return $p } } }
    return $null }
function Get-Tokens([string[]]$texts) {
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($t in $texts) { if ($t) { foreach ($m in [regex]::Matches($t.ToLower(),'[a-z0-9]+')) { [void]$set.Add($m.Value) } } }
    return ,$set }
function Find-Brand($tokens) { foreach ($b in $script:Brands) { foreach ($t in $tokens) { if ($b.Rx.IsMatch($t)) { return $b } } }; return $null }
function Find-Spoof($tokens) {     # look-alike spelling: Pr0tonVPN (digits for letters) or one-letter typos like NordVPM
    foreach ($t in $tokens) {
        if ($t.Length -lt 6) { continue }
        if (($t -match '\d') -and ($t -match '[a-z]')) {
            foreach ($n in @($t.Replace('0','o').Replace('3','e').Replace('5','s').Replace('7','t').Replace('1','l'), $t.Replace('0','o').Replace('3','e').Replace('5','s').Replace('7','t').Replace('1','i'))) {
                foreach ($b in $script:Brands) { if ($b.Rx.IsMatch($n) -and -not $b.Rx.IsMatch($t) -and $n.Length -ge 6) { return [PSCustomObject]@{ Brand=$b; How='leet'; Token=$t } } } } }
        foreach ($b in $script:Brands) { if ($b.C -and ($b.C.Length -ge 6) -and ($t -ne $b.C) -and (-not $b.Rx.IsMatch($t)) -and ((Lev $t $b.C 1) -le 1)) { return [PSCustomObject]@{ Brand=$b; How='typo'; Token=$t } } } }
    return $null }
function Get-StrHash([string]$s) { $sha = [Security.Cryptography.SHA1]::Create(); try { return (($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($s)) | ForEach-Object { $_.ToString('x2') }) -join '').Substring(0,12) } finally { $sha.Dispose() } }

# ------------------------------------------------------------------ things + findings
function New-Thing([string]$kind,[string]$key,[string]$name) {
    return [PSCustomObject]@{ Kind=$kind; Key=$key; Name=$name; Label=$name; What=''; Owner=''; Level='OK'; Score=0
        Findings=(New-Object System.Collections.ArrayList); Good=''; InstallTime=$null; From=''; Who=''; Q=''; QYes=''; QNo=''; Followup=''; Fix=$null
        Tech=(New-Object System.Collections.ArrayList); Svc=''; Path=''; Start=''; State=''; SHA256=''; Signer=''; SigStatus=''; Company=''; Provider=''; Class=''; Pkg=''
        Imports=''; Evidence=''; SourceInf=''; PEstamp=$null; Dir=''; Brand=''; Store=''; Extra='' } }
function Add-Finding($t,[string]$code,[string]$sev,[int]$pts,[string]$plain,[string]$tech='') {
    foreach ($f in $t.Findings) { if ($f.Code -eq $code) { return } }
    [void]$t.Findings.Add([PSCustomObject]@{ Code=$code; Sev=$sev; Pts=$pts; Plain=$plain; Tech=$tech }) }
function Set-Level($t) {
    $lvl = 'OK'; $score = 0
    foreach ($f in $t.Findings) { $score += $f.Pts; if ($f.Sev -eq 'BAD') { $lvl = 'BAD' } elseif ($f.Sev -eq 'ASK' -and $lvl -ne 'BAD') { $lvl = 'ASK' } }
    $t.Level = $lvl; $t.Score = $score
    foreach ($f in $t.Findings) { if ($f.Sev -eq 'OK' -and -not $t.Good) { $t.Good = $f.Plain } } }
function Get-WhyList($t,[int]$max=4) {     # plain-English reasons, worst first
    $bad = @($t.Findings | Where-Object { $_.Sev -eq 'BAD' } | Sort-Object Pts -Descending); $ask = @($t.Findings | Where-Object { $_.Sev -eq 'ASK' } | Sort-Object Pts -Descending)
    return @(@($bad + $ask) | Select-Object -First $max) }
$script:ClassWords = @{ net='network adapter'; display='screen / graphics'; media='sound'; usb='USB'; hidclass='keyboard, mouse or game controller'; bluetooth='Bluetooth'; image='camera or scanner'
    diskdrive='disk'; scsiadapter='storage controller'; hdc='storage controller'; system='system component'; printer='printer'; monitor='monitor'; camera='camera'; biometric='fingerprint / face sign-in'
    smartcardreader='smart card reader'; processor='processor'; keyboard='keyboard'; mouse='mouse'; firmware='firmware'; extension='extra driver'; softwarecomponent='software component'
    antivirus='antivirus'; activitymonitor='security monitor'; netservice='network service'; nettrans='network protocol'; netclient='network client'; volume='disk volume'; ports='serial/parallel port' }
$script:RiskyPath = '(?i)\\(Temp|AppData|Downloads|Users\\Public|\$Recycle\.Bin|Recycle|ProgramData|Desktop|Documents)\\|^[A-Z]:\\[^\\]+$'

# ------------------------------------------------------------------ DRIVERS
function Analyze-OneDriver($t,$f,$ctx) {
    $exists = [bool]$f
    $key = if ($f -and $f.Hash) { $f.Hash } else { 'svc:' + $(if ($t.Svc) { $t.Svc } else { $t.Name }).ToLower() }
    $th = New-Thing 'Driver' $key $t.Name
    $sigOk = $exists -and ($f.SigStatus -eq 'Valid')
    $ms = $sigOk -and ($f.Subject -match 'O=Microsoft')
    $dir = if ($t.Path) { Get-Dir $t.Path } else { '' }
    $okDir = ($dir -like "$env:SystemRoot\System32\drivers*") -or ($dir -like "$env:SystemRoot\System32\DriverStore\FileRepository*")
    $org = if ($exists) { Get-Org $f.Subject } else { '' }
    $provider = if ($t.Pkg) { [string]$t.Pkg.ProviderName } else { '' }; $class = if ($t.Pkg) { [string]$t.Pkg.ClassName } else { '' }
    $base = if ($t.Path) { (Get-Base $t.Path).ToLower() } else { $t.Name.ToLower() }
    $devs = @(); if ($t.Svc -and $script:D.SvcDevices.ContainsKey($t.Svc.ToLower())) { $devs += $script:D.SvcDevices[$t.Svc.ToLower()] }
    if ($t.Pkg -and $script:D.InfDevices.ContainsKey(([string]$t.Pkg.Driver).ToLower())) { $devs += $script:D.InfDevices[([string]$t.Pkg.Driver).ToLower()] }
    $devs = @($devs | Select-Object -Unique)
    $th.Svc=[string]$t.Svc; $th.Path=[string]$t.Path; $th.Start=[string]$t.Start; $th.State=[string]$t.State; $th.Dir=$dir; $th.Provider=$provider; $th.Class=$class
    if ($t.Pkg) { $th.Pkg = [string]$t.Pkg.Driver }
    if ($exists) { $th.SHA256=$f.Hash; $th.Signer=$f.Subject; $th.SigStatus=$f.SigStatus; $th.Company=$f.Company; $th.PEstamp=$f.PE; $th.Imports=($f.Cats -join '+') }
    $strong = Get-Tokens @($(if ($exists) { $f.Company; $f.Product; $f.Desc }), $provider)
    $weak   = Get-Tokens @($t.Name, $t.Display, $t.Desc, $base)
    $label = ''; if ($exists) { foreach ($c in $f.Product,$f.Desc) { if (-not $label -and $c) { $label = $c } } }; if (-not $label -and $t.Display) { $label = $t.Display }; if (-not $label) { $label = $t.Name }
    $leaf = Get-Leaf $t.Path; if ($leaf -and ($label -notlike "*$leaf*") -and ($label -ne $t.Name)) { $label = "$label  [$leaf]" }
    $th.Label = $label
    $program = $null; $brand = $null
    if ($exists -and -not $ms) { $program = Find-Program @($org,$f.Company,$provider,$f.Product); $brand = Find-Brand $strong; if (-not $brand) { $brand = Find-Brand $weak } }
    $strongBrand = if ($exists -and -not $ms) { Find-Brand $strong } else { $null }
    if ($brand) { $th.Brand = $brand.N }

    # ---- install time / lineage (same evidence trail as before)
    $times = @(); $evid = @(); $inst = $null; $src = $null
    if ($t.Svc) {
        $lw = LW "SYSTEM\CurrentControlSet\Services\$($t.Svc)"; if ($lw) { $times += $lw; $evid += "service-key written $($lw.ToString('u'))" }
        $e = $script:D.Ev7045[$t.Svc.ToLower()]; if ($e) { $times += $e.Time; $inst = $e.Account; $evid += "event7045 $($e.Time.ToString('u')) by $($e.Account) image=$($e.Image)" } }
    if ($t.Pkg) {
        $oem = ([string]$t.Pkg.Driver).ToLower()
        $idv = (Get-ItemProperty "HKLM:\SYSTEM\DriverDatabase\DriverInfFiles\$oem" -ErrorAction SilentlyContinue).'(default)'
        if ($idv) { $pid2 = @($idv)[0]; $lw = LW "SYSTEM\DriverDatabase\DriverPackages\$pid2"; if ($lw) { $times += $lw; $evid += "driver-package written $($lw.ToString('u')) ($oem)" } }
        $s = $script:D.SetupByOem[$oem]; if ($s) { if ($s.Time) { $times += $s.Time }; $src = $s.Src; $evid += "setupapi $($s.Time) '$($s.Title)' src=$($s.Src)" } }
    if ($exists -and $f.Created) { $times += $f.Created; $evid += "file created $($f.Created.ToString('u'))" }
    $when = $times | Sort-Object | Select-Object -First 1
    $th.InstallTime = $when; $th.Who = $inst; $th.From = $src; $th.SourceInf = $src; $th.Evidence = ($evid -join ' ; ')

    # ---- who explains this thing?
    $expl = $null
    if ($ms -and $okDir) { Add-Finding $th 'IS-WINDOWS' 'OK' 0 'Made and signed by Microsoft; part of Windows.' }
    elseif ($sigOk -and -not $ms -and -not $f.SelfSigned) {
        if ($program) { Add-Finding $th 'PROGRAM' 'OK' 0 "Belongs to a program you have installed: $($program.Name)." }
        elseif ($devs.Count) { Add-Finding $th 'HARDWARE' 'OK' 0 ("Runs hardware in this PC: " + $devs[0] + $(if ($devs.Count -gt 1) { " (+$($devs.Count-1) more)" } else { '' }) + '.') }
        elseif ($brand -and ($org -match $brand.S)) { Add-Finding $th 'KNOWN-MAKER' 'OK' 0 "Made by $($brand.N), a well-known maker (nothing on this PC uses it right now)." } }
    $explained = (@($th.Findings | Where-Object { $_.Sev -eq 'OK' }).Count -gt 0)

    # ---- the red flags
    if ($exists -and $ctx.Lol.Contains($f.Hash)) { Add-Finding $th 'LOLDRIVER-HASH' 'BAD' 10 'This exact file is on the public list of drivers that criminals abuse to take over PCs.' $f.Hash }
    if (-not $exists) { Add-Finding $th 'FILE-MISSING' 'ASK' 5 'Windows is told to load a file that is not there. Often a leftover from a removed program - but malware also hides this way.' $t.Path }
    if ($exists -and -not $sigOk) {
        if (-not $script:SigEngineOk) { Add-Finding $th 'SIG-UNVERIFIABLE' 'NOTE' 1 'Could not check the signature on this start-up (normal in Safe Mode).' }
        elseif ($f.SigStatus -eq 'HashMismatch') { Add-Finding $th 'SIG-TAMPERED' 'BAD' 6 'Windows says this file was CHANGED after it was signed (tampered with).' $f.SigStatus }
        elseif ($t.State -eq 'Running' -or $t.Start -in 'Boot','System') { Add-Finding $th 'SIG-NONE-RUNNING' 'BAD' 5 'It is running but nobody has vouched for it (not validly signed). Modern Windows normally refuses these.' $f.SigStatus }
        else { Add-Finding $th 'SIG-NONE' 'ASK' 4 'Nobody has vouched for this file (not validly signed).' $f.SigStatus } }
    if ($exists -and -not $ms -and $f.SelfSigned) { Add-Finding $th 'SELF-SIGNED' 'BAD' 6 'It is "signed" with a certificate its maker created for themselves. Real makers get theirs from a trusted authority.' $f.Subject }
    if ($exists -and -not $ms -and $f.RootThumb -and $ctx.RootAdded.ContainsKey($f.RootThumb.ToUpper())) {
        $ra = $ctx.RootAdded[$f.RootThumb.ToUpper()]; if ($when -and ([Math]::Abs(($ra - $when).TotalHours) -lt 36)) { Add-Finding $th 'SIGNED-BY-NEW-ROOT' 'BAD' 6 'It was vouched for by a "trusted authority" that was added to this PC around the same time it arrived.' $f.RootSubject } }
    if ($exists -and -not $ms) {
        foreach ($c in $f.Company,$f.Product,$provider) { if ($c -and ((Get-Core $c) -match '\bmicrosoft\b')) { Add-Finding $th 'CLAIMS-MICROSOFT' 'BAD' 8 'It says it comes from Microsoft, but Microsoft did not sign it.' $c } }
        if ($ctx.MsNames.Contains($base)) { Add-Finding $th 'WINDOWS-NAME-IMPERSONATOR' 'BAD' 7 "It has the same name as the Windows file '$base.sys' but Microsoft did not make or sign it. This is a common disguise." }
        elseif ($base.Length -ge 5) { foreach ($m in $ctx.MsNames) { if ($m.Length -ge 5 -and (Lev $base $m 1) -le 1) {
            if ($sigOk) { Add-Finding $th 'WINDOWS-NAME-LOOKALIKE' 'ASK' 4 "Its name is almost the same as the Windows file '$m' (one letter different)." }
            else { Add-Finding $th 'WINDOWS-NAME-LOOKALIKE' 'BAD' 7 "Its name is almost the same as the Windows file '$m' (one letter different) and it is not properly signed." }; break } } }
        # brand claims
        if ($strongBrand -and -not ($org -match $strongBrand.S) -and -not ($f.Subject -match $strongBrand.S)) {
            $isFake = (-not $sigOk) -or $f.SelfSigned -or ($script:Impersonated -contains $strongBrand.K)
            $signedBy = if ($org) { $org } else { 'nobody' }
            if ($isFake) { Add-Finding $th 'LOOKALIKE-BRAND' 'BAD' 8 "It says it is '$($strongBrand.N)' but it was NOT made by them (it is signed by: $signedBy). This is the 'looks right but is not' trap." }
            else { Add-Finding $th 'BRAND-MISMATCH' 'ASK' 4 "It says it is '$($strongBrand.N)' but is signed by someone else ($signedBy). Some PC makers do this; fakes do too." }
            $th.Followup = 'source' }
        elseif ((-not $strongBrand) -and $brand -and ($script:Impersonated -contains $brand.K) -and -not ($org -match $brand.S)) {
            Add-Finding $th 'NAME-BRAND-MISMATCH' 'ASK' 3 "Its file name looks like '$($brand.N)' but it was not signed by them." ; $th.Followup = 'source' }
        $sp = Find-Spoof (Get-Tokens @($t.Name,$base,$f.Company,$f.Product,$provider))
        if ($sp) { $isKind = ($script:Impersonated -contains $sp.Brand.K)
            if ($sp.How -eq 'leet') { Add-Finding $th 'LOOKALIKE-SPELLING' 'BAD' 7 "Its name '$($sp.Token)' imitates '$($sp.Brand.N)' using look-alike characters (like 0 for o)." }
            elseif ($isKind) { Add-Finding $th 'LOOKALIKE-SPELLING' 'BAD' 6 "Its name '$($sp.Token)' is one letter away from '$($sp.Brand.N)'. Fakes often do this." }
            else { Add-Finding $th 'LOOKALIKE-SPELLING' 'ASK' 3 "Its name '$($sp.Token)' is one letter away from '$($sp.Brand.N)'." }
            $th.Followup = 'source' } }
    if ($exists -and -not $okDir) {
        if ($dir -match $script:RiskyPath) { Add-Finding $th 'RISKY-PATH' 'ASK' 3 "It runs from a place programs normally do not keep drivers ($dir)." }
        else { Add-Finding $th 'ODD-PATH' 'NOTE' 1 "It is not in the usual Windows drivers folder ($dir)." } }
    if ($exists -and $f.PE -and ($f.PE -gt (Get-Date).AddDays(1) -or $f.PE.Year -lt 1996)) { Add-Finding $th 'BAD-PE-TIME' 'ASK' 2 'The build date stamped inside the file is impossible (future or before 1996) - a sign it was edited.' }
    if ($src -and (($src -match $script:RiskyPath) -or ($src -match '^[D-Z]:\\'))) {
        if ($explained) { Add-Finding $th 'SOURCE-ODD' 'NOTE' 1 "Installed from $src." } else { Add-Finding $th 'SOURCE-ODD' 'ASK' 2 "It was installed from $src (Downloads, Temp or a USB/other drive)." } }
    if ($exists -and -not $ms -and $when) {
        foreach ($c in $ctx.RootCerts) { if ($c.Added -and ([Math]::Abs(($c.Added - $when).TotalMinutes) -le 15) -and ($c.Subject -notmatch 'O=Microsoft')) {
            if ($brand -and ($script:CertOk -contains $brand.K)) { Add-Finding $th 'CERT-WITH-INSTALL' 'NOTE' 1 'A trusted-authority certificate was added at the same moment (normal for VPN/antivirus tools).' }
            else { Add-Finding $th 'CERT-WITH-INSTALL' 'ASK' 3 "A new 'trusted authority' certificate ($((Get-CN $c.Subject))) was added to Windows at the same moment this arrived. Normal programs almost never do that." }; break } } }
    if ($exists -and -not $ms) {
        $cats = @($f.Cats); $deepOk = $brand -and ($script:DeepOk -contains $brand.K); $nfOk = $brand -and ($script:NetFilterOk -contains $brand.K)
        if (($cats -contains 'PHYS-MEM') -and ($cats -contains 'PROC-ACCESS')) {
            if ($explained -and $deepOk) { Add-Finding $th 'BYOVD-SHAPE' 'NOTE' 2 'Has powerful abilities (reads any memory, can end any program) - expected for this kind of software.' }
            elseif ($explained) { Add-Finding $th 'BYOVD-SHAPE' 'ASK' 3 'Has powerful abilities (reads any memory, can end any program) that its stated purpose does not need.' }
            else { Add-Finding $th 'BYOVD-SHAPE' 'BAD' 6 'It can read ANY memory and end ANY program, and nothing on this PC explains why it is here. Attack tools abuse drivers like this.' } }
        elseif ($cats -contains 'LOAD-CODE' -and -not $explained) { Add-Finding $th 'LOAD-CODE' 'ASK' 3 'It can load other code into the heart of Windows.' }
        if (($cats -contains 'NET-FILTER') -and -not $nfOk -and -not ($class -eq 'Net')) { Add-Finding $th 'NET-FILTER' 'ASK' 2 'It can watch your internet traffic, but it is not a VPN, security or network program.' }
        if (($cats -contains 'CALLBACKS') -and -not $explained) { Add-Finding $th 'CALLBACKS' 'ASK' 1 'It watches what other programs do.' }
        if (-not $explained -and $sigOk -and -not $f.SelfSigned) { Add-Finding $th 'UNEXPLAINED' 'ASK' 3 "Made by '$org'. It is not part of any program you installed and not for hardware plugged in right now." }
        if ($t.Start -in 'Boot','System' -and -not $explained) { Add-Finding $th 'EARLY-START' 'ASK' 1 'It starts before almost everything else when the PC boots.' }
        if (-not $f.Company) { Add-Finding $th 'NO-COMPANY' 'NOTE' 1 'The file does not say who made it.' } }
    # clean-copy list from the user
    if ($ctx.Good.Count -gt 0 -and $exists) {
        if ($ctx.Good.Contains($f.Hash) -and -not $ctx.Lol.Contains($f.Hash)) { $th.Findings.Clear(); Add-Finding $th 'KNOWN-GOOD' 'OK' 0 'Matches the clean copy of Windows/drivers you gave me.' }
        elseif ($ms -and $okDir) { Add-Finding $th 'MS-FILE-NOT-IN-BASELINE' 'ASK' 2 'Looks like a Windows file, but it is different from the clean copy you gave me.' } }
    if ($ctx.Allow.Count -gt 0 -and $exists -and $ctx.Allow.Contains($f.Hash) -and -not $script:S.Answers.ContainsKey($key)) {      # old allowlist.txt carried over
        $script:S.Answers[$key] = @{ Answer='mine'; Time=(Get-Date).ToUniversalTime().ToString('u'); Name=$t.Name; Level='ASK'; Note='imported from old allowlist.txt' } }
    if (@($th.Findings | Where-Object { $_.Sev -eq 'BAD' }).Count) { foreach ($x in @($th.Findings | Where-Object { $_.Sev -eq 'OK' })) { [void]$th.Findings.Remove($x) } }   # never call a bad thing 'explained'
    Set-Level $th
    # plain description
    $what = ''
    if ($devs.Count) { $what = "Runs: $($devs[0])" + $(if ($devs.Count -gt 1) { " (+$($devs.Count-1) more)" } else { '' }) }
    elseif ($class -and $script:ClassWords.ContainsKey($class.ToLower())) { $what = "A driver for: $($script:ClassWords[$class.ToLower()])" }
    elseif ($exists -and ($f.Cats -contains 'NET-FILTER')) { $what = 'A driver that sits in your network traffic' }
    elseif ($exists -and ($f.Cats -contains 'PHYS-MEM')) { $what = 'A driver with direct access to memory' }
    else { $what = 'A driver (a small program that runs deep inside Windows)' }
    $th.What = $what
    $th.Owner = if ($program) { $program.Name } elseif ($brand -and $exists -and ($org -match $brand.S)) { $brand.N } elseif ($org) { $org } elseif ($provider) { $provider } elseif ($exists -and $f.Company) { $f.Company } else { '' }
    $th.Q = 'Did you (or your PC maker / IT person) install this?'; $th.QYes = 'Yes, that is mine / expected'; $th.QNo = 'No, I have never seen it'
    [void]$th.Tech.Add("file: $($t.Path)"); [void]$th.Tech.Add("sha256: $($th.SHA256)"); [void]$th.Tech.Add("signer: $($th.Signer) ($($th.SigStatus))")
    [void]$th.Tech.Add("provider: $provider  class: $class  company: $($th.Company)"); [void]$th.Tech.Add("start: $($t.Start)  state: $($t.State)  service: $($t.Svc)  package: $($th.Pkg)")
    [void]$th.Tech.Add("imports: $($th.Imports)"); [void]$th.Tech.Add("evidence: $($th.Evidence)")
    return $th }

function Analyze-Drivers {
    $targets = @($script:D.Targets); $rows = New-Object System.Collections.ArrayList; $i = 0
    foreach ($t in $targets) {
        if (Test-Stop) { Save-Cache; return $false }
        $i++; Show-Progress 'Checking drivers' $i $targets.Count $t.Name
        $f = $null; if ($t.Path) { try { $f = Get-FileFacts $t.Path } catch { Write-Log 'FACTS' "$($t.Path) :: $($_.Exception.Message)" } }
        [void]$rows.Add(@{ T=$t; F=$f })
        if ($script:CacheDirty -ge 25) { Save-Cache } }
    Save-Cache
    $ctx = @{ Lol = (Load-HexSet $script:S.Paths.LolDrivers 64); Good = (Load-HexSet $script:S.Paths.KnownGood 64); Allow = (Load-HexSet (Join-Path $Out 'allowlist.txt') 64)
              MsNames = (New-Object 'System.Collections.Generic.HashSet[string]'); RootAdded = @{}; RootCerts = @($script:D.Certs | Where-Object { $_.Store -like '*\Root' }) }
    foreach ($n in $script:InboxNames) { [void]$ctx.MsNames.Add($n) }
    foreach ($r in $rows) { if ($r.F -and $r.F.SigStatus -eq 'Valid' -and $r.F.Subject -match 'O=Microsoft' -and $r.T.Path -and ((Get-Dir $r.T.Path) -like "$env:SystemRoot\System32\drivers*")) { [void]$ctx.MsNames.Add((Get-Base $r.T.Path).ToLower()) } }
    foreach ($c in $ctx.RootCerts) { if ($c.Added) { $ctx.RootAdded[$c.Thumb.ToUpper()] = $c.Added } }
    $script:D.Needed = @{}
    foreach ($r in $rows) { if ($r.F -and $r.F.RootThumb -and $r.F.SigStatus -eq 'Valid' -and $r.F.Subject -match 'O=Microsoft') { $script:D.Needed[$r.F.RootThumb.ToUpper()] = 'it vouches for Windows system files' } }
    $items = New-Object System.Collections.ArrayList; $i = 0
    foreach ($r in $rows) { $i++
        try { [void]$items.Add((Analyze-OneDriver $r.T $r.F $ctx)) } catch { Write-Log 'ANALYZE' "$($r.T.Name) :: $($_.Exception.Message)"; Say "   (could not judge $($r.T.Name): $(Get-Friendly $_))" 'DarkYellow' } }
    $script:D.DriverItems = @($items); return $true }

# ------------------------------------------------------------------ PROGRAMS that look like something they are not ("installing an oopsie")
function Analyze-Programs {
    $res = New-Object System.Collections.ArrayList; $checked = 0
    foreach ($p in @($script:D.Programs)) {
        $checked++
        $tok = Get-Tokens @($p.Name); $brand = Find-Brand $tok; $spoof = $null
        if (-not $brand) { $spoof = Find-Spoof $tok }
        if (-not $spoof -and (-not $brand -or ($script:Impersonated -notcontains $brand.K))) { continue }
        $th = New-Thing 'Program' ('prog:' + (Get-StrHash "$($p.Name)|$($p.Publisher)|$($p.Version)")) $p.Name
        $th.Label = $p.Name; $th.Owner = $p.Name; $th.What = 'A program installed on this PC'; $th.InstallTime = $p.InstallDate; $th.From = $p.Location
        $th.Q = "Did you install '$($p.Name)' yourself, from the company's official website or app store?"; $th.QYes = 'Yes, from the official place'; $th.QNo = 'No / I do not remember it / not from there'
        if ($brand) {
            $th.Brand = $brand.N; $vk = ($script:Impersonated -contains $brand.K) -and ($brand.K -ne 'App')
            if ($p.Publisher -and -not ($p.Publisher -match $brand.S)) {
                if ($vk) { Add-Finding $th 'PUBLISHER-MISMATCH' 'BAD' 7 "It is called '$($p.Name)' but the maker listed is '$($p.Publisher)', not $($brand.N)." } else { Add-Finding $th 'PUBLISHER-MISMATCH' 'ASK' 4 "It is called '$($p.Name)' but the maker listed is '$($p.Publisher)', not $($brand.N)." } ; $th.Followup = 'source' }
            $exe = ''
            if ($p.Icon) { $e = ($p.Icon -replace '^"?([^",]+).*$','$1'); if ($e -match '\.exe$' -and (Test-Path -LiteralPath $e -ErrorAction SilentlyContinue)) { $exe = $e } }
            if (-not $exe -and $p.Location -and (Test-Path -LiteralPath $p.Location -ErrorAction SilentlyContinue)) { $x = Get-ChildItem -LiteralPath $p.Location -Filter *.exe -File -ErrorAction SilentlyContinue | Select-Object -First 1; if ($x) { $exe = $x.FullName } }
            if ($exe) { $f = Get-FileFacts $exe; if ($f) {
                $th.Path = $exe; $th.SHA256 = $f.Hash; $th.Signer = $f.Subject; $th.SigStatus = $f.SigStatus; $th.Dir = Get-Dir $exe
                if ($f.SigStatus -ne 'Valid' -and $script:SigEngineOk) { if ($vk) { Add-Finding $th 'PROGRAM-UNSIGNED' 'BAD' 7 "The main program file of '$($p.Name)' is not validly signed by anyone." $exe } else { Add-Finding $th 'PROGRAM-UNSIGNED' 'ASK' 3 "The main program file of '$($p.Name)' is not validly signed." $exe } ; $th.Followup = 'source' }
                elseif ($f.SigStatus -eq 'Valid' -and $f.Subject -notmatch 'O=Microsoft' -and -not ((Get-Org $f.Subject) -match $brand.S) -and -not ($f.Subject -match $brand.S)) {
                    Add-Finding $th 'PROGRAM-WRONG-SIGNER' 'BAD' 8 "It says it is $($brand.N), but the program file is really signed by '$(Get-Org $f.Subject)'. It looks right but is not." $exe; $th.Followup = 'source' } } } }
        if ($spoof) { $th.Brand = $spoof.Brand.N
            if ($spoof.How -eq 'leet' -or ($script:Impersonated -contains $spoof.Brand.K)) { Add-Finding $th 'LOOKALIKE-SPELLING' 'BAD' 7 "Its name '$($spoof.Token)' imitates '$($spoof.Brand.N)' with look-alike spelling." }
            else { Add-Finding $th 'LOOKALIKE-SPELLING' 'ASK' 3 "Its name '$($spoof.Token)' is one letter away from '$($spoof.Brand.N)'." }; $th.Followup = 'source' }
        Set-Level $th
        [void]$th.Tech.Add("publisher: $($p.Publisher)  version: $($p.Version)  location: $($p.Location)"); [void]$th.Tech.Add("uninstall: $($p.Uninstall)")
        $th.Extra = [string]$p.Uninstall
        if ($th.Level -ne 'OK') { [void]$res.Add($th) } }
    $script:D.Counts.Program = $checked; return @($res) }

# ------------------------------------------------------------------ CERTIFICATES: rogue / unneeded trusted authorities
$script:PublicCa = 'DigiCert|GlobalSign|Sectigo|COMODO|USERTrust|AAA Certificate|Let.s Encrypt|ISRG|GoDaddy|Starfield|Entrust|Amazon|Baltimore|VeriSign|Thawte|GeoTrust|Certum|QuoVadis|SwissSign|Buypass|IdenTrust|Microsoft|Google Trust|Apple|Actalis|AffirmTrust|Network Solutions|T-TeleSec|Telekom|TWCA|Hellenic|SecureTrust|XRamp|Cybertrust|Staat der Nederlanden|Izenpe|Disig|HARICA|Chunghwa|Hongkong Post|NetLock|SSL\.com|Trustwave|Camerfirma|CFCA|Telia|Certigna|D-TRUST|E-Tugra|Atos|emSign|Sonera|OISTE|SECOM|ACCV|Equifax|Chambers|LuxTrust|Microsec|NAVER|Netrust|TUBITAK|TURKTRUST|UCA|WISeKey|Symantec|DST Root|Digital Signature Trust|GlobalTrust|FNMT|Autoridad|Government|certSIGN|e-Szigno|Krajowa|Unizeto|Asseco|SHECA|TrustCor|Visa|Echoworx|ANF|Agence|Cisco|Verizon|Gov'
$script:KnownBadRoots = 'superfish|edellroot|dsdtestprovider|privdog|komodia'
$script:Interceptors = 'fiddler|charles proxy|burp|portswigger|mitmproxy|proxyman|httptoolkit|mkcert|zscaler|netskope|forcepoint|blue coat|bluecoat|palo alto|fortinet|sophos ssl|kaspersky|bitdefender|eset ssl|avast|avg |norton|mcafee|webroot|trend micro'
function Test-CertNeeded($th) {       # why removing this could break things (empty = not needed)
    $thumb = ($th.Key -split ':')[-1].ToUpper()
    if ($script:D.Needed.ContainsKey($thumb)) { return "Windows needs it: $($script:D.Needed[$thumb])" }
    if ($script:D.PolicyCerts.ContainsKey($thumb)) { return 'your organization pushed it by policy' }
    if ($th.Extra -eq 'ms-or-public') { return 'it is a normal public authority that websites and Windows rely on' }
    return '' }
function Analyze-Certs {
    $good = Load-HexSet $script:S.Paths.KnownGoodCerts 40; $haveList = ($good.Count -gt 0)
    $osIn = $null; if ($script:D.OsInstall) { try { $osIn = ([datetime]$script:D.OsInstall).ToUniversalTime() } catch {} }
    $mine = @($env:COMPUTERNAME, $env:USERNAME) | Where-Object { $_ -and $_.Length -ge 4 }
    $res = New-Object System.Collections.ArrayList
    foreach ($c in @($script:D.Certs)) {
        $cn = Get-CN $c.Subject; if (-not $cn) { $cn = Get-Org $c.Subject }; if (-not $cn) { $cn = $c.Subject }
        $org = Get-Org $c.Subject; $thumb = $c.Thumb.ToUpper()
        $th = New-Thing 'Cert' ("cert:$($c.Store):$thumb") $cn; $th.Store = $c.Store; $th.Label = "Trusted certificate: $cn"; $th.Owner = $cn; $th.Brand = ''
        $trustedPub = ($c.Store -like '*TrustedPublisher')
        $th.What = if ($trustedPub) { "A certificate that makes Windows accept software published by '$cn' without warning." } else { "A certificate that makes Windows trust anything vouched for by '$cn' - websites, programs, even updates." }
        $th.Q = if ($trustedPub) { "Did you (or a program you installed) add '$cn' as a trusted software publisher?" } else { "Did you (or a program you installed, like antivirus, a VPN, or your work/school) add the authority '$cn'?" }
        $th.QYes = 'Yes, expected'; $th.QNo = 'No, I do not know it'; $th.InstallTime = $c.Added; $th.Fix = @{ Type='CertRemove'; Store=$c.Store; Thumb=$c.Thumb }
        $isMs = ($c.Subject -match 'O=Microsoft|CN=Microsoft'); $public = (("$cn $org") -match $script:PublicCa)
        if ($isMs -or $public) { $th.Extra = 'ms-or-public' }
        $prog = Find-Program @($org,$cn); $policy = $script:D.PolicyCerts.ContainsKey($thumb); $known = $good.Contains($c.Thumb.ToLower())
        $recent = ($c.Added -and $osIn -and ($c.Added -gt $osIn.AddDays(3)))
        $brand = Find-Brand (Get-Tokens @($cn,$org))
        if ($policy) { Add-Finding $th 'POLICY' 'OK' 0 "Pushed to this PC by your organization's policy." }
        if ($known) { Add-Finding $th 'KNOWN-GOOD-CERT' 'OK' 0 'Matches the clean certificate list you gave me.' }
        if (("$($c.Subject) $($c.Issuer)") -match $script:KnownBadRoots) { Add-Finding $th 'KNOWN-BAD-ROOT' 'BAD' 10 'This certificate is a famous one used to spy on secure connections (Superfish/eDellRoot/PrivDog type).' $c.Subject }
        if ($c.HasPrivateKey) { Add-Finding $th 'PRIVATE-KEY-HERE' 'BAD' 9 'The SECRET key for this authority is stored on THIS computer. Anyone who gets into this PC can forge any website or program and Windows would trust it.' }
        $ka = ''; try { $ka = [string]$c.Cert.PublicKey.Oid.FriendlyName } catch {}
        if ($ka -eq 'RSA' -and $c.KeySize -gt 0 -and $c.KeySize -lt 2048) { Add-Finding $th 'WEAK-KEY' 'BAD' 5 "It uses a weak $($c.KeySize)-bit key that can be broken." }
        if ($c.SigAlg -match 'md5|md2') { Add-Finding $th 'WEAK-SIGNATURE' 'BAD' 5 'It uses an obsolete, breakable signature type.' }
        if (-not $trustedPub -and -not $c.SelfSigned) { Add-Finding $th 'NOT-TOP-LEVEL' 'ASK' 4 "It sits in the 'highest trust' box but is not a real top-level authority (someone else vouches for it)." }
        $interceptor = ("$($c.Subject) $($c.Issuer)") -match $script:Interceptors
        $localName = $false; foreach ($m in $mine) { if ($c.Subject -match [regex]::Escape($m)) { $localName = $true } }; if ($c.Subject -match '(?i)localhost|mkcert|development') { $localName = $true }
        if ($prog -and ($interceptor -or $localName)) { Add-Finding $th 'FROM-PROGRAM' 'OK' 0 "Added by a program you installed: $($prog.Name) (it inspects secure connections)." }
        elseif ($interceptor -and -not $isMs) { if ($brand -and ($script:CertOk -contains $brand.K)) { Add-Finding $th 'INTERCEPTOR-NO-PROGRAM' 'ASK' 4 "It belongs to a tool that inspects your secure connections ($cn) but I cannot find that program installed. A leftover or an imposter." } else { Add-Finding $th 'TRAFFIC-INTERCEPTOR' 'BAD' 6 "It is the kind of certificate used to read your 'secure' traffic ($cn) and no installed program explains it." } }
        elseif ($localName -and -not $isMs) { Add-Finding $th 'MADE-ON-THIS-PC' 'ASK' 4 'Its name points at this very computer or your user name - it was made here, not by a real authority.' }
        if ($haveList -and -not $known -and -not $policy) { Add-Finding $th 'NOT-IN-CLEAN-LIST' 'ASK' 4 'It is not on the clean certificate list you gave me.' }
        if ($trustedPub -and -not $isMs -and -not $prog -and -not $policy -and -not $known) { Add-Finding $th 'PUBLISHER-UNEXPLAINED' 'ASK' 3 "Windows will accept software from '$cn' without warning, and no program you installed explains it." }
        if (-not $trustedPub -and $recent -and -not $public -and -not $prog -and -not $policy -and -not $known) { Add-Finding $th 'RECENT-UNKNOWN-ROOT' 'ASK' 3 "It was added on $(Fmt-When $c.Added), after Windows was set up, is not a recognized public authority, and nothing you installed explains it." }
        elseif ($recent -and $public -and -not $known) { Add-Finding $th 'RECENT-PUBLIC' 'NOTE' 1 'A well-known authority name, but added after Windows was set up (Windows Update does this sometimes).' }
        if ($prog -and (@($th.Findings | Where-Object { $_.Sev -eq 'OK' }).Count -eq 0) -and ($th.Findings.Count -eq 0)) { Add-Finding $th 'FROM-PROGRAM' 'OK' 0 "Matches a program you installed: $($prog.Name)." }
        Set-Level $th
        [void]$th.Tech.Add("store: $($c.Store)  thumbprint: $($c.Thumb)"); [void]$th.Tech.Add("subject: $($c.Subject)"); [void]$th.Tech.Add("issuer: $($c.Issuer)")
        [void]$th.Tech.Add("valid: $($c.NotBefore) to $($c.NotAfter)  key: $ka $($c.KeySize)  sig: $($c.SigAlg)  private-key-here: $($c.HasPrivateKey)  added-to-store: $($c.Added)")
        $th.Evidence = "added to store $($c.Added)"
        if ($th.Level -ne 'OK') { [void]$res.Add($th) } }
    $script:D.Counts.Cert = @($script:D.Certs).Count; return @($res) }

# ------------------------------------------------------------------ NETWORK
$script:KnownDns = @{ '8.8.8.8'='Google'; '8.8.4.4'='Google'; '1.1.1.1'='Cloudflare'; '1.0.0.1'='Cloudflare'; '9.9.9.9'='Quad9'; '149.112.112.112'='Quad9'; '208.67.222.222'='OpenDNS'; '208.67.220.220'='OpenDNS'
    '94.140.14.14'='AdGuard'; '94.140.15.15'='AdGuard'; '185.228.168.9'='CleanBrowsing'; '185.228.169.9'='CleanBrowsing'; '76.76.2.0'='Control D'; '76.76.10.0'='Control D'; '194.242.2.2'='Mullvad'
    '2001:4860:4860::8888'='Google'; '2001:4860:4860::8844'='Google'; '2606:4700:4700::1111'='Cloudflare'; '2606:4700:4700::1001'='Cloudflare'; '2620:fe::fe'='Quad9'; '2620:fe::9'='Quad9' }
$script:VendorIds = @{ '8086'='Intel|Killer|Rivet'; '10EC'='Realtek'; '14E4'='Broadcom'; '168C'='Qualcomm|Atheros'; '17CB'='Qualcomm'; '14C3'='MediaTek'; '1814'='MediaTek|Ralink'; '11AB'='Marvell'; '1D6A'='Aquantia|Marvell'
    '1969'='Qualcomm|Atheros|Killer'; '0BDA'='Realtek'; '148F'='MediaTek|Ralink'; '2357'='TP-Link|Realtek|MediaTek'; '0CF3'='Qualcomm|Atheros'; '15AD'='VMware'; '1AF4'='Red Hat|Virtio'; '80EE'='Oracle|VirtualBox|innotek'; '1414'='Microsoft' }
function Get-IpClass([string]$ip) {
    if (-not $ip) { return 'none' }
    if ($ip -match '^127\.' -or $ip -eq '::1') { return 'loopback' }
    if ($ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)' -or $ip -match '(?i)^(fe80|fc|fd)') { return 'private' }
    if ($script:KnownDns.ContainsKey($ip.ToLower())) { return 'known-public' }
    if ($ip -match '^[0-9.]+$' -or $ip -match ':') { return 'public' }
    return 'name' }
function Get-ListenerInfo([int]$port) {          # who is answering on this local port?  Verdict OK / ASK / BAD / NONE
    $N = $script:D.Net; $pids = @()
    foreach ($l in @($N.Listeners)) { if ([int]$l.LocalPort -eq $port) { $pids += [int]$l.OwningProcess } }
    if ($port -eq 53) { foreach ($u in @($N.Udp53)) { $pids += [int]$u.OwningProcess } }
    $pids = @($pids | Select-Object -Unique)
    if (-not $pids.Count) { return [PSCustomObject]@{ Found=$false; Verdict='NONE'; Name=''; Path=''; Plain="nothing on this PC is listening on port $port" } }
    $worst = 'OK'; $name = ''; $path = ''; $plain = ''
    foreach ($p in $pids) {
        if ($p -in 0,4) { continue }
        $pr = $N.Procs[$p]; $pp = if ($pr) { [string]$pr.ExecutablePath } else { '' }; $pn = if ($pr) { [string]$pr.Name } else { "process $p" }
        $v = 'BAD'; $why = "the program answering ($pn) has no file path or cannot be read"
        if ($pp) { $f = Get-FileFacts $pp
            if ($f -and $f.SigStatus -eq 'Valid') { $org = Get-Org $f.Subject
                if ($f.Subject -match 'O=Microsoft') { $v = 'OK'; $why = "$pn (Windows)" }
                elseif ((Find-Program @($org,$f.Company)) -or (Find-Brand (Get-Tokens @($pn,$org,$f.Company)))) { $v = 'OK'; $why = "$pn from $org (an installed program)" }
                else { $v = 'ASK'; $why = "$pn from '$org' (not an installed program I recognize)" } }
            elseif ($f) { $v = 'BAD'; $why = "$pn is not validly signed ($pp)" } }
        if ((Level-Rank $v) -gt (Level-Rank $worst) -or -not $name) { $worst = $v; $name = $pn; $path = $pp; $plain = $why } }
    return [PSCustomObject]@{ Found=$true; Verdict=$worst; Name=$name; Path=$path; Plain=$plain } }
function Get-ProxyHosts([string]$s) {
    $res = @(); foreach ($part in ($s -split '[;\s]+')) { if (-not $part) { continue }
        $m = [regex]::Match($part,'^(?:\w+=)?(?:\w+://)?(?<h>\[[^\]]+\]|[^:/]+)(?::(?<p>\d+))?'); if ($m.Success) { $res += [PSCustomObject]@{ Host=$m.Groups['h'].Value.Trim('[',']'); Port=$(if ($m.Groups['p'].Success) { [int]$m.Groups['p'].Value } else { 0 }) } } }
    return $res }
function Judge-ProxyTarget($th,[string]$host2,[int]$port,[string]$what) {
    $cls = Get-IpClass $host2; if ($host2 -eq 'localhost') { $cls = 'loopback' }
    switch ($cls) {
        'loopback' { $li = Get-ListenerInfo $port
            if (-not $li.Found) { Add-Finding $th 'PROXY-LOOPBACK-DEAD' 'ASK' 4 "$what sends your web traffic to THIS PC (port $port), but nothing here is answering. Usually a leftover from a removed program - it breaks the internet - but it can also be a hijack." }
            elseif ($li.Verdict -eq 'BAD') { Add-Finding $th 'PROXY-LOOPBACK-STRANGER' 'BAD' 8 "$what sends your web traffic to a program on this PC that I cannot vouch for: $($li.Plain)." }
            elseif ($li.Verdict -eq 'ASK') { Add-Finding $th 'PROXY-LOOPBACK-UNKNOWN' 'ASK' 4 "$what sends your web traffic to a local program: $($li.Plain)." }
            else { Add-Finding $th 'PROXY-LOOPBACK-OK' 'ASK' 2 "$what sends your web traffic through a local program: $($li.Plain). Normal for VPN/security/debug tools - tell me if it is yours." } }
        'private' { Add-Finding $th 'PROXY-LAN' 'ASK' 3 "$what sends your web traffic to another device on your network ($host2). Normal in some offices; unusual at home." }
        'name' { Add-Finding $th 'PROXY-NAMED' 'ASK' 5 "$what sends your web traffic to a server called '$host2'. Normal at some workplaces; a hijack otherwise." }
        default { Add-Finding $th 'PROXY-REMOTE' 'BAD' 6 "$what sends your web traffic through a computer on the internet ($host2). Someone there could read or change what you see." } } }
function Analyze-Network {
    $N = $script:D.Net; $res = New-Object System.Collections.ArrayList; $rows = New-Object System.Collections.ArrayList
    $drvByLeaf = @{}; foreach ($d in @($script:D.DriverItems)) { if ($d.Path) { $drvByLeaf[(Get-Leaf $d.Path).ToLower()] = $d } }
    $adCount = 0
    foreach ($a in @($N.Adapters)) {
        $adCount++
        $idx = [int]$a.InterfaceIndex; $name = [string]$a.Name; $desc = [string]$a.InterfaceDescription; $guid = [string]$a.InterfaceGuid
        $virtual = $false; try { $virtual = [bool]$a.Virtual } catch {}; $hw = $true; try { $hw = [bool]$a.HardwareInterface } catch {}
        $hidden = $false; try { $hidden = [bool]$a.Hidden } catch {}
        $media = ''; try { $media = [string]$a.PhysicalMediaType } catch {}
        $type = if ($desc -match 'Loopback') { 'Loopback' } elseif ($media -match '802\.11') { 'Wi-Fi' } elseif ($media -match '802\.3' -and $hw) { 'Ethernet' } elseif ($virtual -or -not $hw) { 'Virtual' } else { 'Other' }
        if ($hidden) { $type += ' (hidden)' }
        $th = New-Thing 'Network' "net:$guid" $name; $th.Label = "Network adapter: $name"; $th.Owner = $desc; $th.What = "Network adapter ($type): $desc"
        $th.Q = 'Do you recognize this network adapter and its settings (did you or your IT person set it up)?'; $th.QYes = 'Yes, expected'; $th.QNo = 'No, I never set that up'
        $msish = $desc -match '^(Microsoft|WAN Miniport|Hyper-V|Teredo|ISATAP|6to4|Bluetooth Device|Wi-Fi Direct|RAS |Remote NDIS|Intel\(R\) Wi-Fi Direct)'
        # -- 1. its driver
        $file = ''; try { $file = ([string]$a.DriverFileName -split '[,;\s]+' | Where-Object { $_ -match '\.sys$' } | Select-Object -First 1) } catch {}
        $drvPath = ''; $f = $null; $drvItem = $null; $maker = ''
        if ($file) { $drvPath = Join-Path "$env:SystemRoot\System32\drivers" $file; if (-not (Test-Path -LiteralPath $drvPath -ErrorAction SilentlyContinue)) { if ($drvByLeaf.ContainsKey($file.ToLower())) { $drvPath = $drvByLeaf[$file.ToLower()].Path } }
            $f = Get-FileFacts $drvPath; if ($drvByLeaf.ContainsKey($file.ToLower())) { $drvItem = $drvByLeaf[$file.ToLower()] } }
        $th.Path = $drvPath; $th.Svc = $file
        if ($file -and -not $f -and -not $msish) { Add-Finding $th 'NIC-DRIVER-FILE-MISSING' 'ASK' 4 "This adapter says its driver is '$file' but that file cannot be found." }
        if ($f) { $maker = (Get-Org $f.Subject); if (-not $maker) { $maker = $f.Company }
            if ($drvItem -and $drvItem.Level -eq 'BAD') { $w = @(Get-WhyList $drvItem 1)[0]; Add-Finding $th 'NIC-DRIVER-BAD' 'BAD' 8 "The driver that runs this adapter ($file) looks wrong: $(if ($w) { $w.Plain })" }
            elseif ($drvItem -and $drvItem.Level -eq 'ASK') { $w = @(Get-WhyList $drvItem 1)[0]; Add-Finding $th 'NIC-DRIVER-ASK' 'ASK' 3 "The driver that runs this adapter ($file) needs a look: $(if ($w) { $w.Plain })" }
            $pnp = [string]$a.PnPDeviceID; $vm = [regex]::Match($pnp,'(?i)(?:PCI\\VEN_|USB\\VID_)([0-9A-F]{4})')
            if ($vm.Success -and $script:VendorIds.ContainsKey($vm.Groups[1].Value.ToUpper()) -and $f.SigStatus -ne '' -and -not ($f.Subject -match 'O=Microsoft' -and $f.SigStatus -eq 'Valid')) {
                $exp = $script:VendorIds[$vm.Groups[1].Value.ToUpper()]; $mk = "$maker $($f.Company) $([string]$a.DriverProvider)"
                if ($mk -notmatch $exp) { if ($f.SigStatus -eq 'Valid') { Add-Finding $th 'NIC-MAKER-MISMATCH' 'ASK' 4 "The network card hardware is made by $($exp -replace '\|',' / ') but its driver comes from '$maker'." } else { Add-Finding $th 'NIC-MAKER-MISMATCH' 'BAD' 7 "The network card hardware is made by $($exp -replace '\|',' / '), but its driver is from '$maker' and is not validly signed." } } } }
        # -- 2. what kind of adapter is it
        if ($desc -match 'Kernel Debug') {
            if ($script:D.Boot -and $script:D.Boot.KernelDebugOn) { Add-Finding $th 'KDNIC-DEBUG-ON' 'ASK' 4 "This adapter exists only because Windows is in 'kernel debug' mode (a developer setting that lets another computer control this one)." }
            else { Add-Finding $th 'KDNIC-UNEXPECTED' 'ASK' 5 "A kernel-debug network adapter is present although debug mode looks off. It should not be here unless you set up debugging." } }
        elseif ($desc -match 'Loopback Adapter|KM-TEST') { Add-Finding $th 'LOOPBACK-ADAPTER' 'ASK' 3 "A software 'loopback' network card was added. Developers use these; attackers can use them to reroute traffic." }
        elseif (($virtual -or -not $hw -or $hidden) -and -not $msish -and $desc -notmatch 'Software Loopback') {
            $b = Find-Brand (Get-Tokens @($desc,$name,[string]$a.ComponentID)); $prog = Find-Program @($maker,$desc,$(if ($b) { $b.N }))
            if (($b -and ($script:NetFilterOk -contains $b.K) -and ($prog -or ($f -and $f.SigStatus -eq 'Valid'))) -or ($f -and $f.SigStatus -eq 'Valid' -and $f.Subject -match 'O=Microsoft')) { Add-Finding $th 'VIRTUAL-OK' 'OK' 0 'A virtual adapter created by software you have (VPN / virtual machine).' }
            else { Add-Finding $th 'VIRTUAL-UNEXPLAINED' 'ASK' 3 'A virtual network card that no program you installed seems to own. Tunnels and traffic-redirectors look like this.' } }
        if ($N.MacOverride.ContainsKey($name)) { Add-Finding $th 'MAC-SPOOFED' 'ASK' 3 "Someone changed this adapter's hardware address (MAC) to $($N.MacOverride[$name])." }
        # -- 3. addresses + loopback anomalies
        $myIps = @($N.Ips | Where-Object { [int]$_.InterfaceIndex -eq $idx })
        $isPseudo = ($desc -match 'Software Loopback') -or ($name -match '^Loopback Pseudo')
        foreach ($ip in $myIps) { $addr = [string]$ip.IPAddress; $cls = Get-IpClass $addr
            if ($isPseudo -and $cls -ne 'loopback') { Add-Finding $th 'LOOPBACK-FOREIGN-IP' 'BAD' 6 "Windows' internal loopback interface has a non-loopback address ($addr). That is how traffic gets quietly rerouted." }
            elseif (-not $isPseudo -and $cls -eq 'loopback' -and $addr -notmatch '^(127\.0\.0\.1|::1)$') { Add-Finding $th 'LOOPBACK-IP-ON-REAL-ADAPTER' 'BAD' 5 "A real adapter carries a loopback-range address ($addr), which is not normal." } }
        # -- 4. DNS on this adapter
        $dnsTxt = @()
        foreach ($row in @($N.Dns | Where-Object { [int]$_.InterfaceIndex -eq $idx })) {
            $fam = if ("$($row.AddressFamily)" -match '23|IPv6') { 23 } else { 2 }; $servers = @($row.ServerAddresses | Where-Object { $_ }); if (-not $servers.Count) { continue }
            $static = $N.StaticDns.ContainsKey("$idx|$fam"); $dnsTxt += ($servers -join ', ') + $(if ($static) { ' (set by hand)' } else { '' })
            $vpnLike = ($type -eq 'Virtual') -and ($th.Findings | Where-Object { $_.Code -eq 'VIRTUAL-OK' })
            foreach ($s in $servers) { $cls = Get-IpClass $s
                if ($isPseudo) { Add-Finding $th 'DNS-ON-LOOPBACK-PSEUDO' 'BAD' 5 "Internet-address lookups (DNS) are attached to Windows' internal loopback interface ($s). Normal PCs do not do this - it is a sign lookups are being redirected." }
                elseif ($cls -eq 'loopback') { $li = Get-ListenerInfo 53
                    if (-not $li.Found) { Add-Finding $th 'DNS-LOOPBACK-NO-LISTENER' 'BAD' 7 "This adapter is told to ask THIS computer ($s) to look up website addresses, but nothing here is answering. Websites will fail or someone removed the real DNS." }
                    elseif ($li.Verdict -eq 'BAD') { Add-Finding $th 'DNS-LOOPBACK-STRANGER' 'BAD' 8 "Your website lookups go to a program on this PC that I cannot vouch for: $($li.Plain)." }
                    elseif ($li.Verdict -eq 'ASK') { Add-Finding $th 'DNS-LOOPBACK-UNKNOWN' 'ASK' 4 "Your website lookups go to a local program: $($li.Plain)." }
                    else { Add-Finding $th 'DNS-LOOPBACK-OK' 'NOTE' 1 "Your lookups go to a local program: $($li.Plain)." } }
                elseif ($cls -eq 'public' -and $static -and -not $vpnLike) { Add-Finding $th 'DNS-STATIC-UNKNOWN' 'BAD' 6 "Website lookups were set BY HAND to $s, a server that is not one of the well-known providers (Google, Cloudflare, Quad9...). Redirecting lookups is a classic way to send you to fake bank and login pages." }
                elseif ($cls -eq 'name') { Add-Finding $th 'DNS-NAME' 'ASK' 3 "DNS server is given as '$s'." }
                elseif ($cls -eq 'private' -and $static -and -not $vpnLike -and ($N.Gateways[$idx] -ne $s)) { Add-Finding $th 'DNS-STATIC-LAN' 'ASK' 2 "Website lookups were set by hand to another device on your network ($s) rather than your router. Normal if you run a Pi-hole or similar." } } }
        Set-Level $th
        $dnsShow = $dnsTxt -join ' | '; if (-not $dnsShow) { $dnsShow = '-' }
        $th.Key = "net:${guid}:" + (Get-StrHash (($th.Findings | ForEach-Object { $_.Code }) -join ',') + $dnsShow)
        [void]$th.Tech.Add("adapter: $name | $desc | status $($a.Status) | type $type | mac $($a.MacAddress) | ifIndex $idx | guid $guid")
        [void]$th.Tech.Add("driver: $file ($drvPath) maker=$maker version=$($a.DriverVersionString) provider=$($a.DriverProvider) component=$($a.ComponentID)"); [void]$th.Tech.Add("pnp: $($a.PnPDeviceID)")
        [void]$th.Tech.Add("addresses: " + (($myIps | ForEach-Object { $_.IPAddress }) -join ', ')); [void]$th.Tech.Add("dns: $dnsShow")
        $dnsFix = @(); foreach ($row in @($N.Dns | Where-Object { [int]$_.InterfaceIndex -eq $idx })) { $fam = if ("$($row.AddressFamily)" -match '23|IPv6') { 23 } else { 2 }
            if ($N.StaticDns.ContainsKey("$idx|$fam") -or $isPseudo) { $dnsFix += @{ IfIndex=$idx; Alias=$name; Family=$fam; Guid=$guid; Prev=@($row.ServerAddresses) } } }
        if (@($th.Findings | Where-Object { $_.Code -match '^DNS-' -and $_.Sev -in 'BAD','ASK' }).Count -and $dnsFix.Count) { $th.Fix = @{ Type='DnsReset'; Targets=$dnsFix } }
        [void]$rows.Add([PSCustomObject]@{ Name=$name; Type=$type; Status=[string]$a.Status; Desc=$desc; Driver=$(if ($file) { $file } else { '-' }); Maker=$(if ($maker) { $maker } else { '-' }); Dns=$dnsShow; Level=$th.Level; Thing=$th })
        if ($th.Level -ne 'OK') { [void]$res.Add($th) } }
    $script:D.AdapterRows = @($rows); $script:D.Counts.Adapter = $adCount

    # ---- proxies (system-wide WinHTTP, every user's WinINET, policy, environment)
    $pi = 0
    $wh = [string]$N.WinHttp
    if ($wh -match '(?im)Proxy Server\(s\)\s*:\s*(\S.*)$') { $srv = $Matches[1].Trim(); $byp = ''; if ($wh -match '(?im)Bypass List\s*:\s*(\S.*)$') { $byp = $Matches[1].Trim() }
        $th = New-Thing 'Setting' ('proxy:winhttp:' + (Get-StrHash $srv)) 'System-wide proxy (WinHTTP)'; $th.Label = 'A proxy is set for the whole PC (WinHTTP)'; $th.Owner = $th.Label
        $th.What = "System services (like Windows Update) are told to use the proxy: $srv"; $th.Q = 'Did you (or your workplace IT) set up this proxy on purpose?'; $th.QYes = 'Yes, expected'; $th.QNo = 'No, I never set that'
        foreach ($h in (Get-ProxyHosts $srv)) { Judge-ProxyTarget $th $h.Host $h.Port 'The system-wide proxy' }
        Set-Level $th; $th.Fix = @{ Type='WinHttpReset'; PrevServer=$srv; PrevBypass=$byp }; [void]$th.Tech.Add($wh); if ($th.Level -ne 'OK') { [void]$res.Add($th) } }
    foreach ($e in @($N.Inet)) {
        if (-not ($e.Enabled -eq 1 -and $e.Server) -and -not $e.Pac) { continue }
        $pol = ($e.Who -like '*policy*')
        $th = New-Thing 'Setting' ('proxy:inet:' + (Get-StrHash "$($e.Path)|$($e.Enabled)|$($e.Server)|$($e.Pac)")) "Browser/Windows proxy ($($e.Who))"; $th.Label = "A web proxy is switched on for $($e.Who)"; $th.Owner = $th.Label
        $th.What = $(if ($e.Server -and $e.Enabled -eq 1) { "Web traffic is sent through: $($e.Server)" } else { '' }) + $(if ($e.Pac) { "  Settings are fetched from a script at: $($e.Pac)" } else { '' })
        $th.Q = 'Did you (or your workplace IT / a program you installed) set up this proxy on purpose?'; $th.QYes = 'Yes, expected'; $th.QNo = 'No, I never set that'
        if ($e.Enabled -eq 1 -and $e.Server) { foreach ($h in (Get-ProxyHosts $e.Server)) { Judge-ProxyTarget $th $h.Host $h.Port 'This proxy' } }
        if ($e.Pac) { $pm = [regex]::Match($e.Pac,'^(?<s>\w+)://(?<h>[^:/]+)'); $ph = if ($pm.Success) { $pm.Groups['h'].Value } else { '' }; $pc = Get-IpClass $ph
            if ($e.Pac -match '^file:' -or $pc -eq 'loopback') { Add-Finding $th 'PAC-LOCAL' 'ASK' 3 'An automatic proxy script on this PC decides where your web traffic goes.' }
            elseif ($pc -eq 'private') { Add-Finding $th 'PAC-LAN' 'ASK' 3 'An automatic proxy script from your network decides where your web traffic goes.' }
            else { Add-Finding $th 'PAC-REMOTE' 'BAD' 6 "An automatic proxy script from the internet ($ph) decides where your web traffic goes. This is a known hijack method." } }
        if ($pol) { Add-Finding $th 'PROXY-POLICY' 'NOTE' 0 'Set by policy (workplace/school rules or a program that edits policy).' }
        Set-Level $th; if (-not $pol) { $th.Fix = @{ Type='InetProxyOff'; Path=$e.Path; PrevEnable=$e.Enabled; PrevServer=$e.Server; PrevPac=$e.Pac } }
        [void]$th.Tech.Add("$($e.Path)  enable=$($e.Enabled) server=$($e.Server) override=$($e.Override) pac=$($e.Pac)"); if ($th.Level -ne 'OK') { [void]$res.Add($th) } }
    foreach ($ev in @($N.EnvProxy)) {
        $th = New-Thing 'Setting' ('proxy:env:' + (Get-StrHash "$($ev.Name)|$($ev.Scope)|$($ev.Value)")) "Proxy environment variable $($ev.Name)"; $th.Label = "A proxy is set in the environment variable $($ev.Name)"; $th.Owner = $th.Label
        $th.What = "$($ev.Name) ($($ev.Scope)) = $($ev.Value)"; $th.Q = 'Did you (or a developer tool you use) set this on purpose?'; $th.QYes = 'Yes, expected'; $th.QNo = 'No, I never set that'
        foreach ($h in (Get-ProxyHosts $ev.Value)) { Judge-ProxyTarget $th $h.Host $h.Port 'This variable' }; Set-Level $th; if ($th.Level -ne 'OK') { [void]$res.Add($th) } }

    # ---- hosts file (a local "phone book" that overrides DNS)
    $sens = '(?i)microsoft|windowsupdate|update\.|google|apple|paypal|bank|chase|wellsfargo|amazon|facebook|virustotal|kaspersky|avast|malwarebytes|mcafee|norton|bitdefender|eset|defender|symantec|sophos|crowdstrike|proton|nordvpn|mullvad|github|dropbox|office|live\.com'
    $redir = @(); $sink = 0; $sensHit = @()
    foreach ($ln in @($N.Hosts)) { $p = ($ln -replace '#.*$','').Trim() -split '\s+'; if ($p.Count -lt 2) { continue }; $ip = $p[0]
        foreach ($h in $p[1..($p.Count-1)]) { if ($h -eq 'localhost' -or $h -match '^(ip6-|broadcasthost|local)') { continue }
            $cls = Get-IpClass $ip; if ($ip -eq '0.0.0.0' -or $ip -eq '::') { $cls = 'loopback' }
            if ($cls -eq 'loopback') { $sink++; if ($h -match $sens) { $sensHit += "$ip $h (blocked)" } } else { $redir += "$ip $h"; if ($h -match $sens) { $sensHit += "$ip $h (redirected)" } } } }
    if ($redir.Count -or $sensHit.Count) {
        $th = New-Thing 'Setting' ('hosts:' + (Get-StrHash (($redir + $sensHit) -join '|'))) 'Hosts file overrides'; $th.Label = "Your 'hosts' file overrides website addresses"; $th.Owner = $th.Label
        $th.What = "$(Plural $redir.Count 'website is' 'websites are') pointed at a specific address by hand, and $(Plural $sink 'site is' 'sites are') blocked."; $th.Q = 'Did you (or a program you installed, e.g. an ad-blocker) edit this?'; $th.QYes = 'Yes, expected'; $th.QNo = 'No, I never touched it'
        if ($sensHit.Count) { Add-Finding $th 'HOSTS-SENSITIVE' 'BAD' 8 ("The hosts file redirects or blocks important sites (updates, security tools, banks, big brands): " + (($sensHit | Select-Object -First 4) -join '; ')) }
        if ($redir.Count) { Add-Finding $th 'HOSTS-REDIRECT' 'ASK' 3 ("Websites are sent to fixed addresses: " + (($redir | Select-Object -First 4) -join '; ') + $(if ($redir.Count -gt 4) { " (+$($redir.Count - 4) more)" } else { '' })) }
        Set-Level $th; foreach ($x in ($redir + $sensHit | Select-Object -First 40)) { [void]$th.Tech.Add($x) }; $th.Extra = 'manual: open Notepad as Administrator, open C:\Windows\System32\drivers\etc\hosts, delete the lines you do not recognize, save.'
        [void]$res.Add($th) }

    # ---- extra DNS plumbing: NRPT rules + DNS-over-HTTPS servers
    $nr = @($N.Nrpt | Where-Object { $_.NameServers }); if ($nr.Count) {
        $th = New-Thing 'Setting' ('nrpt:' + (Get-StrHash (($nr | ForEach-Object { "$($_.Namespace)>$($_.NameServers)" }) -join '|'))) 'DNS redirect rules'; $th.Label = 'Special rules send some website lookups to other servers'; $th.Owner = $th.Label
        $th.What = (($nr | Select-Object -First 3 | ForEach-Object { "$($_.Namespace -join ',') -> $($_.NameServers -join ',')" }) -join '; '); $th.Q = 'Did your VPN / workplace set these up?'; $th.QYes = 'Yes, expected'; $th.QNo = 'No'
        Add-Finding $th 'NRPT-RULES' 'ASK' 3 'Windows has rules that send lookups for certain websites to specific servers. VPNs and workplaces do this; so can an attacker.'; Set-Level $th; [void]$res.Add($th) }
    $dh = @($N.Doh | Where-Object { $_.ServerAddress -and -not $script:KnownDns.ContainsKey(([string]$_.ServerAddress).ToLower()) }); if ($dh.Count) {
        $th = New-Thing 'Setting' ('doh:' + (Get-StrHash (($dh | ForEach-Object { $_.ServerAddress }) -join '|'))) 'Encrypted DNS server'; $th.Label = 'Encrypted DNS is set to a provider I do not recognize'; $th.Owner = $th.Label
        $th.What = ($dh | ForEach-Object { "$($_.ServerAddress) $($_.DohTemplate)" }) -join '; '; $th.Q = 'Did you choose this DNS provider?'; $th.QYes = 'Yes'; $th.QNo = 'No'
        Add-Finding $th 'DOH-UNKNOWN' 'ASK' 2 'Your lookups are encrypted but sent to a provider that is not one of the well-known ones.'; Set-Level $th; [void]$res.Add($th) }

    # ---- network add-ons (filters / protocols bound into every adapter)
    foreach ($ln in @($N.Components)) { $m = [regex]::Match("$ln",'^\s*(?<id>[A-Za-z0-9_.\-]+)\s{2,}(?<d>.+)$'); if (-not $m.Success) { continue }; $id = $m.Groups['id'].Value; $d = $m.Groups['d'].Value
        if ($id -match '^(ms_|MS_)' -or $id -match '^(these|network|components|bind)') { continue }
        $b = Find-Brand (Get-Tokens @($id,$d)); $prog = Find-Program @($d,$id,$(if ($b) { $b.N }))
        if ($b -and ($script:NetFilterOk -contains $b.K) -and $prog) { continue }
        $th = New-Thing 'Setting' ('netcomp:' + (Get-StrHash "$id|$d")) "Network add-on $id"; $th.Label = "Network add-on: $d"; $th.Owner = $th.Label; $th.What = "A $(if ($d -match 'filter') { 'filter' } else { 'component' }) attached to your network connections: $d ($id)"
        $th.Q = 'Do you recognize this network add-on (VPN, firewall, antivirus, capture tool)?'; $th.QYes = 'Yes'; $th.QNo = 'No'
        if ($b -and ($script:NetFilterOk -contains $b.K)) { Add-Finding $th 'NETCOMP-NO-PROGRAM' 'ASK' 3 "This looks like part of $($b.N), but I cannot find that program installed. A leftover, or an imposter." } else { Add-Finding $th 'NETCOMP-UNEXPLAINED' 'ASK' 3 'A network add-on that can see everything going in and out of this PC, not tied to any program you installed.' }
        Set-Level $th; [void]$res.Add($th) }

    # ---- local listeners: programs quietly waiting for connections on this PC
    $byPath = @{}
    foreach ($l in @($N.Listeners)) { $p = [int]$l.OwningProcess; if ($p -in 0,4) { continue }; if (-not $byPath.ContainsKey($p)) { $byPath[$p] = @() }; $byPath[$p] += [int]$l.LocalPort }
    $sensPorts = 53,80,443,1080,3128,8080,8888,9050
    foreach ($p in $byPath.Keys) { $pr = $N.Procs[[int]$p]; $pp = if ($pr) { [string]$pr.ExecutablePath } else { '' }; $pn = if ($pr) { [string]$pr.Name } else { "process $p" }
        $ports = @($byPath[$p] | Select-Object -Unique | Sort-Object); $sp = @($ports | Where-Object { $sensPorts -contains $_ })
        $v = 'BAD'; $why = "$pn has no readable program file"
        if ($pp) { $f = Get-FileFacts $pp; if ($f) { if ($f.SigStatus -eq 'Valid') { $org = Get-Org $f.Subject
                if ($f.Subject -match 'O=Microsoft' -or (Find-Program @($org,$f.Company)) -or (Find-Brand (Get-Tokens @($pn,$org,$f.Company)))) { continue }
                $v = 'ASK'; $why = "$pn is signed by '$org' but is not a program I can match to your installed software" }
            elseif (-not $script:SigEngineOk) { continue } else { $v = 'BAD'; $why = "$pn is not validly signed" }
            if ($pp -match $script:RiskyPath) { $why += "; it runs from $(Get-Dir $pp)"; $v = 'BAD' } } }
        if ($v -eq 'ASK' -and -not $sp.Count) { continue }
        $th = New-Thing 'Setting' ('listen:' + (Get-StrHash "$pp|$($ports -join ',')")) "Local listener $pn"; $th.Label = "A program is waiting for connections: $pn"; $th.Owner = $th.Label; $th.Path = $pp
        $th.What = "$pn (ports $($ports -join ', ')) accepts connections on this PC. Local proxies, tunnels and remote-control backdoors do this."; $th.Q = "Do you recognize the program '$pn'?"; $th.QYes = 'Yes, mine'; $th.QNo = 'No, I do not know it'
        if ($v -eq 'BAD' -and $sp.Count) { Add-Finding $th 'LISTENER-SENSITIVE' 'BAD' 7 "$why, and it listens on a port used for DNS/web/proxy traffic ($($sp -join ', '))." } elseif ($v -eq 'BAD') { Add-Finding $th 'LISTENER-UNVOUCHED' 'ASK' 4 "$why." } else { Add-Finding $th 'LISTENER-UNKNOWN-PROXYPORT' 'ASK' 3 "$why, and it listens on a DNS/web/proxy port ($($sp -join ', '))." }
        Set-Level $th; [void]$th.Tech.Add("path: $pp  pid: $p  ports: $($ports -join ',')"); [void]$res.Add($th) }
    return @($res) }

# ------------------------------------------------------------------ Windows safety switches
function Analyze-Boot {
    $b = $script:D.Boot; $res = New-Object System.Collections.ArrayList; if (-not $b) { return @() }
    $mk = { param($id,$label,$what,$code,$sev,$pts,$plain,$manual)
        $th = New-Thing 'Setting' "boot:$id" $label; $th.Label = $label; $th.Owner = $label; $th.What = $what; $th.Q = 'Did you turn this on on purpose (are you a developer or doing driver testing)?'; $th.QYes = 'Yes, on purpose'; $th.QNo = 'No'
        Add-Finding $th $code $sev $pts $plain; Set-Level $th; $th.Extra = $manual; [void]$res.Add($th) }
    if ($b.NoIntegrityChecks) { & $mk 'nointegrity' "Windows' driver safety check is switched OFF" 'Setting: nointegritychecks' 'NO-INTEGRITY-CHECKS' 'BAD' 8 'Windows has been told to skip checking whether drivers are signed. Anything can load. Very rarely legitimate.' 'Open an Administrator command prompt and run: bcdedit /set nointegritychecks off   (then restart)' }
    if ($b.TestSigning)       { & $mk 'testsigning' "Windows is in 'Test Mode'" 'Setting: testsigning' 'TEST-SIGNING' 'ASK' 5 "Windows will load drivers that nobody has vetted ('test signed'). Normal only for driver developers." 'Open an Administrator command prompt and run: bcdedit /set testsigning off   (then restart)' }
    if ($b.KernelDebugOn)     { & $mk 'kdebug' 'Kernel debugging is switched ON' 'Setting: debug' 'KERNEL-DEBUG' 'ASK' 4 'Windows is in debug mode, which lets another computer inspect and control this one at the deepest level (and creates a hidden network adapter).' 'Open an Administrator command prompt and run: bcdedit /debug off   (then restart)' }
    return @($res) }

# ================================================================== SCAN (orchestrates every collector; safe to stop and resume)
function Show-Banner([string]$sub='') {
    Say-Rule '='; Out-Line "  POKEHUNT $($script:Version)  -  is something strange on this PC?" 'Cyan'; if ($sub) { Out-Line "  $sub" 'Gray' }; Say-Rule '=' }
function Assign-Owners($items) {
    $unk = @($items | Where-Object { $_.Kind -eq 'Driver' -and -not $_.Owner } | Sort-Object InstallTime); $last = $null; $label = ''
    foreach ($u in $unk) {
        if (-not $last -or -not $u.InstallTime -or (($u.InstallTime - $last).TotalMinutes -gt $ClusterMinutes)) { $label = if ($u.InstallTime) { "Unlabeled files that arrived around $(([datetime]$u.InstallTime).ToLocalTime().ToString('d MMM yyyy h:mm tt'))" } else { 'Unlabeled files (arrival time unknown)' } }
        $u.Owner = $label; if ($u.InstallTime) { $last = $u.InstallTime } } }
function Save-Scan {
    $rows = @($script:D.AdapterRows | ForEach-Object { [PSCustomObject]@{ Name=$_.Name; Type=$_.Type; Status=$_.Status; Desc=$_.Desc; Driver=$_.Driver; Maker=$_.Maker; Dns=$_.Dns; Level=$_.Level } })
    $progs = @($script:D.Programs | ForEach-Object { [PSCustomObject]@{ Name=$_.Name; Publisher=$_.Publisher; InstallDate=$_.InstallDate } })
    $pkg = [PSCustomObject]@{ Version=3; Finished=(Get-Date).ToUniversalTime(); Items=@($script:Items); Counts=$script:D.Counts; Adapters=$rows; Boot=$script:D.Boot; Skipped=@($script:D.Skipped)
        Lineage=[PSCustomObject]@{ Programs=$progs; Setup=@($script:D.Setup | Select-Object -Last 400); Usb=@($script:D.Usb | Select-Object -Last 200); Prefetch=@($script:D.Prefetch | Select-Object -Last 300); Ev=@($script:D.All7045) } }
    $tmp = "$($script:ScanPath).tmp"; $pkg | Export-Clixml -LiteralPath $tmp -Depth 6
    if (Test-Path -LiteralPath $script:ScanPath) { Move-Item -LiteralPath $tmp -Destination $script:ScanPath -Force } else { Move-Item -LiteralPath $tmp -Destination $script:ScanPath } }
function Load-Scan {
    if (-not (Test-Path -LiteralPath $script:ScanPath)) { return $false }
    try { $p = Import-Clixml -LiteralPath $script:ScanPath; $script:Items = @($p.Items); $script:D.Counts = $p.Counts; $script:D.Boot = $p.Boot; $script:D.Skipped = @($p.Skipped | Where-Object { $_ }); $script:Lineage = $p.Lineage; $script:D.AdapterRows = @($p.Adapters); $script:ScanTime = $p.Finished; return $true }
    catch { Write-Log 'SCAN' "scan file unreadable: $($_.Exception.Message)"; Say 'The saved scan was damaged - please run the check again.' 'Yellow'; return $false } }
function Run-Scan {
    Clear-Screen; Show-Banner 'Checking your computer'
    $script:StopRequested = $false
    $was = $script:S.Scan.Status
    if ($was -eq 'interrupted' -or $was -eq 'running') { Say 'Last time this was stopped part-way. No problem - I remember what I already checked and will carry on.' 'Yellow' }
    Say 'This takes a few minutes. You can press Esc (or Ctrl+C) at any time: I stop at a safe point and nothing is lost.' 'Gray'; Say ''
    $script:S.Scan = @{ Status='running'; Started=(Get-Date).ToUniversalTime().ToString('u'); Finished=''; Count=0 }; Save-State
    $script:D = @{ Counts=@{}; Programs=@(); SvcDevices=@{}; InfDevices=@{}; Ev7045=@{}; All7045=@(); Setup=@(); SetupByOem=@{}; Usb=@(); Prefetch=@(); Certs=@(); PolicyCerts=@{}; Needed=@{}; Targets=@(); Skipped=@(); AdapterRows=@(); DriverItems=@(); Net=@{ Adapters=@(); Ips=@(); Dns=@(); Gateways=@{}; StaticDns=@{}; MacOverride=@{}; Components=@(); WinHttp=''; Inet=@(); EnvProxy=@(); Hosts=@(); Nrpt=@(); Doh=@(); Procs=@{}; Listeners=@(); Udp53=@() } }
    Load-Cache
    $steps = @( @('Windows safety switches',{ Collect-Boot }), @('Programs you installed',{ Collect-Programs }), @('Hardware in this PC',{ Collect-PnP }), @('Install history',{ Collect-Lineage }),
                @('Trusted certificates',{ Collect-Certs }), @('List of drivers',{ Collect-DriverTargets }), @('Network, DNS, proxies',{ Collect-Network }) )
    $n = $steps.Count + 2; $i = 0
    foreach ($s in $steps) { $i++; Out-Line ("[{0}/{1}] {2}..." -f $i,$n,$s[0]) 'White'
        [void](Invoke-Step $s[0] $s[1])
        if (Test-Stop) { Save-Cache; return (Stop-Scan) } }
    $i++; Out-Line ("[{0}/{1}] Judging each driver (this is the long part)..." -f $i,$n) 'White'
    $ok = $false; try { $ok = Analyze-Drivers } catch { Show-Problem 'Judging the drivers failed.' 'Run the check again. If it keeps failing, send me errors.log.' $_.Exception.Message }
    if (-not $ok) { Save-Cache; return (Stop-Scan) }
    $i++; Out-Line ("[{0}/{1}] Judging programs, certificates and network..." -f $i,$n) 'White'
    $extra = New-Object System.Collections.ArrayList
    foreach ($job in @(@('programs',{ Analyze-Programs }),@('certificates',{ Analyze-Certs }),@('network',{ Analyze-Network }),@('safety switches',{ Analyze-Boot }))) {
        try { foreach ($x in @(& $job[1])) { if ($x) { [void]$extra.Add($x) } } } catch { Say "   (skipped judging $($job[0]): $(Get-Friendly $_))" 'DarkYellow'; Write-Log 'JUDGE' "$($job[0]) :: $($_.Exception.Message)"; $script:D.Skipped += $job[0] }
        if (Test-Stop) { Save-Cache; return (Stop-Scan) } }
    $all = New-Object System.Collections.ArrayList; foreach ($d in $script:D.DriverItems) { [void]$all.Add($d) }; foreach ($x in $extra) { [void]$all.Add($x) }
    $script:Items = @($all); Assign-Owners $script:Items; $script:D.Counts.Driver = @($script:D.DriverItems).Count
    $script:Lineage = [PSCustomObject]@{ Programs=@($script:D.Programs); Setup=@($script:D.Setup); Usb=@($script:D.Usb); Prefetch=@($script:D.Prefetch); Ev=@($script:D.All7045) }
    Save-Scan; Save-Cache; Write-Reports
    $script:S.Scan = @{ Status='complete'; Started=$script:S.Scan.Started; Finished=(Get-Date).ToUniversalTime().ToString('u'); Count=@($script:Items).Count }
    # an answer given when something looked fine must be asked again if it now looks worse; and old answers for vanished things are kept (harmless)
    Save-State; Say ''; Say 'Finished checking.' 'Green'
    if (@($script:D.Skipped | Where-Object { $_ }).Count) { Say "Some parts could not be checked: $((@($script:D.Skipped) | Select-Object -Unique) -join ', '). Details are in errors.log." 'DarkYellow' }
    return $true }
function Stop-Scan {
    $script:S.Scan.Status = 'interrupted'; Save-State; $script:StopRequested = $false
    Say ''; Say 'Paused safely. Nothing is lost - run "Check my computer" again and it carries on where it stopped.' 'Yellow'; return $false }

# ================================================================== ANSWERS + CARDS
function Get-Answer($item) {
    $a = $script:S.Answers[$item.Key]; if (-not $a) { return $null }
    if ($a.Answer -eq 'mine' -and (Level-Rank $item.Level) -gt (Level-Rank $a.Level)) { return $null }     # it looks worse than when you answered: ask again
    return $a }
function Record-Answer($card,[string]$answer,[string]$note='',[string]$source='') {
    foreach ($it in $card.Items) { $script:S.Answers[$it.Key] = @{ Answer=$answer; Time=(Get-Date).ToUniversalTime().ToString('u'); Name=$it.Label; Kind=$it.Kind; Level=$it.Level; Note=$note; Source=$source } }
    Save-State }
function Build-Cards([string]$filter) {
    $groups = [ordered]@{}
    foreach ($it in @($script:Items)) {
        if ($it.Level -eq 'OK') { continue }
        $a = Get-Answer $it; $state = if ($a) { $a.Answer } else { 'todo' }
        if ($filter -eq 'todo' -and $state -ne 'todo') { continue }
        if ($filter -eq 'unsure' -and $state -ne 'unsure') { continue }
        if ($filter -eq 'answered' -and $state -eq 'todo') { continue }
        $gk = if ($it.Kind -eq 'Driver') { "D|$($it.Owner)|$state" } else { "$($it.Key)|$state" }
        if (-not $groups.Contains($gk)) { $groups[$gk] = New-Object System.Collections.ArrayList }; [void]$groups[$gk].Add($it) }
    $cards = foreach ($g in $groups.Keys) { $its = @($groups[$g]); $worst = ($its | Sort-Object { - (Level-Rank $_.Level) } | Select-Object -First 1).Level
        $a = Get-Answer $its[0]
        [PSCustomObject]@{ Id=(Get-StrHash (($its | ForEach-Object { $_.Key }) -join '|')); Kind=$its[0].Kind; Owner=$its[0].Owner; Level=$worst; Items=$its; Answer=$(if ($a) { $a.Answer } else { '' }); Followup=$(if ($its | Where-Object { $_.Followup }) { 'source' } else { '' }) } }
    return @($cards | Sort-Object @{ Expression={ - (Level-Rank $_.Level) } }, @{ Expression={ - (($_.Items | Measure-Object Score -Maximum).Maximum) } }, Owner) }   # worst first
function Get-CardTitle($card) {
    $it = $card.Items[0]
    if ($card.Kind -eq 'Driver') { $cnt = $card.Items.Count; if ($cnt -eq 1) { return $it.Label } else { return "$($card.Owner)  ($cnt files)" } }
    return $it.Label }
function Get-SameDayPrograms($when) {
    if (-not $when -or -not $script:Lineage) { return @() }
    $day = ([datetime]$when).ToLocalTime().Date
    return @($script:Lineage.Programs | Where-Object { $_.InstallDate -and ([Math]::Abs((([datetime]$_.InstallDate).Date - $day).TotalDays) -le 1) } | ForEach-Object { $_.Name } | Select-Object -First 3) }
function Show-Card($card,[int]$n,[int]$total) {
    Clear-Screen
    Out-Line "Question $n of $total" 'Gray'; Out-Tag $card.Level ''; Say-Rule
    $it = $card.Items[0]
    Say (Get-CardTitle $card) 'White'
    $kinds = @($card.Items | ForEach-Object { $_.What } | Group-Object | Sort-Object Count -Descending | Select-Object -First 1)
    if ($kinds) { Say $kinds[0].Name 'Gray' 2 }
    Say ''; Say 'Why I am asking:' 'White'
    $why = @(); foreach ($x in $card.Items) { foreach ($f in (Get-WhyList $x 4)) { $why += $f } }
    $seen = @{}; $shown = 0
    foreach ($f in ($why | Sort-Object { - (Level-Rank $_.Sev) }, { -$_.Pts })) { if ($seen.ContainsKey($f.Code)) { continue }; $seen[$f.Code] = 1; if ($shown -ge 4) { continue }; $shown++
        Say "* $($f.Plain)" $(if ($f.Sev -eq 'BAD') { 'Red' } else { 'Yellow' }) 2 }
    $more = $seen.Count - $shown; if ($more -gt 0) { Say "(+$more more - press D for details)" 'DarkGray' 2 }
    $good = @($card.Items | Where-Object { $_.Good } | Select-Object -First 1); if ($good) { Say "Also: $($good[0].Good)" 'Green' 2 }
    Say ''
    $when = ($card.Items | Where-Object { $_.InstallTime } | Sort-Object InstallTime | Select-Object -First 1)
    if ($when) { Say "Added:   $(Fmt-When $when.InstallTime)" 'Gray'; $sd = Get-SameDayPrograms $when.InstallTime; if ($sd.Count) { Say "Same day you installed: $($sd -join ', ')" 'Gray' } }
    $fr = ($card.Items | Where-Object { $_.From } | Select-Object -First 1); if ($fr -and $card.Kind -ne 'Program') { Say "From:    $($fr.From)" 'Gray' }
    $wh = ($card.Items | Where-Object { $_.Who } | Select-Object -First 1); if ($wh) { Say "Set up by account: $($wh.Who)" 'Gray' }
    Say ''; Say-Rule
    Say $it.Q 'White'
    if ($card.Answer) { Say "Your answer so far: $(Answer-Words $card.Answer)" 'Cyan' }
    Out-Line "  1 = $($it.QYes)" 'Green'; Out-Line "  2 = $($it.QNo)" 'Red'; Out-Line '  3 = Not sure' 'Yellow'
    Out-Line '  D = more details    B = back    M = main menu' 'DarkGray' }
function Answer-Words([string]$a) { switch ($a) { 'mine' { return 'Yes, mine / expected' } 'notmine' { return 'No - not mine' } 'unsure' { return 'Not sure' } default { return $a } } }
function Show-Details($card) {
    Clear-Screen; Out-Line "Details: $(Get-CardTitle $card)" 'Cyan'; Say-Rule
    foreach ($it in $card.Items) {
        Say $it.Label 'White'
        foreach ($f in $it.Findings) { Say ("[{0}] {1}  ({2}, +{3})" -f $f.Sev,$f.Plain,$f.Code,$f.Pts) $(if ($f.Sev -eq 'BAD') { 'Red' } elseif ($f.Sev -eq 'ASK') { 'Yellow' } elseif ($f.Sev -eq 'OK') { 'Green' } else { 'Gray' }) 2
            if ($f.Tech) { Say "($($f.Tech))" 'DarkGray' 6 } }
        foreach ($t in $it.Tech) { Say $t 'DarkGray' 2 }
        if ($it.Extra -like 'manual:*') { Say $it.Extra 'Yellow' 2 }
        $ctx = Get-Context $it; foreach ($c in $ctx) { Say $c 'DarkGray' 2 }
        Say '' }
    $name = "card_$($card.Id).txt"; try { $path = Join-Path (Join-Path $Out 'dossiers') $name
        (@("Details: $(Get-CardTitle $card)") + @($card.Items | ForEach-Object { $_.Label; $_.Findings | ForEach-Object { "  [$($_.Sev)] $($_.Plain) ($($_.Code); $($_.Tech))" }; $_.Tech | ForEach-Object { "  $_" } })) | Set-Content $path; Say "(saved as $path)" 'DarkGray' } catch {}
    Wait-Enter 'Press Enter to go back to the question...' }
function Get-Context($it) {         # what else happened within 10 minutes of this thing appearing
    $res = @(); if (-not $it.InstallTime -or -not $script:Lineage) { return $res }
    $t = ([datetime]$it.InstallTime).ToUniversalTime(); $w = 10
    $near = { param($x) $x -and ([Math]::Abs((([datetime]$x).ToUniversalTime() - $t).TotalMinutes) -le $w) }
    foreach ($s in @($script:Lineage.Setup | Where-Object { & $near $_.Time } | Select-Object -First 5)) { $res += "around then: driver install '$($s.Title)' $($s.Oem) $($s.Src)" }
    foreach ($u in @($script:Lineage.Usb | Where-Object { & $near $_.Time } | Select-Object -First 5)) { $res += "around then: USB device $($u.Dev) $($u.Desc)" }
    foreach ($p in @($script:Lineage.Prefetch | Where-Object { & $near $_.Time } | Select-Object -First 8)) { $res += "around then: program ran $($p.Name)" }
    foreach ($e in @($script:Lineage.Ev | Where-Object { & $near $_.Time } | Select-Object -First 5)) { $res += "around then: service installed $($e.Service) by $($e.Account)" }
    return $res }
function Ask-Source($card) {
    $b = ($card.Items | Where-Object { $_.Brand } | Select-Object -First 1); $bn = if ($b) { $b.Brand } else { 'the real maker' }
    Say ''; Say "This is the important one. Where did you get it?" 'White'
    Out-Line "  1 = From the company's own website or the Microsoft/app store" 'Green'; Out-Line '  2 = Somewhere else (an ad, search result, email, link, pop-up, a friend)' 'Red'; Out-Line '  3 = Not sure' 'Yellow'
    $k = Ask-Key '' @('1','2','3','M')
    if ($k -eq 'M') { return 'menu' }
    if ($k -eq '1') { Say "Real $bn software is signed by $bn - and this is not. Even from the official place, that is a red flag (the download may have been swapped)." 'Yellow' }
    else { Say 'That is exactly how look-alike software gets onto a PC.' 'Yellow' }
    Say 'My advice: remove it, then reinstall from the official website typed in yourself.' 'White'
    Out-Line '  1 = Remove it (safe copy first, I will guide you)' 'Green'; Out-Line '  2 = Keep it anyway' 'Red'; Out-Line '  3 = Decide later' 'Yellow'
    $k2 = Ask-Key '' @('1','2','3','M')
    switch ($k2) { '1' { Record-Answer $card 'notmine' 'lookalike: remove and reinstall' $k; return 'next' } '2' { Record-Answer $card 'mine' 'lookalike: kept anyway' $k; return 'next' } '3' { Record-Answer $card 'unsure' 'lookalike: decide later' $k; return 'next' } default { return 'menu' } } }
# returns 'next' | 'back' | 'menu'
function Ask-Card($card,[int]$n,[int]$total) {
    while ($true) {
        Show-Card $card $n $total
        $valid = @('1','2','3','D','B','M','N'); $def = if ($card.Answer) { 'N' } else { '' }
        $k = Ask-Key '' $valid $def
        switch ($k) {
            'D' { Show-Details $card }
            'B' { return 'back' }
            'M' { return 'menu' }
            'N' { return 'next' }
            '1' { if ($card.Followup -eq 'source') { $r = Ask-Source $card; if ($r -eq 'menu') { return 'menu' }; return 'next' }      # look-alikes: ask WHERE it came from instead
                  if ($card.Level -eq 'BAD') { Say ''; Say 'Careful: this one looks WRONG. Even if you did install it, it could be a fake or something abused against you.' 'Red'
                        if (-not (Confirm-YesNo 'Keep it anyway?' 'N')) { continue } }
                  Record-Answer $card 'mine'; return 'next' }
            '2' { Record-Answer $card 'notmine'; return 'next' }
            '3' { Record-Answer $card 'unsure'; return 'next' } } } }
function Start-Review([string]$filter='todo') {
    $script:StopRequested = $false
    $cards = @(Build-Cards $filter)
    if (-not $cards.Count) { Say 'Nothing to ask - everything is either normal or already answered.' 'Green'; return 'done' }
    $i = 0
    while ($i -lt $cards.Count) {
        $r = Ask-Card $cards[$i] ($i+1) $cards.Count
        if ($r -eq 'menu') { return 'menu' }
        if ($r -eq 'back') { if ($i -gt 0) { $i-- } } else { $i++ } }
    return 'done' }
function Show-Answers {
    $page = 0
    while ($true) {
        $cards = @(Build-Cards 'answered'); Clear-Screen; Show-Banner 'Your answers (press a number to change one)'
        if (-not $cards.Count) { Say 'You have not answered anything yet.' 'Gray'; Wait-Enter; return }
        $per = 9; $pages = [int][Math]::Ceiling($cards.Count / $per); if ($page -ge $pages) { $page = $pages - 1 }
        $slice = @($cards | Select-Object -Skip ($page*$per) -First $per); $k = 0
        foreach ($c in $slice) { $k++; $col = switch ($c.Answer) { 'mine' { 'Green' } 'notmine' { 'Red' } default { 'Yellow' } }
            Out-Line ("  {0}. [{1,-9}] {2}" -f $k,(Answer-Words $c.Answer).Split(',')[0].Split('-')[0].Trim(),(Get-CardTitle $c)) $col }
        Say ''; Out-Line "  Page $($page+1) of $pages    N = next page   P = previous page   M = main menu" 'DarkGray'
        $valid = @('M','N','P') + @(1..$slice.Count | ForEach-Object { "$_" }); $key = Ask-Key '' $valid 'M'
        switch ($key) { 'M' { return } 'N' { if ($page -lt $pages-1) { $page++ } } 'P' { if ($page -gt 0) { $page-- } }
            default { $c = $slice[[int]$key - 1]; $r = Ask-Card $c 1 1; if ($r -eq 'menu') { return } } } } }

# ================================================================== FIX: plan -> preview -> journaled, verified, undoable actions
function Test-ActionDone([string]$key) { $a = $script:S.Actions[$key]; return [bool]($a -and $a.Status -eq 'done') }
function Get-InterruptedKeys {
    $last = @{}; foreach ($j in $script:S.Journal) { $last[$j.Key] = $j.Step }
    return @($last.Keys | Where-Object { $last[$_] -eq 'start' }) }
function New-PlanEntry($it,[string]$type,[string]$text,[bool]$manual=$false,[string]$skip='') {
    return [PSCustomObject]@{ Item=$it; Type=$type; Key="$($it.Key)|$type"; Text=$text; Manual=$manual; Skip=$skip } }
function Get-ApplyPlan {
    $plan = New-Object System.Collections.ArrayList
    foreach ($it in @($script:Items)) {
        $a = Get-Answer $it; if (-not $a -or $a.Answer -ne 'notmine') { continue }
        switch ($it.Kind) {
            'Driver' {
                $leaf = if ($it.Path) { (Get-Leaf $it.Path) } else { $it.Name }
                if ($it.Path -and (Test-Path -LiteralPath $it.Path -ErrorAction SilentlyContinue)) { [void]$plan.Add((New-PlanEntry $it 'Quarantine' "Make a safe, checked copy of '$leaf' in $Quarantine")) }
                if ($it.Svc) {
                    $cur = $null; try { $cur = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($it.Svc)" -ErrorAction Stop).Start } catch {}
                    if ($cur -eq 4) { [void]$plan.Add((New-PlanEntry $it 'Disable' "'$leaf' is already switched off" $false 'already switched off')) }
                    elseif ($cur -in 0,1) { [void]$plan.Add((New-PlanEntry $it 'Manual' "'$leaf' starts very early when the PC boots. Switching it off from inside Windows could stop the PC from starting, so I only made the safe copy. Next step: from Safe Mode or a Windows recovery disk, or ask a technician to disable the '$($it.Svc)' service." $true)) }
                    elseif ($null -ne $cur) { [void]$plan.Add((New-PlanEntry $it 'Disable' "Switch OFF the '$($it.Svc)' service so '$leaf' stops loading (reversible)")) } } }
            'Cert' { $why = Test-CertNeeded $it
                if ($why) { [void]$plan.Add((New-PlanEntry $it 'CertRemove' "Remove the certificate '$($it.Name)'" $false "not removed: $why")) }
                else { [void]$plan.Add((New-PlanEntry $it 'CertRemove' "Save a copy of the certificate '$($it.Name)' then stop trusting it ($($it.Store))$(if ($it.Store -like 'CurrentUser*') { ' - Windows may pop up a window asking you to confirm' })")) } }
            'Program' { [void]$plan.Add((New-PlanEntry $it 'Manual' "Uninstall '$($it.Name)': Settings > Apps > Installed apps > find it > Uninstall. (I will open that page for you.) Then, if you still need it, reinstall from the company's real website that you type in yourself." $true)) }
            default {
                if ($it.Fix) {
                    switch ($it.Fix.Type) {
                        'DnsReset'     { [void]$plan.Add((New-PlanEntry $it 'DnsReset' "Put website-lookup (DNS) settings back to AUTOMATIC on '$($it.Name)' (old values saved for undo)")) }
                        'InetProxyOff' { [void]$plan.Add((New-PlanEntry $it 'InetProxyOff' "Switch OFF the web proxy for this user (old values saved for undo)")) }
                        'WinHttpReset' { [void]$plan.Add((New-PlanEntry $it 'WinHttpReset' "Remove the system-wide proxy (old value saved for undo)")) } } }
                else { $txt = if ($it.Extra -like 'manual:*') { $it.Extra.Substring(7).Trim() } elseif ($it.Path) { "Close and remove the program '$((Get-Leaf $it.Path))': Task Manager > Details > find it > End task, then uninstall it in Settings > Apps." } else { "Change this yourself in Windows Settings; I do not change it automatically: $($it.Label)" }
                       [void]$plan.Add((New-PlanEntry $it 'Manual' $txt $true)) } } } }
    return @($plan) }
function Get-PendingCount { $n = 0; foreach ($p in @(Get-ApplyPlan)) { if (-not $p.Manual -and -not $p.Skip -and -not (Test-ActionDone $p.Key)) { $n++ } }; return $n }

function Do-Quarantine($it) {
    $src = $it.Path; if (-not (Test-Path -LiteralPath $src)) { throw "the file is gone: $src" }
    $hash = (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash.ToLower()
    $dest = Join-Path $Quarantine ('{0}_{1}' -f $hash.Substring(0,12),(Get-Leaf $src))
    $have = (Test-Path -LiteralPath $dest) -and ((Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLower() -eq $hash)
    if (-not $have) { $tmp = "$dest.part"; Copy-Item -LiteralPath $src -Destination $tmp -Force
        if ((Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash.ToLower() -ne $hash) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue; throw 'the copy did not match the original (disk problem?)' }
        Move-Item -LiteralPath $tmp -Destination $dest -Force }
    $man = Join-Path $Quarantine 'MANIFEST.csv'
    if (-not (Test-Path -LiteralPath $man)) { 'Time,Name,Original,Copy,SHA256' | Set-Content $man }
    if (-not (Select-String -LiteralPath $man -Pattern $hash -Quiet)) { ('{0},"{1}","{2}","{3}",{4}' -f (Get-Date).ToString('s'),$it.Name,$src,$dest,$hash) | Add-Content $man }
    return @{ Detail="verified copy: $dest"; Backup=$dest } }
function Do-Disable($it,$prevRec) {
    $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$($it.Svc)"; $cur = [int](Get-ItemProperty $k -ErrorAction Stop).Start
    if ($cur -eq 4) { return @{ Detail='already off'; Prev=$(if ($prevRec -and $null -ne $prevRec.Prev) { $prevRec.Prev } else { $null }) } }
    Set-ItemProperty -Path $k -Name Start -Value 4 -Type DWord
    if ([int](Get-ItemProperty $k).Start -ne 4) { throw 'Windows did not accept the change' }
    return @{ Detail="switched off (was start-type $cur)"; Prev=$cur } }
function Do-DnsReset($it) {
    $prev = @(); foreach ($t in $it.Fix.Targets) { $prev += @{ IfIndex=$t.IfIndex; Family=$t.Family; Prev=@($t.Prev) } }
    foreach ($idx in (@($it.Fix.Targets | ForEach-Object { $_.IfIndex }) | Select-Object -Unique)) { Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses }
    foreach ($t in $it.Fix.Targets) { $fam = if ($t.Family -eq 23) { 'Tcpip6' } else { 'Tcpip' }
        $v = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$fam\Parameters\Interfaces\$($t.Guid)" -ErrorAction SilentlyContinue).NameServer
        if ($v) { throw "DNS on '$($t.Alias)' still shows a hand-set value ($v)" } }
    return @{ Detail='DNS set to automatic'; Prev=$prev } }
function Do-InetProxyOff($it) {
    $f = $it.Fix; $p = Get-ItemProperty $f.Path -ErrorAction Stop
    Set-ItemProperty -Path $f.Path -Name ProxyEnable -Value 0 -Type DWord
    if ($f.PrevPac) { Remove-ItemProperty -Path $f.Path -Name AutoConfigURL -ErrorAction SilentlyContinue }
    $q = Get-ItemProperty $f.Path; if ($q.ProxyEnable -ne 0 -or $q.AutoConfigURL) { throw 'the proxy setting did not change' }
    return @{ Detail='proxy switched off'; Prev=@{ Path=$f.Path; Enable=$f.PrevEnable; Server=$f.PrevServer; Pac=$f.PrevPac } } }
function Do-WinHttpReset($it) {
    [void](netsh winhttp reset proxy 2>&1); $o = (netsh winhttp show proxy 2>&1) -join ' '
    if ($o -notmatch 'Direct access') { throw 'the system proxy is still set' }
    return @{ Detail='system proxy removed'; Prev=@{ Server=$it.Fix.PrevServer; Bypass=$it.Fix.PrevBypass } } }
function Do-CertRemove($it) {
    $thumb = $it.Fix.Thumb; $path = 'Cert:\' + $it.Fix.Store + '\' + $thumb
    $c = Get-Item -LiteralPath $path -ErrorAction Stop
    $dir = Join-Path $Quarantine 'certs'; New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $bk = Join-Path $dir ("{0}_{1}.cer" -f $thumb,($it.Fix.Store -replace '\\','-'))
    if (-not (Test-Path -LiteralPath $bk)) { [IO.File]::WriteAllBytes($bk,$c.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert)) }
    $chk = New-Object Security.Cryptography.X509Certificates.X509Certificate2($bk)
    if ($chk.Thumbprint -ne $thumb) { throw 'the saved copy of the certificate does not match' }
    Remove-Item -LiteralPath $path -Force
    if (Test-Path -LiteralPath $path) { throw 'Windows still trusts the certificate' }
    return @{ Detail="saved to $bk, then removed from $($it.Fix.Store)"; Backup=$bk; Prev=@{ Store=$it.Fix.Store; File=$bk } } }

function Invoke-PlanEntry($e) {
    $k = $e.Key; $it = $e.Item; $old = $script:S.Actions[$k]
    Add-Journal $k 'start' $e.Type
    try {
        $r = switch ($e.Type) { 'Quarantine' { Do-Quarantine $it } 'Disable' { Do-Disable $it $old } 'DnsReset' { Do-DnsReset $it } 'InetProxyOff' { Do-InetProxyOff $it } 'WinHttpReset' { Do-WinHttpReset $it } 'CertRemove' { Do-CertRemove $it } }
        $prev = $r.Prev; if ($old -and $old.Status -eq 'undone') { $old = $null }
        if ($old -and $null -ne $old.Prev -and $null -eq $prev) { $prev = $old.Prev }          # never lose the first-ever original value
        $script:S.Actions[$k] = @{ Type=$e.Type; ItemKey=$it.Key; Name=$it.Label; Status='done'; Time=(Get-Date).ToUniversalTime().ToString('u'); Detail=$r.Detail; Prev=$prev; Backup=$r.Backup; Svc=$it.Svc }
        Add-Journal $k 'done' $r.Detail; return @{ Ok=$true; Detail=$r.Detail }
    } catch { $f = Get-Friendly $_; Write-Log 'APPLY' "$k :: $($_.Exception.Message)"
        $script:S.Actions[$k] = @{ Type=$e.Type; ItemKey=$it.Key; Name=$it.Label; Status='error'; Time=(Get-Date).ToUniversalTime().ToString('u'); Detail=$f; Prev=$(if ($old) { $old.Prev } else { $null }); Backup='' }
        Add-Journal $k 'error' $f; return @{ Ok=$false; Detail=$f } } }

function Start-Apply {
    Clear-Screen; Show-Banner 'Fix what you said is not yours'
    $script:StopRequested = $false
    $int = @(Get-InterruptedKeys); if ($int.Count) { Say "A fix was interrupted last time ($($int.Count) step(s)). It is safe: I will check each one and finish it properly." 'Yellow'; Say '' }
    $plan = @(Get-ApplyPlan)
    if (-not $plan.Count) { Say 'Nothing is waiting. (Fixes only happen for things you answered "No - not mine".)' 'Green'; Wait-Enter; return }
    $todo = @($plan | Where-Object { -not $_.Manual -and -not $_.Skip -and -not (Test-ActionDone $_.Key) }); $manual = @($plan | Where-Object { $_.Manual }); $skip = @($plan | Where-Object { $_.Skip })
    $done = @($plan | Where-Object { -not $_.Manual -and -not $_.Skip -and (Test-ActionDone $_.Key) })
    if ($todo.Count) { Say 'Here is exactly what I will do. NOTHING is deleted, and every step can be undone:' 'White'; foreach ($e in $todo) { Say "* $($e.Text)" 'Green' 2 }; Say '' }
    foreach ($e in $skip) { Say "[skipped] $($e.Text) - $($e.Skip)" 'DarkYellow' 2 }
    if ($done.Count) { Say "Already done earlier: $($done.Count) step(s)." 'Gray' }
    if ($manual.Count) { Say ''; Say 'You will need to do these yourself (I cannot do them safely):' 'Yellow'; foreach ($e in $manual) { Say "* $($e.Text)" 'Yellow' 2 } }
    if ($todo.Count) {
        Say ''; if (-not $Yes) { if (-not (Confirm-YesNo 'Go ahead?' 'N')) { Say 'OK - nothing was changed.' 'Gray'; Wait-Enter; return } }
        $ok = 0; $bad = 0
        foreach ($e in $todo) {
            if (Test-Stop) { Say 'Stopped safely between steps. Run Fix again to finish the rest.' 'Yellow'; $script:StopRequested = $false; break }
            $r = Invoke-PlanEntry $e
            if ($r.Ok) { $ok++; Out-Line "  [OK]     $($e.Text)" 'Green'; Say $r.Detail 'DarkGray' 11 } else { $bad++; Out-Line "  [FAILED] $($e.Text)" 'Red'; Say $r.Detail 'Yellow' 11 } }
        Say ''; Say "Finished: $ok done, $bad failed." $(if ($bad) { 'Yellow' } else { 'Green' })
        if ($bad) { Say 'Failed steps are remembered; fix the cause (see message) and choose Fix again - it picks up only what is left.' 'Yellow' }
        Say 'Restart the PC for driver changes to take full effect, then run the check again to confirm.' 'White' }
    if (@($manual | Where-Object { $_.Item.Kind -eq 'Program' }).Count -and $script:Interactive) { if (Confirm-YesNo 'Open the Windows page for uninstalling programs now?' 'Y') { try { Start-Process 'ms-settings:appsfeatures' } catch {} } }
    Wait-Enter }
function Start-Undo {
    Clear-Screen; Show-Banner 'Undo changes'
    $acts = @($script:S.Actions.Keys | Where-Object { $script:S.Actions[$_].Status -eq 'done' -and $script:S.Actions[$_].Type -in 'Disable','DnsReset','InetProxyOff','WinHttpReset','CertRemove' })
    if (-not $acts.Count) { Say 'There is nothing to undo. (Safe copies are never deleted - they stay in the safe box.)' 'Gray'; Wait-Enter; return }
    Say 'I can put these back exactly as they were:' 'White'; foreach ($k in $acts) { Say "* $($script:S.Actions[$k].Type): $($script:S.Actions[$k].Name)" 'Green' 2 }
    if (-not $Yes) { if (-not (Confirm-YesNo 'Undo all of them?' 'N')) { return } }
    foreach ($k in $acts) { $a = $script:S.Actions[$k]; Add-Journal $k 'start' "undo $($a.Type)"
        try {
            switch ($a.Type) {
                'Disable' { if ($null -ne $a.Prev -and $a.Svc) { Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$($a.Svc)" -Name Start -Value ([int]$a.Prev) -Type DWord } }
                'DnsReset' { $byIf = @{}; foreach ($p in @($a.Prev)) { if (-not $byIf.ContainsKey([int]$p.IfIndex)) { $byIf[[int]$p.IfIndex] = @() }; $byIf[[int]$p.IfIndex] += @($p.Prev) }
                             foreach ($i2 in $byIf.Keys) { $addr = @($byIf[$i2] | Where-Object { $_ }); if ($addr.Count) { Set-DnsClientServerAddress -InterfaceIndex $i2 -ServerAddresses $addr } } }
                'InetProxyOff' { $p = $a.Prev; Set-ItemProperty -Path $p.Path -Name ProxyEnable -Value ([int]$p.Enable) -Type DWord; if ($p.Pac) { Set-ItemProperty -Path $p.Path -Name AutoConfigURL -Value $p.Pac } }
                'WinHttpReset' { $p = $a.Prev; if ($p.Bypass) { [void](netsh winhttp set proxy proxy-server="$($p.Server)" bypass-list="$($p.Bypass)") } else { [void](netsh winhttp set proxy proxy-server="$($p.Server)") } }
                'CertRemove' { $p = $a.Prev; $parts = $p.Store -split '\\'; $loc = [Security.Cryptography.X509Certificates.StoreLocation]$parts[0]
                               $st = New-Object Security.Cryptography.X509Certificates.X509Store($parts[1],$loc); $st.Open('ReadWrite'); try { $st.Add((New-Object Security.Cryptography.X509Certificates.X509Certificate2($p.File))) } finally { $st.Close() } } }
            $a.Status = 'undone'; $a.Time = (Get-Date).ToUniversalTime().ToString('u'); Add-Journal $k 'done' 'undone'; $ik = $a.ItemKey; if ($ik) { [void]$script:S.Answers.Remove($ik) }
            Out-Line "  [OK] put back: $($a.Name)" 'Green'
        } catch { Out-Line "  [FAILED] $($a.Name): $(Get-Friendly $_)" 'Red'; Write-Log 'UNDO' "$k :: $($_.Exception.Message)"; Add-Journal $k 'error' (Get-Friendly $_) } }
    Save-State; Say ''; Say 'Those items will be asked about again next time. Run the check to see the current picture.' 'Gray'; Wait-Enter }

# ================================================================== REPORTS (plain English first, nerd data second)
function Esc-Html([string]$s) { return [System.Net.WebUtility]::HtmlEncode($s) }
function Get-Counts {
    $it = @($script:Items); $c = $script:D.Counts; if (-not $c) { $c = @{} }
    $bad = @($it | Where-Object { $_.Level -eq 'BAD' }).Count; $ask = @($it | Where-Object { $_.Level -eq 'ASK' }).Count
    $okDrv = @($it | Where-Object { $_.Kind -eq 'Driver' -and $_.Level -eq 'OK' }).Count
    $nonOkOther = @($it | Where-Object { $_.Kind -ne 'Driver' -and $_.Level -ne 'OK' }).Count
    $extraOk = 0; foreach ($k in 'Cert','Adapter','Program') { if ($c.ContainsKey($k)) { $extraOk += [int]$c[$k] } }
    $ok = $okDrv + [Math]::Max(0,$extraOk - $nonOkOther)
    $todo = @(Build-Cards 'todo').Count; $unsure = @(Build-Cards 'unsure').Count
    return [PSCustomObject]@{ Bad=$bad; Ask=$ask; Ok=$ok; Todo=$todo; Unsure=$unsure; Drivers=[int]$c.Driver; Certs=[int]$c.Cert; Adapters=[int]$c.Adapter; Programs=[int]$c.Program } }
function Write-Reports {
    try {
        $it = @($script:Items); $cn = Get-Counts
        # CSVs for people who like spreadsheets
        $it | Where-Object { $_.Kind -eq 'Driver' } | Sort-Object Score -Descending | ForEach-Object {
            $a = Get-Answer $_; [PSCustomObject]@{ Level=$_.Level; Score=$_.Score; Name=$_.Name; Owner=$_.Owner; Plain=((Get-WhyList $_ 3 | ForEach-Object { $_.Plain }) -join ' | '); Codes=(($_.Findings | ForEach-Object { $_.Code }) -join ';')
                State=$_.State; Start=$_.Start; Signer=$_.Signer; SigStatus=$_.SigStatus; Company=$_.Company; Dir=$_.Dir; SHA256=$_.SHA256; Svc=$_.Svc; Pkg=$_.Pkg; Provider=$_.Provider; Class=$_.Class
                Imports=$_.Imports; InstallTime=$_.InstallTime; Installer=$_.Who; SourceInf=$_.SourceInf; Evidence=$_.Evidence; Answer=$(if ($a) { $a.Answer } else { '' }) } } | Export-Csv -LiteralPath (Join-Path $Out 'all_pokemon.csv') -NoTypeInformation -Encoding UTF8
        $it | Sort-Object { - (Level-Rank $_.Level) } | ForEach-Object { $a = Get-Answer $_
            [PSCustomObject]@{ Level=$_.Level; Kind=$_.Kind; Label=$_.Label; Owner=$_.Owner; Plain=((Get-WhyList $_ 6 | ForEach-Object { $_.Plain }) -join ' | '); Codes=(($_.Findings | ForEach-Object { $_.Code }) -join ';'); Answer=$(if ($a) { $a.Answer } else { '' }); Key=$_.Key } } | Export-Csv -LiteralPath (Join-Path $Out 'findings.csv') -NoTypeInformation -Encoding UTF8
        # text report
        $t = New-Object System.Collections.Generic.List[string]
        $t.Add("POKEHUNT REPORT   $((Get-Date).ToString('f'))   (PC: $env:COMPUTERNAME)"); $t.Add('')
        $t.Add("Normal: $($cn.Ok)    Need a look: $($cn.Ask)    Look wrong: $($cn.Bad)    Still to answer: $($cn.Todo)"); $t.Add('')
        foreach ($lvl in 'BAD','ASK') { $cards = @(Build-Cards 'all' | Where-Object { $_.Level -eq $lvl }); if (-not $cards.Count) { continue }
            $t.Add($(if ($lvl -eq 'BAD') { '=== LOOKS WRONG ===' } else { '=== NEEDS A LOOK ===' }))
            foreach ($c in $cards) { $t.Add("* $(Get-CardTitle $c)   [answer: $(if ($c.Answer) { Answer-Words $c.Answer } else { 'not yet' })]"); $t.Add("    $($c.Items[0].What)")
                foreach ($f in (Get-WhyList $c.Items[0] 3)) { $t.Add("    - $($f.Plain)") }; $t.Add('') } }
        if ($script:D.AdapterRows) { $t.Add('=== NETWORK ADAPTERS ==='); foreach ($r in $script:D.AdapterRows) { $t.Add(("[{0}] {1} ({2}, {3}) driver {4} / maker {5} / DNS {6}" -f $r.Level,$r.Name,$r.Type,$r.Status,$r.Driver,$r.Maker,$r.Dns)) } }
        Set-Content -LiteralPath (Join-Path $Out 'report.txt') -Value $t -Encoding UTF8
        # html report (self-contained, large type, no scripts)
        $h = New-Object System.Text.StringBuilder
        [void]$h.Append('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>PokeHunt report</title><style>')
        [void]$h.Append(':root{color-scheme:light dark;--bg:#fafafa;--fg:#1b1b1b;--card:#fff;--line:#ddd}@media(prefers-color-scheme:dark){:root{--bg:#161616;--fg:#eee;--card:#222;--line:#444}}')
        [void]$h.Append('body{font:19px/1.5 Segoe UI,Arial,sans-serif;background:var(--bg);color:var(--fg);max-width:880px;margin:auto;padding:16px}h1{font-size:1.5em}.tiles{display:flex;gap:10px;flex-wrap:wrap}.tile{flex:1;min-width:150px;padding:12px;border-radius:12px;color:#fff;text-align:center}.tile b{font-size:2em;display:block}')
        [void]$h.Append('.ok{background:#1f7a3a}.ask{background:#a66a00}.bad{background:#b3261e}.card{background:var(--card);border:1px solid var(--line);border-left:10px solid;border-radius:10px;padding:12px 16px;margin:14px 0}.card.bad{border-left-color:#b3261e;color:inherit}.card.ask{border-left-color:#d68a00;color:inherit}')
        [void]$h.Append('.tag{font-weight:700}.small{font-size:.8em;opacity:.75}details{margin-top:8px}code,pre{font-size:.75em;white-space:pre-wrap;word-break:break-all}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--line);padding:6px;text-align:left;font-size:.85em}</style></head><body>')
        [void]$h.Append("<h1>Is something strange on this PC?</h1><p class='small'>Checked $(Esc-Html (Fmt-When $script:ScanTime)) on $(Esc-Html $env:COMPUTERNAME). Nothing was deleted by this report.</p>")
        [void]$h.Append("<div class='tiles'><div class='tile ok'><b>$($cn.Ok)</b>look normal</div><div class='tile ask'><b>$($cn.Ask)</b>need a look</div><div class='tile bad'><b>$($cn.Bad)</b>look wrong</div></div>")
        foreach ($lvl in 'BAD','ASK') { $cards = @(Build-Cards 'all' | Where-Object { $_.Level -eq $lvl }); if (-not $cards.Count) { continue }
            [void]$h.Append("<h2>$(if ($lvl -eq 'BAD') { 'These look WRONG' } else { 'Do you recognize these?' })</h2>")
            foreach ($c in $cards) { $cls = $lvl.ToLower(); [void]$h.Append("<div class='card $cls'><div class='tag'>$(Esc-Html (Get-CardTitle $c))</div><div class='small'>$(Esc-Html $c.Items[0].What)</div><ul>")
                foreach ($f in (Get-WhyList $c.Items[0] 4)) { [void]$h.Append("<li>$(Esc-Html $f.Plain)</li>") }; [void]$h.Append('</ul>')
                if ($c.Answer) { [void]$h.Append("<div>Your answer: <b>$(Esc-Html (Answer-Words $c.Answer))</b></div>") } else { [void]$h.Append('<div>Not answered yet - run PokeHunt and choose "Answer the questions".</div>') }
                [void]$h.Append('<details><summary>Technical details</summary><pre>'); foreach ($x in $c.Items) { [void]$h.Append((Esc-Html ($x.Label + "`n" + (($x.Tech) -join "`n") + "`n" + (($x.Findings | ForEach-Object { "[$($_.Sev)] $($_.Code): $($_.Plain) $($_.Tech)" }) -join "`n") + "`n`n"))) }; [void]$h.Append('</pre></details></div>') } }
        if ($script:D.AdapterRows) { [void]$h.Append('<h2>Network adapters</h2><table><tr><th></th><th>Name</th><th>Type</th><th>Driver / maker</th><th>DNS</th></tr>')
            foreach ($r in $script:D.AdapterRows) { [void]$h.Append("<tr><td>$(if ($r.Level -eq 'OK') { 'OK' } elseif ($r.Level -eq 'ASK') { '?' } else { '!!' })</td><td>$(Esc-Html $r.Name)<br><span class='small'>$(Esc-Html $r.Desc)</span></td><td>$(Esc-Html $r.Type) / $(Esc-Html $r.Status)</td><td>$(Esc-Html $r.Driver) / $(Esc-Html $r.Maker)</td><td>$(Esc-Html $r.Dns)</td></tr>") }; [void]$h.Append('</table>') }
        $okc = @($it | Where-Object { $_.Kind -eq 'Driver' -and $_.Level -eq 'OK' }); [void]$h.Append("<details><summary>$($okc.Count) drivers looked normal (click to list)</summary><ul>")
        foreach ($o in ($okc | Sort-Object Owner | Select-Object -First 400)) { [void]$h.Append("<li>$(Esc-Html $o.Label) <span class='small'>- $(Esc-Html $o.Good)</span></li>") }; [void]$h.Append('</ul></details></body></html>')
        Write-AtomicText (Join-Path $Out 'report.html') $h.ToString()
        # integrity record
        $info = [ordered]@{ Tool="PokeHunt $($script:Version)"; Time=(Get-Date).ToString('o'); Computer=$env:COMPUTERNAME; OS=$env:OS; Counts=$cn }
        ($info | ConvertTo-Json -Depth 4) | Set-Content (Join-Path $Out 'run_info.json')
        Get-ChildItem $Out -File | Where-Object { $_.Name -notmatch '^(state|cache|scan|pokehunt|SHA256SUMS|runlog|session)' -and $_.Name -notmatch '\.(tmp|bak|lock)$' } | ForEach-Object { "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower())  $($_.Name)" } | Set-Content (Join-Path $Out 'SHA256SUMS.txt')
    } catch { Show-Problem 'Could not write the report files.' "Check that $Out is writable and has free space." $_.Exception.Message } }
function Open-Report {
    $p = Join-Path $Out 'report.html'; if (-not (Test-Path -LiteralPath $p)) { Write-Reports }
    Say "Report: $p" 'Cyan'
    try { Start-Process $p } catch { try { Start-Process notepad.exe (Join-Path $Out 'report.txt') } catch { Say "I could not open a window - open the file yourself: $p" 'Yellow' } }
    Wait-Enter }

function Show-Network {
    Clear-Screen; Show-Banner 'Internet & network overview'
    if (-not @($script:D.AdapterRows).Count) { Say 'No network information yet - run "Check my computer" first.' 'Yellow'; Wait-Enter; return }
    Say 'Every network connection this PC has (real, virtual and hidden), with the maker of its driver:' 'Gray'; Say ''
    foreach ($r in $script:D.AdapterRows) { $tag = switch ($r.Level) { 'OK' { '[OK]' } 'ASK' { '[?] ' } default { '[!!]' } }
        Out-Line ("{0} {1,-22} {2,-12} {3}" -f $tag,$r.Name,$r.Type,$r.Status) (Level-Color $r.Level)
        Say "$($r.Desc)  | driver: $($r.Driver) ($($r.Maker))  | DNS: $($r.Dns)" 'DarkGray' 6 }
    $other = @($script:Items | Where-Object { $_.Kind -in 'Setting','Network' -and $_.Level -ne 'OK' -and $_.Key -notlike 'boot:*' })
    Say ''; if ($other.Count) { Say "$(Plural $other.Count 'network item needs' 'network items need') a look (proxies, hosts file, DNS rules, add-ons, local listeners, loopback). They are in the questions." 'Yellow' } else { Say 'No proxy, hosts-file, DNS-rule or loopback problems found.' 'Green' }
    $certs = @($script:Items | Where-Object { $_.Kind -eq 'Cert' -and $_.Level -ne 'OK' }); if ($certs.Count) { Say "$(Plural $certs.Count 'trusted certificate looks' 'trusted certificates look') suspicious." 'Yellow' } else { Say 'No rogue or unexplained trusted certificates found.' 'Green' }
    Wait-Enter }

# ================================================================== RADAR (separate window; watches for NEW changes)
function Start-Radar {
    $script:Interactive = Test-Interactive; try { if ($script:Interactive) { [Console]::TreatControlCAsInput = $true } } catch {}
    $dir = Join-Path (Split-Path $Out -Parent) 'Radar'; New-Item -ItemType Directory -Path $dir -Force | Out-Null; $csv = Join-Path $dir 'radar.csv'
    if (-not (Test-Path -LiteralPath $csv)) { 'Time,Level,Kind,Message' | Set-Content $csv }
    $script:SigEngineOk = $true; $script:Cache = @{}; $script:D = @{ Programs=@(); Skipped=@() }
    $n = @{ Hi=0; Warn=0; Info=0 }
    $emit = { param($lvl,$kind,$msg)
        try { ('{0},{1},{2},"{3}"' -f (Get-Date).ToString('s'),$lvl,$kind,($msg -replace '"','''')) | Add-Content $csv } catch {}
        $n[$(if ($lvl -eq 'HIGH') { 'Hi' } elseif ($lvl -eq 'WARN') { 'Warn' } else { 'Info' })]++
        if ($lvl -eq 'INFO') { return }
        $col = if ($lvl -eq 'HIGH') { 'Red' } else { 'Yellow' }; Out-Line ("{0}  [{1}] {2}" -f (Get-Date).ToString('h:mm:ss tt'),$lvl,$msg) $col
        if ($lvl -eq 'HIGH') { try { [Console]::Beep(880,300) } catch {} } }
    $snap = {
        $s = @{}
        $s.Svc = @{}; try { foreach ($d in (Get-CimInstance Win32_SystemDriver)) { $s.Svc[$d.Name.ToLower()] = [string]$d.PathName } } catch {}
        $s.Sys = @{}; try { foreach ($f in (Get-ChildItem "$env:SystemRoot\System32\drivers" -Filter *.sys -File -ErrorAction Stop)) { $s.Sys[$f.Name.ToLower()] = $f.Length } } catch {}
        $s.Cert = @{}; foreach ($p in 'Cert:\LocalMachine\Root','Cert:\CurrentUser\Root','Cert:\LocalMachine\TrustedPublisher') { try { foreach ($c in (Get-ChildItem $p -ErrorAction Stop)) { $s.Cert["$p\$($c.Thumbprint)"] = $c.Subject } } catch {} }
        $s.Dns = ''; try { $s.Dns = ((Get-DnsClientServerAddress -ErrorAction Stop | Where-Object { $_.ServerAddresses } | Sort-Object InterfaceAlias,AddressFamily | ForEach-Object { "$($_.InterfaceAlias)/$($_.AddressFamily)=$($_.ServerAddresses -join ',')" }) -join ' ; ') } catch {}
        $s.Proxy = ''; try { $ip = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop; $s.Proxy = "enable=$($ip.ProxyEnable) server=$($ip.ProxyServer) pac=$($ip.AutoConfigURL)" } catch {}
        $s.WinHttp = ''; try { $s.WinHttp = ((netsh winhttp show proxy 2>&1) -join ' ') } catch {}
        $s.Hosts = ''; try { $s.Hosts = (Get-FileHash "$env:SystemRoot\System32\drivers\etc\hosts" -Algorithm SHA256).Hash } catch {}
        $s.Nic = @{}; try { foreach ($a in (Get-NetAdapter -IncludeHidden -ErrorAction Stop)) { $s.Nic[[string]$a.InterfaceGuid] = "$($a.Name) | $($a.InterfaceDescription)" } } catch {}
        $s.Listen = @{}; try { foreach ($l in (Get-NetTCPConnection -State Listen -ErrorAction Stop)) { if ($l.OwningProcess -notin 0,4) { $s.Listen["$($l.OwningProcess)|$($l.LocalPort)"] = "$($l.LocalAddress):$($l.LocalPort)" } } } catch {}
        $s }
    Clear-Screen; Show-Banner 'RADAR - watching for new changes'
    Say 'Leave this window open. I only speak up when something NEW appears: a driver, a trusted certificate, DNS/proxy/hosts changes, a new network adapter, or a program starting to listen for connections.' 'Gray'
    Say "Press Q, Esc or Ctrl+C to stop. Everything is logged to $csv" 'Gray'; Say ''
    $base = & $snap; Out-Line "Baseline taken ($($base.Svc.Count) drivers, $($base.Cert.Count) trusted certificates). Watching..." 'Green'
    $tick = 0
    try {
        while (-not (Test-Stop)) {
            Start-Sleep -Seconds 3; $tick++; $cur = & $snap
            foreach ($k in $cur.Svc.Keys) { if (-not $base.Svc.ContainsKey($k)) { $p = Resolve-DrvPath $cur.Svc[$k]; $lvl = 'WARN'; $why = ''
                if ($p) { $f = Get-FileFacts $p; if ($f) { if ($f.SigStatus -eq 'Valid' -and $f.Subject -match 'O=Microsoft') { $lvl = 'INFO' } elseif ($f.SigStatus -ne 'Valid') { $lvl = 'HIGH'; $why = ' - NOT validly signed' } else { $why = " - signed by $(Get-Org $f.Subject)" } } }
                & $emit $lvl 'DRIVER' "A new driver was installed: $k ($p)$why" } }
            foreach ($k in $cur.Sys.Keys) { if (-not $base.Sys.ContainsKey($k)) { & $emit 'WARN' 'FILE' "A new driver file appeared in the Windows drivers folder: $k" } elseif ($base.Sys[$k] -ne $cur.Sys[$k]) { & $emit 'WARN' 'FILE' "A driver file CHANGED size: $k" } }
            foreach ($k in $cur.Cert.Keys) { if (-not $base.Cert.ContainsKey($k)) { $lvl = if ($k -match 'Root') { 'HIGH' } else { 'WARN' }; & $emit $lvl 'CERT' "A new trusted certificate was added ($($k -replace '\\[^\\]+$','')): $($cur.Cert[$k]). If you did not just install antivirus, a VPN or work software, say NO in PokeHunt." } }
            foreach ($k in $base.Cert.Keys) { if (-not $cur.Cert.ContainsKey($k)) { & $emit 'INFO' 'CERT' "A trusted certificate was removed: $($base.Cert[$k])" } }
            if ($cur.Dns -ne $base.Dns) { $lvl = if ($cur.Dns -match '=127\.|=::1|,127\.') { 'HIGH' } else { 'WARN' }; & $emit $lvl 'DNS' "Website-lookup (DNS) settings CHANGED: now $($cur.Dns)" }
            if ($cur.Proxy -ne $base.Proxy) { $lvl = if ($cur.Proxy -match 'enable=1' -or $cur.Proxy -match 'pac=\S') { 'HIGH' } else { 'WARN' }; & $emit $lvl 'PROXY' "The web proxy setting CHANGED: now $($cur.Proxy)" }
            if ($cur.WinHttp -ne $base.WinHttp) { & $emit 'HIGH' 'PROXY' 'The system-wide (WinHTTP) proxy CHANGED.' }
            if ($cur.Hosts -ne $base.Hosts) { & $emit 'WARN' 'HOSTS' "The hosts file CHANGED." }
            foreach ($k in $cur.Nic.Keys) { if (-not $base.Nic.ContainsKey($k)) { & $emit 'WARN' 'NIC' "A new network adapter appeared: $($cur.Nic[$k])" } }
            foreach ($k in $cur.Listen.Keys) { if (-not $base.Listen.ContainsKey($k)) { $pid2 = [int]($k -split '\|')[0]; $pp = ''; try { $pp = (Get-Process -Id $pid2 -ErrorAction Stop).Path } catch {}
                $lvl = 'INFO'; if ($pp) { $f = Get-FileFacts $pp; if ($f -and $f.SigStatus -ne 'Valid') { $lvl = 'HIGH' } elseif ($f -and $f.Subject -notmatch 'O=Microsoft' -and ($cur.Listen[$k] -match ':(53|80|443|1080|3128|8080|8888|9050)$')) { $lvl = 'WARN' } } elseif ($pid2) { $lvl = 'WARN' }
                & $emit $lvl 'LISTEN' "A program started listening for connections: $($cur.Listen[$k]) by $pp" } }
            if (($tick % 10) -eq 0) { try { $b2 = (bcdedit /enum '{current}' 2>&1) -join ' '; if ($script:radarBcd -and $b2 -ne $script:radarBcd) { & $emit 'HIGH' 'BOOT' 'Windows boot/safety settings CHANGED (test mode, debug or integrity checks).' }; $script:radarBcd = $b2 } catch {} }
            $base = $cur } }
    finally { try { [Console]::TreatControlCAsInput = $false } catch {}; Say ''; Say "Radar stopped. Wrote $($n.Hi) HIGH, $($n.Warn) WARN, $($n.Info) quiet events to $csv" 'Cyan' } }
function Get-RadarProc {
    $id = [int]$script:S.RadarPid; if (-not $id) { return $null }
    try { $p = Get-CimInstance Win32_Process -Filter "ProcessId=$id" -ErrorAction Stop; if ($p -and ($p.CommandLine -match 'RadarMode')) { return $p } } catch {}
    return $null }
function Toggle-Radar {
    $p = Get-RadarProc
    if ($p) { if (Confirm-YesNo 'Radar is running in another window. Stop it?' 'Y') { try { Stop-Process -Id $p.ProcessId -Force; $script:S.RadarPid = 0; Save-State; Say 'Radar stopped.' 'Green' } catch { Show-Problem 'Could not stop the radar window.' 'Close that window yourself.' $_.Exception.Message } } return }
    try { $a = @('-NoProfile','-ExecutionPolicy','Bypass','-File',('"{0}"' -f $PSCommandPath),'-RadarMode','-Out',('"{0}"' -f $Out),'-Quarantine',('"{0}"' -f $Quarantine),'-ParentPid',"$PID")
          $proc = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList $a -PassThru; $script:S.RadarPid = $proc.Id; Save-State; Say 'Radar opened in its own window. Leave it open; it shouts only when something NEW appears.' 'Green'; Say 'Use this menu item again to stop it.' 'Gray' }
    catch { Show-Problem 'Could not open the radar window.' 'You can run it yourself:  .\StartPokeHunt.ps1 radar' $_.Exception.Message }
    Wait-Enter }

# ================================================================== LOOK-ALIKE FILE FINDER (string overlap with suspicious drivers)
function Get-FileStrings([string]$path,[long]$max=25MB) {
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    try { $fi = Get-Item -LiteralPath $path -ErrorAction Stop; if ($fi.Length -gt $max) { return ,$set }
          $txt = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($path))
          foreach ($m in [regex]::Matches($txt,'[\x20-\x7E]{8,120}')) { [void]$set.Add($m.Value) } } catch {}
    return ,$set }
function Start-DeepCompare {
    Clear-Screen; Show-Banner 'Find look-alike files'
    $script:StopRequested = $false
    $hot = @($script:Items | Where-Object { $_.Kind -eq 'Driver' -and $_.Level -ne 'OK' -and $_.Path -and (Test-Path -LiteralPath $_.Path) -and -not ((Get-Answer $_) -and (Get-Answer $_).Answer -eq 'mine') })
    $cold = @($script:Items | Where-Object { $_.Kind -eq 'Driver' -and $_.Level -eq 'OK' -and $_.Path -and (Test-Path -LiteralPath $_.Path) } | Select-Object -First 250)
    if (-not $hot.Count) { Say 'No suspicious drivers to compare against - nothing to do.' 'Green'; Wait-Enter; return }
    if ($cold.Count -lt 20) { Say 'Heads-up: I have few clean files to compare with, so results will be noisy. Treat them as leads, not proof.' 'Yellow' }
    Say "Learning the writing inside $(Plural $hot.Count 'suspicious file') (press Esc to stop)..." 'Gray'
    $rare = New-Object 'System.Collections.Generic.HashSet[string]'; foreach ($h in $hot) { foreach ($s in (Get-FileStrings $h.Path)) { [void]$rare.Add($s) } }
    $i = 0; foreach ($c in $cold) { $i++; Show-Progress 'Clean baseline' $i $cold.Count; if (Test-Stop) { Say 'Stopped.' 'Yellow'; return }; $rare.ExceptWith((Get-FileStrings $c.Path 8MB)) }
    Say "$($rare.Count) unusual text snippets identify the suspicious files." 'Gray'
    if ($rare.Count -lt 5) { Say 'They share too little unusual text to compare. Done.' 'Gray'; Wait-Enter; return }
    $hotPaths = @{}; foreach ($h in $hot) { $hotPaths[$h.Path.ToLower()] = 1 }
    $cands = @(); foreach ($d in "$env:SystemRoot\System32\drivers","$env:SystemRoot\System32\DriverStore\FileRepository") { if (Test-Path $d) { $cands += @(Get-ChildItem $d -Filter *.sys -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1500) } }
    $hits = @(); $i = 0
    foreach ($f in $cands) { $i++; Show-Progress 'Comparing files' $i $cands.Count $f.Name; if (Test-Stop) { Say 'Stopped - showing what I found so far.' 'Yellow'; break }
        if ($hotPaths.ContainsKey($f.FullName.ToLower())) { continue }
        $st = Get-FileStrings $f.FullName 8MB; $shared = @($st | Where-Object { $rare.Contains($_) }); if ($shared.Count -ge 8 -and ($shared.Count / [double]$rare.Count) -ge 0.2) {
            $hits += [PSCustomObject]@{ File=$f.FullName; Shared=$shared.Count; Percent=[int](100 * $shared.Count / $rare.Count); Sample=(($shared | Select-Object -First 3) -join ' | ') } } }
    $hits = @($hits | Sort-Object Shared -Descending); $hits | Export-Csv -LiteralPath (Join-Path $Out 'lookalike_files.csv') -NoTypeInformation
    Say ''; if (-not $hits.Count) { Say 'No other files share that unusual text. Good.' 'Green' }
    else { Say "$(Plural $hits.Count 'other file shares' 'other files share') unusual text with the suspicious ones. These are LEADS, not verdicts:" 'Yellow'
        foreach ($h in ($hits | Select-Object -First 12)) { Say "* $($h.File)  ($($h.Percent)% overlap)" 'Yellow' 2 }; Say "Full list: $(Join-Path $Out 'lookalike_files.csv')" 'Gray' }
    Wait-Enter }
function Make-KnownGoodLists([string]$folder) {
    $src = if ($folder) { $folder } else { "$env:SystemRoot\System32\drivers" }
    if (-not (Test-Path -LiteralPath $src)) { Show-Problem "Folder not found: $src" 'Check the path.'; return }
    Say "Recording what a CLEAN PC looks like from $src ..." 'Gray'
    $h = Get-ChildItem $src -Filter *.sys -File -Recurse -ErrorAction SilentlyContinue | ForEach-Object { (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower() } | Sort-Object -Unique
    Set-Content -LiteralPath (Join-Path $Out 'knowngood_hashes.txt') -Value $h
    $c = Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue | ForEach-Object { $_.Thumbprint.ToLower() } | Sort-Object -Unique
    Set-Content -LiteralPath (Join-Path $Out 'knowngood_certs.txt') -Value $c
    $script:S.Paths.KnownGood = Join-Path $Out 'knowngood_hashes.txt'; $script:S.Paths.KnownGoodCerts = Join-Path $Out 'knowngood_certs.txt'; Save-State
    Say "Saved $(Plural @($h).Count 'driver fingerprint') and $(Plural @($c).Count 'certificate fingerprint') in $Out." 'Green'
    Say 'Copy knowngood_hashes.txt and knowngood_certs.txt to the PC you want to check (put them in its PokeDex folder) and use More tools > Load clean lists.' 'Gray' }

# ================================================================== MENUS
function Show-Help {
    Clear-Screen; Show-Banner 'Help'
    Say 'What this does: it looks for software, certificates and network settings on this PC that you did not put there - including fakes that look like real software.' 'White'; Say ''
    Say 'The three colors:' 'White'
    Out-Line '  [OK] green   Looks normal (Windows itself, your hardware, or a program you installed).' 'Green'
    Out-Line '  [?]  yellow  I cannot tell. I will ask you ONE simple question about it.' 'Yellow'
    Out-Line '  [!!] red     Looks wrong: a fake, tampered with, or something nothing here explains.' 'Red'; Say ''
    Say 'How it works: 1) Check, 2) answer the questions, 3) Fix. The menu always suggests the next step - just press Enter. You can go back (B), see more (D), change any answer later, and quit any time. Esc or Ctrl+C always stops safely.' 'Gray'; Say ''
    Say 'Nothing is deleted. Files are copied to a safe box first and checked; settings are saved so Undo puts them back. Certificates are exported before they are removed.' 'Gray'; Say ''
    Say 'Typed commands (optional):  scan  review  answers  apply  network  report  undo  radar  status  doctor  help' 'DarkGray'
    Say "Your files live in: $Out" 'DarkGray'; Wait-Enter }
function Show-Doctor {
    Clear-Screen; Show-Banner 'Self-check'; foreach ($r in (Invoke-Preflight)) { if ($r.Ok) { Out-Line "  [OK]   $($r.Name)" 'Green' } else { Out-Line "  [FAIL] $($r.Name): $($r.Msg)" $(if ($r.Fatal) { 'Red' } else { 'Yellow' }); if ($r.Fix) { Say $r.Fix 'Gray' 9 } } }
    Wait-Enter }
function Ensure-Scan {
    if (@($script:Items).Count) { return $true }
    if (Load-Scan) { return $true }
    Say 'I need to check the computer first - starting that now.' 'Cyan'; Start-Sleep -Milliseconds 600
    return [bool](Run-Scan) }
function Show-Home {
    Clear-Screen; Show-Banner "Computer: $env:COMPUTERNAME"
    $have = @($script:Items).Count -gt 0
    if ($have) { $c = Get-Counts
        Say "Last check: $(Fmt-When $script:ScanTime)" 'Gray'
        Out-Line "  [OK] $($c.Ok) normal      [?] $($c.Ask) need a look      [!!] $($c.Bad) look wrong" 'White'
        $bits = @(); if ($c.Drivers) { $bits += Plural $c.Drivers 'driver' }; if ($c.Certs) { $bits += Plural $c.Certs 'certificate' }; if ($c.Adapters) { $bits += Plural $c.Adapters 'network adapter' }; if ($c.Programs) { $bits += Plural $c.Programs 'program' }
        if ($bits.Count) { Say "(checked: $($bits -join ', '))" 'DarkGray' }
        if ($c.Bad -gt 0 -and $c.Todo -gt 0) { Say "$(Plural $c.Bad 'thing looks' 'things look') WRONG - please go through the questions." 'Red' }
        if (@($script:D.Skipped | Where-Object { $_ }).Count) { Say "Could not check: $((@($script:D.Skipped) | Select-Object -Unique) -join ', ')" 'DarkYellow' } }
    elseif ($script:S.Scan.Status -in 'interrupted','running') { Say 'A check was stopped part-way. Press Enter to carry on where it left off.' 'Yellow' }
    else { Say 'Welcome. Press Enter and I will check your computer. It is safe: I only look, I change nothing.' 'White' }
    if (@(Get-InterruptedKeys).Count) { Say 'A fix was interrupted last time - choosing "Fix" will finish it safely.' 'Yellow' }
    Say ''
    $c = if ($have) { Get-Counts } else { $null }; $pend = if ($have) { Get-PendingCount } else { 0 }
    $rad = if (Get-RadarProc) { 'ON' } else { 'off' }
    $next = Get-NextStep; $mark = { param($k) if ($next -eq $k) { '   <-- press Enter' } else { '' } }
    Out-Line "  1  Check my computer$(& $mark 'scan')" 'White'
    Out-Line "  2  Answer the questions$(if ($c -and $c.Todo) { "  ($($c.Todo) left)" })$(& $mark 'review')" 'White'
    Out-Line '  3  See or change my answers' 'White'
    Out-Line "  4  Fix what I said is not mine$(if ($pend) { "  ($pend waiting)" })$(& $mark 'apply')" 'White'
    Out-Line '  5  Internet & network overview' 'White'
    Out-Line "  6  Watch for new changes (radar)  [$rad]" 'White'
    Out-Line "  7  Open the report$(& $mark 'report')" 'White'
    Out-Line '  8  Undo changes' 'White'
    Out-Line '  9  More tools' 'White'
    Out-Line '  H  Help      :  type a command      Q  Quit' 'DarkGray' }
function Get-NextStep {
    if (-not @($script:Items).Count) { return 'scan' }
    if ($script:S.Scan.Status -in 'interrupted','running') { return 'scan' }
    if ((Get-Counts).Todo -gt 0) { return 'review' }
    if ((Get-PendingCount) -gt 0) { return 'apply' }
    return 'report' }
function Show-Tools {
    while ($true) {
        Clear-Screen; Show-Banner 'More tools'
        Out-Line '  1  Find look-alike files (compares unusual text inside suspicious drivers)' 'White'
        Out-Line '  2  Load a "known clean" list (from a clean PC) and a LOLDrivers list' 'White'
        Out-Line '  3  Record THIS PC as the clean reference (run only on a clean PC)' 'White'
        Out-Line "  4  Show technical detail by default: $(if ($script:ShowNerd) { 'ON' } else { 'off' })" 'White'
        Out-Line '  5  Forget ALL my answers (start the questions over)' 'White'
        Out-Line '  6  Self-check (is everything this tool needs working?)' 'White'
        Out-Line '  7  Open the folder with all files' 'White'
        Out-Line '  M  Back' 'DarkGray'
        $k = Ask-Key '' @('1','2','3','4','5','6','7','M') 'M'
        switch ($k) {
            '1' { if (Ensure-Scan) { Start-DeepCompare } }
            '2' { Say 'Type the full path of a clean hash list (or press Enter to skip):' 'Gray'; $p = Read-Host; if ($p -and (Test-Path -LiteralPath $p)) { $script:S.Paths.KnownGood = $p; Say 'Saved.' 'Green' }
                  Say 'Type the full path of a clean certificate-thumbprint list (or Enter to skip):' 'Gray'; $p = Read-Host; if ($p -and (Test-Path -LiteralPath $p)) { $script:S.Paths.KnownGoodCerts = $p; Say 'Saved.' 'Green' }
                  Say 'Type the full path of a LOLDrivers export (or Enter to skip):' 'Gray'; $p = Read-Host; if ($p -and (Test-Path -LiteralPath $p)) { $script:S.Paths.LolDrivers = $p; Say 'Saved.' 'Green' }
                  Save-State; Say 'The next check will use these lists.' 'Gray'; Wait-Enter }
            '3' { if (Confirm-YesNo 'Only do this on a PC you KNOW is clean. Continue?' 'N') { Make-KnownGoodLists '' }; Wait-Enter }
            '4' { $script:ShowNerd = -not $script:ShowNerd; $script:S.Prefs.ShowNerd = $script:ShowNerd; Save-State }
            '5' { if (Confirm-YesNo 'This forgets every answer (it does not undo fixes). Sure?' 'N') { $script:S.Answers = @{}; Save-State; Say 'Answers cleared.' 'Green'; Wait-Enter } }
            '6' { Show-Doctor }
            '7' { try { Start-Process explorer.exe $Out } catch { Say $Out 'Cyan'; Wait-Enter } }
            'M' { return } } } }
function Invoke-Action([string]$name) {
    switch ($name) {
        'scan'    { [void](Run-Scan); Wait-Enter }
        'review'  { if (Ensure-Scan) { $r = Start-Review 'todo'; if ($r -eq 'done') { $c = Get-Counts; Clear-Screen; Show-Banner 'All questions answered'
                       $ans = @($script:S.Answers.Values); Say "Yes, mine: $(@($ans | Where-Object { $_.Answer -eq 'mine' }).Count)    Not mine: $(@($ans | Where-Object { $_.Answer -eq 'notmine' }).Count)    Not sure: $(@($ans | Where-Object { $_.Answer -eq 'unsure' }).Count)" 'White'
                       if ((Get-PendingCount) -gt 0) { Say "Next: choose 'Fix' to deal with the $(Get-PendingCount) thing(s) you said are not yours." 'Cyan' }
                       if ($c.Unsure -gt 0) { Say "$(Plural $c.Unsure 'item is' 'items are') marked 'not sure'. Ask someone who set up this PC, or look the name up, then change your answer in 'See or change my answers'." 'Yellow' }
                       Wait-Enter } } }
        'answers' { if (Ensure-Scan) { Show-Answers } }
        'apply'   { if (Ensure-Scan) { Start-Apply } }
        'network' { if (Ensure-Scan) { Show-Network } }
        'radar'   { Toggle-Radar }
        'report'  { if (Ensure-Scan) { Write-Reports; Open-Report } }
        'undo'    { Start-Undo }
        'tools'   { Show-Tools }
        'deep'    { if (Ensure-Scan) { Start-DeepCompare } }
        'help'    { Show-Help }
        'doctor'  { Show-Doctor } } }
function Run-Menu {
    while ($true) {
        Show-Home
        $k = Ask-Key '' @('1','2','3','4','5','6','7','8','9','H','Q',':','/') 'ENTER_NEXT'
        if ($k -eq 'ENTER_NEXT') { $k = '' }
        switch ($k) {
            '1' { Invoke-Action 'scan' } '2' { Invoke-Action 'review' } '3' { Invoke-Action 'answers' } '4' { Invoke-Action 'apply' } '5' { Invoke-Action 'network' }
            '6' { Invoke-Action 'radar' } '7' { Invoke-Action 'report' } '8' { Invoke-Action 'undo' } '9' { Invoke-Action 'tools' } 'H' { Invoke-Action 'help' }
            'Q' { if ($script:Interactive -and (Get-RadarProc)) { Say 'The radar window keeps running by itself. Close it separately when you are done.' 'Gray' }; return }
            { $_ -in ':','/' } { Out-Line 'poke> ' 'Cyan'; $w = (Read-Host).Trim().ToLower(); $map = @{ scan='scan'; check='scan'; review='review'; questions='review'; answers='answers'; apply='apply'; fix='apply'; network='network'; radar='radar'; report='report'; undo='undo'; tools='tools'; help='help'; doctor='doctor'; deep='deep'; quit='quit'; exit='quit'; q='quit' }
                if ($map.ContainsKey($w)) { if ($map[$w] -eq 'quit') { return }; Invoke-Action $map[$w] } elseif ($w) { Say "I do not know '$w'. Try: scan review answers apply network radar report undo tools help quit" 'Yellow'; Wait-Enter } }
            '' { Invoke-Action (Get-NextStep) } } } }
# ENTER on the home menu = do the recommended next step
function Show-Status {
    if (-not (Ensure-Scan)) { return }; $c = Get-Counts
    Say "Checked $(Fmt-When $script:ScanTime): $($c.Ok) normal, $($c.Ask) need a look, $($c.Bad) look wrong; $($c.Todo) unanswered." 'White'
    $bad = @($script:Items | Where-Object { $_.Level -eq 'BAD' -and -not ((Get-Answer $_) -and (Get-Answer $_).Answer -eq 'mine') }).Count
    if ($bad) { $script:ExitCode = 2 } elseif ($c.Todo -gt 0) { $script:ExitCode = 1 } }

# ================================================================== MAIN
function Main {
    $valid = 'menu','scan','review','answers','apply','report','network','undo','radar','status','doctor','help','deep','tools'
    if ($Command -notin $valid) { Say "Unknown command '$Command'." 'Red'; Say "Try one of: $($valid -join ', ')" 'Gray'; $script:ExitCode = 64; return }
    if ($RadarMode) { New-Item -ItemType Directory -Path $Out -Force | Out-Null; Start-Radar; return }
    $script:Interactive = Test-Interactive
    New-Item -ItemType Directory -Path $Out -ErrorAction SilentlyContinue | Out-Null
    if ($MakeKnownGood) { Load-State; Make-KnownGoodLists $MakeKnownGood; return }
    if ($Command -eq 'help') { Show-Help; return }
    # ---- pre-flight: find problems BEFORE doing anything, and say how to fix them in plain words
    $pf = Invoke-Preflight; $fatal = @($pf | Where-Object { -not $_.Ok -and $_.Fatal })
    if ($fatal.Count -eq 1 -and $fatal[0].Name -eq 'Administrator') { if (Request-Elevation) { return } }
    if ($fatal.Count) { foreach ($f in $fatal) { Show-Problem $f.Msg $f.Fix $f.Name }; $script:ExitCode = 3; return }
    $sig = $pf | Where-Object { $_.Name -eq 'Signature service' }; if ($sig) { $script:SigEngineOk = [bool]$sig.Ok }
    $soft = @($pf | Where-Object { -not $_.Ok -and -not $_.Fatal })
    Enter-Lock
    $tr = $false; try { Start-Transcript -Path (Join-Path $Out "session_$(Get-Date -Format yyyyMMdd_HHmmss).log") -ErrorAction Stop | Out-Null; $tr = $true } catch {}
    try { Get-ChildItem $Out -Filter 'session_*.log' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -Skip 20 | Remove-Item -Force -ErrorAction SilentlyContinue } catch {}
    try { if ($script:Interactive) { [Console]::TreatControlCAsInput = $true } } catch {}
    try {
        Load-State
        if ($LolDrivers) { $script:S.Paths.LolDrivers = $LolDrivers }; if ($KnownGood) { $script:S.Paths.KnownGood = $KnownGood }; if ($KnownGoodCerts) { $script:S.Paths.KnownGoodCerts = $KnownGoodCerts }
        $old = Join-Path $Out 'allowlist.txt'      # (old versions kept an allowlist here; it is imported as answers)
        [void](Load-Scan)
        if ($env:SAFEBOOT_OPTION -and $Command -eq 'menu') { Say 'Note: you are in Safe Mode. Some signature checks are unreliable here; results are still useful.' 'Yellow' }
        if ($soft.Count -and $Command -eq 'menu') { foreach ($s in $soft) { Say "Heads-up: $($s.Msg)" 'DarkYellow' } }
        switch ($Command) {
            'menu'    { Run-Menu }
            'scan'    { [void](Run-Scan); Show-Status }
            'status'  { Show-Status }
            'review'  { Invoke-Action 'review' }
            default   { Invoke-Action $Command } }
        Save-State
    } catch {
        Say ''; Say "Something unexpected stopped me: $(Get-Friendly $_)" 'Red'; Say "Your answers are saved. Technical details were written to $($script:LogPath). If this keeps happening, send me that file." 'Yellow'
        Write-Log 'FATAL' "$($_.Exception.GetType().FullName) :: $($_.Exception.Message) :: $($_.ScriptStackTrace -replace '\s+',' ')"; $script:ExitCode = 10; try { Save-State; Save-Cache } catch {}
    } finally {
        try { [Console]::TreatControlCAsInput = $false } catch {}
        Exit-Lock; if ($tr) { try { Stop-Transcript | Out-Null } catch {} } }
    if ($Pause -and $script:Interactive) { Wait-Enter 'Press Enter to close this window.' } }

if (-not $LoadOnly) { Main; exit $script:ExitCode }
