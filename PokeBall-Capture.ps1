 # PokeBall-Capture.ps1 -- run AFTER PokeDex-DriverHunt.ps1 (needs its all_pokemon.csv). Elevated PS 5.1.
# Usage: .\PokeBall-Capture.ps1 [-MinScore 4] [-DisableServices] [-Share 0.6] [-MinHits 2]
param(
  [int]$MinScore = 4,
  [string]$Csv = "C:\DriverAudit\PokeDex\all_pokemon.csv",
  [string]$Quarantine = "C:\PokeBall_Quarantine",
  [string[]]$HuntRoots = @("$env:SystemRoot\System32\drivers","$env:SystemRoot\System32\DriverStore\FileRepository"),
  [double]$Share = 0.6,
  [int]$MinHits = 2,
  [int]$MaxMB = 40,
  [switch]$DisableServices
)
$out = "C:\DriverAudit\PokeBall"
New-Item -ItemType Directory -Path $out,$Quarantine -Force | Out-Null
$L1  = [Text.Encoding]::GetEncoding(28591)
$rxA = [regex]'[\x20-\x7E]{6,}'
$rxW = [regex]'(?:[\x20-\x7E]\x00){6,}'

function Read-Bytes($p) {
    $fs = [IO.File]::Open($p,'Open','Read','ReadWrite')
    try { $b = New-Object byte[] $fs.Length; [void]$fs.Read($b,0,$b.Length); return ,$b } finally { $fs.Close() }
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

# ---------- 1. CATCH: hash, copy to quarantine, optionally disable service ----------
$rows = Import-Csv $Csv
$hot  = @($rows | Where-Object { [int]$_.Score -ge $MinScore -and $_.File -and (Test-Path -LiteralPath $_.File) })
$cold = @($rows | Where-Object { [int]$_.Score -eq 0 -and $_.File -and (Test-Path -LiteralPath $_.File) } | Select-Object -First 400)
Write-Host "Hot: $($hot.Count)   Clean baseline: $($cold.Count)" -ForegroundColor Yellow
if ($cold.Count -lt 20) { Write-Host "Baseline thin (signature checks probably failed) -- results will be noisy." -ForegroundColor Red }
if ($hot.Count -eq 0)   { Write-Host "Nothing scored >= $MinScore. Lower -MinScore." ; return }

$manifest = foreach ($r in $hot) {
    $h = (Get-FileHash -LiteralPath $r.File -Algorithm SHA256).Hash
    $dest = Join-Path $Quarantine "$h.sys.quar"
    Copy-Item -LiteralPath $r.File -Destination $dest -Force
    $prev = $null; $action = "copied-only"
    if ($DisableServices -and $r.Start -notin 'Boot','System') {
        $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$($r.Name)"
        if (Test-Path $k) {
            $prev = (Get-ItemProperty $k).Start
            Set-ItemProperty $k -Name Start -Value 4
            $action = "service-disabled"
        }
    } elseif ($DisableServices) { $action = "SKIPPED-boot/system-start" }
    [PSCustomObject]@{ Name=$r.Name; Score=$r.Score; Why=$r.Why; SHA256=$h; OriginalPath=$r.File
                       Signer=$r.Signer; PrevStart=$prev; Action=$action; Quarantined=$dest }
}
$manifest | Export-Csv "$out\manifest.csv" -NoTypeInformation
$manifest | Format-Table Name,Score,Why,Action -AutoSize

# ---------- 2. STRINGS: shared among hot, minus clean baseline ----------
Write-Host "Extracting strings from hot set..." -ForegroundColor Cyan
$df = @{}
foreach ($r in $hot) { foreach ($x in (Get-Strs $r.File)) { $df[$x]++ } }

Write-Host "Building clean baseline..." -ForegroundColor Cyan
$base = New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($r in $cold) { foreach ($x in (Get-Strs $r.File)) { [void]$base.Add($x) } }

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
$needles = foreach ($s in $sigs) {
    $v = $s.Key.Substring(2)
    if ($s.Key.StartsWith('W:')) { (($v.ToCharArray() | ForEach-Object { [string]$_ + [char]0 }) -join '') } else { $v }
}
$quarHashes = @{}; $manifest | ForEach-Object { $quarHashes[$_.SHA256] = 1 }
$files = Get-ChildItem -Path $HuntRoots -Recurse -File -Include *.sys -ErrorAction SilentlyContinue |
         Where-Object { $_.Length -le ($MaxMB * 1MB) }
Write-Host "Hunting across $($files.Count) files..." -ForegroundColor Cyan
$hits = New-Object System.Collections.ArrayList; $i = 0
foreach ($f in $files) {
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
Write-Host "Done. manifest.csv / signature_strings.csv / hunt_hits.csv in $out ; copies in $Quarantine" -ForegroundColor Green
