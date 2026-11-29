# PokeDex-DriverHunt.ps1  -- run in elevated PowerShell (5.1). Read-only except output folder.
$out = "C:\DriverAudit\PokeDex"
New-Item -ItemType Directory -Path $out -Force | Out-Null
Start-Service CryptSvc -ErrorAction SilentlyContinue   # needed for catalog signature checks in Safe Mode

function Resolve-DrvPath($p) {
    if (-not $p) { return $null }
    $p = $p.Trim('"') -replace '^\\\?\?\\',''
    $p = $p -replace '^\\SystemRoot', $env:SystemRoot
    if ($p -match '^(?i)system32') { $p = Join-Path $env:SystemRoot $p }
    return $p
}
function Get-PeStamp($p) {
    try {
        $fs = [IO.File]::Open($p,'Open','Read','ReadWrite')
        $b = New-Object byte[] 4096; [void]$fs.Read($b,0,4096); $fs.Close()
        $pe = [BitConverter]::ToInt32($b,0x3C)
        if ($pe -le 0 -or $pe + 12 -gt 4000) { return $null }
        $ts = [int64][BitConverter]::ToUInt32($b,$pe+8)
        return [DateTimeOffset]::FromUnixTimeSeconds($ts).UtcDateTime
    } catch { return $null }
}

# ---------- 1. Catch every loaded/installed kernel driver service ----------
$all = foreach ($d in Get-CimInstance Win32_SystemDriver) {
    $path = Resolve-DrvPath $d.PathName
    $exists = $path -and (Test-Path -LiteralPath $path)
    $sig = $null; $hash = $null; $ver = $null; $pe = $null
    if ($exists) {
        $sig  = Get-AuthenticodeSignature -LiteralPath $path
        $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        $ver  = (Get-Item -LiteralPath $path).VersionInfo
        $pe   = Get-PeStamp $path
    }
    $subj    = if ($sig -and $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "" }
    $msSigned = ($sig.Status -eq 'Valid') -and ($subj -match 'O=Microsoft')
    $dir     = if ($path) { Split-Path $path -Parent } else { "" }
    $inDrv   = $dir -like "$env:SystemRoot\System32\drivers*"

    $score = 0; $why = @()
    if (-not $exists)              { $score += 5; $why += "FILE-MISSING" }
    if ($exists -and $sig.Status -ne 'Valid') { $score += 4; $why += "SIG-$($sig.Status)" }
    if ($exists -and -not $msSigned) { $score += 1; $why += "NON-MS-SIGNER" }
    if ($exists -and -not $inDrv)  { $score += 2; $why += "ODD-PATH" }
    if ($exists -and -not $ver.CompanyName) { $score += 1; $why += "NO-COMPANY" }
    if ($pe -and ($pe -gt (Get-Date).AddDays(1) -or $pe.Year -lt 1996)) { $score += 2; $why += "BAD-PE-TIME" }
    if (-not $msSigned -and $d.StartMode -in 'Boot','System') { $score += 1; $why += "EARLY-START" }

    [PSCustomObject]@{
        Score=$score; Why=($why -join ','); Name=$d.Name; State=$d.State; Start=$d.StartMode
        Signer=$subj; SigStatus=$sig.Status; Company=$ver.CompanyName; Dir=$dir
        File=$path; PEstamp=$pe; SHA256=$hash
    }
}
$all | Sort-Object Score -Descending | Export-Csv "$out\all_pokemon.csv" -NoTypeInformation

# ---------- 2. Most dangerous Pokemon ----------
$hot = $all | Where-Object Score -ge 4
Write-Host "`n=== MOST DANGEROUS POKEMON (score >= 4) ===" -ForegroundColor Red
$hot | Sort-Object Score -Descending | Format-Table Score,Name,State,Start,Why,Signer -AutoSize
$hot | Export-Csv "$out\dangerous.csv" -NoTypeInformation

# ---------- 3. Commonality among the hot ones ----------
Write-Host "=== WHAT THE DANGEROUS ONES SHARE ===" -ForegroundColor Yellow
foreach ($f in 'Signer','Company','Dir','Start','Why') {
    Write-Host "-- by $f"
    $hot | Group-Object $f | Sort-Object Count -Descending | Select-Object -First 4 Count,Name | Format-Table -AutoSize
}

# ---------- 4. Missed ones: low score but share a signer/company with a hot one ----------
$shared = @($hot.Signer + $hot.Company) | Where-Object { $_ -and $_ -notmatch 'O=Microsoft|^Microsoft' } | Select-Object -Unique
$missed = $all | Where-Object { $_.Score -lt 4 -and ($_.Signer -in $shared -or $_.Company -in $shared) }
Write-Host "=== LOOKALIKES THE SCORE MISSED ===" -ForegroundColor Cyan
$missed | Format-Table Score,Name,Signer,Company,File -AutoSize
$missed | Export-Csv "$out\lookalikes.csv" -NoTypeInformation

# ---------- 5. Driver store: third-party (non-inbox) packages, incl. oem11.inf ----------
try {
    $store = Get-WindowsDriver -Online -All | Where-Object { -not $_.Inbox } |
        Select-Object Driver,OriginalFileName,ProviderName,ClassName,Date,Version,BootCritical
    Write-Host "=== THIRD-PARTY DRIVER STORE PACKAGES ===" -ForegroundColor Magenta
    $store | Format-Table Driver,ProviderName,ClassName,Date,Version -AutoSize
    $store | Export-Csv "$out\driverstore_thirdparty.csv" -NoTypeInformation
} catch { Write-Host "Get-WindowsDriver failed: $_" }

# ---------- 6. Devices in trouble ----------
Get-CimInstance Win32_PnPEntity | Where-Object ConfigManagerErrorCode -ne 0 |
    Select-Object Name,PNPDeviceID,ConfigManagerErrorCode,Service |
    Tee-Object -Variable bad | Format-Table -AutoSize
$bad | Export-Csv "$out\problem_devices.csv" -NoTypeInformation

# ---------- 7. Network + debug-mode sanity checks ----------
$net = "$out\network_boot.txt"
"--- bcdedit (debug flag explains kdnic) ---"; bcdedit /enum '{current}' | Out-File $net
"--- DNS per adapter ---" | Out-File $net -Append
Get-DnsClientServerAddress | Format-Table InterfaceAlias,AddressFamily,ServerAddresses -AutoSize | Out-String | Out-File $net -Append
"--- WinHTTP proxy ---" | Out-File $net -Append; netsh winhttp show proxy | Out-File $net -Append
"--- hosts (non-comment lines) ---" | Out-File $net -Append
Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" | Where-Object { $_ -and $_ -notmatch '^\s*#' } | Out-File $net -Append
Get-Content $net

Write-Host "`nDone. Everything saved in $out" -ForegroundColor Green
