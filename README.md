# Poke Driver-Hunt Toolkit

A PowerShell toolkit for tracking down suspicious Windows kernel drivers, reconstructing install lineage, and quarantining what doesn't belong. The Pokémon framing is just indexing—enumerate the targets, inspect the imports and signatures, pull the surrounding system context, and decide whether they stay or get isolated.

Built for Windows PowerShell 5.1 from an elevated prompt. Runs in Safe Mode.

> **Status:** Syntax-checked against the PowerShell parser, with PE import parsing tested on a live PE binary. Registry, WMI, event log, and setupapi paths haven't been run end-to-end on a live Windows host yet. Treat the first run as a test and log any runtime errors.

---

## What's in the Kit

| File | Role |
| :--- | :--- |
| `PokeHunter.ps1` | Core scanner. Enumerates kernel services and driver-store `.sys` files, scores risk and PE imports, correlates install lineage and ±10-minute system activity, runs interactive cluster review, and copies/quarantines targets. Replaces `PokeDex-DriverHunt.ps1`. |
| `Poke-Radar.ps1` | Continuous watcher. Runs in a separate console and polls for new processes, service keys, `.sys`/`.inf` changes, USB enumeration, `setupapi.dev.log` entries, certificate/Run-key additions, and Event ID 7045. |
| `PokeBall-Capture.ps1` | Optional follow-on pass. Reads `all_pokemon.csv`, copies high-scoring binaries, extracts ASCII/UTF-16 strings shared across candidates minus strings found in zero-score baseline drivers, and sweeps remaining `.sys` files for overlaps. |

---

## Recommended Order

1. Launch a second elevated PowerShell window and start `Poke-Radar.ps1` passing your working shell's PID (`$PID`).
2. Run `PokeHunter.ps1` in your primary shell.
3. Work through the cluster prompts (`Y`, `N`, `U`, `S`).
4. Run `PokeBall-Capture.ps1` if you want string-overlap leads across high scorers.
5. Check the generated CSVs, dossiers, and manifests; handle boot-critical removals offline (see [Limits](#limits)).

```powershell
# Window 2: radar (get your working shell's PID with: echo $PID)
powershell -ExecutionPolicy Bypass -File .\Poke-Radar.ps1 -Mine <PID>
```

# Window 1: main hunt
```powershell
powershell -ExecutionPolicy Bypass -File .\PokeHunter.ps1
```

# Optional: string commonality on the high scorers
```powershell
powershell -ExecutionPolicy Bypass -File .\PokeBall-Capture.ps1
```

PokeHunter.ps1
Parameters
| Parameter | Default | Purpose |
|---|---|---|
| -Out | C:\DriverAudit\PokeDex | Output directory for reports, dossiers, manifests, and lists |
| -Quarantine | C:\PokeBall_Quarantine | Destination directory for quarantined copies |
| -LolDrivers <file> | none | LOLDrivers CSV or JSON export; any matching SHA256 is flagged as a denylist hash |
| -KnownGood <file> | none | SHA256 baseline from a clean same-build image; exact matches score 0 |
| -MakeKnownGood <folder> | none | Hashes every .sys under <folder> into knowngood_hashes.txt and exits |
| -ClusterMinutes | 20 | Maximum gap in minutes between install timestamps before splitting clusters |
| -MinScore | 2 | Minimum score required to surface a candidate for review (1 includes all non-Microsoft drivers) |
| -NoPrompt | off | Collects data and writes reports without interactive prompts or state changes |
| -Undo | off | Restores original service Start values recorded in quarantine_manifest.csv |
What It Does
 * Boot and integrity posture. Checks test-signing, nointegritychecks, kernel debugging, Secure Boot, HVCI (memory integrity), and the vulnerable-driver blocklist. Writes full bcdedit and debug state to bcd_debug.txt. A kernel-debug state accounts for root\kdnic (Microsoft Kernel Debug Network Adapter) showing up.
 * Driver enumeration. Pulls every kernel-mode driver service plus .sys payloads across third-party driver-store packages, including packages that don't have an active service registered.
 * Scoring. Applies static metadata, signature, baseline, LOLDrivers, and PE import heuristics (see tables below).
 * Lineage correlation. Pulls earliest timestamps and metadata across:
   * Service registry key write time
   * Driver-package registry write time
   * Event ID 7045 (service creation: timestamp, image path, account)
   * setupapi.dev.log (install timestamp and source .inf path)
   * File creation time
 * Clustering. Groups candidates within -ClusterMinutes and merges clusters when entries share the same non-Microsoft signer.
 * Cluster dossier. Builds a per-cluster summary with hashes, signers, provider, class, start type, lineage evidence, installer accounts, source .inf paths, and activity inside a ±10-minute window (USB enumeration, Prefetch execution history, new services, added root certificates).
 * Interactive decision. Prompts once per cluster:
   * Y: Known/expected; appends hashes to allowlist.txt so future runs skip them.
   * N: Quarantine; copies binary to Quarantine\<sha256>.sys.quar, logs entry in quarantine_manifest.csv, and disables non-boot services.
   * U: Uncertain; logs to held.txt without changing system state.
   * S: Skip for now. Boot-start and System-start drivers are copied only and flagged for offline remediation—disabling them live can brick boot. Original files are never deleted, and the pnputil removal command is printed rather than executed automatically.
 * Network and trust state. Captures network filter bindings (netcfg -s n), per-adapter DNS settings, WinHTTP proxy configuration, hosts file contents, recent root certificates, and Windows Filtering Platform (WFP) state.
Scoring
| Flag | Points | Meaning |
|---|---|---|
| FILE-MISSING | +5 | Service target path does not exist on disk |
| SIG-<status> | +4 | Authenticode signature status is not valid |
| ODD-PATH | +2 | Path falls outside System32\drivers and the driver store |
| BAD-PE-TIME | +2 | PE compile timestamp is in the future or prior to 1996 |
| NON-MS-SIGNER | +1 | Valid signature, but signer is not Microsoft |
| NO-COMPANY | +1 | Version metadata lacks a company name |
| EARLY-START | +1 | Non-Microsoft driver configured for Boot or System start |
| LOLDRIVER-HASH | +10 | File SHA256 matches an entry in -LolDrivers |
| MS-FILE-NOT-IN-BASELINE | +2 | Appears to be an inbox Microsoft binary, but SHA256 is absent from -KnownGood |
| KNOWN-GOOD | score → 0 | SHA256 matches the clean baseline |
Import Analysis
Applied to non-Microsoft binaries only; parsed statically from file bytes without loading or executing code:
| Category | Points | Imports Looked For |
|---|---|---|
| PHYS-MEM | +2 | MmMapIoSpace, MmCopyMemory, MmGetPhysicalAddress, ZwMapViewOfSection |
| LOAD-CODE | +2 | ZwLoadDriver, ZwSetSystemInformation |
| PROC-ACCESS | +1 | ZwTerminateProcess, PsLookupProcessByProcessId, ZwOpenProcess, KeStackAttachProcess, MmCopyVirtualMemory |
| CALLBACKS | +1 | Process/image/thread notify routines, ObRegisterCallbacks, CmRegisterCallback |
| NET-FILTER | +1 | WFP callouts, NDIS filter/protocol registration, TDI |
| BYOVD-SHAPE | +2 | Both PHYS-MEM and PROC-ACCESS imports present |
> A valid signature does not mean benign. Vulnerable drivers used in BYOVD chains are routinely signed, and adversaries can self-sign and push a custom root cert. An exact hash match against a verified clean build is the only reliable ground truth.
> 
Output Files (in -Out)
| File | Contents |
|---|---|
| all_pokemon.csv | Full driver inventory with score, flags, signer, SHA256, install timestamp, installer account, source .inf, and lineage evidence |
| dossiers\cluster_N.txt | Rendered dossier output for each cluster |
| bcd_debug.txt | Active bcdedit entry and kernel debug configuration |
| network_trust.txt | Network bindings, DNS config, WinHTTP proxy, hosts, and newest root certificates |
| wfp_state.xml | Exported Windows Filtering Platform state |
| quarantine_manifest.csv | Quarantine log including prior service Start values used by -Undo |
| allowlist.txt / held.txt | Persisted hashes and notes from Y and U decisions |
Poke-Radar.ps1
Runs in its own console window until stopped with Ctrl+C.

```powershell
.\Poke-Radar.ps1 -Mine 1234,5678
```
Parameters
| Parameter | Default | Purpose |
|---|---|---|
| -Mine | none | PIDs of your working shells; child processes are tagged MINE (dim cyan) and suppressed from alerts |
| -PollMs | 1000 | Polling interval in milliseconds |
| -Log | C:\DriverAudit\Radar\radar.csv | Output CSV for live events |
| -Evidence | C:\PokeBall_Quarantine\radar | Folder for automatic evidence copies |
Watches
 * New processes, scored on NT AUTHORITY\SYSTEM context, missing/invalid signatures, non-Microsoft signers, unusual paths, LOLBins, orphaned parents, system-binary name masquerading, and unexpected parent processes for svchost.exe and lsass.exe (HIGH ≥ 4, WARN ≥ 2).
 * New service registry keys, flagging kernel and file-system driver types as HIGH.
 * New or modified .sys binaries under System32\drivers and new oem*.inf packages, flagged HIGH with automatic hashing and evidence copy.
 * USB device enumeration.
 * Live tail of setupapi.dev.log for real-time driver package install paths and sources.
 * Root certificate additions, Run key changes, and Event ID 7045.
 * Writes an initial process snapshot to radar.csv.baseline_processes.csv at startup.
PokeBall-Capture.ps1 (Optional)
Runs after PokeHunter.ps1 and consumes all_pokemon.csv.

```powershell
.\PokeBall-Capture.ps1 [-MinScore 4] [-DisableServices] [-Share 0.6] [-MinHits 2]
```

 * Copies binaries meeting -MinScore into quarantine (hashing first; source files are not modified).
 * Extracts ASCII and UTF-16 strings, filters for strings appearing across at least -Share of high scorers, and subtracts strings present in clean (score 0) drivers.
 * Scans System32\drivers and the driver store for other .sys files containing those strings.
 * Writes manifest.csv, signature_strings.csv, and hunt_hits.csv under
 * C:\DriverAudit\PokeBall. If it reports "Baseline thin", signature verification failed (common in Safe Mode) and string subtraction will have high noise.
> Strings are easy to strip, pack, or recompile away—treat hits here as investigative leads, not proof.
> 
Getting Better Results
 * Supply -LolDrivers. Pull the LOLDrivers CSV or JSON export on a clean host, transfer it over, and pass it via -LolDrivers to catch known vulnerable and malicious hashes immediately.
 * Build a -KnownGood baseline. On a clean host matching the target Windows build (or from a mounted clean ISO's driver files), run
 * .\PokeHunter.ps1 -MakeKnownGood <drivers folder>, copy knowngood_hashes.txt to the investigation host, and pass -KnownGood.
 * Prefer a normal boot when possible. Safe Mode frequently leaves Cryptographic Services stopped, causing catalog-signed files to register as unsigned. The scripts attempt to start the service, but a normal boot gives cleaner signature telemetry.
Limits
 * A compromised kernel can lie to user mode. Everything here executes inside the OS under investigation. A kernel rootkit can filter API results, hide files or registry keys, or spoof telemetry. Ground-truth verification requires booting clean offline media (WinPE or Linux) to mount the disk read-only and hash binaries, or capturing physical memory (e.g., WinPMEM) and analyzing it in Volatility 3 (driverscan, modscan).
 * Boot-critical drivers require offline removal. Boot-start and System-start drivers are not disabled live to avoid breaking boot.
 * Lineage is incomplete by nature. setupapi.dev.log rolls over, event logs can be cleared or rolled, and registry last-write timestamps update on subsequent edits. Missing fields are reported as "not recorded" rather than inferred.
 * USB phone connections carry real risk. Don't plug a phone into a suspect machine; if USB debugging or trust prompts were ever approved, USB enumeration history in the dossiers shows when it appeared.
 * Heuristics generate false positives. Legitimate third-party drivers (GPU, chipset, NIC, audio) trigger flags regularly—use Y for confirmed-good ones.
 * Not a substitute for a clean rebuild. If kernel compromise is confirmed, preserve needed data safely and wipe/reinstall from verified media.
Vetting Third-Party Scripts Before Using Them
When pulling code from external repositories:
 * Fetch and inspect on a clean system, pin a commit or release tag, and verify file hashes.
 * Transfer files directly rather than copying snippets out of rendered web pages.
 * Audit for Invoke-Expression / iex, base64 payloads, network fetchers, obfuscation, and non-ASCII or bidirectional Unicode characters.
 * Read every line and adapt what you need instead of dropping in opaque functions.
 * Respect license terms and attribution requirements.
These toolkit scripts contain no Invoke-Expression, no network download routines, no base64 blobs, and no non-ASCII characters, and they never load or execute driver binaries—only read and copy operations touch .sys files.
Suggested Outside Tools
Run external tooling on a clean analysis host against copied artifacts rather than on the suspect OS:
 * LOLDrivers hash lists and YARA rules for known vulnerable/malicious drivers
 * Chainsaw or Hayabusa running Sigma rules against copied .evtx logs
 * Volatility 3 with WinPMEM for memory-resident driver and callback inspection
 * YARA and Loki for rule-based scanning
 * Microsoft's recommended driver block rules
Reversing Changes
 * Service start states: Run .\PokeHunter.ps1 -Undo to restore prior Start values from quarantine_manifest.csv.
 * Quarantined binaries: Quarantine creates copies; original files on disk are left untouched.
 * Allowlist: Remove lines from allowlist.txt to revoke trust on a hash.
Submitting Samples
Pull hashes and source paths from quarantine_manifest.csv and grab the .sys.quar copies from C:\PokeBall_Quarantine. Only submit binaries you've verified as unrecognized and suspicious—Microsoft-signed or standard vendor drivers just add noise.
