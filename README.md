# Poke Driver-Hunt Toolkit

Gotta catch 'em all. Except these Pokémon are kernel drivers, and some of them are trying to fuck with your machine.

Drivers are the Pokémon. We hunt them, inspect them, trace who brought them in, and quarantine the ones that don't belong. No coddling, no "safest route" bullshit. You get all the information and you make the call.

Built for **Windows PowerShell 5.1** from an **elevated** prompt. It runs in **Safe Mode**, because that's where I needed it.

> **Straight talk on status:** every script passed the PowerShell parser, and the PE import reader was tested on a real PE file. The Windows-only parts (registry, WMI, event logs, setupapi) have **not** been run end-to-end on a live Windows box yet. First run is a test. If something errors, log the line and fix it.

---

## Why this exists

The machine started acting wrong: weird network behavior, DNS pointed at a loopback pseudo-interface, and the real adapter driver failing with `0xC00000BB`. Safe Mode with Networking showed the Microsoft Kernel Debug Network Adapter (`root\kdnic`) sitting where it shouldn't be, and a pile of drivers reporting unknown publishers. SFC and DISM didn't settle it.

So the goal: find the most dangerous drivers, find what the suspicious ones have in common, find the ones we missed, trace who or what installed them, and quarantine the ones that shouldn't be here. Then submit the captures to every security vendor on the planet.

---

## The kit

| File | What it is |
| :--- | :--- |
| `PokeHunter.ps1` | The main hunt. Lists every kernel driver, scores it, reads its imports, traces its install lineage, groups the related ones, asks you "did YOU install these?", and quarantines what you don't recognize. Replaces the old `PokeDex-DriverHunt.ps1`. |
| `Poke-Radar.ps1` | The ultrasonic super radar. Runs in its own window and screams when new processes, drivers, services, certs, USB devices or driver installs show up. |
| `PokeBall-Capture.ps1` | Optional second pass. Pulls strings from the worst offenders, subtracts everything found in clean drivers, and sweeps the disk for other files carrying the leftovers. |

---

## New here? How to get into Safe Mode

You can't hunt in the dark if you can't get in the building. Safe Mode loads the bare minimum, so a lot of junk stays asleep, and anything weird that does run sticks out.

**Which one to pick:**
- **Safe Mode with Networking** if you need the internet (to grab files, etc.). Wi-Fi usually does *not* work in Safe Mode, so plug in Ethernet.
- **Safe Mode (minimal)** if you don't need the network.
- **Safe Mode with Command Prompt** if you want a bare command line instead of the desktop.

**Easiest way, from inside Windows:**
1. Hold **Shift** and click **Restart** (Start menu > Power, or the power button on the sign-in screen).
2. Go to **Troubleshoot > Advanced options > Startup Settings > Restart**.
3. When the list shows up, press **4** (Safe Mode), **5** (Safe Mode with Networking) or **6** (Safe Mode with Command Prompt).

**Other ways in:**
- **Settings:** System > Recovery > Advanced startup > Restart now (Windows 10: Update & Security > Recovery). Then same steps as above.
- **msconfig:** Win+R, type `msconfig`, **Boot** tab, tick **Safe boot** (Minimal or Network), reboot. **This sticks.** You'll keep booting into Safe Mode until you go back and untick it.
- **Windows won't boot at all:** power the machine off hard during the Windows logo, three times in a row. The third time it drops into the recovery menu, and you pick up at Troubleshoot > Advanced options > Startup Settings.

**Heads up on BitLocker:** if your drive is encrypted, Windows may ask for your **BitLocker recovery key** when you restart into recovery. Know where it is before you start (your Microsoft account's devices page is the usual place).

**Getting an elevated PowerShell in Safe Mode (the kit needs this):**
1. Press **Ctrl+Shift+Esc** to open Task Manager.
2. **File > Run new task**, type `powershell`, tick **Create this task with administrative privileges**, hit OK.

**Getting back out:** just restart normally. If you used `msconfig`, untick Safe boot first.

You know you're in when you see **"Safe Mode"** in the screen corners and everything looks low-res and ugly. That's normal. Welcome to the hunt.

---

## Order of operations

1. Open a **second** elevated PowerShell window and start the radar (give it your working shell's PID, `echo $PID`).
2. Run PokeHunter in your main window.
3. Answer the cluster questions: `Y`, `N`, `U`, `S`.
4. Run PokeBall-Capture if you want string-overlap leads.
5. Read the CSVs and dossiers. Boot-critical stuff gets removed **offline** (see Limits).

Window 2, the radar:

```powershell
powershell -ExecutionPolicy Bypass -File .\Poke-Radar.ps1 -Mine <PID>
```

Window 1, the hunt:

```powershell
powershell -ExecutionPolicy Bypass -File .\PokeHunter.ps1
```

Optional, string commonality on the high scorers:

```powershell
powershell -ExecutionPolicy Bypass -File .\PokeBall-Capture.ps1
```

---

## PokeHunter.ps1

### Parameters

| Parameter | Default | What it does |
| :--- | :--- | :--- |
| `-Out` | `C:\DriverAudit\PokeDex` | Where reports, dossiers and manifests go |
| `-Quarantine` | `C:\PokeBall_Quarantine` | Where quarantined **copies** go |
| `-LolDrivers <file>` | none | LOLDrivers CSV/JSON export. Any SHA256 in it becomes a denylist hit. |
| `-KnownGood <file>` | none | SHA256 list from a **clean same-build** install. Matches score 0. |
| `-MakeKnownGood <folder>` | none | Run on a clean machine. Hashes every `.sys` in the folder into `knowngood_hashes.txt`, then exits. |
| `-ClusterMinutes` | `20` | Max gap between install times before two drivers stop counting as the same cluster |
| `-MinScore` | `2` | Minimum score to get reviewed. Use `1` to review every non-Microsoft driver. |
| `-NoPrompt` | off | Report only. No questions, no changes. |
| `-Undo` | off | Puts back the service Start values it changed |

### What it does

- **Boot and trust checks.** Test-signing, `nointegritychecks`, kernel debug, Secure Boot, HVCI, and the vulnerable-driver blocklist. Full `bcdedit` and debug settings land in `bcd_debug.txt`. If kernel debug is on, that's why `kdnic` exists.
- **Finds every Pokémon.** All kernel-driver services, plus the `.sys` files from every third-party driver-store package, including ones with no service registered.
- **Scores them.** Signature, path, hashes, and what the driver actually imports (tables below).
- **Traces the lineage.** Earliest install evidence from the service key, the driver-package key, event 7045 (time, image path and the **account** that installed it), `setupapi.dev.log` (time and **source `.inf` path**), and file creation time.
- **Clusters them.** Drivers installed within `-ClusterMinutes` of each other get grouped, and groups merge when they share the same non-Microsoft signer. Same author, same cluster.
- **Builds a dossier per cluster.** Hashes, signers, provider, class, start mode, evidence, installer account, source path, plus everything that happened within ±10 minutes: USB devices, programs that ran (Prefetch), services installed, root certs added.
- **Asks you once per cluster.** Not once per driver:

| Answer | What happens |
| :--- | :--- |
| `Y` | Yours. Hashes go to `allowlist.txt` and get skipped next time. |
| `N` | Not yours. Copy to `Quarantine\<sha256>.sys.quar`, log it in `quarantine_manifest.csv`, disable the service (non-boot only). |
| `U` | Unsure. Logged to `held.txt`, nothing changes. |
| `S` | Skip it. |

- **Boot-start and System-start drivers are copied only.** Disabling those live can leave you with a dead boot, so they're flagged for offline removal.
- **Nothing gets deleted. Ever.** The `pnputil` removal command is printed, not run.
- **Network and trust dump.** Network filters (`netcfg -s n`), DNS per adapter, WinHTTP proxy, hosts file, newest root certs, WFP state.

### Scoring

| Flag | Points | Meaning |
| :--- | :--- | :--- |
| `FILE-MISSING` | +5 | Service points at a file that isn't there |
| `SIG-<status>` | +4 | Signature isn't valid |
| `ODD-PATH` | +2 | Outside `System32\drivers` and the driver store |
| `BAD-PE-TIME` | +2 | PE timestamp in the future or before 1996 |
| `NON-MS-SIGNER` | +1 | Valid signature, but not Microsoft |
| `NO-COMPANY` | +1 | No company in the version info |
| `EARLY-START` | +1 | Non-Microsoft driver set to Boot or System start |
| `LOLDRIVER-HASH` | +10 | SHA256 is in your LOLDrivers file |
| `MS-FILE-NOT-IN-BASELINE` | +2 | Looks like an inbox Microsoft driver, but its hash isn't in `-KnownGood` |
| `KNOWN-GOOD` | score → 0 | Hash matches the clean baseline |

### Import analysis

Non-Microsoft drivers only. The imports are read straight out of the file bytes. Nothing gets loaded or executed.

| Category | Points | Imports it looks for |
| :--- | :--- | :--- |
| `PHYS-MEM` | +2 | `MmMapIoSpace`, `MmCopyMemory`, `MmGetPhysicalAddress`, `ZwMapViewOfSection` |
| `LOAD-CODE` | +2 | `ZwLoadDriver`, `ZwSetSystemInformation` |
| `PROC-ACCESS` | +1 | `ZwTerminateProcess`, `PsLookupProcessByProcessId`, `ZwOpenProcess`, `KeStackAttachProcess`, `MmCopyVirtualMemory` |
| `CALLBACKS` | +1 | Process/image/thread notify routines, `ObRegisterCallbacks`, `CmRegisterCallback` |
| `NET-FILTER` | +1 | WFP callouts, NDIS filter/protocol registration, TDI |
| `BYOVD-SHAPE` | +2 | `PHYS-MEM` and `PROC-ACCESS` both present |

> **A valid signature does not mean clean.** Most vulnerable drivers are signed, and attackers also self-sign and install their own root cert. An exact hash match against a verified clean build is the only real ground truth.

### Output files (in `-Out`)

| File | Contents |
| :--- | :--- |
| `all_pokemon.csv` | Every driver: score, flags, signer, hash, install time, installer, source `.inf`, evidence |
| `dossiers\cluster_N.txt` | The dossier shown for each cluster |
| `bcd_debug.txt` | `bcdedit` current entry and debug settings |
| `network_trust.txt` | Filters, DNS, proxy, hosts, newest root certs |
| `wfp_state.xml` | Windows Filtering Platform state |
| `quarantine_manifest.csv` | Every quarantine action, plus the old `Start` value for `-Undo` |
| `allowlist.txt` / `held.txt` | Your `Y` and `U` answers |

---

## Poke-Radar.ps1: the ultrasonic super radar

Runs in its own window until you hit Ctrl+C.

```powershell
.\Poke-Radar.ps1 -Mine 1234,5678
```

| Parameter | Default | What it does |
| :--- | :--- | :--- |
| `-Mine` | none | PIDs of **your** shells. Their children get tagged `MINE` (dim cyan) and don't alert. |
| `-PollMs` | `1000` | Poll interval |
| `-Log` | `C:\DriverAudit\Radar\radar.csv` | Alert log |
| `-Evidence` | `C:\PokeBall_Quarantine\radar` | Automatic evidence copies |

**What it catches:**

- New processes, scored on SYSTEM owner, bad or missing signature, non-Microsoft signer, odd path, LOLBins, orphan parent, system-process-name masquerading, and wrong parents for `svchost` and `lsass`. HIGH is 4 or more, WARN is 2 or more.
- New service keys. Kernel and filesystem driver types are HIGH.
- New or modified `.sys` files in `System32\drivers` and new `oem*.inf` packages. HIGH, with an automatic hash and evidence copy.
- USB devices being enumerated.
- A live tail of `setupapi.dev.log`, so you see what's being installed and from where.
- Root cert additions, Run-key additions, event 7045.

It also saves a baseline process list at startup (`radar.csv.baseline_processes.csv`).

---

## PokeBall-Capture.ps1 (optional)

Run it after PokeHunter. It reads `all_pokemon.csv`.

```powershell
.\PokeBall-Capture.ps1 [-MinScore 4] [-DisableServices] [-Share 0.6] [-MinHits 2]
```

1. Hashes the high scorers and copies them to quarantine. Originals untouched.
2. Pulls ASCII and UTF-16 strings, keeps the ones most of them share (`-Share`), then **subtracts** every string found in clean (score 0) drivers.
3. Sweeps `System32\drivers` and the driver store for other `.sys` files carrying what's left.

Output goes to `C:\DriverAudit\PokeBall`: `manifest.csv`, `signature_strings.csv`, `hunt_hits.csv`. If it says **"Baseline thin"**, signature checks failed (normal in Safe Mode) and the string results will be noisy.

Strings are the weakest detector in the kit. Attackers strip and recompile. A hit is a lead, not a verdict.

---

## Getting better results

- **Feed it `-LolDrivers`.** Download the LOLDrivers export on a *clean* device and move it over. Known vulnerable and malicious hashes light up immediately.
- **Build a `-KnownGood` list.** On a clean machine with the same Windows build (or from a mounted clean ISO), run `.\PokeHunter.ps1 -MakeKnownGood <drivers folder>`, copy `knowngood_hashes.txt` to the suspect box, and pass `-KnownGood`. This is the strongest check against drivers that disguise themselves.
- **Use a normal boot if you ever can.** Safe Mode often leaves Cryptographic Services stopped, so catalog-signed files look unsigned. The scripts try to start it, but a normal boot gives cleaner results.

---

## Limits

- **A compromised kernel can lie to everything here.** These scripts run inside the OS under investigation, and a real rootkit can hide drivers, files, registry keys and processes. The real ground truth is offline: boot clean media (WinPE or Linux), mount the disk read-only and compare hashes, or capture memory (WinPMEM) and analyze it in Volatility 3 (`driverscan`, `modscan`).
- **Boot-critical drivers come out offline.** The scripts won't disable Boot or System start drivers.
- **Lineage is best-effort.** `setupapi.dev.log` rotates, event logs get cleared, and registry write times change on later edits. Missing evidence says "not recorded". It doesn't guess.
- **Don't plug your phone into a suspect machine.** If you already tapped "trust" or allowed USB debugging, the USB history in the dossiers shows when.
- **Heuristics throw false positives.** Legit GPU, chipset, NIC and audio drivers will show up. That's what `Y` is for.
- **This is not a replacement for a clean reinstall.** If kernel compromise is confirmed, back up what you need, then wipe and reinstall from verified media.

---

## Vetting other people's scripts

If I'm borrowing from GitHub, here's the rule: I don't steal blind.

1. Download on a **clean device**, never the suspect PC. Pin the commit or release and check the hashes.
2. Move the files over. Don't copy-paste out of a web page.
3. Check for `Invoke-Expression` / `iex`, base64 blobs, hidden downloads, obfuscation, and non-ASCII or bidirectional Unicode characters.
4. Read every line. Adapt the logic. Don't drop in functions I don't understand.
5. Check the license and keep attribution.

The scripts in this kit have no `Invoke-Expression`, no downloads, no base64 and no non-ASCII characters, and they never execute a driver. Only read and copy operations touch `.sys` files.

---

## Outside tools

Run these on a clean machine against copied evidence, not on the suspect OS:

- **LOLDrivers**: hash lists and YARA rules for known vulnerable and malicious drivers
- **Chainsaw** or **Hayabusa** with Sigma rules, against copied `.evtx` logs
- **Volatility 3** with **WinPMEM**: hidden drivers and kernel callbacks
- **YARA** and **Loki**: rule and IOC scanning
- Microsoft's recommended driver block rules

---

## Undoing stuff

- **Disabled services:** `.\PokeHunter.ps1 -Undo` restores the old `Start` values from `quarantine_manifest.csv`.
- **Quarantined files:** they're copies. The originals are never touched.
- **Allowlist:** delete a line from `allowlist.txt` to un-trust a hash.

---

## Submitting captures

Take the hashes and original paths from `quarantine_manifest.csv` and the samples from `C:\PokeBall_Quarantine`. Submit them to the security vendors, but only what you've confirmed is unrecognized and suspicious. Microsoft-signed or known-vendor drivers are just noise and false positives.
