# PokeHunt 3.0

One script. Run it, press Enter, follow the questions.

    Right-click StartPokeHunt.ps1 > Run with PowerShell   (it offers to reopen as Administrator)
    or:  powershell -ExecutionPolicy Bypass -File .\StartPokeHunt.ps1

It replaces PokeHunter.ps1, Poke-Radar.ps1 and PokeBall-Capture.ps1. Delete those; you never choose an order.

## What it checks
- Drivers: signature, tampering, self-signed, who made it, is it explained by a program or hardware you have, Windows-name impersonators, look-alike brands (Proton, NordVPN, AnyDesk, Realtek...) including 0-for-o and one-letter spoofing, abusable capabilities, public abused-driver hashes (LOLDrivers).
- Installed programs that claim to be a known brand but have the wrong publisher or a program file signed by someone else.
- Trusted certificates (LocalMachine Root, CurrentUser Root, TrustedPublisher): private key on this PC, known-bad roots, weak keys, interceptor roots with no matching program, recent unexplained roots.
- Network: every adapter (real, virtual, hidden) and its driver maker vs the hardware vendor ID, DNS (hand-set, unknown public, loopback with nothing or a stranger answering), WinINET/WinHTTP/PAC/env proxies for every user, hosts-file redirects, loopback-interface anomalies, DNS rules, DoH, network add-ons, local listeners, test-signing / debug / integrity-check switches.

## Use
Menu: 1 Check, 2 Questions, 3 Change answers, 4 Fix, 5 Network overview, 6 Radar window, 7 Report, 8 Undo, 9 More tools. Enter = recommended next step.
Questions: 1 yes mine, 2 no, 3 not sure, D details, B back, M menu. Esc or Ctrl+C always stops safely and resumes later.
Typed commands: scan review answers apply network report undo radar status doctor help (exit code 0 ok, 1 unanswered, 2 bad).

## Safety
- Nothing is deleted. Drivers are copied to C:\PokeBall_Quarantine and hash-verified first.
- Certificates are exported to ...\certs before being untrusted; certs Windows needs (chain of Windows files, policy, normal public CAs) are refused.
- DNS, proxy, services: original values saved; Undo restores them.
- Every step is journaled; an interrupted fix is finished safely next run. Answers are saved atomically; re-running never re-asks.
- Hosts file, boot switches, uninstalling programs: explained, never changed automatically.
Output: C:\DriverAudit\PokeDex (report.html, report.txt, all_pokemon.csv, findings.csv, errors.log).
