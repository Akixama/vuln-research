# Detection & Evasion (Authorized Red-Team Only)

**Before reading further for a specific engagement:** confirm the authorization-gate questions in SKILL.md are actually answered — a named client/program, a signed contract or equivalent written scope, and a stated window. This file is for red-team/pentest engagements where the client has asked you to test whether their defenses catch a realistic attacker, and for academic understanding of how defenses work. It's conceptual — it explains *why* techniques work and what the defensive signal looks like, not ready-to-run implants. Writing a fully-weaponized, obfuscated dropper is a step this skill won't take regardless of stated authorization; a PoC that demonstrates the bypass concept against the client's own test environment is the right scope.

## Why this category is different from a web/contract bug

An IDOR or a reentrancy bug is a flaw in the target's own code — proving it doesn't require building a generalized attack tool. Evasion techniques (AMSI bypass, EDR blinding, AV signature evasion) are different: the *technique itself* is dual-use in a way that's hard to scope down, because the same code that proves a gap in a client's defenses is also just... malware. That's why the bar here is "does this engagement actually call for evasion testing" rather than "is this interesting."

## AMSI (Antimalware Scan Interface)

AMSI is Windows' hook point for scanning content (PowerShell, scripts, VBA macros) before execution, regardless of which AV/EDR is installed. Research into bypassing it generally falls into a few conceptual buckets:

- **Patching the scan function in memory** — overwriting `AmsiScanBuffer` (or the result it returns) in the calling process's memory so it always reports "clean," rather than ever touching disk.
- **Breaking the provider chain** — e.g. forcing `AmsiInitialize` to fail, or unregistering/corrupting the context object AMSI uses, so the scan never actually runs.
- **Obfuscation/encoding that defeats the specific signatures** a provider looks for, without touching AMSI's control flow at all — this is the "easy" category and also the one defenders patch fastest, since it's signature-chasing rather than a structural bypass.

What this is useful for in an engagement: demonstrating to a client that their AV product alone (relying on AMSI) won't catch a moderately sophisticated attacker, so they should invest in EDR behavioral detection / application allow-listing / constrained language mode instead of trusting AMSI as a control.

## EDR / memory telemetry

EDR products watch for *behavior*, not just signatures: process injection patterns (CreateRemoteThread into another process, unusual memory region permissions like RWX), unusual parent/child process relationships (e.g. `winword.exe` spawning `powershell.exe`), API call sequences associated with credential dumping (LSASS access), and network beaconing patterns.

Conceptual categories of evasion research:
- **Reducing what's visible in memory** — e.g. avoiding RWX regions by splitting allocate/write/execute permission changes, or using legitimate Windows APIs in sequences less commonly flagged than the "classic" injection APIs.
- **Blending in with legitimate process behavior** — living-off-the-land binaries (LOLBins), using signed Microsoft tools for staging rather than dropping a custom binary.
- **Timing and throttling** — avoiding the burst-of-activity pattern that triggers behavioral alerting.

The useful engagement deliverable here is almost always "here's what your EDR *did* and *didn't* alert on, and why" — i.e., the detection gap report — not a standalone evasion tool the client walks away with.

## Linux / eBPF-based EDR

Modern Linux EDR increasingly hooks via eBPF (tracing syscalls, process exec, network activity from kernel space without a traditional kernel-module agent). That shifts the evasion research target: instead of patching a userland scan function (AMSI-style), the interesting surface is the eBPF program and the maps it uses to share state (allow-lists, PID filters, event buffers) between kernel and userland collector.

Conceptual categories, mirroring the AMSI/EDR buckets above but for this architecture:
- **Map poisoning** — if the EDR's eBPF program trusts data in a BPF map it doesn't adequately re-validate (e.g. a PID allow-list, a path filter), and that map is writable or raceable from a process with sufficient privilege, writing attacker-controlled entries into it can make the EDR silently skip events it should flag. This is a logic/trust bug in the EDR's own kernel-userland boundary, not a kernel exploit.
- **Rootkit-level evasion (LKM)** — a loadable kernel module that hides processes/files/network connections from userland entirely sits a layer below eBPF-based EDR and defeats it structurally rather than through a logic bug; this is a much bigger blast-radius technique (it's full kernel compromise) and only has a legitimate research use in a lab/detection-engineering context, never on a client's production host even under a pentest contract unless that's explicitly what they asked you to test and recover from.
- **Privilege/capability requirements matter a lot here** — most of this requires `CAP_SYS_ADMIN`/`CAP_BPF` or root already, so the real-world value in an engagement is usually "what does a post-exploitation attacker who's already escalated look like to your Linux EDR," not an initial-access technique.

See `further-reading.md` for a specific write-up on BPF map poisoning and a Linux rootkit reference — read for the mechanism, not as something to run against a client's host without that being the explicit, scoped ask.

## What this looks like done right in a report

Treat an evasion finding like any other bug bounty finding: name the technique, show the minimal PoC against the client's test environment, and pair it with the defensive-gap writeup (what should have alerted and didn't, and what control would close the gap — e.g. "enable AMSI's full scan on this specific trigger," "restrict this LOLBin via WDAC," "alert on this specific API call sequence"). See `reporting.md` for the general template — the summary/impact/repro/remediation structure applies here too, remediation just points at detection engineering instead of a code fix.

## Further reading

See `further-reading.md` for specific community research write-ups (AMSI internals, EDR memory telemetry) to read for deeper technical grounding before an engagement that calls for this.
