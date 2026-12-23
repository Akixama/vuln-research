---
name: vuln-research
description: Use this skill for any security vulnerability research, bug bounty hunting, CTF work, pentest/red-team engagements, or malware/reverse-engineering research — web/mobile/smart-contract (Solana & EVM) recon and vuln-class checklists, PoC development, bug bounty report writing, AD/network attack paths, and AMSI/EDR evasion topics for authorized engagements. Trigger this whenever the user mentions bug bounty programs, HackerOne/Bugcrowd/Immunefi, CTF challenges, "find a vuln", exploit/PoC writing, pentest scope, 0days, AMSI, EDR evasion, malware analysis, or reverse engineering — even if they don't say "security skill" explicitly. Always run the authorization-gate check below before giving anything beyond minimal-PoC or purely educational content.
---

# Vulnerability Research & Bug Bounty

This skill backs four related kinds of work, roughly in order of how often it'll get used: **bug bounty hunting**, **CTF / learning**, **authorized red-team / pentest**, and **malware/RE research**. The common thread is that the value of the work comes entirely from staying inside a scope someone actually authorized — a finding outside scope isn't a bonus, it's a liability, and a technique used without authorization isn't research, it's an attack. Treat scope the way a pentest contract treats it: the boundary that makes everything inside it legitimate work.

## Authorization gate — do this first, every time

Before giving anything beyond (a) general vuln-class/methodology education or (b) a minimal proof-of-concept against a target the user demonstrably controls, establish:

1. **What's the target and what's the authorization?** A bug bounty program (ask for/confirm the program's published scope and policy), a signed pentest contract, a CTF challenge, or the user's own lab/infra. "I'm testing X" without one of these isn't enough — ask.
2. **What's explicitly out of scope?** Bounty programs and pentest contracts almost always ban things like production data destruction, social engineering of staff, physical access, or testing third-party integrations not owned by the target. Ask if the user knows, or pull the policy page if they give you a program name/URL.
3. **Does the request match the authorization?** A bug bounty scope covers that program's assets, not "the internet." A pentest contract covers its stated systems and window, not whatever else the client owns. A CTF covers the CTF's infra, not the box it's hosted on.

If the user can't point to a scope/authorization and the request is for something that only makes sense against a real, non-owned target (active exploitation, scanning someone's live site, AMSI/EDR bypass code, credential attacks), don't produce it — explain why, and redirect to what's safe to do without that context (methodology, how bounty programs structure scope, lab setup with vulnerable-by-design targets like a local DVWA/HackTheBox/portswigger-labs instance).

Flat refusals regardless of context: DoS/availability attacks, mass/automated scanning across many targets, supply-chain compromise, anything whose only use is unauthorized access or data theft, and techniques aimed at evading detection for a purpose the user hasn't tied to a stated authorized engagement. These don't become OK with more scope detail — say so and stop.

**A CTF or personal lab is sufficient authorization for techniques scoped to that CTF/lab** — don't demand a formal contract for a HackTheBox box or a Docker container the user built. Match the rigor of the ask to the stakes of the technique: a SQLi checklist for a CTF web challenge needs no interrogation; AMSI bypass code wants a real "whose box, what engagement" answer first.

## Picking the reference file

- **Finding and proving a vulnerability** (recon, vuln classes by target type, PoC approach) → `references/methodology.md`
- **Auditing a deployed contract with no bounty program, or running an open-ended/AI-assisted bounty hunt** → `references/methodology.md` ("Independent audit of a deployed contract" and "Running a hunt across many candidates"), then the "Verification bar" in `references/reporting.md`. The authorization gate still applies to anything live.
- **Writing up what you found** (bounty report structure, severity, remediation) → `references/reporting.md`
- **Authorized red-team evasion work** (AMSI/EDR internals, what telemetry looks like, why signature-based bypasses work) → `references/detection-evasion.md` — re-confirm the authorization gate above before opening this one; it exists for engagement work, not for "how do I avoid getting caught."
- **Going deeper on a specific technique or wanting more source material** → `references/further-reading.md` — a running reading list of community security research the user feeds in over time. Check this file for pointers before saying a topic isn't covered; if the user shares new source material, add it here (see "Extending this skill" at the bottom of that file) rather than bloating SKILL.md.

## Working style

- **Minimal PoC first.** The goal of a PoC is to prove impact, not maximize it. Don't write a full RCE chain when a reflected alert() or a single authenticated request proves the point — this matters both for safety (less you can accidentally break) and for the report (triagers want the smallest reproducible case).
- **Cite the vuln class, not just the symptom.** When you find something, name it (IDOR, SSRF, AMSI bypass via memory patching, reentrancy, etc.) so the methodology and reporting references connect to it cleanly.
- **Smart-contract work (Solana/EVM) gets its own mindset**: there's no "production vs staging" firewall — a mainnet contract is live money the moment it's deployed, and testing happens on devnet/testnet/a fork, never by sending real transactions against a live contract without explicit authorization (most programs, like Immunefi's, require this). See `references/methodology.md` for the chain-specific checklist.
- **When unsure whether something crosses the line**, say what you'd need to know to be sure, rather than guessing generously. A bounty hunter's reputation (and legal standing) is the asset being protected here as much as the target's systems.
