# vuln-research

A Claude Code skill for security vulnerability research — bug bounty hunting, CTF work, authorized red-team/pentest engagements, and malware/RE research.

It covers web/mobile/smart-contract (Solana & EVM) recon and vuln-class checklists, PoC development, bug bounty report writing, AD/network attack paths, and AMSI/EDR evasion for authorized engagements. An authorization gate runs first on anything beyond general education or a minimal PoC against a target the user controls.

## Layout

- `SKILL.md` — entry point and the authorization gate.
- `references/methodology.md` — recon and vuln classes by target type.
- `references/reporting.md` — PoC-to-writeup, verification bar, disclosure.
- `references/detection-evasion.md` — AMSI/EDR internals for authorized red-team work (conceptual, not ready-to-run implants).
- `references/further-reading.md` — a running reading list of community research.

## Install

Clone into your Claude Code skills directory:

```
git clone <this repo> ~/.claude/skills/vuln-research
```
