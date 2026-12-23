# Reporting: From PoC to Writeup

A great finding with a bad report gets triaged slower, paid less, or bounced as "needs more info." The report is part of the deliverable, not an afterthought.

## Minimal-PoC-first, applied to the writeup

Lead with the smallest reproduction that proves the bug, then (optionally, in an "impact" section) describe what a realistic attacker could escalate it to — without necessarily building that full chain yourself. Triagers would rather verify a 3-step repro in two minutes than wade through a 20-step chain to find the one step that matters.

## Verification bar (before calling it a finding)

1. Precise vulnerable code located, and the trust boundary that fails named. Malicious input existing isn't a vulnerability; the target's own boundary has to fail.
2. Verified against an exact current release, image digest or commit (for contracts: address and block number).
3. Harmless, deterministic PoC using synthetic data, showing the impact end to end.
4. **Negative controls**: the same steps with the malicious element removed, or with proper permissions, behave correctly.
5. Where practical, a proposed fix makes the same PoC fail.
6. Rerun from a clean environment, recording exact commands, versions and outputs.
7. Public duplicate search done.
8. Confirmed facts separated from assumptions, limitations stated.

**AI-found bugs get the same bar plus a human.** A second model agreeing is not verification. The user reruns the PoC, reads the report, and approves each submission. Claude never submits, discloses, contacts maintainers, opens an issue or publishes a PoC without that approval. Mass-submitting unverified AI reports wastes triagers' time and can get an account banned.

### Submitting with browser use

Claude can file the report itself when the user asks, one report at a time:

1. The finding has passed the verification bar, and the user has rerun the PoC and read the final report.
2. The program's rules allow automated or AI-assisted submissions; include any AI-use disclosure they require.
3. Show the user the program, asset, title, severity, full report text and attachments, then get a clear yes for **this** report. A general "submit the valid ones" doesn't cover reports they haven't seen.
4. The user handles sign-in, 2FA, CAPTCHAs and any payout or tax details.
5. Submit once, only through the program's official form, then record the report ID and status in the ledger. Follow-up replies to triagers need the user's OK too.

## Bug bounty report template

```markdown
## Summary
One or two sentences: what's broken, where, and the vulnerability class
(e.g. "IDOR in the /api/v1/orders/{id} endpoint allows any authenticated
user to view other users' order details by changing the id parameter.")

## Vulnerability class
IDOR / SSRF / XSS / reentrancy / etc. — name it precisely; this drives
severity scoring and routing to the right internal team.

## Impact
What can an attacker actually do with this? Be concrete and realistic —
avoid inflating impact with speculative chains you haven't demonstrated.
If you ARE including a chain, mark clearly what's demonstrated vs.
theoretical.

## Steps to reproduce
1. Numbered, exact steps — requests with full headers/body where
   relevant, or a script/transaction. Assume the reader has zero
   context beyond the summary.
2. Include account states needed (e.g. "Account A is a normal user,
   Account B is an admin — logged in as A, request B's resource").
3. Attach request/response captures, screenshots, or a short PoC
   script/exploit contract as appropriate.

## Severity / CVSS
Give a CVSS vector and score if the program uses CVSS, or match their
own severity rubric if they publish one (many bounty programs,
especially smart-contract ones, use their own impact/likelihood matrix
instead — check before defaulting to CVSS).

## Remediation
A concrete fix suggestion, not just "validate input." Name the specific
check that's missing (e.g. "verify `order.user_id == session.user_id`
before returning the record") or the pattern that should replace the
vulnerable one (e.g. "use a reentrancy guard / checks-effects-interactions
ordering").

## Affected scope
Confirm this falls within the program's stated scope — cite the
specific in-scope asset/domain/contract address.
```

## Unsolicited disclosure (no bounty program)

- **Keep it short**: what the bug is, what it costs, the exact code, the exact command to reproduce it on a fork. The aim is "don't trust me, run this yourself."
- **Send it privately** to a verified security contact (security.txt, repo security policy, official site), not a public channel. Ask for a secure channel before sending exploit detail if the contact is unclear. Publish nothing while the bug is open.
- **Give the full report up front.** Asking whether they offer a reward is fine; making the details, or your silence, depend on payment is not. That reads as extortion and can be treated as such legally.
- **Don't inflate severity.** A medium sold as a critical costs you the team's trust.
- **Offer to retest the fix** by rerunning the same PoC against the patched code.

## Severity calibration notes

- **Likelihood matters as much as impact.** A critical-impact bug that needs an implausible precondition (attacker already has admin access) scores lower than most programs' rubrics suggest at first glance — be honest about preconditions in the report.
- **Smart-contract programs** (Immunefi-style) usually grade by direct fund loss / value-at-risk, not CVSS. Quantify: "this allows draining the X pool, currently holding $Y" beats a generic severity label.
- **Duplicate/already-known findings** are the most common reason for a lower payout or N/A — check the program's disclosed-issues list and recent reports before submitting if that's visible to you.

## Things that get reports bounced or down-rated

- Reports describing a theoretical issue with no PoC ("this looks insecure").
- Self-XSS or anything requiring the victim to attack themselves, without a realistic delivery vector. **A popped `alert(document.cookie)` is not impact by itself** — triage asks "who else does this affect, and how do they reach it?" Classic down-rate: an SVG with an embedded `<script>` uploaded to your *own* profile and fired only by opening the raw image URL in a new tab. Even served on a trusted first-party subdomain with no `HttpOnly`/`SameSite`/CSP, that's commonly ruled Not Applicable because execution is in the reporter's own session with no proven cross-user path. To make the same finding land: show *victim-triggerable, authenticated-context* execution — stored XSS that renders in **another** user's view (not a raw-file open), an actual session-theft/exfil or account-affecting action as the victim, and the delivery vector that gets the victim there. Also pre-check the program's known-issues/validity rules first: "already aware, won't act" closes reports regardless of how cleanly the script runs.
- Testing outside the stated scope (wrong subdomain, wrong contract address, a third party's asset even if linked from the target).
- Missing CVSS/severity justification when the program requires it, or copy-pasted generic remediation text.
