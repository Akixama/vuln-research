# Methodology: Recon & Vuln Classes by Target Type

Use this as a checklist generator, not a script to run top-to-bottom. Pick the sections relevant to the target, and always start from the program's published scope.

## Web applications

**Recon**
- Map the attack surface: subdomains (program scope usually lists them explicitly — don't go beyond it), endpoints, parameters, auth boundaries (which roles exist, what each can reach).
- Diff authenticated vs unauthenticated behavior; diff role vs role (classic IDOR/BOLA surface).
- Check for exposed source maps, `.git`, backup files, verbose error pages, API docs (Swagger/GraphQL introspection) that reveal more surface than the UI shows.

**Vuln classes to run through**
- **Access control**: IDOR, BOLA, privilege escalation (horizontal and vertical), missing function-level auth.
- **Mass assignment / over-posting**: the backend binds request fields straight onto an object, so you inject properties the public form never exposes. Method: read your own profile/JWT to learn the sensitive state fields (`isApproved`, `isActive`, `role`, `isAdmin`, `verified`), then add them to a create/update request (classic sink: registration, `POST /api/.../users`). Test each field, and *combine* them — they often gate different workflow stages (real case: `isApproved:Y` set the approval state, but `isActive:Y` was also needed to unlock the password-reset path, chaining to a fully usable unauth-registered "admin-approved" account, CVSS 10.0). Fix to cite: allowlist permitted properties; never accept client-controlled privilege/approval fields. See the "Two Hidden Parameters" writeup in `further-reading.md`.
- **Injection**: SQLi, NoSQLi, command injection, template injection (SSTI), XXE, LDAP injection — try boundaries where user input reaches a parser/interpreter.
- **Insecure deserialization / signed-cookie RCE**: when the app deserializes attacker-influenced data with an unsafe serializer (Python `pickle`, PHP `unserialize`, Java/Ruby native deserialization), controlled input becomes code execution. A common web path: a framework signs session state with a server secret, so a **leaked or guessable signing secret** (e.g. Flask `SECRET_KEY` exposed via debug pages, source leaks, `.git`, or a default/shared value) lets you forge a trusted cookie whose payload the server then deserializes → RCE. Hunt the secret first (recon bullets above), then check what the framework does with the session on the server side. See the Flask/Google DevSite writeup in `further-reading.md`.
- **File upload → web shell / RCE**: the core bug is a **mismatch between what the validator checks and what the server later trusts**. If the upload check trusts attacker-controlled metadata — the multipart part's `Content-Type` header, the supplied filename, or a client-side check — rather than the file's actual bytes, keep the real payload (e.g. a one-line `.php` shell) and just relabel its declared type to an allowed one (`Content-Type: image/png`). The server stores it under its real `.php` extension in a web-accessible dir and executes it on request. **Diagnostic**: intercept one *failed* upload to learn exactly which field the validator reads, then defeat only that field. Also try extension tricks (`shell.php.jpg`, double/trailing extensions, `.phtml`/`.phar`, case variation, null byte), magic-byte prefixes to pass content sniffing, and path traversal in the filename to control where it lands. (Remediation to cite in the report: identify type from the bytes, extension allowlist, store with generated names outside executable paths.) See the PortSwigger Content-Type lab writeup in `further-reading.md`.
- **Framework / middleware auth bypass via trusted headers**: fingerprint the stack in recon first, then check for known middleware or trust-boundary CVEs. Example — Next.js **CVE-2025-29927**: the `x-middleware-subrequest` header is trusted internally to skip middleware, so sending `x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware` from the outside skips the middleware that enforces auth, exposing protected routes (e.g. an admin panel found by dir fuzzing a `/backend` that 302s to `/auth/signin`) with no credentials. **Generalize it**: any header a framework/proxy trusts as "internal" — `X-Forwarded-For`/`X-Forwarded-Host`/`X-Real-IP`, debug or subrequest headers — is a bypass candidate when the edge doesn't strip inbound copies. Enumerate protected routes, then replay them with these headers injected. See the CVE-2025-29927 writeup in `further-reading.md`.
- **SSRF**: anywhere the server fetches a URL/host on the user's behalf (webhooks, PDF generators, image proxies, "import from URL" features). Check for cloud metadata endpoint reachability (`169.254.169.254` etc.) when infra is cloud-hosted.
- **Auth/session**: JWT weaknesses (alg confusion, missing signature verification, weak secrets), session fixation, OAuth misconfig (redirect_uri validation, state param), password reset token predictability.
- **Client-side**: XSS (reflected/stored/DOM), CSRF, clickjacking, postMessage origin checks, CORS misconfig (reflecting `Origin` with `Access-Control-Allow-Credentials: true`).
- **Business logic**: race conditions (double-spend style, e.g. redeeming a coupon twice), price/quantity manipulation, workflow bypass (skipping a required step via direct API call).

**OSINT for recon**: public-source aggregation (domain/registration data, exposed profiles, leaked-credential checks, people-search for social-engineering-surface awareness on an authorized pentest) is part of recon for web/mobile and especially client-side pentests. See `further-reading.md` for a specific tool pointer. Keep the same scope discipline as everything else here — OSINT on people is easy to let drift into something closer to doxxing than recon; only run it against individuals who are actually in scope (e.g. a pentest contract that explicitly covers social-engineering-surface assessment of named staff), not "let's see what we can find on anyone."

## Mobile (iOS/Android)

- Static: decompile/unpack the APK/IPA, check for hardcoded secrets, exported/unprotected components (Android `exported="true"` activities/services/providers), insecure storage (plaintext prefs, unencrypted SQLite).
- Dynamic: intercept traffic (certificate pinning bypass if in scope), check for client-side-only validation that a server-side bypass defeats, deep-link/intent handling for injection or auth bypass.
- Platform-specific: Android intent redirection/task hijacking, iOS keychain access control, biometric bypass via jailbreak/root detection gaps.
- Server-side is usually where the real bugs are — the mobile client is often just a thinner, less-audited front end to the same API as the web app, so cross-check the web methodology above against mobile-only endpoints.

## Desktop apps (Electron / webview)

Electron apps bundle Chromium + Node.js, so the prize is **turning web content the app renders into Node.js API access** (`require('child_process').exec(...)` = RCE). The bug is almost never one flaw — it's a chain across the renderer's misconfigurations.

**Testing setup**
- Launch the target with `--remote-debugging-port=9222` and attach via the Chrome DevTools Protocol (CDP) to inspect the real renderer/background processes while you test.
- Some apps block startup flags like `--remote-debugging-port` as dangerous. If the app doesn't enforce **ASAR integrity**, you can bypass that by tampering with the app bundle. With ASAR integrity on, the **Electron integrity fuse** has to be flipped first (tooling exists for this, e.g. the author's "Positron" fuse-patcher — bundle tampering is lab/your-own-install territory, not something to do to another user's machine).
- First recon question for any Electron target: **does any window render attacker-influenceable content** (markdown/README/file preview, chat messages, "import", help pages) and **what are that window's `webPreferences`** (`nodeIntegration`, `contextIsolation`, `sandbox`)?

**The canonical RCE chain** (real case: GitKraken file-preview RCE, P1, $1,500 — disclosed & fixed)
1. **HTML/markup injection into a render surface.** The preview renders HTML. A `<iframe srcdoc="...">` slips content past a mis-scoped DOMPurify pass (sanitizer ran on the outer doc but the `srcdoc` document was a fresh, unsanitized context). `srcdoc` matters: it's a full independent document with its own window, but **same-origin with the parent**, so it can reach `parent`.
2. **CSP bypass to get script execution.** Inline `<script>` was blocked, but CSP `script-src` allow-listed a third-party origin (`https://www.youtube.com`) for video embeds. That origin hosts a **JSONP endpoint** (`/oembed?callback=...`) that reflects the `callback` param into executable JS — so `<script src="https://www.youtube.com/oembed?callback=FOO">` runs `FOO(...)` under the app's CSP. Generalize: **any allow-listed origin with a JSONP/callback endpoint defeats `script-src`.**
3. **Parent escape → Node.** `require` is `undefined` in the `srcdoc` iframe, but `parent.require` is a `function` — the main window had `nodeIntegration` on and `contextIsolation` **off**, and same-origin lets the iframe read `parent`. So `parent.require('child_process').exec(...)` executes system commands.
4. **Encoding to survive the sink.** JSONP callbacks can't contain quotes (they break the URL), so strings are built with `String.fromCharCode(...)` — a generic trick for any quote-restricted injection point.

**Remediation to cite:** `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`; real HTML sanitization on *every* render context including iframe `srcdoc`; and a tight CSP that doesn't allow-list script origins just to embed media (`script-src 'self'; frame-src https://www.youtube.com`). Each flaw alone looks minor — the report's strength is showing the chain.

## AI / LLM-backed features (prompt injection)

Any feature that pipes attacker-influenceable text into an LLM — summarizers, "explain this", AI replies, support bots, agent tools, RAG over user content — is an injection surface. The model reads text the human skims past, so the attack hides in the gap between **what the user sees** and **what the model ingests**.

**Invisible prompt injection** (real cases: Gemini Gmail "summarize this email" phishing-text injection; Sider.ai / Chrome Summarizer API)
- Hide instructions in content that renders invisible but stays in the DOM/text the model receives: `font-size:0`, `opacity:0`, white-on-white (`color:#fff`), zero-width Unicode characters, HTML comments, off-screen positioning.
- **Highlight-to-summarize nuance**: `visibility:hidden` and `display:none` text often **isn't copied/selected** (so it won't reach a selection-based summarizer), and `color:transparent` leaves a visible gap. `font-size:0` and `opacity:0` are the reliable pair — invisible *and* carried along when the surrounding text is selected/copied.
- Impact beyond text manipulation: injected **phishing content in the summary** (fake "your password is compromised, call this number"), injected **malicious links/API endpoints** that look like they came from the trusted source, or **translation hijack** (visible text in another language summarizes/translates to attacker content).

**Prompt overdose** — a single hidden instruction usually loses to the weight of legitimate content; the model ignores it. Flooding the context with a large volume of *consistent* repeated injected text (dozens–hundreds of copies) overwhelms the model's attention and biases the output toward the attacker's payload. It's the difference between a PoC that gets refused and one that steers the model, and it even pushes past safety refusals (the healthcare "liquid nitrogen" PoC). This is a severity multiplier to note when a single injection "doesn't work."

**Reporting angle**: demonstrate a concrete downstream harm (phishing text, malicious link, exfil, a tool-call an agent would execute), not just "I changed the summary." For scope: this is in-bounds for programs that ship an AI feature; the asset is the app's AI integration, and the injected content is the untrusted input — same discipline as any other injection class.

## Smart contracts (Solana & EVM)

**Shared principles**
- There's no patch window — once deployed and funded, a bug is live money. Test on devnet/testnet or a mainnet fork, never against a live contract without explicit authorization (immunefi and most contract bounty programs require this and will reject/ban for live-network testing without it).
- Read the audit history and known-issue list first; don't re-report what's already disclosed/accepted-risk.
- Economic/game-theoretic bugs (bad incentive design, oracle manipulation, flash-loan-enabled attacks) are often more valuable than memory-safety-style bugs and need you to reason about the whole protocol, not just one function.

**Independent audit of a deployed contract (no bounty program)**
- Reading verified source and testing on your own local fork needs no one's permission. Touching the live deployment does: no mainnet transactions, and no probing the project's website, API or servers under this heading. "The code is public" covers the code only.
- **Pick the target**: small, recently launched, verified source, and a team you can actually reach privately. Check for a published bounty or security policy first; if one exists, its rules replace this section.
- **Pull the verified source from the chain explorer** and confirm you're reading what actually runs: for proxies, resolve the current implementation address.
- **Read with three questions**: Who is allowed to move the money? What state is the system in at the moment funds move between contracts? Can a stranger trigger something only the team should? You're looking for one wrong assumption.
- **Prove it on a local fork** pinned to a block number (`anvil --fork-url <rpc> --fork-block-number <n>`, or a Foundry fork test). If the fork doesn't show the money moving, there's no finding yet.
- **Report privately, then help verify the fix.** See "Unsolicited disclosure" in `reporting.md`.

**EVM-specific**
- Reentrancy (including cross-function and cross-contract), integer overflow/underflow (less common post-0.8.x but check unchecked blocks), access control on admin functions, delegatecall/proxy storage collisions, signature replay (missing nonce/chainId in signed messages), front-running/MEV-exposed logic, oracle price manipulation, flash-loan-funded attacks on AMM math.
- Tooling: Slither/Mythril for static analysis as a first pass, Foundry for PoC exploit scripts against a forked mainnet state.

**Solana-specific**
- Missing ownership checks (does the program verify the account is owned by the expected program?), missing signer checks, account substitution/confusion (passing an unexpected account where the program assumes a specific type), missing or wrong PDA derivation/seed validation, arithmetic overflow (Rust panics vs silent wraparound depending on build config), re-initialization attacks (an account that should only be initialized once), CPI (cross-program invocation) privilege escalation.
- Tooling: Anchor's test framework for devnet/localnet PoCs, `solana-program-test` for unit-level exploit reproduction.

## Network / Active Directory

- Standard AD attack path thinking: initial foothold → local recon → credential harvesting (LSASS, cached creds, Kerberoasting/AS-REP roasting) → lateral movement → privilege escalation (misconfigured ACLs, unconstrained delegation, GPO abuse) → domain admin / high-value target.
- This only belongs in an authorized internal pentest or a lab (e.g. a self-built AD lab, or something like `adlab-forge` — see `further-reading.md`) — it has essentially no legitimate bug-bounty-program use case, since bounty programs rarely include internal AD environments.
- Pair every attack-path technique with "what would this look like in logs/EDR telemetry" — see `detection-evasion.md` if the engagement calls for evasion, but for most internal pentests the point is to document the path and the detection gaps, not to stay invisible.

**Perimeter / security appliances (bounty-relevant, unlike the AD material above)**
- Security appliances — VPN concentrators, email gateways, WAFs, firewalls, SSO portals — are a high-value hunting ground: internet-facing, high-privilege, trusted by defenders, and historically generous with *unauthenticated* remote code execution. Owning one inherits its trusted position in the network.
- **Arbitrary file write → RCE primitive.** A frequent appliance bug class is unauthenticated file write, often built from **path traversal (CWE-22)** chained with **NULL-byte / suffix truncation (CWE-158)**: the traversal controls *where* the file lands, the NULL byte (`%00`, `%2500`) controls the exact *name and extension* by cutting off a server-appended suffix. Example: FortiMail CVE-2026-104286 (CVSS 9.8), a crafted HTTP request with no credentials. Test traversal and NULL-byte separately, then together — the combination turns a limited write into an arbitrary one. Modern frameworks neutralize NULL bytes, so the hunt is legacy/custom file-handling code and appliances.
- **Any file write is an RCE/persistence primitive** — ask "where can I write, and what executes from there?": web root (web shell), cron, SSH `authorized_keys`, systemd units, startup scripts, or a shared-library hook like `ld.so.preload` (loads attacker code into every process — quiet persistence). On an appliance the answer is often "anywhere that matters," so report a *confirmed* file write as critical even before you've chained it to full RCE.
- **Where the bugs live:** the odd/legacy corners — encryption features (FortiMail's flaw was in Identity-Based Encryption handling), "secure message" portals, export/preview/"download as" endpoints — where newest code meets oldest assumptions. Fingerprint exposure with Shodan/Censys.
- **CISA KEV catalog is free recon**: every entry is a bug class proven valuable against real targets *right now*, and the pattern is often portable to sibling products in the same category. Treat it as a hunter's reading list, not just a defender's patch list. (Scope discipline still absolute — this is not permission to spray payloads at random appliances; lab or in-scope only.)

## Running a hunt across many candidates (ledger + novelty gate)

For open-ended hunting, especially AI-assisted, where the main waste is rediscovering known or duplicate bugs.

- **Confirm the program first**: currently open and paid, exact asset and vuln class in scope, rules read (including any rule on automated or AI-assisted testing). Prefer local source, released packages, official containers and test tenants over live systems.
- **Keep a findings ledger**, including rejects: program, asset, version/commit, entry point, sink, root cause, CWE, prerequisites, demonstrated impact, submission status, closest public duplicates.
- **Fingerprint each candidate before investing time**: `TARGET | COMPONENT | ENTRY POINT | SINK | ROOT CAUSE | CWE | IMPACT | PREREQUISITES`. Compare it with the ledger, then public issues, PRs, advisories, CVEs, changelogs and disclosed reports.
- **Novelty gate, reject if it is**: the same root cause in another version or via an equivalent input; another symptom of an existing finding; already reported; a known CVE without a demonstrated incomplete fix; or too speculative to reproduce. A variant counts only if it has a separate security boundary, code path, sink, impact or required fix.
- **Pivot after a rejection** to a different component, vuln class or program instead of circling the same code.
- **Where to look first**: under-audited paths, recently changed security-sensitive code, and incomplete fixes. Strong classes: authz/authn bypass, cross-tenant access, sandbox/filesystem escape, parser differentials, archive/symlink/path confusion, OAuth/OIDC state and account linking, CI/CD trust boundaries, races with lasting impact, argument injection.
- **Aim high when the user asks for it** (e.g. "critical or high, $5,000+"). Use the target to choose where to look: programs whose published payout table reaches that figure, and components where a failure means auth bypass, cross-tenant access, RCE or fund loss. Be persistent: when a candidate fails, pivot and keep going within the time or usage budget the user set.
- **The target never changes the grading.** Score what the PoC proves, and still report a real lower-severity bug as what it is. If the budget runs out, "nothing qualified" is a valid result: hand over the ledger, the rejected candidates and why they failed. Never inflate or invent a finding to hit the number.

A candidate that survives goes through the "Verification bar" in `reporting.md` before it is called a finding.

## Full-sweep audit of one target (note-and-continue)

For a complete pass over a single program/contract, not an open-ended multi-target hunt. The goal is coverage you can stand behind, not stopping at the first interesting thing.

- **Map before reading.** List every instruction/entry point and, for each, its authority gate (who can call) and whether it moves funds. One `grep` over the account structs (signers + role constraints) catches the classic missing-access-control bug fast and tells you where to spend time.
- **Prioritise by freshness, then by money.** Read code changed *after the last audit* first (diff against the audit commit/date), then the fund-moving paths (payout, mint, burn, withdraw), then everything else. Auditors covered the old code; the new code is where a fresh bug lives.
- **Note every candidate, then keep going — don't stop at the first.** Keep the ledger live: each lead gets a row and a verdict (open / rejected + reason), and you move on rather than tunnelling. A target with many audits usually yields *no* payable bug; finding that out cleanly across the whole surface is the deliverable, and a later subsystem may hold what the first did not.
- **Reject out loud.** For each cleared path write *why* it's safe (the check that blocks it), not just "looks fine" — that's what makes the final "nothing qualified" credible and stops you re-checking the same code.
- **Separate eligible from informational.** Permissionless-but-harmless triggers, privileged-only actions, and intended-economics quirks get logged as observations, not inflated into findings. Check them against the program's explicit out-of-scope list before writing anything up.
- **Verify against the deployed artifact, cheaply.** A read-only RPC `getProgramAccounts` / account fetch settles "does this state actually exist on-chain" without any transaction — use it to confirm or kill a freeze/stranded-funds lead before building a PoC.
- **Deliverable:** a coverage report — every subsystem, its verdict, the rejected candidates with reasons, and any observations — plus a PoC only for whatever (if anything) survived the verification bar.

## General PoC discipline (all target types)

Prove the vulnerability, don't weaponize it:
- Smallest request/payload that demonstrates impact.
- No destructive actions (no deleting/modifying real data beyond a throwaway record you created yourself, unless the program's scope explicitly allows it).
- No pivoting beyond what's needed to establish severity — "I could have gone further but stopped here because it wasn't necessary to prove the bug" is a stronger report line than an unnecessarily deep chain.
