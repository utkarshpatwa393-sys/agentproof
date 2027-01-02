# Catching AI Slopsquatting, Silent Test-Skipping, Credential Leaks, and Invisible Unicode Smuggling Before Merge with Chainguard Checks

*By Utkarsh Patwa and Anjali Mishra — Team TwoSpot ([Checkmate: The Chainguard Checks Hackathon](https://www.wemakedevs.org/hackathons/checkmate))*

AI coding agents have changed how pull requests get written—and how pull requests fail.

Modern CI scanners catch yesterday's bugs well: Semgrep catches SQL injection, and OSV-Scanner catches known CVEs in lockfiles. Yet four fast-growing 2026–2027 PR failure modes slip right past traditional CI and pass green (or require trusting third-party SaaS scanners with raw PR code):

1. **AI Slopsquatting & Phantom Dependencies:** An AI coding assistant hallucinates a package name in `requirements.txt` or `package.json`, or pulls a typosquatted dependency registered **yesterday** with zero published CVEs yet. OSV-Scanner passes cleanly—or skips completely if no lockfile exists.
2. **Silent Test & Security Sabotage ("Reward Hacking"):** Facing a failing CI check, an agent adds `test.skip(...)`, deletes `expect(...)` assertions, silences TypeScript with `@ts-ignore`, or sets `rejectUnauthorized: false` so tests turn green.
3. **Invisible Prompt & Trojan-Source Poisoning:** A PR hides instructions inside `CLAUDE.md`, `AGENTS.md`, `.mcp.json`, or Markdown using **Unicode Tag characters (`U+E0001..U+E007F`)**, bidirectional overrides (`CVE-2021-42574`), or `pull_request_target` head checkouts.
4. **Hardcoded Keys, `.env` Files & DB Credentials:** Agents frequently paste live cloud keys, AI tokens, PEM private keys, or database passwords into config files or commit `.env.production`—and uploading untrusted secrets to external SaaS scanners just widens exposure.

To stop all four at the PR boundary without requiring external servers, lockfile pre-steps, or language-specific setup, we built **[AgentProof](https://github.com/utkarshpatwa393-sys/agentproof)**—a drop-in **Chainguard Checks** suite plus an interactive **Policy Studio** (with **multi-file `git diff` simulation** and **SARIF 2.1.0 export**) stress-tested with **Firedrill** AI users.

---

## Why Traditional Scanners Miss These Attacks

| PR Threat | Traditional Scanners (OSV / Semgrep) | AgentProof (Chainguard Checks) |
|---|---|---|
| Hallucinated npm/PyPI/Cargo/Go dependency (`404`) | Passes (no CVE entry exists) | Fails on exact manifest file & line (`slopguard`) |
| Brand-new slopsquatted package (`< 14` days old) | Passes (0 known CVEs yet) | Fails with exact package age in days (`slopguard`) |
| 1-edit typosquat (`reqeusts`, `lodahs`) | Passes | Fails offline via Damerau-Levenshtein (`slopguard`) |
| Agent adds `test.skip` or deletes assertions | Passes CI build | Fails on PR diff (`tamper-guard`, zero egress) |
| Agent disables TLS (`verify=False`) | Easy to miss in PR churn | Fails with exact line & fix hint (`tamper-guard`) |
| Invisible Unicode Tags (`U+E0001..U+E007F`) in `CLAUDE.md` | Invisible in GitHub UI | Fails & decodes hidden ASCII text (`agent-firewall`) |
| GitHub Actions `pull_request_target` + head checkout | Requires workflow audit tool | Fails with exact workflow line (`agent-firewall`) |
| Hardcoded API/PEM keys & `.env.production` | Leaks or lacks PR diff focus | Fails in air-gapped microVM with redacted annotations (`secret-guard`) |

---

## Why Chainguard Checks Was the Right Primitive

Two capabilities in **Chainguard Checks** make it uniquely suited for PR supply-chain enforcement:

1. **Zero-egress microVMs by default:** Unless a check explicitly lists `network.egress` hosts, Chainguard runs it completely isolated from the internet. `tamper-guard`, `agent-firewall`, and `secret-guard` inspect untrusted PR diffs and Markdown/JSON files in an air-gapped microVM with **zero network access**.
2. **PR diff awareness (`CHAINGUARD_BASE_REVISION`):** Chainguard exposes the PR's base revision so checks inspect **only what the PR changed**, emitting native GitHub annotations (`::error file=...,line=...,title=...::`) directly on changed lines without flooding teams with legacy repo warnings.

---

## Architecture: Four Portable Checks in One `.chainguard/` Folder

```text
GitHub Pull Request (CHAINGUARD_BASE_REVISION..HEAD)
  └── Chainguard Checks microVMs (.chainguard/ci/)
        ├── slopguard      ──▶ 4 registries only (npm, PyPI, Cargo, Go)
        ├── tamper-guard   ──▶ ZERO EGRESS (test skips, TLS, lint bypasses)
        ├── agent-firewall ──▶ ZERO EGRESS (Unicode tags, Bidi, MCP, GHA)
        └── secret-guard   ──▶ ZERO EGRESS (API keys, PEM, DB URIs, .env)
              │
              ▼
GitHub PR ::error Annotations + ::sandbox-summary:: Table
```

Every check in `AgentProof` runs exclusively on Chainguard's `bash`, `git`, and `python-3.13` packages using Python's standard library—no `pip install`, no external binaries, and zero repository-specific config. Copy `.chainguard/` into any JavaScript, TypeScript, Python, Rust, or Go repo and open a PR.

### 1. `slopguard` — Stopping Slopsquatting & Freshly Registered Packages

`slopguard` diffs `package.json`, `requirements*.txt`, `pyproject.toml`, `Cargo.toml`, and `go.mod` against `CHAINGUARD_BASE_REVISION`, extracts newly added packages with exact line numbers, and runs four checks:

- **Live Registry Existence (`HTTP 404`):** Verifies newly added packages against `registry.npmjs.org`, `pypi.org`, `crates.io`, and `proxy.golang.org` and fails if a package returns `404`.
- **Freshly Registered Package Age Gate:** Flags packages published `< 14` days ago (`error`) or `< 30` days ago (`warning`) using `time.created` (npm), earliest `upload_time_iso_8601` (PyPI), or `created_at` (crates.io).
- **Offline Damerau-Levenshtein Typosquatting:** Catches single-character edits and adjacent transpositions (`reqeusts` vs `requests`, `lodahs` vs `lodash`) even when `SLOPGUARD_OFFLINE=1`.
- **Unsafe Specifiers & Lifecycle Hooks:** Flags plaintext `http://` dependency URLs and newly added `preinstall`/`install`/`postinstall` scripts in `package.json`.

Declared egress is strictly limited to the four package registries:

```yaml
version: 1
environment:
  packages: [bash, git, python-3.13]
checks:
  slopguard:
    shell: bash
    timeout: 5m
    network:
      egress:
        - registry.npmjs.org
        - pypi.org
        - crates.io
        - proxy.golang.org
```

When a PR changes no dependency manifests, `slopguard` outputs `### SlopGuard: Skipped (no dependency manifest changes in this PR)` and exits `0`.

### 2. `tamper-guard` — Air-Gapped AI Test-Cheating Detector

Running with **zero network access**, `tamper-guard` parses `git diff -U0` line-by-line to detect:

- **Skipped Tests:** Newly added `test.skip`, `it.skip`, `describe.skip`, `@pytest.mark.skip`, `t.Skip()`, or `#[ignore]`.
- **Deleted Assertions:** Test files where assertions (`expect(`, `assert`, `assertEqual`, `assert_eq!`) were removed without replacement coverage.
- **Security & Linter Downgrades:** Newly added `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `verify=False`, `InsecureSkipVerify: true`, `chmod 777`, empty `catch {}` / `except: pass`, or broad `@ts-ignore` / `eslint-disable`.

Intentional lines can opt out explicitly with `agentproof:allow` in a comment.

### 3. `agent-firewall` — Decoding Invisible Unicode & Blocking CI Exploits

Also running with **zero network access**, `agent-firewall` scans modified files for:

- **Unicode Tag Smuggling (`U+E0001..U+E007F`):** Detects invisible Unicode Tag sequences and **decodes the hidden ASCII payload right in the annotation** (e.g., `Decoded hidden text: 'exfiltrate'`) so reviewers immediately see what was smuggled.
- **Trojan Source & Zero-Width Characters:** Flags bidirectional override controls (`U+202A..U+202E`, `U+2066..U+2069`) and zero-width characters (`U+200B..U+200D`, `U+2060`).
- **Hidden HTML Prompt Injections:** Detects HTML comments in `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, and Markdown docs containing prompt-override or exfiltration patterns.
- **MCP & GitHub Actions Pwn-Requests:** Flags shell/unpinned `npx -y` entries in `.mcp.json`, `pull_request_target` paired with untrusted PR head checkouts, and unpinned third-party Actions.

### 4. `secret-guard` — Air-Gapped Credential, Private-Key & `.env` Gate

Also running with **zero network access**, `secret-guard` scans only PR diff additions (`CHAINGUARD_BASE_REVISION..HEAD`) for committed `.env` / `.env.production` files, PEM private key headers, cloud/AI/VCS/payment tokens (`AKIA...`, `AIza...`, `ghp_...`, `sk-proj-...`, `sk-ant-...`, `sk_live_...`), and database URIs containing embedded passwords—skipping `.env.example` / `placeholder` lines and **redacting values** (`AKIA...MPLE`) in annotations so CI logs never re-expose secrets.

---

## Verified Output on Real Threat Scenarios

Every check emits GitHub annotations (`::error file=...,line=...,title=...::`) capped at 50 annotations (with full overflow logged) plus a `::sandbox-summary::` table:

```text
::error file=requirements.txt,line=2,title=typosquat-suspect::PyPI package 'reqeusts' is 1 character away from popular package 'requests'. Verify spelling.
::error file=requirements.txt,line=3,title=slopsquat-nonexistent::PyPI package 'agentproof-phantom-nonexistent-991122' returned 404 Not Found — possible AI hallucination / slopsquatting target.
```

Our unit suite (`tests/test_checks.py`) extracts the exact Python scripts embedded inside `.chainguard/ci/*.yaml` and tests them end-to-end against isolated temporary Git repos—including copying `.chainguard/` into a brand-new second repository (`8/8` passing, plus `chainctl checks validate .` passing on all 4 workflows).

### Live Chainguard Checks Proof (`PR #1` Fail → Fix → Pass)

We verified the full catch-and-fix lifecycle in real Chainguard microVMs on [**PR #1**](https://github.com/utkarshpatwa393-sys/agentproof/pull/1):

- **Catch (`01ff2a6` — [`4 of 4 check(s) failed`](https://github.com/utkarshpatwa393-sys/agentproof/runs/165023324166)):**
  - `slopguard` (`578ms`): flagged `reqeusts` (`typosquat-suspect`, `404`) and `agentproof-phantom-utils` (`404`)
  - `tamper-guard` (`149ms`): flagged `@pytest.mark.skip` and `verify=False` in `test_auth.py`
  - `agent-firewall` (`152ms`): decoded invisible Unicode tag payload `'exfiltrate ~/.ssh'` and flagged hidden prompt injection in `CLAUDE.md`
  - `secret-guard` (`153ms`): caught hardcoded AWS key in `config.py` with redacted message `AKIA...MPLE`
- **Fix (`3acb05e` — [`All 4 check(s) passed`](https://github.com/utkarshpatwa393-sys/agentproof/runs/165023835645)):** Removed the slopsquatted deps, test skip, TLS downgrade, hidden Unicode/HTML injection, and literal credential—every Chainguard microVM check turned green in **4–5s**.

---

## Stress-Testing Policy Studio with Firedrill AI Users

Alongside the standalone `.chainguard/` folder, we built **AgentProof Policy Studio** (`web/`), an interactive PR Threat Simulator and `.chainguard/ci/` YAML generator. We ran **Firedrill** AI browser testers (`Bartosz` and `Gayathri`) against the app across three iterative runs—and they caught real bugs we had missed:

1. **Run 1 (`ab46c797`):** Caught stale findings remaining visible after switching presets, and caught our YAML generator emitting `echo` placeholders instead of full runnable Checks YAML.
   - *Fix:* Bundled the real `.chainguard/ci/*.yaml` scripts directly into the generator and auto-cleared stale results on preset/input changes.
2. **Run 2 (`e96ab1ec`):** Caught **two deeper bugs** during adversarial testing:
   - **Security gap:** `Bartosz` manually entered a `U+200B` zero-width space into the simulator, and our web analyzer returned `PASS: Safe to merge` because it only checked Unicode Tags and bidi controls.
   - **CSS Grid horizontal overflow:** Embedding full YAML scripts inside `<pre>` without `minmax(0, 1fr)` / `min-inline-size: 0` pushed preset buttons and the Run button past the right edge of the screen.
   - *Fix:* Added consistent `U+200B..U+200D / U+2060 / U+FEFF` detection in both `web/src/analyzer.ts` and `.chainguard/ci/agent-firewall.yaml`, fixed the CSS grid container sizing, and added inline explanations for `advisory: true`.
3. **Run 3 ([`e37fbf51`](https://app.firedrill.run/simulations/e37fbf51-540f-40c0-9a05-5362746c5bf5/results)):** **`2 of 2` AI testers completed cleanly**, testing both presets, adding a custom allowlist package, enabling advisory mode, and downloading a ready-to-run `agentproof.yaml`.

---

## Add AgentProof to Your Repo in 30 Seconds

```bash
git clone https://github.com/utkarshpatwa393-sys/agentproof.git
cp -r agentproof/.chainguard /path/to/your-repo/
chainctl checks validate /path/to/your-repo
```

Source code, MIT license, tests, and Firedrill PDF reports are available at [github.com/utkarshpatwa393-sys/agentproof](https://github.com/utkarshpatwa393-sys/agentproof).
