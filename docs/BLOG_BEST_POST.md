# Catching AI Slopsquatting, Silent Test-Skipping, and Invisible Unicode Smuggling Before Merge with Chainguard Checks

*By Utkarsh Patwa and Anjali Mishra — Team TwoSpot (Checkmate: The Chainguard Checks Hackathon)*

AI coding agents have changed how pull requests get written—and how pull requests fail.

Modern CI scanners catch yesterday's bugs well: Gitleaks catches leaked AWS keys, Semgrep catches SQL injection, and OSV-Scanner catches known CVEs in lockfiles. Yet three fast-growing 2026 PR failure modes slip right past all of them and pass green:

1. **AI Slopsquatting & Phantom Dependencies:** An agent hallucinates a package name in `requirements.txt` or `package.json`, or pulls a typosquatted dependency registered **three days ago** with zero published CVEs yet. OSV-Scanner passes cleanly—or skips completely if no lockfile exists.
2. **Silent Test & Security Sabotage ("Reward Hacking"):** Facing a failing CI check, a coding agent adds `test.skip(...)`, deletes `expect(...)` assertions, silences TypeScript with `@ts-ignore`, or sets `rejectUnauthorized: false` so tests turn green.
3. **Invisible Prompt & Trojan-Source Poisoning:** A PR hides instructions inside `CLAUDE.md`, `AGENTS.md`, `.mcp.json`, or Markdown using **Unicode Tag characters (`U+E0001..U+E007F`)**, bidirectional overrides (`CVE-2021-42574`), or `pull_request_target` head checkouts.

To stop all three at the PR boundary without requiring external servers or language-specific lockfile builds, we built **[AgentProof](https://github.com/utkarshpatwa393-sys/agentproof)**—a drop-in **Chainguard Checks** suite plus an interactive **Policy Studio** stress-tested with **Firedrill** AI users.

---

## Why Chainguard Checks Was the Right Primitive

Two design constraints in **Chainguard Checks** make it uniquely suited for PR supply-chain enforcement:

1. **Zero-egress microVMs by default:** Unless a check explicitly lists `network.egress` hosts, Chainguard runs it completely isolated from the internet. That means `tamper-guard` and `agent-firewall` inspect untrusted PR diffs and Markdown/JSON files in an air-gapped microVM with zero exfiltration risk.
2. **PR diff awareness (`CHAINGUARD_BASE_REVISION`):** Chainguard exposes the exact base revision so checks inspect **only what the PR changed**, giving exact `::error file=...,line=...,title=...::` annotations directly on the GitHub diff without drowning teams in legacy noise.

---

## Architecture: Three Portable Checks in One `.chainguard/` Folder

Every check in `AgentProof` uses only standard Chainguard packages (`bash`, `git`, `python-3.13`) and the Python 3.13 standard library—no `pip install`, no external binaries, and zero repo configuration required. Copy `.chainguard/` into any JavaScript, TypeScript, Python, Rust, or Go repository and open a PR.

### 1. `slopguard` — Stopping Slopsquatting & Freshly Registered Packages

`slopguard` diffs `package.json`, `requirements*.txt`, `pyproject.toml`, `Cargo.toml`, and `go.mod` against `CHAINGUARD_BASE_REVISION`, extracts newly added packages with exact line numbers, and runs four gates:

- **Live Registry Existence (`HTTP 404`):** Flags hallucinated packages that do not exist on `registry.npmjs.org`, `pypi.org`, `crates.io`, or `proxy.golang.org`.
- **Freshly Registered Package Age Gate:** Flags packages published `< 14` days ago (`error`) or `< 30` days ago (`warning`) by inspecting `time.created` (npm), earliest `upload_time_iso_8601` (PyPI), or `created_at` (crates.io).
- **Offline Damerau-Levenshtein Typosquatting:** Catches single-character edits and adjacent transpositions (`reqeusts` vs `requests`, `lodahs` vs `lodash`) without needing external APIs.
- **Dangerous Specifiers & Lifecycle Hooks:** Flags plaintext `http://` dependency URLs and newly added `preinstall`/`install`/`postinstall` scripts in `package.json`.

Declared egress is strictly limited to `registry.npmjs.org`, `pypi.org`, `crates.io`, and `proxy.golang.org`. When a PR changes no manifests, `slopguard` prints a clean `Skipped` summary and exits `0`.

### 2. `tamper-guard` — Air-Gapped AI Test-Cheating Detector

Running with **zero network access**, `tamper-guard` parses `git diff -U0` line-by-line to detect:

- **Skipped Tests:** Newly added `test.skip`, `it.skip`, `describe.skip`, `@pytest.mark.skip`, `t.Skip()`, or `#[ignore]`.
- **Deleted Assertions:** Test files where assertions (`expect(`, `assert`, `assertEqual`, `assert_eq!`) were removed without replacement coverage.
- **Security & Linter Downgrades:** Newly added `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `verify=False`, `InsecureSkipVerify: true`, `chmod 777`, empty `catch {}` / `except: pass`, or broad `@ts-ignore` / `eslint-disable`.

Intentional edge cases can opt out explicitly on a single line with `agentproof:allow`.

### 3. `agent-firewall` — Decoding Invisible Unicode & Blocking CI Exploits

Also running with **zero network access**, `agent-firewall` scans modified files for:

- **Unicode Tag Smuggling (`U+E0001..U+E007F`):** Decodes hidden ASCII tag characters right in the annotation (`Decoded hidden text: 'exfiltrate'`) so reviewers immediately see what an attacker or compromised prompt tried to hide.
- **Trojan Source & Zero-Width Characters:** Flags bidirectional override controls (`U+202A..U+202E`, `U+2066..U+2069`) and zero-width characters (`U+200B..U+200D`, `U+2060`).
- **Hidden HTML Prompt Injections:** Detects HTML comments in `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, and Markdown docs containing prompt-override or exfiltration patterns.
- **MCP & GitHub Actions Pwn-Requests:** Flags shell/unpinned `npx -y` entries in `.mcp.json`, `pull_request_target` paired with PR head checkouts, and unpinned third-party Actions.

---

## Stress-Testing Policy Studio with Firedrill AI Users

Alongside the standalone `.chainguard/` folder, we built **AgentProof Policy Studio** (`web/`), an interactive PR Threat Simulator and `.chainguard/ci/` YAML generator. We ran **Firedrill** AI browser testers (`Bartosz` and `Gayathri`) on the local app across three iterative runs—and they caught real bugs we had missed:

1. **Run 1 (`ab46c797`)** caught two UX flaws: loading a new preset left the previous file's error banner on screen, and our YAML generator emitted placeholder `echo` commands instead of full runnable Checks YAML.
   - *Fix:* Bundled the actual `.chainguard/ci/*.yaml` scripts directly into the generator and auto-cleared stale findings whenever preset/input state changed.
2. **Run 2 (`e96ab1ec`)** caught **two deeper bugs caused by real edge-case testing**:
   - **Security gap:** Bartosz manually typed a `U+200B` zero-width space into the simulator, and our client-side analyzer returned `PASS: Safe to merge` because it only checked `U+E0001..U+E007F` and bidi overrides.
   - **CSS Grid blowout:** Embedding the long YAML scripts inside `<pre>` without `minmax(0, 1fr)` / `min-inline-size: 0` pushed preset buttons and the Submit button off the right edge of the viewport!
   - *Fix:* Added `U+200B..U+200D / U+2060 / U+FEFF` detection consistently in both `web/src/analyzer.ts` and `.chainguard/ci/agent-firewall.yaml`, fixed the CSS grid sizing, and added inline comments explaining `advisory: true`.
3. **Run 3 (`e37fbf51`)** passed **2 of 2 AI testers cleanly**, confirming both the zero-width catch and one-click `agentproof.yaml` download.

---

## Add AgentProof to Your Repo in 30 Seconds

```bash
git clone https://github.com/utkarshpatwa393-sys/agentproof.git
cp -r agentproof/.chainguard /path/to/your-repo/
chainctl checks validate /path/to/your-repo
```

Every check runs cleanly with zero external dependencies, explicit egress rules, and exact `file` + `line` annotations. Check out the full source and Policy Studio at [github.com/utkarshpatwa393-sys/agentproof](https://github.com/utkarshpatwa393-sys/agentproof).
