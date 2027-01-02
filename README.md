# AgentProof

Drop-in **Chainguard Checks** that catch AI coding-agent supply-chain attacks, silent CI bypasses, and hidden prompt/Unicode smuggling directly on pull requests.

PR check names:
- `presubmit / slopguard / slopguard`
- `presubmit / tamper-guard / tamper-guard`
- `presubmit / agent-firewall / agent-firewall`
- `presubmit / secret-guard / secret-guard`

## What each check catches

1. **`slopguard` (`.chainguard/ci/slopguard.yaml`)**
   - **Slopsquatting / non-existent packages:** Checks newly added dependencies in `package.json`, `requirements*.txt`, `pyproject.toml`, `Cargo.toml`, and `go.mod` against live registries and fails on HTTP 404 packages.
   - **Brand-new packages:** Flags dependencies created less than 14 days ago (`error`) or 30 days ago (`warning`), even before any CVE exists.
   - **Offline typosquats & unsafe install vectors:** Flags Damerau-Levenshtein edit-distance-1 typosquats against popular packages, plaintext `http://` dependency URLs, and newly added npm `preinstall`/`install`/`postinstall` hooks.
2. **`tamper-guard` (`.chainguard/ci/tamper-guard.yaml`) — zero network egress**
   - **Test cheating:** Fails on newly added `test.skip`, `it.skip`, `@pytest.mark.skip`, `t.Skip`, `#[ignore]`, or removed test assertions in modified test files.
   - **Silent security & lint downgrades:** Flags `rejectUnauthorized: false`, `verify=False`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `InsecureSkipVerify: true`, `chmod 777`, empty error swallowers, and unscoped `@ts-ignore` / `eslint-disable` / `# noqa`.
3. **`agent-firewall` (`.chainguard/ci/agent-firewall.yaml`) — zero network egress**
   - **Unicode Tag smuggling (`U+E0001..U+E007F`) & Trojan Source (`CVE-2021-42574`):** Detects invisible instruction smuggling (and decodes hidden ASCII tag payloads) plus bidirectional overrides.
   - **Hidden prompt injection & unsafe MCP / GitHub Actions:** Flags hidden HTML instruction comments in Markdown/agent rule files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`), shell-executing or unpinned `npx -y` MCP servers in `.mcp.json`, and `pull_request_target` head checkouts or expression script injection in `.github/workflows/*.yml`.
4. **`secret-guard` (`.chainguard/ci/secret-guard.yaml`) — zero network egress**
   - **Credentials, keys & `.env` files in PR diffs:** Catches newly committed `.env` / `.env.*` (ignoring `.env.example`/`.template`/`.sample`/`.test`), PEM private key headers, cloud/AI/VCS/payment keys (`AKIA...`, `AIza...`, `ghp_...`, `sk-proj-...`, `sk-ant-...`, `sk_live_...`), and database URIs with embedded passwords in an **air-gapped microVM** with redacted log output (`AKIA...MPLE`) so annotations never re-expose secrets.

## Add to any repository (copy one folder)

```bash
cp -r .chainguard /path/to/your-repo/
chainctl checks validate /path/to/your-repo
```

Or copy a single standalone check into an existing `.chainguard/ci/` directory:

```bash
cp .chainguard/ci/slopguard.yaml /path/to/your-repo/.chainguard/ci/
```

No external Python packages, lockfile pre-steps, or language toolchains are needed in your repo; each check uses Chainguard's `bash`, `git`, and `python-3.13` packages.

## What to change for your repo

- **Advisory rollout:** Add `advisory: true` under a check in `.chainguard/ci/*.yaml` if you want annotations without blocking merges while cleaning up existing files.
- **New-package thresholds (`slopguard.yaml`):** Set `vars:` under `slopguard`:
  - `SLOPGUARD_MIN_AGE_DAYS` (default `"30"`)
  - `SLOPGUARD_FAIL_AGE_DAYS` (default `"14"`)
  - `SLOPGUARD_ALLOWLIST` (comma-separated internal package names to skip)
  - `SLOPGUARD_OFFLINE` (`"1"` to disable registry lookups and run offline typosquat/hook checks only)
- **Intentional exception (`tamper-guard.yaml`, `secret-guard.yaml`):** Add `agentproof:allow` in a comment on an intentional line to exempt it.

## Network hosts reached

- `tamper-guard`: **None** (runs with zero network access).
- `agent-firewall`: **None** (runs with zero network access).
- `secret-guard`: **None** (runs with zero network access — secrets are never sent off-box).
- `slopguard`: Reaches only package registries needed to verify newly added dependencies:
  - `registry.npmjs.org` (npm package metadata & creation timestamps)
  - `pypi.org` (PyPI JSON package metadata & earliest upload time)
  - `crates.io` (Cargo crate metadata & creation date)
  - `proxy.golang.org` (Go module version existence check)

## Live "Best Save" PR Proof (`utkarshpatwa393-sys/agentproof#1`)

See live Chainguard Checks microVMs catch and clear all four threat classes on [**PR #1**](https://github.com/utkarshpatwa393-sys/agentproof/pull/1):
- **Intentional Demo Disclosure (Hackathon Judging Rule):** The failing test cases in `examples/demo-app/` (`requirements.txt`, `test_auth.py`, `CLAUDE.md`, `config.py`) on PR #1 (`demo/live-pr-test`) were intentionally planted in a dedicated demo branch to verify real Chainguard Checks annotations end-to-end before fixing them cleanly.
- **Fail (`01ff2a6` — [`4 of 4 check(s) failed`](https://github.com/utkarshpatwa393-sys/agentproof/runs/165023324166)):** Caught typosquat/404 packages (`slopguard`), `@pytest.mark.skip` + `verify=False` (`tamper-guard`), decoded hidden `U+E0001..U+E007F` Unicode tags `'exfiltrate ~/.ssh'` + HTML prompt injection (`agent-firewall`), and redacted cloud key `AKIA...MPLE` (`secret-guard`).
- **Fix & Pass (`3acb05e` — [`All 4 check(s) passed`](https://github.com/utkarshpatwa393-sys/agentproof/runs/165023835645)):** Restored verified dependencies, strict TLS, clean test execution, clean `CLAUDE.md`, and environment-backed credentials; all 4 microVMs passed green in 4–5s.

![AgentFirewall microVM boot log and inline PR annotations](docs/images/pr-annotations.png)

## Companion Policy Studio & local verification

- **Live Policy Studio Web App:** https://utkarshpatwa393-sys.github.io/agentproof/ ([Quick multi-file diff demo](https://utkarshpatwa393-sys.github.io/agentproof/?preset=multidiff&autorun=1))
- **Deep-dive Blog Post (Dev.to):** https://dev.to/utkarsh_patwa_e641a79c35a/catching-ai-slopsquatting-silent-test-skipping-credential-leaks-and-invisible-unicode-smuggling-2ile

![AgentProof Policy Studio multi-file diff scan and SARIF export](docs/images/policy-studio.png)

Run the interactive PR Simulator (supports both single files and unified multi-file `git diff` patches with **SARIF 2.1.0** export) & `.chainguard/` YAML generator locally:

```bash
cd web
npm install
npm run build
npm run preview -- --port 3000
```

Run local check tests (executes the exact Python scripts embedded inside `.chainguard/ci/*.yaml` against isolated temporary Git repos and copies `.chainguard/` into a second fresh repository):

```bash
chainctl checks validate .
python3 -m unittest -v tests/test_checks.py
```

## Firedrill AI User Verification (Side Track)

Policy Studio (`web/`) was tested with Firedrill AI users (`2` users per run, `--sign-in none`) across iterative fixes:
- **Run 1 (`ab46c797`):** Caught stale preset results and placeholder `echo` commands in generated YAML ([docs/firedrill-run1-before.pdf](docs/firedrill-run1-before.pdf)).
- **Run 2 (`e96ab1ec`):** Caught missed `U+200B` zero-width space in the web simulator and CSS grid horizontal overflow from long embedded YAML lines ([docs/firedrill-run2-bug.pdf](docs/firedrill-run2-bug.pdf)).
- **Run 3 (`e37fbf51`):** `2 of 2` AI users completed all presets, policy customization, and `agentproof.yaml` download cleanly ([docs/firedrill-run3-pass.pdf](docs/firedrill-run3-pass.pdf)).
- **Run 4 ([`178e2f8e`](https://app.firedrill.run/simulations/178e2f8e-a811-4af7-8e20-a21177bfab97/results)) on Live GitHub Pages:** `2 of 2` AI users (`Folake` and `Nuno`) verified **Multi-File Diff**, **Secret Leak**, **SARIF 2.1.0 download**, **Advisory mode**, and **SecretGuard** YAML toggling live at `https://utkarshpatwa393-sys.github.io/agentproof/` ([docs/firedrill-run4-live.pdf](docs/firedrill-run4-live.pdf)).

## License

[MIT](LICENSE)
