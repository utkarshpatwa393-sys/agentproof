# Checkmate Submission Kit — AgentProof (Team TwoSpot)

**Hackathon Window:** `28 Jan 2027, 00:00 IST` -> `31 Jan 2027, 23:59 IST`
**Team:** Utkarsh Patwa (Leader) & Anjali Mishra (`TwoSpot`, Code `87GYSS`, Ticket `MATE-HX6K-CV4E`)
**Primary Track:** `Keep Your Agent in Check`
**Side Tracks:** `Firedrill ($1,000)` + `Best Blog Post (Apple iPad)`

## Verified Submission Links
- **GitHub Repository (MIT):** https://github.com/utkarshpatwa393-sys/agentproof
- **Live Policy Studio Web App:** https://utkarshpatwa393-sys.github.io/agentproof/
- **Live "Best Save" PR (#1 — pre-hackathon baseline):** https://github.com/utkarshpatwa393-sys/agentproof/pull/1
  - **Failing Run (`01ff2a6` — 4/4 caught):** https://github.com/utkarshpatwa393-sys/agentproof/runs/165023324166
  - **Passing Run (`3acb05e` — 4/4 passed):** https://github.com/utkarshpatwa393-sys/agentproof/runs/165023835645
- **Published Blog Post (Dev.to):** https://dev.to/utkarsh_patwa_e641a79c35a/catching-ai-slopsquatting-silent-test-skipping-credential-leaks-and-invisible-unicode-smuggling-2ile
- **Firedrill Verification (`Run 4` on Live Site — `2/2` passed):** https://app.firedrill.run/simulations/178e2f8e-a811-4af7-8e20-a21177bfab97/results (PDF: `docs/firedrill-run4-live.pdf`; earlier iterative Runs 1–3 including `e37fbf51` in `docs/firedrill-run*.pdf`)

## Mandatory Hackathon-Week Roadmap (`28–31 Jan 2027 IST`, Rules 07 & 10)
Because Checkmate judges require **significant hackathon-week updates** (Rule 07) and **one "best save" PR from hackathon week** (Rule 10):
1. Ship a **5th Chainguard Check** (`ci/egress-audit` or `when: { requested: true }` deep lockfile/CVE verifier using `when: requested` label triggers `ci/run:...`) + `run-ci` Workspaces quickstart verification during `28–30 Jan`.
2. Open **PR #2** during `28–30 Jan` with disclosed planted issues in `README.md` -> capture Fail -> Fix -> Pass as our **Hackathon-Week Best Save PR**.
3. Run a fresh **Firedrill** suite against the live `github.io` URL + record `< 3 min` demo video + submit before `31 Jan 23:59 IST`.

## Chainguard Checks Product Feedback Lines (Rule 10)
1. **What worked well:** Zero-egress defaults (`secret-guard`, `tamper-guard`, `agent-firewall`), `CHAINGUARD_BASE_REVISION` diff scoping, native `::error` PR annotations, and fast 4–5s microVM feedback loops made AgentProof practical with zero external setup.
2. **What could be improved:** Allowing direct one-click entitlement activation from Chainguard Console right after accepting legal terms (without requiring an extra `chainctl develop init` terminal step) would reduce onboarding friction.

## 2:30 Demo Video Script (`<= 3 min` max)
- **0:00–0:30 (Problem):** Introduce AgentProof (`slopguard`, `tamper-guard`, `agent-firewall`, `secret-guard`) protecting PRs from AI slopsquatting, test skips, invisible Unicode prompt injection, and leaked keys.
- **0:30–1:15 (Live PR #1 Fail -> Fix -> Pass):** Open `utkarshpatwa393-sys/agentproof/pull/1` on GitHub -> show commit `01ff2a6` failing 4/4 Chainguard Checks (`165023324166`) with inline annotations decoding `'exfiltrate ~/.ssh'`, catching `reqeusts`, `@pytest.mark.skip`, `verify=False`, and redacted `AKIA...MPLE` -> switch to commit `3acb05e` passing `All 4 check(s) passed` (`165023835645`).
- **1:15–1:55 (Portable `.chainguard/` + Tests):** Show `tree .chainguard`, `chainctl checks validate .`, and `python3 -m unittest -v tests/test_checks.py` (`8/8 OK`).
- **1:55–2:30 (Policy Studio + Firedrill):** Open local `Policy Studio` (`cd web && npm run preview`), load **Multi-File Diff**, run simulation, export **SARIF 2.1.0** + download `agentproof.yaml`, and show Firedrill Run 3 (`e37fbf51`).
