# Planned Release Procedure (DO NOT RUN UNTIL THE OWNER SAYS SO)

This document records the planned release workflow for TriageIQ. **None of the commands below have been executed.**

## Pre-flight Checklist
- [ ] Run the current local checks (agent-service Ruff/Pytest and offline eval comparison, MCP Ruff/Pytest, web typecheck/lint/Vitest/production build and Playwright).
- [ ] `.env.local` and `agent-service/.env` are confirmed untracked via `git ls-files "*.env*"`.
- [ ] `agent-service/evals/results/latest.json` reflects the verified 30-case live deterministic report. Keep fake-mode and partial judge reports separate.
- [ ] `kb_index/` decision finalized: **build at Docker image build time** (do not commit raw FAISS binaries if repo size should stay minimal; commit `contracts/knowledge_corpus.json` so `/knowledge` renders statically on Vercel).

## Commands Checklist (Owner Approval Required)

```bash
# 1. Tag the current stable hackathon demo baseline
# DO NOT RUN until the owner approves
git tag -a v1-demo -m "TriageIQ v1-demo: deterministic R1-R7 + Supabase + demo-safe profile"

# 2. Create feature branch for Phase 2-4 additions
git checkout -b feature/live-ai-evals

# 3. Stage intended source files (verify with git status; never stage .env*, .venv/, or caches)
git status
# Review all new and modified paths, then stage only intended source and documentation.
# Inspect staged filenames and run a secret scan before committing.
git status --short
git commit -m "Add Live mode, AI Investigator, RAG, evals, MCP server, memory, perf and hardening"

# 4. Push tag & branch, then open PR
git push origin v1-demo
git push -u origin feature/live-ai-evals
# Open PR on GitHub -> let ci.yml, secret-scan.yml, codeql.yml run

# 5. Run smoke check against Vercel Preview URL
# Bash:
BASE_URL=https://<preview-url>.vercel.app npm run demo:smoke
# PowerShell:
# $env:BASE_URL="https://<preview-url>.vercel.app"; npm run demo:smoke

# 6. Merge to main only after CI + Preview smoke check pass
```
