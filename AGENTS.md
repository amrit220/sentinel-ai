# Sentinel AI — agent notes

## The NVIDIA key is shared with the assistant

`OPENAI_API_KEY` in `.env` (NVIDIA NIM, free tier) is the **same key the coding
assistant runs on**. Anything either side does competes for one budget:

- **Concurrency 1** — measured: 4 simultaneous calls → `1×200, 3×429`. The app
  serializes every provider call through a gate (`SENTINEL_LLM_CONCURRENCY=1`).
- **40 RPM** shared across the assistant's turns *and* the app's scans.
- A single agent turn = one provider call, so **the assistant is the app's
  noisiest neighbour**. Most 429s seen during scans were self-inflicted.

### Working rules for agents

1. **Don't interleave heavy agent work with a live scan.** Start the scan, then
   stop talking — let it finish before making more turns. A background scan plus
   a busy assistant is how scans end up with `groups_failed` batches.
2. **Batch your own work.** One turn that edits three files beats three turns
   that edit one. Prefer a single blocking wait script over repeated polling.
3. **Never diagnose the provider with a probe script.** Every probe spends the
   quota you're trying to measure. Use the free ledger instead:
   `GET /api/health` → `llm_diag`, and per scan `summary.llm_diag` /
   `summary.llm_budget_spent`.
4. **Watch for background quota leaks.** Continuous monitors re-run scans on a
   timer. Monitor re-runs are *light* (zero provider calls) by design — keep it
   that way. Check `db.get_active_monitors()` before blaming the rate limiter.
5. **A scan must always finish.** `SENTINEL_LLM_BUDGET_S` (default 300s) bounds
   provider work per scan; past it, remaining AI work falls back to the offline
   analyst and the summary reports `llm_budget_spent: true`. Don't remove this.

### When the quota is genuinely contended

Lower `SENTINEL_VERIFY_MAX` (16 → 12), or accept partial AI coverage — partial
results with honest accounting are correct behaviour, not a failure. Do not
raise `SENTINEL_LLM_CONCURRENCY` above 1 on this key.

## Layout

| Path | What |
|---|---|
| `app.py` | Flask API + dashboard serving (`--with-demo` adds the target on :5099) |
| `config.py` | All tunables; loads `.env` (real env vars win) |
| `sentinel/ai_layer.py` | `RateLimiter`, `_chat`, JSON salvage, `SentinelMindBackend` (offline) |
| `sentinel/engines/pipeline.py` | Scan orchestration, `light` mode, per-scan LLM deadline |
| `sentinel/engines/verifier.py` | AI verification agents for static findings |
| `sentinel/engines/repo_engine.py` | Static rule packs, secret scan, CI/Docker/OSV audit |
| `frontend/` + `docs/` | SPA and its GitHub Pages mirror — **edit both together** |
| `tests/fixture_repo/` | Deliberately vulnerable fixture; secrets are non-matching placeholders |

## Commands

```
python app.py --with-demo          # dashboard at http://127.0.0.1:5000
python tests/smoke_verifier.py     # offline: healthy / outage / budget paths
python tests/e2e_dashboard.py      # Playwright, needs the server + demo target
python tests/e2e_mobile.py         # responsive suite
```

Run the smoke test any time; it makes **no** provider calls. Run the e2e suites
only when you're otherwise idle — they launch real scans.

## Gotchas

- `tests/e2e_*` poll for up to 600s. If a scan outlasts that, check
  `llm_budget_spent` before assuming a hang.
- `docs/js/demo-data.js` is generated demo data; keep fake credentials in it
  looking fake. **GitHub push protection scans every commit in a push** — a
  Stripe-shaped string in an old commit blocks the whole push even if the file
  was fixed later. Placeholders must not match `sk_live_/sk_test_` + 24 chars.
- `.env` and `opencode.json` are gitignored and must stay that way (real keys).
