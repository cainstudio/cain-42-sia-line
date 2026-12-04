# SIA-3 — the cost of a discovery

**Verdict: `DISCOVERY_COST_CURVE_MEASURED`** · AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL

**6 hypotheses, 5 pass.** The measured law:

| B | halving @0.20 | fixed @0.20 | halving @0.15 |
|---|---|---|---|
| 1200 | 1.100 | 0.588 | 0.412 |
| 2400 | 1.775 | 0.900 | 0.575 |
| 4800 | 2.425 | 1.500 | 1.062 |
| 9600 | 2.962 | 2.362 | 1.562 |


- A **0.20** discovery costs **B=4,800** for 2 of 3 (1.10 at 1,200 → 1.78 at 2,400 → 2.43 at 4,800).
- A **0.15** discovery is **not reached by B=9,600** (1.56 at 9,600); the minimum is beyond this grid.
- **H3 fails honestly:** at B=9,600 on the 0.15 effect, fixed allocation catches halving. The advantage is a budget window, not universal.

## Limits

- simulated effects; K=40 with exactly three true
- budgets 1,200-9,600 only; the 0.15 minimum is beyond 9,600
- SESOI=0.10; one host; no external reviewer; no independent reproduction

## Reproduce

```
python3 cain/sia3/verify_sia3_offline.py artifacts/sia3/bundle
```
