# PPS-1 — streaming precision under a poisoned pilot

Verdict: `NOT_SUPPORTED`; primary claim supported: False; strict hypotheses 11/12.

Under TRANSIENT poison (the pilot only), pilot false promotions rise and verification restores precision: verify false 0.30 / 0.36 with recall 5.67 / 5.65 of 6. Under PERSISTENT poison (every read lies), verification does not repair it: verify false 9.80 / 9.89. H1 (the transient effect >= 1.0) failed on salt 2, so the strict verdict is NOT_SUPPORTED; the safety finding H2/H3/H4/H6 holds on both salts. D1 preserves the invalid first run (predicate bug) and the fresh-salt re-run.
