# RSD-1 limitations

1. **Record-level.** No audited study is re-executed and no published verdict is relabelled.
2. **Scope is four studies.** Only studies with matched per-unit rows are auditable; nine are excluded and named.
3. **MDE is a design quantity.** It states what the design could have detected, not the probability that the observed result is true.
4. **SESOI = 0.05 is declared by this audit.** A study whose own gate was smaller is still graded at 5 points; the study's gate is recorded next to it.
5. **Paired rows are treated as exchangeable units.** Where the original study paired by task/family/world, this audit uses the same pairing; clustering above that unit is not modelled.
6. **The normal approximation is used only for `n_required`.** p-values and intervals use Student-t.
7. **Same team, one host, no external reviewer, no independent reproduction.**
8. **ACE-2 is excluded because its published per-world vector does not reproduce its own `final` endpoint.** That discrepancy is recorded, not resolved here.
