# SIA-8C — how sparse can a contrast shock be?

Verdict: `SPARSE_CONTRAST_BOUNDARY_MAPPED` (8/8)

Detection (mf4, gap 4): {'sparse40|0.20|4800': 1.0, 'sparse20|0.20|4800': 1.0, 'sparse10|0.20|4800': 1.0, 'sparse5|0.20|4800': 1.0, 'sparse2|0.20|4800': 0.016666666666666666}

Detection (mf25, gap 2.5): {'sparse40|0.20|4800': 1.0, 'sparse20|0.20|4800': 1.0, 'sparse10|0.20|4800': 1.0, 'sparse5|0.20|4800': 1.0, 'sparse2|0.20|4800': 0.8333333333333334}

F1 at S=5: pair 0.450 vs mf4 0.703; at S=2: pair 0.333, mf4 0.483, mf25 0.961.

Every number is recomputed from the raw rows by `verify_sia8c_offline.py`.
