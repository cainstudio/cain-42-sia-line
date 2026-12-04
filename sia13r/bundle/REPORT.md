# SIA-13R — CV shrinkage repairs the real-data collapse

Verdict: `CV_SHRINKAGE_SAFETY_FIX_SUPPORTED` (6/6)

Primary (rank 1, lambda 1.0): selection plain 0.968, uncapped 0.932, shrunk 0.932.

Replication (rank 4, lambda 0.0): selection plain 0.936, uncapped 0.530, shrunk 0.936.

The shrinkage switches the estimator off when the rank over-corrects. It is a safety fix, not a lift: a lift is explicitly not claimed.
