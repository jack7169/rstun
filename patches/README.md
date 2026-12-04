# Patched crates

`quinn-proto-0.11.13/` is quinn-proto 0.11.13 from crates.io with one change in `src/connection/mod.rs`
(`MAX_PTO_INTERVAL`, `cap_pto`, used by `pto_time_and_space`): the probe timeout's exponential backoff is capped at
1 s, never below the un-backed-off PTO.

Why: through a long path blackout (a Starlink SKY_SEARCH, 15-30 s) the stock backoff doubles the gap between
probes, so a connection that survives the blackout stays silent for up to as long again after the path returns.
With the cap it probes at least once a second and resumes within about a second.

Cargo.toml's `[patch.crates-io]` points at this copy. When upgrading quinn, re-apply the change to the new
quinn-proto version or drop this patch.
