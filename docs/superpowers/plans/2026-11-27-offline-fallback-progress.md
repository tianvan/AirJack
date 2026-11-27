# Execution ledger — plan: 2026-11-27-offline-fallback.md

- Execution: inline in the shared checkout, as authorized by the user's request to implement the reviewed design.
- Ruling: reuse the current checkout and do not commit unrelated dirty changes; the user runs this checkout and requested prompt completion.
- Pre-flight: state interfaces feed the scheduler and AirJack; task outcomes preserve existing public boolean cracking methods.
- Task 1: complete. Six state tests went RED for the missing module, then passed; the existing suite also passed. Canonical paths resolve macOS /var symlinks.
- Task 2: started. Event-driven scheduler and a real PTY fake-child regression are written before implementation.
- Task 2: complete. All 13 offline-state/scheduler/PTY tests pass. A dictionary preemption preserves the interrupted fallback's queue position; timed rotations move to the end. The child-start fixture uses an explicit readiness event.
- Task 3: started. New CLI and batch-resume integration tests are written before production integration; existing dictionary-only fixture tests opt out of the new default fallback.
- Task 3: integrated. The 55-test suite passed, then four additional regressions caught partial recovery classification, missing checkpoint handling, completed-state reporting, and a process-launch persistence window. Those fixes now pass their targeted tests.
- Ruling: disable Markov ordering for numeric fallback, so the fixed mask's restore order does not depend on a separately updated statistics file.
- User requested a local commit without a push and one directly executable command. Stage only code/tests/docs/provenance; preserve captures and runtime logs.
- Task 4: final whole-suite verification and independent review in progress.
- Final review: reviewer performed a defensive static review, and declined functional validation of offline scheduling. Functional verification is provided by the local simulated-process and capture tests.
- Final: fixed snapshot executable-path loading, cross-directory cleanup, and lock symlink clobbering. Each finding was reproduced in a regression test and then passed after the fix.
- Ruling: copied runs rebase artifacts and discard the original run's process identity, preventing recovery from controlling the original instance. Executable selection comes from this machine or explicit command-line options.
- Task 4: complete. Final suite passed 62/62 in 17.023 seconds. The exact resume command passed dry-run on the existing captures directory, and git diff --check passed. Validation used simulated capture/child processes and did not run a full hardware capture/cracking cycle.

## Follow-up diagnosis and performance validation — 2026-11-28

- The inspected run contains two APs with usable EAPOL hashes and no recovered passwords. Both dictionaries and 8/9-digit stages are exhausted; neither 10-digit stage completed. Raw capture checks found matching M2/M3 frames, consistent nonces and replay counters, and correct EAPOL length/MIC serialization. These checks do not replace validation against the actual lab passwords.
- Reproduced the checkpoint bug: a preemption request exceeded the existing 30-second bound, and the resulting SIGINT exit was classified as failed despite an intact restore file. Controlled stops now retain a paused/interrupted state when a checkpoint exists, record `checkpoint_reused`, and clear stale error messages after a successful outcome. Unexpected error exits remain failures.
- A real Hashcat control test used synthetic input and a private copy of an existing restore file. It resumed, acknowledged the checkpoint key, returned a resumable outcome after controlled SIGINT, and left the original restore file unchanged. Resuming can repeat work after the last saved safe position.
- Added `--hashcat-virtmulti COUNT`, default 1, persisted in run configuration. Values above 1 select OpenCL with one virtual host. This compute-distribution setting is excluded from candidate fingerprints so existing positions remain usable.
- Sequential mode-22000 OpenCL benchmarks on the local M6 measured 229,013 H/s (1 instance), 253,480 H/s (2), and 248,223 H/s (4). Two instances were best among the tested choices, about 10.7% above baseline. Metal-only compilation failed; no Metal speed claim is made. Hashcat 8 ignores workload profiles and reports only pure kernels for this mode.
- CPU-reference PMKID/EAPOL fixtures were recovered 2/2 by native Hashcat and through `WiFiCracker.crack_capture()` with two virtual instances. These checks used a known synthetic password and did not guess against live APs.
- The existing 3-second capture-deadline test exposed several seconds of startup latency for freshly written executable shell fixtures. The fixture now retains the production process-group launcher, asserts the noninteractive sudo arguments, and runs its backend through the installed shell. Capture I/O and the original deadline assertions remain exercised. The targeted regression passed in 3.073 seconds.
- Whole-suite verification passed 64/64 in 22.437 seconds with no concurrent GPU benchmark. The documented two-instance resume command passed dry-run against the existing run, and `git diff --check` passed.
