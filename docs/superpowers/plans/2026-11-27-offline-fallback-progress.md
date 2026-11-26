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
