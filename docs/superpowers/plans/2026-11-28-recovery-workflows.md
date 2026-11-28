# Recovery Workflow Implementation Plan

> **For agentic workers:** Use superpowers:executing-plans to implement this plan inline, task by task.

**Goal:** Show recovered credentials clearly and support selective recapture plus offline-only execution with shared durable progress.

**Architecture:** A result-report module reads existing per-AP password files. Both capture and offline mode use the current scheduler and checkpoint runner. Selective recapture switches just that AP to new attempt paths and a new potfile under the same locked run.

**Tech Stack:** Existing Python 3.9 environment and unittest; no additional dependencies.

**Spec:** `docs/superpowers/specs/2026-11-28-recovery-workflows-design.md`.

## Global constraints

- Continue other APs during selective recapture, retaining their checkpoints.
- Do not alter candidate order or generation; capture and offline modes share stage fingerprints.
- Queries and dry-runs are read-only; tests do not use real capture or real AP guessing.
- Preserve old attempts and recovered results. Recapture and offline flags are not sticky configuration.
- Confine all attempt, restore, recovery and potfile paths to the run.

## Review focus

- A recovered AP must not launch another stage, including after mode switches and resume.
- Changing an AP password must not reuse its old capture, recovery file, checkpoint or cached password.
- Switching modes must retain a partially completed stage and the frozen candidate year.
- Result queries must work on an active/older run without taking its writer lock or initializing Wi-Fi.
- Interrupted recapture and copied runs must not recover data from an old or escaping path by accident.

## Task 1: Clear recovery output

**Files:** `recovery_results.py`, `airjack.py`, `tests/recovery_results_test.py`, `tests/batch_capture_test.py`.

**Interfaces:** `read_recoveries(directory, results)` returns SSID/BSSID/password records; `format_recoveries(directory, records)` returns readable text; `write_recovery_summary(directory, text)` publishes mode-0600 text atomically. `--results [DIR]` uses these without constructing WiFiCracker.

- [x] Write failing tests for visible SSID/BSSID/password mapping, duplicate/hex/space handling, missing/escaping password files and read-only CLI behavior.
- [x] Implement reporting, new-hit log blocks, start/finish summaries and result lookup.
- [x] Run focused report and CLI tests; expected: all pass.

## Task 2: Offline-only execution and terminal recovery

**Files:** `airjack.py`, `tests/offline_jobs_test.py`, `tests/batch_capture_test.py`.

**Interfaces:** `--offline` reuses `--resume` and `_run_batch_directory`; only the capture producer is disabled. Existing scheduler and signal/checkpoint runner remain authoritative.

- [x] Add checks that recovery cancels further execution immediately and after persisted resume; fix only if a failure is reproduced.
- [x] Write failing integration tests for no-radio/no-sudo offline execution, capture-only saved config, and shared checkpoints when switching in both directions.
- [x] Implement offline startup/tool checks and mode-specific producer/reporting behavior.
- [x] Run focused tests, including stop/restore through a deterministic fake executable; expected: original position reused and no recapture.

## Task 3: Selective recapture and delivery

**Files:** `offline_jobs.py`, `airjack.py`, `tests/offline_jobs_test.py`, `tests/batch_capture_test.py`, `README.md`.

**Interfaces:** `prepare_ap_recapture(directory, document, bssids, capture_name, hash_name)` creates fresh attempt paths and resets only selected rows before durable publication. A result may carry an optional `potfile` path, bound/rebased by the existing state loader. `--recapture BSSID` acts once under the run lock and retains other APs in scope.

- [x] Write failing tests for fresh capture/password/checkpoint generations, unchanged other AP progress, invalid target non-mutation, copied paths and dry-run behavior.
- [x] Implement attempt preparation, per-result potfile selection, and capture output paths that respect the current attempt.
- [x] Document result, offline, recapture and mode-switch commands.
- [x] Run focused tests, full regression suite, a final review and read-only previews against real saved data. Keep real credentials out of committed artifacts.
Delivery: commit the completed change locally, without pushing.
