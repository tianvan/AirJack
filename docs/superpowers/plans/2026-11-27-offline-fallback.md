# Offline Fallback and Resume Implementation Plan

> **For agentic workers:** Use superpowers:executing-plans to implement this plan task by task. Steps use checkbox syntax for tracking.

**Goal:** Add preemptible idle numeric fallback and durable batch resume, including an optional default resume directory.

**Architecture:** A standalone offline module owns durable state, directory locking, the two-priority scheduler, and checkpoint-controlled Hashcat processes. AirJack retains scanning/capture and publishes immutable AP inputs to that scheduler. Existing public cracking methods remain compatible.

**Tech Stack:** Python 3.9, unittest, standard-library threads/PTY/fcntl, installed Hashcat 8.

**Spec:** /Users/sire/Projects/AirJack/docs/superpowers/specs/2026-11-27-offline-fallback-design.md

## Global Constraints

- Use `./venv/bin/python3` and preserve the current dirty checkout and existing captures.
- Defaults: 8–10 numeric digits; 300-second fair slices; one Hashcat process; dictionary priority; 10-second logs/snapshots; 30-second checkpoint timeout.
- Each invocation/resume receives a fresh `--run-hours` window, default 24 hours; completed search work remains saved.
- Bare `--resume` uses the latest valid run under project captures/ or an explicit --output-dir.
- Legacy directories restrict scope to recorded BSSIDs unless --batch explicitly changes it.
- No live captures or long searches are needed for verification. No commit or push is requested.

## Review Focus

- Terminal loss and mid-launch stopping must persist recoverable work without an orphan computation process.
- Missing or changed inputs must not reuse incorrect restore positions.
- Legacy and partially written runs must not silently lose captured hashes or broaden scope.
- Resumed finite rounds must not overwrite prior round directories.
- Deadline, interruption and checkpoint exits must not be confused with exhausted search.

### Task 1: Durable run state and default directory

**Files:** Create offline_jobs.py; create tests/offline_jobs_test.py.
**Interfaces:** resolve_resume_directory(parent, requested), load_run_state(directory), atomic_json(path, value), file_fingerprint(path), RunDirectoryLock(directory).

- [ ] Write tests for latest valid run, explicit directory, no candidate, state backup and legacy import, exclusive directory lock.
- [ ] Run `./venv/bin/python3 -B -m unittest discover -s tests -p offline_jobs_test.py -v`; observe missing implementation failures.
- [ ] Implement the state and directory interfaces with atomic replacement and verified backup fallback.
- [ ] Run the same tests and confirm passing.

### Task 2: Scheduler and checkpoint process control

**Files:** offline_jobs.py; tests/offline_jobs_test.py.
**Interfaces:** OfflineTask, TaskOutcome, OfflineScheduler.submit/start/finish_capture/join, CheckpointRunner.run.

- [ ] Write event-driven tests proving dictionary preemption, progress restore, shorter-stage fairness, expired budget and failure handling.
- [ ] Write a fake executable test proving PTY checkpoint control, a single c request, process exit before resume and correct restore arguments.
- [ ] Implement one scheduler thread, durable AP job records, independent stage restore files and a bounded process runner.
- [ ] Run offline module tests; inspect failures before further changes.

### Task 3: AirJack integration and resume lifecycle

**Files:** airjack.py; tests/batch_capture_test.py.
**Interfaces:** argparse --resume [DIR], fallback switches/min/max/slice; existing run_batch/crack_capture/_run_hashcat with optional task context.

- [ ] Write tests for bare resume, legacy resume, resumed scanning/queued hashes, changed dictionary and completed stage preservation.
- [ ] Integrate saved configuration, directory locks, schema-backed snapshots, increasing round directories and orphan identity validation.
- [ ] Replace the old guessing worker with the scheduler while retaining capture callbacks, cleanup safeguards and return semantics.
- [ ] Handle Ctrl+C/SIGHUP/SIGTERM and restore terminal signal handlers after the run.
- [ ] Run the existing and new batch tests with fallback disabled only in legacy test fixtures whose scope is dictionary execution.

### Task 4: Documentation, verification and review

**Files:** README.md; this plan's progress ledger.

- [ ] Document default fallback and resume commands, per-start time budget and checkpoint limits.
- [ ] Run `./venv/bin/python3 -B -m unittest discover -s tests -p '*test.py'`, CLI dry runs and git diff --check.
- [ ] Have one fresh reviewer inspect final implementation against the spec. Fix important findings with reproducing tests.
- [ ] Audit every spec requirement against implementation and tests; report actual results and remaining limitations.
