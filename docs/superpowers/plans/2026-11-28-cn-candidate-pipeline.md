# Chinese Candidate Pipeline Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** Run default stages 1–6 before ordered extended stages 7–10, replacing exhaustive 10-digit guessing with bounded structured candidates.

**Architecture:** A platform-independent candidate module builds deterministic, cached inputs and immutable stage descriptions. A profile scheduler reuses the existing checkpoint runner and run locking, persists each stage independently, and prioritizes defaults over extensions. AirJack selects the new profile for batch dictionary mode; the old explicit numeric profile remains available for compatibility.

**Tech Stack:** Python 3.9 standard library, existing Hashcat 8 and unittest infrastructure.

**Spec:** `docs/superpowers/specs/2026-11-28-cn-offline-priority-design.md`, as superseded by the user's latest default/extended grouping and permission to restart old computation progress.

## Global Constraints

- Default stages 1–6; extended stages 7–10. A captured AP completes its defaults before its extensions.
- New default work preempts extensions; one Hashcat process at a time; 300-second fair rotation, 24-hour capture/extension window.
- Stage 10 contains valid date + two digits, repeated five-digit blocks, and bounded common numeric-fragment combinations; no complete 10-digit space.
- On the first new-profile run, discard old numeric/dictionary progress and establish fresh stage state. Preserve captured hashes/pcaps and recovered results; later resumes retain the new state.
- Keep source bytes/case/spaces in the merged dictionary; keep short seed words until final candidate generation.
- No new dependencies, no live capture/guessing for validation, only necessary tests, commit locally without pushing.
- Reuse the shared checkout per established session authorization.

## Review Focus

- A partially completed default stage must block extensions on that AP and resume the right checkpoint.
- An old run or copied run must not supply an executable or an escaping artifact path.
- Cache reuse must notice changed or missing inputs, rules and generated files.
- Missing factory configuration is a logged skip, not a failure or an unrestricted global mask.
- Phone stages must be disjoint and total 5,216,000,000; stage 10 must remain bounded.

### Task 1: Deterministic candidate assets

**Files:** Create `candidate_profiles.py`, `resources/cn_candidates.json`, `tests/candidate_profiles_test.py`; update `.gitignore`.

**Interfaces:** `CandidateStage(id, ordinal, name, arguments, inputs, candidates, skip_reason='')` with `group`, `key`, `fingerprint`, `command(hashcat, hash_file)`; `prepare_profile(wordlist, source_dir, cache_dir, year)` returning `CandidateProfile.stages(bssid, factory_profiles, extended)`.

- [x] Write tests for dictionary priority without loss, short seeds and valid dates, bounded structured-10 space, exact phone coverage and conditional factory rules, deterministic cache invalidation.
- [x] Run targeted tests and observe missing-feature failures.
- [x] Implement cached dictionary, curated generic pinyin terms plus existing conwnet alphabetic stems, native rule/hybrid/combinator inputs and single-mask phone parts. Limit quick derivations to 10 million and expanded derivations to 100 million.
- [x] Verify tests and prepare the real local assets without running Hashcat attacks.

### Task 2: Profile scheduling and state

**Files:** Modify `offline_jobs.py`; add behavior tests to `tests/offline_jobs_test.py`.

**Interfaces:** `ProfileScheduler(results, execute, stages_for_result, ...)` supplies `OfflineTask.stage`; exposes existing `submit`, `finish_capture`, queue-reporting and active-task interfaces.

- [x] Write and run failing tests for default-before-extension, preemption/resume, one-time legacy reset, complete-stage preservation, missing checkpoints and budget handling.
- [x] Add stage-based persistence, grouping and scheduling; bind all new restore paths to the run directory. Archive old progress on migration while keeping captures.
- [x] Verify profile tests and the existing state/checkpoint tests.

### Task 3: AirJack integration

**Files:** Modify `airjack.py`, `tests/batch_capture_test.py`, `README.md` and the spec.

**Interfaces:** Batch dictionary mode defaults to `--candidate-profile cn`; `--candidate-profile legacy` retains explicit legacy behavior. Add verified per-AP factory format selection, frozen candidate year and an optional progress-reset switch. Existing fallback enable/disable flags alias extended-stage selection in the new profile.

- [x] Add CLI and batch integration regressions for profile defaults, manifest execution, resume/reset and cleanup protection.
- [x] Wire profile preparation, stage command dispatch, config/resume, progress logs and summaries. Dry-run never prepares assets or mutates old progress.
- [x] Validate known synthetic hashes through rule/hybrid/combinator paths and checkpoint control as necessary; no live AP guessing.
- [x] Run the full suite and check the final command with dry-run. The independent reviewer transport failed; complete a separate self-review and record this limitation in the progress ledger.

Delivery: commit the complete change locally without pushing.
