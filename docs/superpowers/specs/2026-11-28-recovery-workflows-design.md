# Recovery results and shared capture/offline workflows

The user needs an immediately readable list of recovered Wi-Fi names, BSSIDs and passwords, without searching the run log. A successful recovery must end all remaining candidate work for that AP, including after resume. Password changes need an explicit way to obtain a new capture and start new work for that AP. Capture and offline-only execution must share durable stage/checkpoint state.

## Interfaces

- `--results [DIR]`: display saved recoveries from an explicit run or the latest run under `--output-dir`. Read-only; do not construct a Wi-Fi client, ask for sudo, scan, or launch Hashcat.
- `--offline --resume [DIR]`: process usable saved hashes with the existing scheduler and checkpoint runner. `--offline` alone selects the latest run. It does not scan, capture, request location permission, or require capture tools. Missing hashes may be regenerated from saved captures with the existing converter. APs without usable input are reported as skipped.
- `--recapture BSSID --resume [DIR]`: start a fresh capture attempt for the selected saved AP. The option can repeat and defaults to the latest run. It is incompatible with `--offline`. It is an invocation-only action, never saved as a repeating configuration option.
- Successful recoveries appear in a prominent log block and in a mode-0600 `recovered-summary.txt` at the run root. The result query works for older runs even before that summary exists.

The user explicitly chose to continue other APs while recapturing the selected AP. Preserve the saved batch scope; include explicitly requested recapture targets in a nonempty selected scope. Existing APs retain their captures, stage completion and restore positions. Recovered APs remain skipped unless specifically selected for recapture.

## Design choices

Use one scheduler/state format for capture and offline-only runs, rather than a separate offline queue or a second checkpoint format. Both entry points retain the run lock, single Hashcat process, signal handling and checkpoint semantics. The execution mode is not persisted, so switching modes cannot silently disable future capture.

For recapture, create a fresh private attempt directory below the AP directory and atomically publish the new artifact paths into state. Retain previous capture/checkpoint/password files and a copy of the previous AP record. A fresh attempt uses a fresh potfile so old passwords cannot short-circuit new work. This avoids destructive deletion or moving files that existing snapshots still reference.

Keep result formatting and password-file decoding in a small module; reuse existing state loading and path confinement. Preserve password spaces, decode Hashcat `$HEX[...]` output, escape terminal control characters, and report missing recovery files visibly. Do not put real recovered credentials into source, docs or tests.

## Verification

Use synthetic files and a deterministic fake Hashcat only. Verify immediate recovery stops, resume skips, shared checkpoints in both mode-switch directions, stop/restore, recapture isolation and fresh potfiles, copied-run path confinement, read-only result queries, and dry-run non-mutation. Run the full suite after implementation. Do not start real capture, real guessing, or an actual reset of the user's AP while implementing.

Work inline in the existing checkout, continuing this session's established workflow. No new dependencies. Any resulting commit stays local.
