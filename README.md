# AirJack

AirJack scans nearby Wi-Fi networks on macOS using CoreWLAN, helps you pick a target, and orchestrates [AirSnare](https://github.com/rtulke/airsnare) plus [hcxpcapngtool](https://github.com/ZerBea/hcxtools) to capture WPA/WPA2/WPA3 handshakes. It then converts the capture to [hashcat](https://hashcat.net/hashcat/) format and guides you through dictionary, brute-force, or manual cracking workflows with optional cleanup for sensitive files.

![License](https://img.shields.io/badge/license-MIT-blue.svg)

## Legal Disclaimer

This tool is provided for **EDUCATIONAL PURPOSES ONLY**. Only use AirJack on networks you own or have explicit permission to test. Unauthorized access to computer networks is illegal and punishable by law.

## Features

- Scan for nearby Wi-Fi networks
- Capture WPA/WPA2 handshakes 
- Perform dictionary or brute-force attacks
- Configurable via command line or config files
- Detailed logging and verbose mode

## Requirements

### System Requirements
- macOS (uses CoreWLAN and CoreLocation)
- Python 3.7+

### External Dependencies
These tools must be installed separately:
- [AirSnare](https://github.com/rtulke/airsnare) - WPA handshake capture tool (recommended)
- [hashcat](https://hashcat.net/hashcat/) - Password recovery utility
- [hcxpcapngtool](https://github.com/ZerBea/hcxtools) - Conversion tool for handshake captures


### Quick Setup (macOS)
```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/rtulke/AirJack/main/install.sh)"
```

### Python Dependencies
```
pip install -r requirements.txt
```

## Manuel Installation (macOS)

1. Clone the repository and install virutal python environment:
```bash
git clone https://github.com/rtulke/AirJack.git
cd AirJack
python3 -m venv venv
source venv/bin/activate
```

2. Install Python dependencies:
```bash
pip install -r requirements.txt
```

3. Install external tools:
```bash
# Install Homebrew if not already installed
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

# Install AirSnare (capture backend), hashcat and hcxtools
brew tap rtulke/airsnare
brew install airsnare hashcat hcxtools
```

4. Setup system wide
```bash
# Copy AirJack script to `/usr/local/bin/airjack`
sudo cp airjack.py /usr/local/bin/airjack
sudo chmod +x /usr/local/bin/airjack

# Install man page and updating mandb
sudo cp airjack.1 /usr/local/share/man/man1/
sudo mandb

# Use the AirJack script from any directory
$ airjack -h

# Create default configuration (optional)
$ airjack -C ~/.airjack.conf

# You can also try to edit the new generated configuration file
$ vim ~/.airjack.conf

# Try using the manual
$ man airjack
```

## Usage

### Basic Usage

**Recommended (uses launcher script):**
```bash
./airjack
```

**Or directly with Python:**
```bash
# On macOS 15+ (Sequoia), use system Python:
/usr/bin/python3 airjack.py

# On older macOS or if not using venv:
python3 airjack.py
```

This will:
1. Scan for available networks
2. Allow you to select a target network
3. Capture a handshake
4. Provide options for cracking the handshake

**Note:** The `./airjack` launcher automatically selects the correct Python version for your system, especially important on macOS 15+.

### Command Line Options

```
Configuration:
  -c CONFIG, --config CONFIG
                        Path to configuration file
  -C PATH, --create-config PATH
                        Create a default configuration file at the specified path

Tool Paths:
  --hashcat-path PATH   Path to hashcat executable
  --airsnare-path PATH  Path to airsnare executable
  --zizzania-path PATH  Path to zizzania executable

Capture Backend:
  --capture-tool {airsnare,zizzania,tcpdump}
                        Select capture backend (batch passive default: tcpdump)

Network Selection:
  -i INTERFACE, --interface INTERFACE
                        Network interface to use
  -n INDEX, --network-index INDEX
                        Select network by index (skips interactive selection)
  --batch [BSSID ...]    Listen to same-channel APs together, strongest groups first
  --exclude-ssid SSID    Exclude an SSID and its 5G suffix variants
                        Batch default excludes HUAWEI_WLAN
  --output-dir DIR      Directory for batch runs (default: captures)
  --rounds COUNT        Maximum rounds, with a fresh scan before each round
                        0 repeats until the time limit (default: 0)
  --run-hours HOURS     Scan/capture time limit in hours (default: 24)
                        Queued offline guessing finishes after capture ends

Capture Options:
  -d, --deauth          Enable deauthentication (default: disabled)
  --capture-file FILE   Output capture file (default: capture.pcap)
  --hashcat-file FILE   Output hashcat file (default: capture.hc22000)
  --capture-timeout SECONDS
                        Maximum capture time per channel group (default: 600 seconds)
  --handshake-grace SECONDS
                        After partial success, switch after this interval
                        without another completed AP, within the capture timeout
  --capture-only        Save captures without running password guessing

Cracking Options:
  -m MODE, --mode MODE  Attack mode: 1=Dictionary, 2=Brute-force, 3=Manual
  -w FILE, --wordlist FILE
                        Path to wordlist for dictionary attack
  -p PATTERN, --pattern PATTERN
                        Pattern for brute-force attack
  -o, --optimize        Enable hashcat optimization
  --candidate-profile {cn,legacy}
                        Batch dictionary stages (default: cn)
  --extended-wordlists / --no-extended-wordlists
                        Enable/disable cn stages 7-10 (default: enabled)
  --candidate-year YEAR
                        Last date-generation year; saved on resume
  --factory-profile BSSID=FORMAT
                        Explicit verified factory format for one AP
  --reset-offline-progress
                        Restart cn stages once, keeping captures and recovered results
  --results [DIR]       Show saved Wi-Fi names, AP BSSIDs and passwords (read-only)
  --offline             Run saved offline work without scanning or capturing
  --recapture BSSID      Start a fresh attempt for one AP while other APs continue
  --fallback-slice SECONDS
                        Rotation interval for equal-priority tasks (default: 300)
  --hashcat-virtmulti COUNT
                        Virtual OpenCL instances per GPU (default: 1)
                        Values above 1 select OpenCL and preserve restore positions

Misc Options:
  --auth-timeout SECONDS
                        Timeout for location authorization (default: 60 seconds)
  --cleanup             Clean up sensitive files after completion
  --dry-run             Simulate actions without running external tools
  --ignore-missing      Ignore missing tools and continue
  --no-banner           Disable banner display
  -v, --verbose         Enable verbose output
```

### Configuration File

AirJack supports configuration files in INI format. The tool checks for configuration in this order:
1. Custom config specified with `-c/--config`
2. User config at `~/.airjack.conf`
3. System config at `/etc/airjack.conf`

Example configuration:

```ini
[General]
capture_file = capture.pcap
hashcat_file = capture.hc22000
auth_timeout = 60
cleanup = false

[Paths]
hashcat_path = /usr/local/bin/hashcat
airsnare_path = /usr/local/bin/airsnare

[Defaults]
interface = en0
deauth = false
optimize = true
verbose = false
```

## Examples

### Batch Capture and Concurrent Offline Dictionary Guessing

```bash
./venv/bin/python3 airjack.py --batch
```

Batch mode rescans before every round and groups selected APs by band and channel across 2.4 GHz and 5 GHz. APs on the same channel are captured together. Channel groups are visited in order of their strongest pending AP's RSSI, and APs within each group are processed in descending RSSI. It retains both bands even when their APs share an SSID or use corresponding 5G names. It excludes `HUAWEI_WLAN` and common `_5G`, `-5G`, `5G`, and `5GHz` suffix variants. Exclusion matching uses the SSID with a terminal 5G suffix removed. Open, enterprise, and WPA3-only networks are skipped because this WPA personal dictionary workflow cannot test their passwords.

Scanning and capture repeat for 24 hours by default. `--rounds 0` sets no limit on the number of rounds, and `--run-hours 24` sets the capture time budget. Set `--rounds COUNT` to stop after a fixed number of rounds or `--run-hours HOURS` to change the time budget. The first limit reached ends scanning and capture, then queued offline guessing finishes. Each round discovers new APs, updates channel and signal information, and retries targets still missing usable hashes. APs with verified hashes are skipped in later rounds. Empty or very fast rounds wait until at least 10 seconds have passed before starting the next scan. `summary.json` records completed rounds and the stop reason.

For each channel group, AirJack captures for up to 600 seconds, bounded by the remaining total time budget. Batch passive mode automatically uses the system's tcpdump when a backend or backend path has not been configured. Its `-U` option flushes each packet to disk, and its filter collects target beacons, probe responses, association/reassociation requests with possible PMKIDs, and EAPOL frames including padded QoS frames. Console progress prints approximately every 10 seconds with elapsed time, remaining time, capture size, and verified target counts. AirJack checks newly written capture data with hcxpcapngtool and ends listening when every target has usable hashes. With `--handshake-grace`, partial completion starts an additional waiting interval that resets when another AP is completed, bounded by the capture timeout. It saves each round's shared capture and converter report under `channels/round-NNNN/`, splits raw packets into each AP's capture file, and writes separate hash files. For padded radiotap captures, conversion uses a temporary copy with MAC alignment padding removed. Original capture files, frame data, timestamps, and FCS values are preserved. Passive capture requires a client connection or reconnection during the capture window.

As soon as hcxpcapngtool verifies usable hashes for an AP, AirJack saves that AP's hash file and queues offline guessing. One Hashcat task runs in the background while listening continues on the current channel or moves to the next. APs ready in the same update are queued in descending RSSI order, and each AP is queued once. Console logs show queuing, task start, completion, and Hashcat status updates every 10 seconds. A failed capture or guessing task allows other APs to continue.

Batch dictionary mode defaults to `--candidate-profile cn`. Each AP completes default stages 1–6 before running extended stages 7–10 in order:

| Group | Stage | Candidates |
| --- | --- | --- |
| Default | 1–3 | Common WPA lists, all conwnet lists, then remaining RockYou-WPA; one ordered merged dictionary |
| Default | 4 | Bounded pinyin/initials combinations with common numeric fragments, years, case and symbols |
| Default | 5 | All 8-digit numbers, including leading zeroes |
| Default | 6 | Bounded numeric and valid-date prefixes/suffixes for pinyin seeds |
| Extended | 7 | All 9-digit numbers, including leading zeroes |
| Extended | 8 | An explicitly configured factory format for this AP; skipped when unconfigured |
| Extended | 9 | Versioned mainland-China mobile-number format, 5,216,000,000 candidates |
| Extended | 10 | Valid eight-digit dates plus two digits, five-digit blocks repeated twice, and bounded numeric-fragment combinations |

Stage 10 has 4,788,262 candidate attempts for year 2026, rather than a full 10-digit search. The curated pinyin resource is not a trained frequency model. Quick combinations are capped at 10 million and expanded combinations at 100 million attempts; final candidates must meet WPA length limits. Inputs are cached by content in `wordlists/generated/`; source bytes, case and spaces are retained. Candidate dates cover 1900 through `--candidate-year`, which defaults to the current year for a new run and remains fixed on resume. Counts are upper bounds and may include duplicates or rejected lengths.

Ready tasks are selected by stage priority. New default work requests a checkpoint before taking over from an extension or a lower-priority default. Equal-priority tasks rotate after `--fallback-slice` seconds (default 300) when another eligible AP is waiting; this timer applies to each task execution, including the parts of a larger stage. Only one Hashcat process runs at a time. The capture and extension budget is `--run-hours`; queued defaults finish after that deadline. `--no-extended-wordlists` disables extensions without deleting their checkpoints; `--extended-wordlists` enables them again. The previous `--no-bruteforce-fallback` and `--bruteforce-fallback` names remain aliases. `--candidate-profile legacy` explicitly retains the old numeric fallback; `--fallback-min-digits` and `--fallback-max-digits` apply only to that profile.

Factory formats require `--factory-profile BSSID=FORMAT`; supported values are `digits8`, `hex8-lower`, `hex8-upper`, `lower4-digits4` and `digits4-lower4`. Configure one only when the target's actual format has been verified. AirJack does not infer a format from an SSID or OUI. `digits8` is skipped because stage 5 already covers it; all other supported formats contain fewer than five billion candidates each.

`--resume [DIR]` continues saved capture and offline work in the same directory. With no DIR, it selects the latest valid run under the project's `captures/` directory, or under an explicit `--output-dir`. The selected directory is printed and locked against concurrent runs. Resume rescans current channels and skips recapturing existing usable hashes. **On the first migration to the cn profile, old offline computation records are archived and all new stages start fresh; captures, hashes and recovered results are retained.** Subsequent resumes keep the new stage completion records and checkpoints. `--reset-offline-progress` explicitly repeats that reset for one invocation and is not saved in configuration; leave it out of routine commands. Each start or resume receives a fresh `--run-hours` window (default 24 hours); stopped time does not consume this window. `--rounds` limits this invocation's scans while on-disk round numbers keep increasing. An older directory without saved scope defaults to its recorded BSSIDs; explicitly combine `--resume --batch` to discover new APs under the current filters.

For normal continuation, use `./venv/bin/python3 airjack.py --resume`. It restores the saved mode, wordlist, candidate profile, extension setting, capture backend, GPU instance count and target scope. For example, a run started with `--hashcat-virtmulti 2` continues with two instances. The capture window and scan-round limit are fresh settings for each invocation: 24 hours and unlimited rounds by default. Add flags when you want to override those settings.

Ctrl+C, terminal hangup, and SIGTERM request a checkpoint and save `state.json`, its last valid backup, and `summary.json`. Critical logs also go to `run.log`. Forced termination or power loss resumes from the last on-disk checkpoint and may repeat a tail of the search. A missing saved checkpoint is reported rather than silently skipping work. Changed stage inputs invalidate the affected stage; a changed tool binary invalidates unfinished restore positions. Unaffected completed stages are retained. Hashcat 8 resumes with explicit task arguments plus `--restore-position`; `--restore` alone only prints a command. Cleanup preserves inputs needed by unfinished searches, including temporarily disabled extensions.

If Hashcat takes longer than 30 seconds to stop at a requested checkpoint, AirJack stops its child process. When that controlled stop leaves a saved restore file, the task remains resumable instead of being marked failed. Logs and task state distinguish reusing an existing checkpoint from saving a new one; work after the last saved position may repeat.

`--hashcat-virtmulti COUNT` changes GPU work distribution without changing candidate order or invalidating saved positions. The default is 1. Values above 1 use OpenCL with one virtual host and disable the Metal backend. On the tested Mac mini (Apple M6, 24 GiB, macOS 27.2.1, Hashcat 8.0.0), sequential mode-22000 benchmarks measured:

| Virtual instances | Aggregate speed | Change from 1 |
| --- | ---: | ---: |
| 1 | 229.0 kH/s | — |
| 2 | 253.5 kH/s | +10.7% |
| 4 | 248.2 kH/s | +8.4% |

Two instances were fastest among these measurements; benchmark speed is not a guarantee of sustained task speed. At 253.5 kH/s, the cn profile's 2026 structured 10-digit set represents about 19 seconds of pure calculation per AP, while a full 10-digit range would take about 11 hours; startup and checkpoint overhead are additional. The cn profile omits that full range. This Hashcat build exposes only pure kernels for mode 22000 and ignores `-w`/`--workload-profile`, so neither `-O` nor `-w 4` supplies a measured improvement here. Its Metal-only benchmark failed to compile an include despite the header existing on disk; OpenCL was verified with known-password PMKID and EAPOL inputs. Metal and OpenCL device listings refer to the same physical GPU on this machine.

Executable paths come from local configuration, tool discovery, or explicit command-line options. Resume data supplies task state and artifact paths. Copied run directories rebase saved artifacts into the current run, and cleanup checks that each resolved path belongs to that run. Lock files must be regular files with a single link, and symbolic links are rejected before opening.

The main program runs as the current user. It authenticates with `sudo` once before scanning and renews the terminal's cached credentials every 30 seconds until reconnection and cleanup finish. Batch mode automatically reconnects to the original Wi-Fi and uses separate directories for each run and BSSID. Each run saves `summary.json`, captured files, a hashcat potfile, and `recovered.txt` when a password is recovered. Ordinary sudo credential caching must be enabled for renewal to work.

Successful recovery immediately ends that AP's remaining default and extended tasks, including after resume. A new password written during a still-running stage also stops that AP's current search, so partial recovery does not wait for the whole dictionary to exhaust. A prominent result block shows the Wi-Fi name, BSSID and password. The run also keeps a readable `recovered-summary.txt`, readable only by its owner. `--results [DIR]` displays the current saved recoveries at any time, including while a run is active and for older runs without that text summary. It performs a read-only query without starting capture or Hashcat. Password spaces are preserved, and Hashcat's hex-encoded output is decoded for display; control characters are escaped.

`--offline` processes saved hashes with the same candidate stages, state and restore files used during capture. It selects the latest run when `--resume DIR` is omitted. It does not request sudo/location access or scan the Wi-Fi interface, and it does not require a capture backend. Hashes may be regenerated from saved captures, including interrupted captures, if the converter is available; APs without usable saved input are skipped. Ctrl+C, SIGTERM and terminal hangup save progress through the same checkpoint runner. Resume with or without `--offline` to switch modes; completed work and candidate year remain unchanged. The run lock prevents two writers/Hashcat instances from using the same run simultaneously; result queries remain available.

When a saved AP's password changes, `--recapture BSSID` starts a fresh attempt for that AP while continuing other APs in the current scope. Repeat the flag for multiple APs. The selected AP gets new capture, restore and password-cache paths; previous files and an AP-state copy remain in its attempt history. Other APs keep their completion records and checkpoints. Results show current attempts, so a previous password is not reported as the new attempt's success. Invalid paths in a readable current snapshot are reported instead of restoring an older password attempt. `--recapture` implies the latest run when `--resume` is omitted, cannot be combined with `--offline`, and is not saved as a repeating setting. Use it only when a new capture is intended.

The downloaded default dictionary is `wordlists/wpa-dictionary.txt`, containing 11,310,310 unique candidates with lengths from 8 through 63 bytes (121,778,612 bytes on disk). In priority order, it merges all nine wordlists from [conwnet/wpa-dictionary](https://github.com/conwnet/wpa-dictionary/tree/a7c1344b6726b484fc5f851d9847f3395f4ad075), all three [SecLists/WiFi-WPA wordlists](https://github.com/danielmiessler/SecLists/tree/01bd31a91d11025e37c776b01edfe61c58dba784/Passwords/WiFi-WPA), and the WPA-length-filtered [SecLists RockYou list](https://github.com/danielmiessler/SecLists/blob/fcde9140df969b1e4d7bb056122646dace4ed4cc/Passwords/Leaked-Databases/rockyou.txt.tar.gz). Duplicates across all sources are retained only at their first occurrence, preserving candidate bytes, case, spaces, and source order. Pinned source commits, per-file counts, unique additions, and checksums are recorded in `wordlists/wpa-dictionary-source.json`. The original conwnet and filtered RockYou inputs remain available locally as `wordlists/conwnet-wpa.txt` and `wordlists/rockyou-wpa.txt`.

The conwnet candidates include numeric, pinyin, keyboard, English, and date patterns. The repository has Chinese documentation but no published mainland-China sample hit-rate comparison; the combined list's larger size does not guarantee a match.

```bash
# Repeat passive capture for 24 hours, with 120 seconds per channel and a 30-second partial-completion wait
./venv/bin/python3 airjack.py --batch --capture-tool tcpdump --capture-timeout 120 --handshake-grace 30

# Run at most three rounds within a 12-hour capture budget
./venv/bin/python3 airjack.py --batch --rounds 3 --run-hours 12

# Choose a different dictionary or capture duration
./venv/bin/python3 airjack.py --batch -w /path/to/wordlist.txt --capture-timeout 120

# Select specific BSSIDs while applying the same signal and SSID filters
./venv/bin/python3 airjack.py --batch AA:BB:CC:DD:EE:01 AA:BB:CC:DD:EE:02

# Preview the workflow using the current virtual environment
./venv/bin/python3 airjack.py --batch --dry-run

# Normal continuation: restore the latest run's settings and progress
./venv/bin/python3 airjack.py --resume

# Start a new run with two OpenCL instances; later resumes retain this setting
./venv/bin/python3 airjack.py --batch --hashcat-virtmulti 2

# Discover current APs beyond a previously saved explicit BSSID selection
./venv/bin/python3 airjack.py --resume --batch

# Override only the settings you want to change for this invocation
./venv/bin/python3 airjack.py --resume --run-hours 12 --rounds 3

# Resume an exact directory and keep its saved target scope
./venv/bin/python3 airjack.py --resume captures/<run-directory>

# View recovered Wi-Fi names, APs and passwords without searching logs
./venv/bin/python3 airjack.py --results

# Continue only saved offline work; no scanning or capture
./venv/bin/python3 airjack.py --offline --resume

# Switch back to capture with the same saved progress
./venv/bin/python3 airjack.py --resume

# Password changed: recapture one saved AP, continuing other APs (example BSSID)
./venv/bin/python3 airjack.py --resume --recapture 02:00:00:00:00:01

# Capture and run only default stages 1-6, preserving any existing extended checkpoints
./venv/bin/python3 airjack.py --batch --no-extended-wordlists
```

### Dictionary Attack on Specific Network

```bash
./airjack -n 1 -m 1 -w /path/to/wordlist.txt -o

# Or with Python directly:
/usr/bin/python3 airjack.py -n 1 -m 1 -w /path/to/wordlist.txt -o
```

### Brute Force with Pattern

```bash
./airjack -m 2 -p "?d?d?d?d?d?d?d?d" -o
```

### Using Custom Configuration

```bash
./airjack -c /path/to/custom/config.conf
```

## Troubleshooting

### Common Issues

#### 1. "Error: Missing required dependency: No module named 'CoreWLAN'"

**Cause:** You're using a non-system Python (e.g., from Homebrew or python.org) which doesn't have access to macOS frameworks by default.

**Solution Option 1** (Recommended): Use the launcher script
```bash
./airjack
```
The launcher automatically handles Python selection.

**Solution Option 2**: Use system Python directly
```bash
/usr/bin/python3 -m pip install prettytable pyfiglet
/usr/bin/python3 airjack.py
```

**Solution Option 3**: Install PyObjC for your Python
```bash
pip3 install pyobjc-framework-CoreWLAN pyobjc-framework-CoreLocation
```

---

#### 2. Location Services Authorization Issues

**Problem:** Location services popup doesn't appear, or authorization fails.

**Solutions:**

**For "Already Denied" errors:**
1. Open **System Settings** -> **Privacy & Security** -> **Location Services**
2. Find your terminal app (Terminal.app or iTerm2)
3. Enable location services for it
4. Restart AirJack

**For macOS 15+ (Sequoia) - IMPORTANT:**

macOS 15 has significant changes to Location Services that affect Python scripts:

**Problem:** Networks show with `BSSID: None` even though Python has Location Services enabled.

**Root Cause:** When using a Python virtual environment (venv), the Python process runs under your terminal app (iTerm2, Terminal.app, etc.), NOT as the Python shown in Location Services. macOS 15 removed the "+" button to manually add apps, making it impossible to add terminal apps to Location Services.

**Solution 1: Use the Launcher Script (Easiest)**
```bash
./airjack  # Automatically uses system Python on macOS 15+
```

The launcher script automatically detects your macOS version and uses the appropriate Python.

**Solution 2: Use System Python Directly**
```bash
# Instead of using venv Python:
source venv/bin/activate
python airjack.py  # Won't work - runs under terminal, no Location Services

# Use system Python directly:
/usr/bin/python3 airjack.py  # Works - uses Python's Location Services permission
```

**Setup for System Python:**
```bash
# Install dependencies for system Python (one-time)
/usr/bin/python3 -m pip install --user prettytable pyfiglet
```

**Why This Works:**
- System Python (`/usr/bin/python3`) has its own entry in Location Services
- Virtual environment Python inherits terminal app's permissions (which don't exist)
- Using system Python bypasses the terminal app permission requirement

**Alternative (if system Python doesn't work):**
Try resetting Location Services for your terminal:
```bash
# For iTerm2:
killall iTerm2
tccutil reset LocationServices com.googlecode.iterm2

# For Terminal.app:
killall Terminal
tccutil reset LocationServices com.apple.Terminal
```

**For "NoneType" authorization errors:**
- This has been fixed in the latest version
- Update to the latest version from the main branch
- The tool now handles None authorization status gracefully

---

#### 3. "Capture file not found: capture.hc22000"

**Cause:** No valid WPA handshake was captured in the pcap file.

**Solutions:**
1. Ensure clients are connected to the target network (handshakes are captured during client connection)
2. Enable deauthentication with `-d` flag to force reconnections:
   ```bash
   ./airjack -d
   ```
3. Wait longer for clients to naturally connect/reconnect
4. Use verbose mode to see more details:
   ```bash
   ./airjack -v
   ```
5. Verify the capture file exists and has data:
   ```bash
   ls -lh capture.pcap
   ```

---

#### 4. Networks Showing as `<hidden>` with No BSSID

**Cause:** Some network entries return invalid BSSID data.

**Status:** Fixed in the latest version (commit 221deb8)
- Networks with invalid BSSID are now automatically skipped
- Update to the latest version if you encounter this issue

---

#### 5. Permission Errors

**Problem:** "Permission denied" when running tools.

**Important:** Do NOT run AirJack itself with `sudo`. macOS never shows the Location Services prompt to a root process, so a `sudo` run gets no BSSIDs (networks show `BSSID: None`) and no Location Services entry is created. Run AirJack as your normal user - it requests elevation only for the capture backend, and only when that step actually needs it.

```bash
# Run as your normal user (no sudo):
./airjack
# Or with Python directly:
/usr/bin/python3 airjack.py
```

Make sure external tools are executable:
```bash
chmod +x /usr/local/bin/airsnare
```

---

#### 6. Tool Not Found Errors

**Problem:** "hashcat not found", "airsnare not found", or "hcxpcapngtool not found"

**Solution:**
Check tool paths and install if missing:
```bash
# Check if tools are installed
which hashcat
which hcxpcapngtool

# Install via Homebrew
brew install hashcat hcxtools

# Build AirSnare
git clone https://github.com/rtulke/airsnare.git
cd airsnare && make && make install
```

Or specify custom paths:
```bash
./airjack --hashcat-path /custom/path/hashcat \
          --airsnare-path /custom/path/airsnare
```

---

### Getting Help

If you encounter issues not covered here:
1. Check existing [GitHub Issues](https://github.com/rtulke/AirJack/issues)
2. Run with verbose flag `-v` for detailed output
3. Open a new issue with:
   - macOS version
   - Python version (`python3 --version`)
   - Complete error message
   - Steps to reproduce

### Troubleshooting: Stuck in Monitor Mode (macOS)

If your Wi-Fi interface gets stuck in monitor mode or you cannot reconnect to your normal network on macOS, use the helper script `connect.py`:
- Scans available networks and lets you select one by ID to reconnect.
- Tries stored credentials first; prompts for password if needed.
- Can disable monitor mode and re-enable Wi-Fi power.

See [`README_connect.md`](https://github.com/rtulke/AirJack/blob/main/README_connect.md) for details and usage examples.

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -am 'Add some amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request
