# Vigil

A cross-platform system diagnostic tool for detecting indicators of compromise (IoCs) on Linux and macOS.

Vigil scans your system for signs of compromise — modified binaries, suspicious processes, unexpected network connections, unauthorized SSH keys, rogue persistence mechanisms — and reports what it finds. It runs locally with zero external dependencies beyond Python 3.9+, sends no telemetry, and stores all data on your machine.

## Why

Commercial EDR/endpoint protection tools provide real-time monitoring but require trusting a third party with deep visibility into your system. Vigil trades real-time detection for privacy and transparency: you can read every line of detection logic, nothing leaves your machine, and there's no persistent agent to maintain or be exploited.

Vigil is best suited for:
- Personal machines where you want compromise detection without third-party agents
- Periodic health checks on systems you manage
- Baseline monitoring to detect changes over time

## Requirements

- Python 3.9+
- Linux or macOS (both aarch64 and x86_64)
- No pip dependencies — stdlib only

## Quick Start

```bash
# Full scan with text report
python3 vigil.py

# JSON output
python3 vigil.py --json

# Save a baseline for future comparison
python3 vigil.py --save-baseline

# Compare against the last baseline
python3 vigil.py --compare latest

# Full coverage (some checks require root)
sudo python3 vigil.py

# Run only specific modules
python3 vigil.py --modules filesystem,network

# Enable active network reconnaissance (DNS lookups on connected IPs)
python3 vigil.py --active-recon
```

## What It Checks

Vigil runs 6 detection modules covering the most common indicators of compromise:

### Filesystem Integrity
- SHA-256 hashes of critical system binaries (`sudo`, `ssh`, `sshd`, `passwd`, etc.)
- Setuid/setgid binary enumeration — flags new setuid binaries in suspicious locations
- Hidden files in world-writable directories (`/tmp`, `/var/tmp`, `/dev/shm`)
- Recently modified files in system directories
- World-writable files in system paths
- **Linux:** `dpkg --verify` / `rpm -Va` for package integrity
- **macOS:** Code signature verification on key binaries

### Process Analysis
- Full process enumeration with parent-child relationship mapping
- Detection of processes running from `/tmp`, `/dev/shm`, or hidden directories
- Suspicious parent chains (shells spawned by web/database servers)
- **Linux:** Processes running from deleted executables, kernel module enumeration
- **macOS:** Code signature verification on running processes

### Network Connections
- Established outbound connections with process attribution
- Listening ports with process attribution
- Connections on non-standard ports from unexpected processes
- DNS configuration validation (flags unusual nameservers)
- `/etc/hosts` modification detection
- **Active recon (opt-in):** Reverse DNS on connected IPs, flags public IPs with no rDNS
- **Linux:** iptables/nftables rule inspection
- **macOS:** Proxy settings detection

### Persistence Mechanisms
- Crontab enumeration (user, system, `/etc/cron.d/`)
- Shell profile analysis with suspicious pattern detection (reverse shells, encoded payloads)
- At job enumeration
- **Linux:** Non-package-managed systemd units, init.d scripts, rc.local, XDG autostart
- **macOS:** LaunchAgents/LaunchDaemons, login items

### Users & Authentication
- User account enumeration — flags non-root UID 0 accounts, service accounts with login shells
- SSH authorized_keys monitoring (new keys are a strong IoC)
- Sudoers configuration — flags NOPASSWD entries
- Login history
- **Linux:** `/etc/shadow` permission checks, privileged group membership
- **macOS:** Admin group membership

### Log Analysis
- Authentication failure counting (SSH brute-force detection)
- Empty log file detection (cleared logs suggest cover-up)
- **Linux:** journalctl analysis, auth.log parsing for logins and sudo activity
- **macOS:** Unified log queries for auth events and suspicious temp directory activity

## Severity Levels

| Level | Meaning | Example |
|-------|---------|---------|
| **ALERT** | Strong indicator of compromise | Modified system binary, new SSH authorized key, hidden setuid binary |
| **WARNING** | Heuristically suspicious | Process running from `/tmp`, connection on non-standard port |
| **NOTICE** | New since last baseline, not inherently suspicious | New cron job, recently modified config file |
| **INFO** | Normal state, recorded for baseline | System binary hashes, process count, listening ports |

## Baseline Mode

Vigil's core value comes from tracking changes over time. Save a baseline of your system's normal state, then compare future scans against it:

```bash
# After a fresh install or when you know the system is clean
python3 vigil.py --save-baseline

# Later, check what changed
python3 vigil.py --compare latest

# Scheduled mode: auto-saves baseline, only outputs if something changed
python3 vigil.py --scheduled
```

Baselines are stored as JSON files in `baselines/` and rotated automatically (keeps the last 30).

## Scheduled Runs

Install a cron job (Linux) or LaunchAgent (macOS) to run vigil every 6 hours:

```bash
python3 vigil.py --install-schedule
```

In scheduled mode, vigil saves a baseline on each run and only produces output when it detects changes at NOTICE level or above. Remove the schedule with:

```bash
python3 vigil.py --remove-schedule
```

## Coverage & Privilege

Some checks require root access (reading other users' SSH keys, checking `/etc/shadow` permissions, inspecting all crontabs). When run without root, vigil reports exactly what it couldn't check:

```
--- COVERAGE GAPS ---

  [none] shadow_permissions: requires root
```

The report includes a coverage score (e.g., `34/35 full, 0/35 partial`) so you never mistake a limited scan for a clean system.

## CLI Reference

```
python3 vigil.py [options]

Options:
  --scheduled           Scheduled mode: quiet, auto-save baseline, diff-only
  --active-recon        Enable active network enumeration (DNS lookups)
  -v, --verbose         Increase verbosity (repeat for more)
  -o, --output-dir DIR  Output directory for reports (default: ./reports)
  --baseline-dir DIR    Baseline storage directory (default: ./baselines)
  --compare FILE        Compare against a specific baseline or 'latest'
  --modules LIST        Comma-separated: filesystem,processes,network,
                        persistence,users_auth,logs
  --min-severity SEV    Minimum severity: INFO|NOTICE|WARNING|ALERT
  --save-baseline       Save this run as a new baseline
  --json                Output JSON only
  --install-schedule    Install cron job (Linux) or LaunchAgent (macOS)
  --remove-schedule     Remove scheduled job
  --version             Show version
```

## Running Tests

```bash
python3 -m pytest tests/ -v
```

## Limitations

Vigil is not a replacement for a full EDR. It does not provide:
- Real-time monitoring (it scans at the moment it runs)
- Behavioral analysis or event correlation
- Memory forensics or fileless malware detection
- Threat intelligence feed integration

It is designed to catch the most common forms of system compromise — persistent backdoors, modified binaries, unauthorized access — with zero third-party dependencies and full transparency.

## License

MIT
