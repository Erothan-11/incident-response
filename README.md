# Incident Response - Evidence Collector

![Bash](https://img.shields.io/badge/Bash-4EAA25?style=flat-square&logo=gnubash&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=flat-square&logo=linux&logoColor=black)
![License](https://img.shields.io/badge/License-GPL_3.0-blue?style=flat-square)

Rapid evidence collection script for Linux incident response. Follows RFC 3227 order of volatility - collects volatile data first, then persistent artifacts. Generates organized evidence directories, automated analysis, timeline and optional SHA-256 integrity hashes.

## Collection Phases

| Phase | Category | What it collects |
|---|---|---|
| 1 | **Volatile Data** | Running processes, open files, memory info, kernel modules, suspicious process detection |
| 2 | **Network State** | Active connections, listening ports, routes, ARP cache, firewall rules, suspicious connection alerts |
| 3 | **User Activity** | Logged in users, login history, accounts, SSH keys, shell history, suspicious command detection |
| 4 | **Persistence** | Crontabs, systemd units, init scripts, shell profiles, at jobs, SUID/SGID binaries |
| 5 | **Logs** | Auth/syslog, journal, audit logs, web server logs + automated analysis (failed SSH, web attacks) |
| 6 | **Filesystem** | Recently modified files, suspicious locations (/tmp, /dev/shm), executables, world-writable, immutable files |
| 7 | **Timeline** | Automated event timeline from auth events, file modifications, new users, new services |
| 8 | **Hashing** | SHA-256 integrity hashes for all collected evidence (optional) |

## Usage

```bash
# Standard collection
sudo ./ir-collect.sh

# Full collection (memory maps, deleted files, extended logs)
sudo ./ir-collect.sh --full

# With evidence integrity hashes
sudo ./ir-collect.sh --hash

# Full + hashes + custom output
sudo ./ir-collect.sh --full --hash --output /mnt/usb/evidence
```

## Output Structure

```
ir_<hostname>_<timestamp>/
├── volatile/        Processes, memory, kernel modules
├── network/         Connections, routes, firewall rules
├── users/           Accounts, logins, history, SSH keys
├── persistence/     Cron, systemd, SUID, shell profiles
├── logs/            Auth, syslog, audit, web + analysis
├── filesystem/      Modified files, suspicious locations
├── timeline/        Event timeline
├── hashes.sha256    Evidence integrity (--hash)
└── collection_metadata.txt
```

## Automated Detection

The script automatically flags:
- Processes running from `/tmp`, `/dev/shm`, `/var/tmp`
- Processes with deleted binaries
- Connections to known bad ports (4444, 5555, 31337...)
- Users with UID 0 (besides root)
- Recently created user accounts
- Suspicious shell history patterns (reverse shells, base64, privilege escalation)
- Executable files in temporary directories
- Web attack patterns (SQLi, XSS, path traversal)

## Requirements

- Linux (Debian/Ubuntu, RHEL/Rocky/CentOS, Fedora)
- Root privileges
- No external dependencies (pure Bash)

## License

MIT
