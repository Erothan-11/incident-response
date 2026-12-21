# Incident Response - Evidence Collector

![Bash](https://img.shields.io/badge/Bash-4EAA25?style=flat-square&logo=gnubash&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=flat-square&logo=linux&logoColor=black)
![License](https://img.shields.io/badge/License-GPL_3.0-blue?style=flat-square)

Rapid evidence collection script for Linux incident response. Follows RFC 3227 order of volatility - collects volatile data first, then persistent artifacts. Generates organized evidence directories, automated analysis, timeline and optional SHA-256 integrity hashes.

## Collection Phases

| Phase | Category | What it collects |
|---|---|---|
| 1 | **Volatile Data** | Running processes, open files, memory info, kernel modules, suspicious process detection |
| 2 | **Network State** | Active connections, listening ports, routes, ARP cache, firewall rules, suspicious port alerts (listeners and remote ports) |
| 3 | **User Activity** | Logged in users, login history, accounts, SSH keys, shell history, suspicious command detection |
| 4 | **Persistence** | Crontabs, systemd units/timers, init scripts, `ld.so.preload`, shell profiles, at jobs, SUID/SGID binaries |
| 5 | **Logs** | Last 5000 lines of auth/secure, syslog/messages, audit and web logs, journal (24h + errors), automated analysis (failed SSH, web attacks). With `--full`: complete copies of auth/secure/syslog/messages/kern/audit logs including rotated files, and a journal export of the last N days |
| 6 | **Filesystem** | Recently modified files, suspicious locations (/tmp, /dev/shm), executables, world-writable, immutable files |
| 7 | **Timeline** | Event timeline (ISO-8601 UTC, sorted, de-duplicated) from auth events, file modifications, password changes, account database changes, new services |
| 8 | **Hashing** | SHA-256 manifest of all collected evidence, written last (optional) |

## Usage

```bash
# Standard collection
sudo ./ir-collect.sh

# Full collection (memory maps, deleted-but-open files, full log copies + journal export)
sudo ./ir-collect.sh --full

# With evidence integrity hashes
sudo ./ir-collect.sh --hash

# Full + hashes + custom output (preferably on external media)
sudo ./ir-collect.sh --full --hash --output /mnt/usb/evidence

# Full, 14 days of journal, at most 500 MB per copied log file
sudo ./ir-collect.sh --full --log-days 14 --max-log-mb 500

# Verify the evidence later
cd /mnt/usb/evidence && sha256sum -c hashes.sha256
```

| Option | Description |
|---|---|
| `--full` | Process memory maps, deleted-but-open files, log inventory, full log copies in `logs/full/` and journal export |
| `--hash` | Write `hashes.sha256` after everything else (metadata included) |
| `--output DIR` | Output directory (default `./ir_<hostname>_<timestamp>`); must be empty or not exist |
| `--log-days N` | Days of journal exported with `--full` (default 7) |
| `--max-log-mb N` | Size cap per copied log file with `--full` (default 100); larger files keep their last N MB and are listed in `logs/full/TRUNCATED.txt` |
| `--lsattr-all` | Scan the whole filesystem for immutable files (slow). By default only `/etc`, `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/lib*`, `/usr/lib`, `/root`, `/home`, `/tmp`, `/var/tmp` are scanned |

Exit codes: `0` success, `1` not root / output dir not usable, `2` invalid arguments.

## Evidence Handling

- Runs with `umask 077`: the output directory and every file in it (including the copy of `/etc/shadow`) are readable by root only
- Warns when the output directory is on the same filesystem as `/`: writing evidence to the disk under investigation overwrites free space and the evidence can be tampered with. Use external media
- Refuses to write into a non-empty output directory
- With `--hash`, the metadata file is finalized before hashing and nothing is written after the manifest
- Filesystem scans skip `/proc`, `/sys`, `/dev`, `/run`, network filesystems (NFS, CIFS, SSHFS...) and the output directory itself

## Output Structure

```
ir_<hostname>_<timestamp>/
├── volatile/        Processes, memory, kernel modules
├── network/         Connections, routes, firewall rules
├── users/           Accounts, logins, history, SSH keys
├── persistence/     Cron, systemd, SUID, shell profiles
├── logs/            Auth, syslog, audit, web + analysis (full/ with --full)
├── filesystem/      Modified files, suspicious locations
├── timeline/        Event timeline
├── collection_metadata.txt
└── hashes.sha256    Evidence integrity (--hash)
```

## Automated Detection

The script automatically flags:
- Processes running from `/tmp`, `/dev/shm`, `/var/tmp`
- Processes with deleted binaries
- Listeners on, or connections to, known bad ports (4444, 5555, 31337...)
- Users with UID 0 (besides root)
- Possibly new accounts: regular users (UID >= 1000) whose password was set in the last 7 days. This is a heuristic: Linux does not record account creation time
- Suspicious shell history patterns: download piped to a shell, `nc -e`, `/dev/tcp`, `base64 -d`, scripted reverse shells, SUID/777 chmod, firewall or audit disabled, history tampering, raw disk writes, account and sudoers changes, cron/at jobs, `LD_PRELOAD`, crypto miners
- Executable files in temporary directories
- Immutable (`chattr +i`) files
- Web attack patterns (SQLi, XSS, path traversal)

## Requirements

- Linux (Debian/Ubuntu, RHEL/Rocky/CentOS, Fedora)
- Root privileges
- Bash 4+ and standard tools: coreutils (incl. `sha256sum`), `grep`, `sed`, `awk`, `find`, `xargs`, `ps` (procps), `ss` and `ip` (iproute2), `who`/`last`/`lastb`
- Used when present: `lsof`, `lsmod`/`modinfo` (kmod), `lastlog` or `lastlog2`, `lsattr` (e2fsprogs), `journalctl`, `systemctl`, `iptables`, `nft`, `crontab`, `atq`, `dmesg`

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
