#!/bin/bash
# Copyright (c) 2025-2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
#====================================================================
# Linux Incident Response - Evidence Collector
# Author: Fran Rudes (@Erothan-11)
# Description: Rapid evidence collection for Linux incident response.
#              Collects volatile data first (RFC 3227 order of
#              volatility), then persistent artifacts.
# Usage: sudo ./ir-collect.sh [--full] [--hash] [--output DIR]
#====================================================================

set -uo pipefail
# Evidence must not be readable by other users
umask 077

# --- Colors ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

VERSION="1.1"

# --- Config ---
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
HOSTNAME_SHORT=$(hostname -s 2>/dev/null || hostname)
OUTPUT_DIR="./ir_${HOSTNAME_SHORT}_${TIMESTAMP}"
FULL_MODE=false
HASH_MODE=false
LSATTR_ALL=false
LOG_DAYS=7
MAX_LOG_MB=100
ALERTS=0

usage() {
    echo "Usage: sudo $0 [--full] [--hash] [--output DIR] [--log-days N] [--max-log-mb N] [--lsattr-all]"
    echo "  --full          Extended collection: process memory maps, deleted-but-open files,"
    echo "                  copies of auth/secure/syslog/messages/kern/audit logs (incl. rotated)"
    echo "                  and a journal export of the last --log-days days"
    echo "  --hash          Write a SHA-256 manifest (hashes.sha256) of all collected files"
    echo "  --output DIR    Output directory (default: ./ir_<hostname>_<timestamp>)"
    echo "                  Prefer external media, e.g. /mnt/usb/evidence"
    echo "  --log-days N    Days of journal to export with --full (default: $LOG_DAYS)"
    echo "  --max-log-mb N  Size cap per copied log file with --full (default: $MAX_LOG_MB)"
    echo "  --lsattr-all    Scan the whole filesystem for immutable files (slow);"
    echo "                  default scans system and user directories only"
}

need_value() {
    if [[ $# -lt 2 || -z "$2" || "$2" == --* ]]; then
        echo "Error: $1 requires a value" >&2
        exit 2
    fi
}

# --- Parse args ---
while [[ $# -gt 0 ]]; do
    case "$1" in
        --full)          FULL_MODE=true; shift ;;
        --hash)          HASH_MODE=true; shift ;;
        --lsattr-all)    LSATTR_ALL=true; shift ;;
        --output)        need_value "$@"; OUTPUT_DIR="$2"; shift 2 ;;
        --output=*)      OUTPUT_DIR="${1#*=}"; shift ;;
        --log-days)      need_value "$@"; LOG_DAYS="$2"; shift 2 ;;
        --log-days=*)    LOG_DAYS="${1#*=}"; shift ;;
        --max-log-mb)    need_value "$@"; MAX_LOG_MB="$2"; shift 2 ;;
        --max-log-mb=*)  MAX_LOG_MB="${1#*=}"; shift ;;
        -h|--help)       usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if ! [[ "$LOG_DAYS" =~ ^[0-9]+$ && "$MAX_LOG_MB" =~ ^[0-9]+$ ]]; then
    echo "Error: --log-days and --max-log-mb must be positive integers" >&2
    exit 2
fi
if [[ -z "$OUTPUT_DIR" ]]; then
    echo "Error: --output requires a directory" >&2
    exit 2
fi

# Check root
if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[!] This script must be run as root${NC}" >&2
    exit 1
fi

# --- Output helpers ---
header() {
    echo ""
    echo -e "${CYAN}╔══════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║${NC} ${BOLD}$1${NC}"
    echo -e "${CYAN}╚══════════════════════════════════════════════════════════════╝${NC}"
}

info()  { echo -e "  ${CYAN}[*]${NC} $1"; }
found() { echo -e "  ${GREEN}[+]${NC} $1"; }
alert() { echo -e "  ${RED}[!]${NC} $1"; ALERTS=$((ALERTS + 1)); }
warn()  { echo -e "  ${YELLOW}[!]${NC} $1"; }

collect() {
    local desc="$1"
    local file="$2"
    shift 2
    info "Collecting: $desc"
    "$@" > "${OUTPUT_DIR}/${file}" 2>/dev/null || true
}

# Epoch seconds -> ISO-8601 UTC
iso() { date -u -d "@$1" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null; }

# --- Create output structure ---
if [[ -e "$OUTPUT_DIR" ]] && [[ -n "$(ls -A "$OUTPUT_DIR" 2>/dev/null)" ]]; then
    echo -e "${RED}[!] Output directory $OUTPUT_DIR exists and is not empty: refusing to mix evidence${NC}" >&2
    exit 1
fi
mkdir -p "${OUTPUT_DIR}"/{volatile,network,users,persistence,logs,filesystem,timeline} || {
    echo -e "${RED}[!] Cannot create $OUTPUT_DIR${NC}" >&2
    exit 1
}
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"
META="${OUTPUT_DIR}/collection_metadata.txt"

# find(1) arguments that skip pseudo/network filesystems and the evidence dir
FIND_PRUNE=( \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path "$OUTPUT_DIR"
    -o -fstype proc -o -fstype sysfs -o -fstype nfs -o -fstype nfs4 -o -fstype cifs -o -fstype smb3
    -o -fstype 9p -o -fstype drvfs -o -fstype fuse.sshfs -o -fstype autofs \) -prune )

echo ""
echo -e "${BOLD}========================================${NC}"
echo -e "${BOLD}  INCIDENT RESPONSE - EVIDENCE COLLECTOR${NC}"
echo -e "${BOLD}  ${TIMESTAMP}${NC}"
echo -e "${BOLD}  Host: ${HOSTNAME_SHORT}${NC}"
echo -e "${BOLD}  Output: ${OUTPUT_DIR}${NC}"
echo -e "${BOLD}========================================${NC}"

# Evidence on the disk under investigation overwrites free space and may be tampered with
SAME_FS=false
if [[ "$(stat -c %d "$OUTPUT_DIR" 2>/dev/null)" == "$(stat -c %d / 2>/dev/null)" ]]; then
    SAME_FS=true
    warn "Output is on the same filesystem as / (the system under investigation)"
    warn "Prefer external media: --output /mnt/usb/evidence"
fi

# Record collection start
{
    echo "Collection started: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "Hostname: $(hostname)"
    echo "Kernel: $(uname -a)"
    echo "Collector: ir-collect.sh v${VERSION}"
    echo "Mode: $(if $FULL_MODE; then echo 'full'; else echo 'standard'; fi)"
    echo "Output directory: ${OUTPUT_DIR}"
    echo "Output on root filesystem: ${SAME_FS}"
    echo "Collected by: ${SUDO_USER:-root}"
} > "$META"

# ===================================================================
# PHASE 1: VOLATILE DATA (highest priority - RFC 3227)
# ===================================================================
header "PHASE 1: VOLATILE DATA"

# System time & uptime
collect "System time" volatile/system_time.txt date -u '+%Y-%m-%dT%H:%M:%SZ'
collect "Uptime" volatile/uptime.txt uptime

# Running processes
info "Collecting: Running processes"
ps auxwwf > "${OUTPUT_DIR}/volatile/ps_full.txt" 2>/dev/null
ps -eo pid,ppid,user,uid,gid,stat,lstart,time,comm,args --sort=-pcpu > "${OUTPUT_DIR}/volatile/ps_sorted.txt" 2>/dev/null

# Check suspicious processes
info "Analyzing processes for anomalies..."
{
    echo "=== Processes running from /tmp, /dev/shm, /var/tmp ==="
    out="$(ps auxww 2>/dev/null | awk '$11 ~ /^\/(tmp|dev\/shm|var\/tmp)\//')"
    echo "${out:-None found}"

    echo ""
    echo "=== Processes with deleted binaries ==="
    out="$(for exe in /proc/[0-9]*/exe; do
        target="$(readlink "$exe" 2>/dev/null)"
        [[ "$target" == *"(deleted)" ]] && echo "PID $(basename "$(dirname "$exe")"): $target"
    done)"
    echo "${out:-None found}"

    echo ""
    echo "=== Processes whose binary path does not exist (may also be containers) ==="
    out="$(for pid in /proc/[0-9]*/; do
        pid_num=$(basename "$pid")
        exe=$(readlink "/proc/${pid_num}/exe" 2>/dev/null)
        if [[ -n "$exe" && ! -f "$exe" && "$exe" != *"(deleted)"* ]]; then
            cmdline=$(tr '\0' ' ' < "/proc/${pid_num}/cmdline" 2>/dev/null)
            echo "PID ${pid_num}: ${exe} | CMD: ${cmdline}"
        fi
    done)"
    echo "${out:-None found}"
} > "${OUTPUT_DIR}/volatile/suspicious_processes.txt" 2>/dev/null

# Flag alerts
while IFS= read -r line; do
    alert "Suspicious process: $line"
done < <(grep -vE '^$|^===|^None found$' "${OUTPUT_DIR}/volatile/suspicious_processes.txt" 2>/dev/null)

# Open files
if command -v lsof &>/dev/null; then
    collect "Open files (lsof)" volatile/lsof.txt lsof -nP
else
    warn "lsof not installed: open files not collected"
fi
collect "File descriptors" volatile/fd_summary.txt bash -c 'ls -la /proc/[0-9]*/fd 2>/dev/null | head -500'

# Memory info
collect "Memory info" volatile/meminfo.txt cat /proc/meminfo
collect "Swap info" volatile/swaps.txt cat /proc/swaps

if $FULL_MODE; then
    info "Collecting: Process memory maps"
    for pid in $(ps -eo pid --no-headers | head -50); do
        pid=$(echo "$pid" | tr -d ' ')
        cat "/proc/${pid}/maps" > "${OUTPUT_DIR}/volatile/maps_${pid}.txt" 2>/dev/null
    done
fi

# Loaded kernel modules
info "Collecting: Kernel modules"
lsmod > "${OUTPUT_DIR}/volatile/lsmod.txt" 2>/dev/null

# Check for suspicious modules
{
    echo "=== Loaded modules not under /lib/modules ==="
    lsmod 2>/dev/null | awk 'NR>1 {print $1}' | while read -r mod; do
        modpath=$(modinfo -n "$mod" 2>/dev/null)
        if [[ -n "$modpath" && "$modpath" != /lib/modules/* && "$modpath" != /usr/lib/modules/* && "$modpath" != "(builtin)" ]]; then
            echo "SUSPICIOUS: $mod -> $modpath"
        fi
    done
    echo ""
    echo "=== Kernel taint ==="
    cat /proc/sys/kernel/tainted 2>/dev/null
} > "${OUTPUT_DIR}/volatile/suspicious_modules.txt" 2>/dev/null

# ===================================================================
# PHASE 2: NETWORK STATE
# ===================================================================
header "PHASE 2: NETWORK STATE"

# Active connections
collect "Network connections (ss)" network/ss_all.txt ss -anptu
collect "Listening ports" network/ss_listening.txt ss -tulpn
collect "Established connections" network/ss_established.txt ss -tnp state established

# Flag suspicious connections. ss -tunapH columns (no header):
# Netid State Recv-Q Send-Q Local:Port Peer:Port Process
info "Analyzing network connections..."
{
    echo "=== Connections / listeners on unusual ports ==="
    ss -tunapH 2>/dev/null | awk '
        function port(addr,   n, a) { n = split(addr, a, ":"); return a[n] }
        BEGIN { split("4444 5555 1234 31337 6666 6667 9001 9090 1337 12345 54321", p, " "); for (i in p) bad[p[i]] = 1 }
        {
            lp = port($5); rp = port($6)
            if (($2 == "LISTEN" || $2 == "UNCONN") && (lp in bad)) print "ALERT: listening on port " lp ": " $0
            else if ($2 == "ESTAB" && (rp in bad)) print "ALERT: connection to remote port " rp ": " $0
            else if ($2 == "ESTAB" && (lp in bad)) print "ALERT: connection on local port " lp ": " $0
        }'

    echo ""
    echo "=== Established connections from non-standard processes ==="
    ss -tnpH state established 2>/dev/null | grep -v -E '"(sshd|nginx|apache2?|httpd|docker[a-z-]*|containerd|systemd[a-z-]*|chronyd|NetworkManager)"' || true
} > "${OUTPUT_DIR}/network/suspicious_connections.txt" 2>/dev/null

while IFS= read -r line; do
    if [[ "$line" == ALERT:* ]]; then
        alert "Suspicious network: ${line#ALERT: }"
    fi
done < "${OUTPUT_DIR}/network/suspicious_connections.txt"

# Routing & interfaces
collect "Routing table" network/routes.txt ip route show
collect "Interfaces" network/interfaces.txt ip addr show
collect "ARP cache" network/arp.txt ip neigh show
collect "DNS config" network/resolv.txt cat /etc/resolv.conf
collect "Hosts file" network/hosts.txt cat /etc/hosts

# Firewall rules
if command -v iptables &>/dev/null; then
    collect "iptables rules" network/iptables.txt iptables -L -n -v
    collect "iptables NAT" network/iptables_nat.txt iptables -t nat -L -n -v
fi
if command -v nft &>/dev/null; then
    collect "nftables rules" network/nftables.txt nft list ruleset
fi

# ===================================================================
# PHASE 3: USER ACTIVITY
# ===================================================================
header "PHASE 3: USER ACTIVITY"

# Currently logged in
collect "Logged in users" users/who.txt who -a
collect "Last logins" users/last.txt last -50 -F
collect "Failed logins" users/lastb.txt lastb -50 -F
if command -v lastlog &>/dev/null; then
    collect "Last login per user" users/lastlog.txt lastlog
elif command -v lastlog2 &>/dev/null; then
    collect "Last login per user" users/lastlog.txt lastlog2
fi

# User accounts
collect "/etc/passwd" users/passwd.txt cat /etc/passwd
collect "/etc/shadow (hashes)" users/shadow.txt cat /etc/shadow
chmod 600 "${OUTPUT_DIR}/users/shadow.txt" 2>/dev/null
collect "/etc/group" users/group.txt cat /etc/group

# Check for anomalies
info "Analyzing user accounts..."
{
    echo "=== Users with UID 0 (besides root) ==="
    awk -F: '$3 == 0 && $1 != "root" {print "ALERT: " $1 " has UID 0"}' /etc/passwd

    echo ""
    echo "=== Account file modification times ==="
    for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers; do
        [[ -e "$f" ]] && echo "$f: $(iso "$(stat -c %Y "$f")")"
    done

    echo ""
    echo "=== Possibly new accounts (HEURISTIC) ==="
    echo "# UID >= 1000 whose password was last changed in the last 7 days (shadow field 3),"
    echo "# plus their last login. Linux does not record account creation time: verify manually."
    now_days=$(( $(date +%s) / 86400 ))
    while IFS=: read -r user _ uid _ _ home _; do
        [[ "$uid" =~ ^[0-9]+$ ]] || continue
        if [[ "$uid" -ge 1000 && "$uid" -ne 65534 ]]; then
            lastchg="$(awk -F: -v u="$user" '$1==u{print $3; exit}' /etc/shadow 2>/dev/null)"
            last_login=""
            if command -v lastlog &>/dev/null; then
                last_login="$(lastlog -u "$user" 2>/dev/null | awk 'NR==2{ $1=""; print }' | sed 's/^ *//')"
            fi
            if [[ "$lastchg" =~ ^[0-9]+$ ]] && (( now_days - lastchg <= 7 )); then
                echo "ALERT: (heuristic) user $user (UID $uid, home $home) password set $(iso $((lastchg * 86400)) | cut -dT -f1); last login: ${last_login:-unknown}"
            fi
        fi
    done < /etc/passwd

    echo ""
    echo "=== Users with login shell ==="
    awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)/ && $7 != "" {print $1 " -> " $7}' /etc/passwd
} > "${OUTPUT_DIR}/users/user_anomalies.txt" 2>/dev/null

while IFS= read -r line; do
    if [[ "$line" == ALERT:* ]]; then
        alert "${line#ALERT: }"
    fi
done < "${OUTPUT_DIR}/users/user_anomalies.txt"

# SSH authorized keys
info "Collecting: SSH authorized keys"
{
    find /home /root /etc/ssh -name "authorized_keys*" -type f -print0 2>/dev/null | while IFS= read -r -d '' keyfile; do
        echo "=== $keyfile ($(iso "$(stat -c %Y "$keyfile")")) ==="
        cat "$keyfile" 2>/dev/null
        echo ""
    done
} > "${OUTPUT_DIR}/users/authorized_keys.txt" 2>/dev/null

# Shell history
info "Collecting: Shell history"
{
    for user_home in /home/* /root; do
        user=$(basename "$user_home")
        for hist_file in .bash_history .zsh_history .sh_history .ash_history .python_history .mysql_history; do
            if [[ -f "${user_home}/${hist_file}" ]]; then
                echo "=== ${user}: ${hist_file} ==="
                tail -200 "${user_home}/${hist_file}" 2>/dev/null
                echo ""
            fi
        done
    done
} > "${OUTPUT_DIR}/users/shell_history.txt" 2>/dev/null

# Check history for suspicious commands (extended regex, specific patterns)
info "Analyzing shell history for suspicious commands..."
HIST_PATTERNS=(
    "Download piped to shell|(curl|wget)[^|]*\|[[:space:]]*(sudo[[:space:]]+)?(ba|z|da|k)?sh([[:space:]]|$)"
    "Netcat with -e/-c|(^|[[:space:];|&])(nc|ncat|netcat)([[:space:]]+[^|;]*)?[[:space:]]-[a-zA-Z]*[ec]([[:space:]]|$)"
    "Bash /dev/tcp or /dev/udp|/dev/(tcp|udp)/"
    "Base64 decode|base64[[:space:]]+(-[a-zA-Z]*d|--decode)"
    "Scripting reverse shell|(python[0-9.]*|perl|ruby|php)[[:space:]].*(-c|-e|-r)[[:space:]].*(socket|fsockopen|TCPSocket)"
    "Named pipe / device node|(^|[[:space:];|&])(mkfifo|mknod)[[:space:]]"
    "World-writable or SUID chmod|(^|[[:space:];|&])chmod[[:space:]]+(-[a-zA-Z]+[[:space:]]+)*(0?777|[ugoa]*\+[a-z]*s|[2467][0-7]{3})([[:space:]]|$)"
    "Firewall / security disabled|iptables[[:space:]]+(-t[[:space:]]+[a-z]+[[:space:]]+)?-(F|X)|ufw[[:space:]]+disable|setenforce[[:space:]]+0|systemctl[[:space:]]+(stop|disable|mask)[[:space:]]+(auditd|rsyslog|firewalld|ufw|apparmor)"
    "History tampering|history[[:space:]]+-c|unset[[:space:]]+HISTFILE|HISTFILE=/dev/null|HISTSIZE=0|(^|[[:space:];|&])shred[[:space:]]"
    "Raw write to disk|(^|[[:space:];|&])dd[[:space:]].*of=/dev/(sd|nvme|vd|xvd|hd|mmcblk)"
    "Recursive delete of /|(^|[[:space:];|&])rm[[:space:]]+-[a-zA-Z]*[rR][a-zA-Z]*[[:space:]]+(--no-preserve-root[[:space:]]+)?/([[:space:]]|\*|$)"
    "Account creation / privilege|(^|[[:space:];|&])(useradd|adduser|visudo)([[:space:]]|$)|usermod[[:space:]].*-a?G[[:space:]]*[a-z,]*(sudo|wheel|root)|/etc/sudoers"
    "Password change|(^|[[:space:];|&])(passwd|chpasswd)([[:space:]]|$)"
    "Crontab edit|(^|[[:space:];|&])crontab[[:space:]]+(-e|-r|-u|[^-[:space:]])"
    "at job|(^|[[:space:];|&])at[[:space:]]+(-f|now|noon|midnight|teatime|[0-9])"
    "Service enabled|systemctl[[:space:]]+(--now[[:space:]]+)?enable"
    "LD_PRELOAD persistence|LD_PRELOAD=|/etc/ld\.so\.preload"
    "Crypto miner|xmrig|stratum\+tcp|minerd"
)
{
    for entry in "${HIST_PATTERNS[@]}"; do
        label="${entry%%|*}"
        pattern="${entry#*|}"
        matches=$(grep -nE -- "$pattern" "${OUTPUT_DIR}/users/shell_history.txt" 2>/dev/null | grep -vE '^[0-9]+:=== ')
        if [[ -n "$matches" ]]; then
            echo "### Pattern: $label"
            echo "$matches"
            echo ""
        fi
    done
} > "${OUTPUT_DIR}/users/suspicious_commands.txt" 2>/dev/null

sus_count=$(grep -c '^### Pattern:' "${OUTPUT_DIR}/users/suspicious_commands.txt" 2>/dev/null)
sus_count=${sus_count:-0}
if [[ "$sus_count" -gt 0 ]]; then
    alert "Found $sus_count suspicious command patterns in shell history (users/suspicious_commands.txt)"
fi

# ===================================================================
# PHASE 4: PERSISTENCE MECHANISMS
# ===================================================================
header "PHASE 4: PERSISTENCE MECHANISMS"

# Crontabs
info "Collecting: Cron jobs"
{
    echo "=== /etc/crontab ==="
    cat /etc/crontab 2>/dev/null
    echo ""

    for crondir in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly; do
        if [[ -d "$crondir" ]]; then
            echo "=== $crondir ==="
            ls -la "$crondir" 2>/dev/null
            for f in "$crondir"/*; do
                if [[ -f "$f" ]]; then
                    echo "--- $f ---"
                    cat "$f" 2>/dev/null
                fi
            done
            echo ""
        fi
    done

    echo "=== User crontabs ==="
    while IFS=: read -r user _; do
        [[ -n "$user" ]] || continue
        user_cron=$(crontab -u "$user" -l 2>/dev/null)
        if [[ -n "$user_cron" ]]; then
            echo "[$user]:"
            echo "$user_cron"
            echo ""
        fi
    done < /etc/passwd

    echo "=== Spool directories ==="
    ls -la /var/spool/cron /var/spool/cron/crontabs /var/spool/at /var/spool/cron/atjobs 2>/dev/null
} > "${OUTPUT_DIR}/persistence/crontabs.txt" 2>/dev/null

# Systemd services & timers
info "Collecting: Systemd units"
collect "Enabled services" persistence/systemd_enabled.txt systemctl list-unit-files --type=service --state=enabled --no-pager
collect "Running services" persistence/systemd_running.txt systemctl list-units --type=service --state=running --no-pager
collect "Timers" persistence/systemd_timers.txt systemctl list-timers --all --no-pager

# Custom systemd units (not from packages)
info "Checking custom systemd units..."
{
    echo "=== Units in /etc/systemd/system/ ==="
    find /etc/systemd/system/ \( -name "*.service" -o -name "*.timer" \) -type f -print0 2>/dev/null | while IFS= read -r -d '' unit; do
        echo "--- $unit ($(iso "$(stat -c %Y "$unit")")) ---"
        cat "$unit" 2>/dev/null
        echo ""
    done

    echo "=== Units in user directories ==="
    find /home/*/.config/systemd/ /root/.config/systemd/ \( -name "*.service" -o -name "*.timer" \) -type f -print0 2>/dev/null | while IFS= read -r -d '' unit; do
        echo "--- $unit ($(iso "$(stat -c %Y "$unit")")) ---"
        cat "$unit" 2>/dev/null
        echo ""
    done
} > "${OUTPUT_DIR}/persistence/custom_systemd.txt" 2>/dev/null

# Init scripts
collect "rc.local" persistence/rc_local.txt cat /etc/rc.local
collect "init.d scripts" persistence/initd.txt ls -la /etc/init.d/
collect "ld.so.preload" persistence/ld_so_preload.txt cat /etc/ld.so.preload

# Shell profiles (login persistence)
info "Collecting: Shell profiles"
{
    for profile in /etc/profile /etc/bash.bashrc /etc/bashrc /etc/environment /etc/profile.d/*; do
        if [[ -f "$profile" ]]; then
            echo "=== $profile ==="
            cat "$profile" 2>/dev/null
            echo ""
        fi
    done

    for user_home in /home/* /root; do
        for rc in .bashrc .bash_profile .profile .bash_logout .zshrc; do
            if [[ -f "${user_home}/${rc}" ]]; then
                echo "=== ${user_home}/${rc} ==="
                cat "${user_home}/${rc}" 2>/dev/null
                echo ""
            fi
        done
    done
} > "${OUTPUT_DIR}/persistence/shell_profiles.txt" 2>/dev/null

# at jobs
collect "at queue" persistence/at_queue.txt atq

# SUID/SGID binaries (pseudo filesystems and the output dir excluded)
info "Collecting: SUID/SGID binaries"
find / "${FIND_PRUNE[@]}" -o \
    -type f \( -perm -4000 -o -perm -2000 \) -print0 2>/dev/null | \
    xargs -0 -r ls -la 2>/dev/null > "${OUTPUT_DIR}/persistence/suid_sgid.txt"

# ===================================================================
# PHASE 5: LOGS
# ===================================================================
header "PHASE 5: LOGS"

# Auth logs
for authlog in /var/log/auth.log /var/log/secure; do
    if [[ -f "$authlog" ]]; then
        collect "Auth log ($(basename "$authlog"))" logs/auth.txt tail -5000 "$authlog"
        break
    fi
done
if [[ ! -s "${OUTPUT_DIR}/logs/auth.txt" ]] && command -v journalctl &>/dev/null; then
    collect "Auth events from journal (no auth log file)" logs/auth.txt \
        journalctl -o short-iso --no-pager -n 5000 _COMM=sshd + _COMM=sudo + _COMM=su + SYSLOG_FACILITY=10
fi

# Extract failed SSH attempts
info "Analyzing: Failed SSH attempts"
{
    echo "=== Failed SSH logins (last 5000 lines) ==="
    grep -iE "failed|invalid|error" "${OUTPUT_DIR}/logs/auth.txt" 2>/dev/null | \
        grep -iE "ssh|sshd|publickey|password" | tail -100

    echo ""
    echo "=== Top source IPs for failed logins ==="
    grep -i "failed password" "${OUTPUT_DIR}/logs/auth.txt" 2>/dev/null | \
        grep -oE 'from [0-9a-fA-F:.]+' | awk '{print $2}' | sort | uniq -c | sort -rn | head -20

    echo ""
    echo "=== Successful SSH logins ==="
    grep "Accepted" "${OUTPUT_DIR}/logs/auth.txt" 2>/dev/null | tail -50
} > "${OUTPUT_DIR}/logs/ssh_analysis.txt" 2>/dev/null

# Syslog / messages
for syslog in /var/log/syslog /var/log/messages; do
    if [[ -f "$syslog" ]]; then
        collect "Syslog ($(basename "$syslog"))" logs/syslog.txt tail -5000 "$syslog"
        break
    fi
done

# Kernel log
collect "Kernel log (dmesg)" logs/dmesg.txt dmesg -T

# Journalctl (last 24h)
if command -v journalctl &>/dev/null; then
    collect "Journal (24h)" logs/journal_24h.txt journalctl --since "24 hours ago" -o short-iso --no-pager
    collect "Journal errors" logs/journal_errors.txt journalctl -p err --since "7 days ago" -o short-iso --no-pager
fi

# Audit logs
if [[ -f /var/log/audit/audit.log ]]; then
    collect "Audit log" logs/audit.txt tail -5000 /var/log/audit/audit.log

    info "Analyzing: Audit log anomalies"
    {
        echo "=== Execve syscalls (command execution) ==="
        grep "type=EXECVE" "${OUTPUT_DIR}/logs/audit.txt" 2>/dev/null | tail -50

        echo ""
        echo "=== File access denials ==="
        grep "type=AVC.*denied" "${OUTPUT_DIR}/logs/audit.txt" 2>/dev/null | tail -30

        echo ""
        echo "=== User/group modifications ==="
        grep -E "type=(ADD_USER|DEL_USER|ADD_GROUP|DEL_GROUP|USER_MGMT|USER_CHAUTHTOK|GRP_MGMT)" "${OUTPUT_DIR}/logs/audit.txt" 2>/dev/null | tail -20
    } > "${OUTPUT_DIR}/logs/audit_analysis.txt" 2>/dev/null
fi

# Web server logs
for weblog in /var/log/nginx/access.log /var/log/apache2/access.log /var/log/httpd/access_log; do
    if [[ -f "$weblog" ]]; then
        collect "Web access log" logs/web_access.txt tail -5000 "$weblog"
        info "Analyzing: Web access anomalies"
        {
            echo "=== Top IPs ==="
            awk '{print $1}' "${OUTPUT_DIR}/logs/web_access.txt" 2>/dev/null | sort | uniq -c | sort -rn | head -20
            echo ""
            echo "=== Suspicious requests ==="
            grep -iE "(union.*select|<script|%3Cscript|\.\./|%2e%2e|etc/passwd|cmd=|exec\(|eval\(|base64_decode|/wp-config|\.env)" "${OUTPUT_DIR}/logs/web_access.txt" 2>/dev/null | tail -30
            echo ""
            echo "=== 4xx/5xx errors ==="
            awk '$9 ~ /^[45]/' "${OUTPUT_DIR}/logs/web_access.txt" 2>/dev/null | tail -30
        } > "${OUTPUT_DIR}/logs/web_analysis.txt" 2>/dev/null
        break
    fi
done

if $FULL_MODE; then
    info "Collecting: Full log listing"
    find /var/log -type f \( -name "*.log" -o -name "*.log.*" -o -name "messages*" -o -name "secure*" -o -name "syslog*" \) -print0 2>/dev/null | \
        xargs -0 -r ls -la --sort=time 2>/dev/null > "${OUTPUT_DIR}/logs/log_inventory.txt"

    info "Collecting: Full log copies (max ${MAX_LOG_MB} MB per file)"
    FULL_LOG_DIR="${OUTPUT_DIR}/logs/full"
    mkdir -p "$FULL_LOG_DIR"
    max_bytes=$((MAX_LOG_MB * 1024 * 1024))
    copied=0
    for f in /var/log/auth.log* /var/log/secure* /var/log/syslog* /var/log/messages* \
             /var/log/kern.log* /var/log/audit/audit.log*; do
        [[ -f "$f" ]] || continue
        dest="${FULL_LOG_DIR}/$(echo "${f#/var/log/}" | tr '/' '_')"
        size=$(stat -c %s "$f" 2>/dev/null || echo 0)
        if [[ "$size" -gt "$max_bytes" ]]; then
            tail -c "$max_bytes" "$f" > "$dest" 2>/dev/null
            touch -r "$f" "$dest" 2>/dev/null
            echo "$f: ${size} bytes, truncated to last ${max_bytes} bytes" >> "${FULL_LOG_DIR}/TRUNCATED.txt"
        else
            cp -p "$f" "$dest" 2>/dev/null
        fi
        copied=$((copied + 1))
    done
    found "Copied $copied log files to logs/full/"

    if command -v journalctl &>/dev/null; then
        info "Collecting: Journal export (last ${LOG_DAYS} days, max ${MAX_LOG_MB} MB)"
        journalctl --since "${LOG_DAYS} days ago" -o short-iso --no-pager 2>/dev/null | \
            head -c "$max_bytes" > "${FULL_LOG_DIR}/journal_${LOG_DAYS}d.txt"
        if [[ "$(stat -c %s "${FULL_LOG_DIR}/journal_${LOG_DAYS}d.txt" 2>/dev/null || echo 0)" -ge "$max_bytes" ]]; then
            echo "journal_${LOG_DAYS}d.txt: truncated at ${max_bytes} bytes" >> "${FULL_LOG_DIR}/TRUNCATED.txt"
        fi
    fi
fi

# ===================================================================
# PHASE 6: FILESYSTEM
# ===================================================================
header "PHASE 6: FILESYSTEM"

# Recently modified files (last 24h)
info "Collecting: Files modified in last 24h"
find / "${FIND_PRUNE[@]}" \
    -o -mtime -1 -type f -print 2>/dev/null | \
    head -500 > "${OUTPUT_DIR}/filesystem/modified_24h.txt"

mod_count=$(wc -l < "${OUTPUT_DIR}/filesystem/modified_24h.txt")
info "Files modified in last 24h: $mod_count (max 500 shown)"

# Recently created files in suspicious locations
info "Checking: Suspicious file locations"
{
    echo "=== Files in /tmp ==="
    ls -la /tmp/ 2>/dev/null

    echo ""
    echo "=== Files in /dev/shm ==="
    ls -la /dev/shm/ 2>/dev/null

    echo ""
    echo "=== Files in /var/tmp ==="
    ls -la /var/tmp/ 2>/dev/null

    echo ""
    echo "=== Hidden files in / ==="
    find / -maxdepth 1 -name ".*" -type f -print0 2>/dev/null | xargs -0 -r ls -la 2>/dev/null

    echo ""
    echo "=== Executables in /tmp, /dev/shm, /var/tmp ==="
    find /tmp /dev/shm /var/tmp -path "$OUTPUT_DIR" -prune -o -type f -executable -print0 2>/dev/null | xargs -0 -r ls -la 2>/dev/null
} > "${OUTPUT_DIR}/filesystem/suspicious_locations.txt" 2>/dev/null

exec_in_tmp=$(find /tmp /dev/shm /var/tmp -path "$OUTPUT_DIR" -prune -o -type f -executable -print 2>/dev/null | wc -l)
if [[ "$exec_in_tmp" -gt 0 ]]; then
    alert "Found $exec_in_tmp executable files in /tmp, /dev/shm, or /var/tmp"
fi

# World-writable files
info "Collecting: World-writable files"
find / "${FIND_PRUNE[@]}" \
    -o -perm -0002 -type f -print 2>/dev/null | head -200 > "${OUTPUT_DIR}/filesystem/world_writable.txt"

# Immutable files (chattr +i is a common persistence trick)
if command -v lsattr &>/dev/null; then
    if $LSATTR_ALL; then
        info "Collecting: Immutable files (whole filesystem, slow)"
        find / "${FIND_PRUNE[@]}" \
            -o -type f -print0 2>/dev/null | xargs -0 -r lsattr 2>/dev/null | \
            awk '$1 ~ /i/' > "${OUTPUT_DIR}/filesystem/immutable_files.txt"
    else
        info "Collecting: Immutable files (system and user dirs; --lsattr-all for everything)"
        scan_dirs=()
        for d in /etc /bin /sbin /usr/bin /usr/sbin /lib /lib32 /lib64 /usr/lib /root /home /tmp /var/tmp; do
            [[ -d "$d" && ! -L "$d" ]] && scan_dirs+=("$d")
        done
        find "${scan_dirs[@]}" -xdev -path "$OUTPUT_DIR" -prune -o -type f -print0 2>/dev/null | \
            xargs -0 -r lsattr 2>/dev/null | awk '$1 ~ /i/' | sort -u > "${OUTPUT_DIR}/filesystem/immutable_files.txt"
    fi
    imm_count=$(wc -l < "${OUTPUT_DIR}/filesystem/immutable_files.txt")
    if [[ "$imm_count" -gt 0 ]]; then
        warn "Immutable files found: $imm_count (filesystem/immutable_files.txt)"
    fi
else
    warn "lsattr not available: immutable files not checked"
fi

# Mounted filesystems
collect "Mounts" filesystem/mounts.txt mount
collect "Disk usage" filesystem/df.txt df -h

if $FULL_MODE && command -v lsof &>/dev/null; then
    # Deleted but open files
    info "Collecting: Deleted but open files"
    lsof -nP 2>/dev/null | grep "(deleted)" > "${OUTPUT_DIR}/filesystem/deleted_open.txt" 2>/dev/null || true
fi

# ===================================================================
# PHASE 7: TIMELINE
# ===================================================================
header "PHASE 7: TIMELINE GENERATION"

# Convert a log timestamp (ISO-8601 or classic syslog "Mon DD HH:MM:SS") to ISO-8601 UTC
NOW_EPOCH=$(date +%s)
log_ts_iso() {
    local str="$1" ep
    ep=$(date -d "$str" +%s 2>/dev/null) || return 1
    # Syslog lines have no year: a date in the future belongs to last year
    if [[ "$ep" -gt $((NOW_EPOCH + 86400)) ]]; then
        ep=$(date -d "$str $(( $(date +%Y) - 1 ))" +%s 2>/dev/null) || return 1
    fi
    iso "$ep"
}

info "Generating event timeline..."
{
    # Auth events
    if [[ -f "${OUTPUT_DIR}/logs/auth.txt" ]]; then
        grep -E "(Accepted|Failed|session opened|session closed|sudo:|sudo\[)" "${OUTPUT_DIR}/logs/auth.txt" 2>/dev/null | \
            tail -500 | while IFS= read -r line; do
            if [[ "$line" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[^[:space:]]+ ]]; then
                ts_str="${BASH_REMATCH[0]}"
                msg="${line#"$ts_str" }"
            else
                ts_str="$(echo "$line" | awk '{print $1, $2, $3}')"
                msg="$(echo "$line" | cut -d' ' -f4-)"
            fi
            ts="$(log_ts_iso "$ts_str")" || continue
            echo "$ts | AUTH | $msg"
        done
    fi

    # Recent file modifications in critical dirs
    find /etc /usr/bin /usr/sbin /usr/local/bin -maxdepth 2 -mtime -7 -type f -printf '%T@ %p\n' 2>/dev/null | \
        while read -r ep f; do
            echo "$(iso "${ep%.*}") | FILE_MOD | $f"
        done

    # Password changes of regular accounts (heuristic for new accounts)
    while IFS=: read -r user _ lastchg _; do
        uid="$(awk -F: -v u="$user" '$1==u{print $3; exit}' /etc/passwd)"
        [[ "$uid" =~ ^[0-9]+$ && "$uid" -ge 1000 && "$uid" -ne 65534 && "$lastchg" =~ ^[0-9]+$ ]] || continue
        echo "$(iso $((lastchg * 86400))) | PASSWORD_SET | $user (UID: $uid, date only, heuristic for account creation)"
    done < <(cat /etc/shadow 2>/dev/null)

    # Account database changes
    for f in /etc/passwd /etc/shadow /etc/group; do
        [[ -e "$f" ]] && echo "$(iso "$(stat -c %Y "$f")") | ACCOUNT_DB_MOD | $f"
    done

    # New systemd services
    find /etc/systemd/system/ \( -name "*.service" -o -name "*.timer" \) -mtime -30 -type f -printf '%T@ %p\n' 2>/dev/null | \
        while read -r ep svc; do
            echo "$(iso "${ep%.*}") | SERVICE_ADD | $svc"
        done
} | sort -u > "${OUTPUT_DIR}/timeline/timeline.body" 2>/dev/null

{
    echo "# Incident Response Timeline"
    echo "# Generated: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "# Host: $(hostname)"
    echo "# Format: TIMESTAMP (ISO-8601 UTC) | SOURCE | EVENT"
    echo "================================================================"
    cat "${OUTPUT_DIR}/timeline/timeline.body"
} > "${OUTPUT_DIR}/timeline/timeline.txt"
timeline_entries=$(wc -l < "${OUTPUT_DIR}/timeline/timeline.body")
rm -f "${OUTPUT_DIR}/timeline/timeline.body"
info "Timeline entries: ${timeline_entries:-0}"

# ===================================================================
# FINALIZE METADATA (before hashing: nothing is written after the hashes)
# ===================================================================
chmod -R go-rwx "${OUTPUT_DIR}" 2>/dev/null
total_files=$(find "${OUTPUT_DIR}" -type f | wc -l)
{
    echo "Collection completed: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "Alerts: $ALERTS"
    echo "Files collected: $total_files"
    if $HASH_MODE; then echo "Hash manifest: hashes.sha256 (verify with: sha256sum -c hashes.sha256)"; fi
} >> "$META"

# ===================================================================
# PHASE 8: HASHING (optional, always last)
# ===================================================================
if $HASH_MODE; then
    header "PHASE 8: EVIDENCE HASHING"
    info "Generating SHA-256 hashes for all collected evidence..."
    (
        cd "${OUTPUT_DIR}" || exit 1
        find . -type f ! -name hashes.sha256 -print0 | sort -z | xargs -0 -r sha256sum
    ) > "${OUTPUT_DIR}/hashes.sha256" 2>/dev/null
    chmod 400 "${OUTPUT_DIR}/hashes.sha256" 2>/dev/null
    hash_count=$(wc -l < "${OUTPUT_DIR}/hashes.sha256")
    found "Hashed $hash_count files -> ${OUTPUT_DIR}/hashes.sha256"
fi

# ===================================================================
# SUMMARY (read-only from here on)
# ===================================================================
header "COLLECTION COMPLETE"
echo ""

total_size=$(du -sh "${OUTPUT_DIR}" 2>/dev/null | awk '{print $1}')

info "Evidence directory: ${BOLD}${OUTPUT_DIR}${NC}"
info "Files collected: ${total_files}"
info "Total size: ${total_size}"
echo ""

if [[ $ALERTS -gt 0 ]]; then
    echo -e "  ${RED}${BOLD}>> $ALERTS ALERTS generated - review immediately <<${NC}"
else
    echo -e "  ${GREEN}${BOLD}>> Collection complete - no immediate alerts <<${NC}"
fi
if $SAME_FS; then
    warn "Evidence is on the investigated filesystem: copy it to external media"
fi

echo ""
echo -e "  ${BOLD}Evidence structure:${NC}"
echo "  ${OUTPUT_DIR}/"
echo "  ├── volatile/        Processes, memory, kernel modules"
echo "  ├── network/         Connections, routes, firewall"
echo "  ├── users/           Accounts, logins, history, SSH keys"
echo "  ├── persistence/     Cron, systemd, SUID, shell profiles"
echo "  ├── logs/            Auth, syslog, audit, web + analysis$($FULL_MODE && echo ', full/ log copies')"
echo "  ├── filesystem/      Modified files, suspicious locations"
echo "  ├── timeline/        Event timeline"
echo "  ├── collection_metadata.txt"
if $HASH_MODE; then
echo "  └── hashes.sha256    Evidence integrity hashes"
fi
echo ""
