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

# --- Colors ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# --- Config ---
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
HOSTNAME_SHORT=$(hostname -s 2>/dev/null || hostname)
OUTPUT_DIR="./ir_${HOSTNAME_SHORT}_${TIMESTAMP}"
FULL_MODE=false
HASH_MODE=false
ALERTS=0

# --- Parse args ---
for arg in "$@"; do
    case $arg in
        --full)    FULL_MODE=true ;;
        --hash)    HASH_MODE=true ;;
        --output)  shift; OUTPUT_DIR="$2" ;;
        --output=*) OUTPUT_DIR="${arg#*=}" ;;
        -h|--help)
            echo "Usage: sudo $0 [--full] [--hash] [--output DIR]"
            echo "  --full     Collect extended artifacts (memory maps, deleted files, full logs)"
            echo "  --hash     Generate SHA-256 hashes for collected evidence"
            echo "  --output   Output directory (default: ./ir_<hostname>_<timestamp>)"
            exit 0 ;;
    esac
done

# Check root
if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[!] This script must be run as root${NC}"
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
alert() { echo -e "  ${RED}[!]${NC} $1"; ((ALERTS++)); }
warn()  { echo -e "  ${YELLOW}[!]${NC} $1"; }

collect() {
    local desc="$1"
    local file="$2"
    shift 2
    info "Collecting: $desc"
    "$@" > "${OUTPUT_DIR}/${file}" 2>/dev/null || true
}

# --- Create output structure ---
mkdir -p "${OUTPUT_DIR}"/{volatile,network,users,persistence,logs,filesystem,timeline}

echo ""
echo -e "${BOLD}========================================${NC}"
echo -e "${BOLD}  INCIDENT RESPONSE - EVIDENCE COLLECTOR${NC}"
echo -e "${BOLD}  ${TIMESTAMP}${NC}"
echo -e "${BOLD}  Host: ${HOSTNAME_SHORT}${NC}"
echo -e "${BOLD}  Output: ${OUTPUT_DIR}${NC}"
echo -e "${BOLD}========================================${NC}"

# Record collection start
echo "Collection started: $(date -u '+%Y-%m-%dT%H:%M:%SZ')" > "${OUTPUT_DIR}/collection_metadata.txt"
echo "Hostname: $(hostname)" >> "${OUTPUT_DIR}/collection_metadata.txt"
echo "Kernel: $(uname -a)" >> "${OUTPUT_DIR}/collection_metadata.txt"
echo "Collector: ir-collect.sh v1.0" >> "${OUTPUT_DIR}/collection_metadata.txt"
echo "Mode: $(if $FULL_MODE; then echo 'full'; else echo 'standard'; fi)" >> "${OUTPUT_DIR}/collection_metadata.txt"

# ===================================================================
# PHASE 1: VOLATILE DATA (highest priority - RFC 3227)
# ===================================================================
header "PHASE 1: VOLATILE DATA"

# System time & uptime
collect "System time" volatile/system_time.txt date -u
collect "Uptime" volatile/uptime.txt uptime

# Running processes
info "Collecting: Running processes"
ps auxwwf > "${OUTPUT_DIR}/volatile/ps_full.txt" 2>/dev/null
ps -eo pid,ppid,user,uid,gid,stat,start,time,comm,args --sort=-pcpu > "${OUTPUT_DIR}/volatile/ps_sorted.txt" 2>/dev/null

# Check suspicious processes
info "Analyzing processes for anomalies..."
{
    echo "=== Processes running from /tmp, /dev/shm, /var/tmp ==="
    ps aux 2>/dev/null | awk '$11 ~ /^\/(tmp|dev\/shm|var\/tmp)/' || echo "None found"

    echo ""
    echo "=== Processes with deleted binaries ==="
    ls -la /proc/*/exe 2>/dev/null | grep "(deleted)" || echo "None found"

    echo ""
    echo "=== Processes without associated binary ==="
    for pid in /proc/[0-9]*/; do
        pid_num=$(basename "$pid")
        exe=$(readlink "/proc/${pid_num}/exe" 2>/dev/null)
        if [[ -n "$exe" && ! -f "$exe" && "$exe" != *"(deleted)"* ]]; then
            cmdline=$(tr '\0' ' ' < "/proc/${pid_num}/cmdline" 2>/dev/null)
            echo "PID ${pid_num}: ${exe} | CMD: ${cmdline}"
        fi
    done
} > "${OUTPUT_DIR}/volatile/suspicious_processes.txt" 2>/dev/null

# Flag alerts
while IFS= read -r line; do
    if [[ -n "$line" && "$line" != "None found" && "$line" != "==="* ]]; then
        alert "Suspicious process: $line"
    fi
done < <(grep -v "^$\|^===\|None found" "${OUTPUT_DIR}/volatile/suspicious_processes.txt" 2>/dev/null)

# Open files
collect "Open files (lsof)" volatile/lsof.txt lsof -nP
collect "File descriptors" volatile/fd_summary.txt bash -c 'ls -la /proc/*/fd 2>/dev/null | head -500'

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
    echo "=== Recently loaded modules (not in standard paths) ==="
    lsmod 2>/dev/null | while read -r mod _ _ used_by; do
        modpath=$(modinfo -n "$mod" 2>/dev/null)
        if [[ -n "$modpath" && "$modpath" != /lib/modules/* && "$modpath" != "(builtin)" ]]; then
            echo "SUSPICIOUS: $mod -> $modpath"
        fi
    done
} > "${OUTPUT_DIR}/volatile/suspicious_modules.txt" 2>/dev/null

# ===================================================================
# PHASE 2: NETWORK STATE
# ===================================================================
header "PHASE 2: NETWORK STATE"

# Active connections
collect "Network connections (ss)" network/ss_all.txt ss -anptu
collect "Listening ports" network/ss_listening.txt ss -tlnp
collect "Established connections" network/ss_established.txt ss -tnp state established

# Flag suspicious connections
info "Analyzing network connections..."
{
    echo "=== Connections to unusual ports ==="
    ss -tnp state established 2>/dev/null | awk 'NR>1 {
        split($5, a, ":");
        port = a[length(a)];
        if (port == 4444 || port == 5555 || port == 1234 || port == 31337 || \
            port == 6666 || port == 6667 || port == 9001 || port == 9090) {
            print "ALERT: " $0
        }
    }'

    echo ""
    echo "=== Connections from non-standard processes ==="
    ss -tnp state established 2>/dev/null | grep -v -E "(sshd|nginx|apache|httpd|docker|containerd|systemd)" || true
} > "${OUTPUT_DIR}/network/suspicious_connections.txt" 2>/dev/null

while IFS= read -r line; do
    if echo "$line" | grep -q "^ALERT:"; then
        alert "Suspicious connection: ${line#ALERT: }"
    fi
done < "${OUTPUT_DIR}/network/suspicious_connections.txt" 2>/dev/null

# Routing & interfaces
collect "Routing table" network/routes.txt ip route show
collect "Interfaces" network/interfaces.txt ip addr show
collect "ARP cache" network/arp.txt ip neigh show
collect "DNS config" network/resolv.txt cat /etc/resolv.conf
collect "Hosts file" network/hosts.txt cat /etc/hosts

# Firewall rules
collect "iptables rules" network/iptables.txt iptables -L -n -v
collect "iptables NAT" network/iptables_nat.txt iptables -t nat -L -n -v
if command -v nft &>/dev/null; then
    collect "nftables rules" network/nftables.txt nft list ruleset
fi

# ===================================================================
# PHASE 3: USER ACTIVITY
# ===================================================================
header "PHASE 3: USER ACTIVITY"

# Currently logged in
collect "Logged in users" users/who.txt who -a
collect "Last logins" users/last.txt last -50
collect "Failed logins" users/lastb.txt lastb -50
collect "Last login per user" users/lastlog.txt lastlog

# User accounts
collect "/etc/passwd" users/passwd.txt cat /etc/passwd
collect "/etc/shadow (hashes)" users/shadow.txt cat /etc/shadow
collect "/etc/group" users/group.txt cat /etc/group

# Check for anomalies
info "Analyzing user accounts..."
{
    echo "=== Users with UID 0 (besides root) ==="
    awk -F: '$3 == 0 && $1 != "root" {print "ALERT: " $1 " has UID 0"}' /etc/passwd

    echo ""
    echo "=== Users added in last 7 days ==="
    recent_date=$(date -d "7 days ago" +%Y-%m-%d 2>/dev/null || date -v-7d +%Y-%m-%d 2>/dev/null)
    if [[ -n "$recent_date" ]]; then
        while IFS=: read -r user _ uid _ _ home _; do
            if [[ $uid -ge 1000 && -d "$home" ]]; then
                created=$(stat -c %y "$home" 2>/dev/null | cut -d' ' -f1)
                if [[ "$created" > "$recent_date" ]]; then
                    echo "ALERT: User $user (UID $uid) home created $created"
                fi
            fi
        done < /etc/passwd
    fi

    echo ""
    echo "=== Users with login shell ==="
    awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)/ && $7 != "" {print $1 " -> " $7}' /etc/passwd
} > "${OUTPUT_DIR}/users/user_anomalies.txt" 2>/dev/null

while IFS= read -r line; do
    if echo "$line" | grep -q "^ALERT:"; then
        alert "${line#ALERT: }"
    fi
done < "${OUTPUT_DIR}/users/user_anomalies.txt" 2>/dev/null

# SSH authorized keys
info "Collecting: SSH authorized keys"
{
    find /home /root -name "authorized_keys" -type f 2>/dev/null | while read -r keyfile; do
        echo "=== $keyfile ==="
        cat "$keyfile" 2>/dev/null
        echo ""
    done
} > "${OUTPUT_DIR}/users/authorized_keys.txt" 2>/dev/null

# Bash history
info "Collecting: Shell history"
{
    for user_home in /home/* /root; do
        user=$(basename "$user_home")
        for hist_file in .bash_history .zsh_history .sh_history; do
            if [[ -f "${user_home}/${hist_file}" ]]; then
                echo "=== ${user}: ${hist_file} ==="
                tail -200 "${user_home}/${hist_file}" 2>/dev/null
                echo ""
            fi
        done
    done
} > "${OUTPUT_DIR}/users/shell_history.txt" 2>/dev/null

# Check history for suspicious commands
info "Analyzing shell history for suspicious commands..."
{
    patterns=(
        "wget.*\|.*sh" "curl.*\|.*bash" "nc -e" "ncat -e"
        "python.*-c.*import.*socket" "perl.*-e.*socket"
        "base64.*-d" "chmod.*777" "chmod.*\\+s"
        "/dev/tcp" "/dev/udp" "mkfifo" "mknod"
        "iptables.*-F" "iptables.*-X" "history.*-c"
        "shred" "dd.*if=.*of=/dev" "rm.*-rf.*/"
        "useradd" "usermod.*-aG.*sudo" "passwd"
        "crontab" "at " "systemctl.*enable"
    )
    for pattern in "${patterns[@]}"; do
        matches=$(grep -rn "$pattern" "${OUTPUT_DIR}/users/shell_history.txt" 2>/dev/null)
        if [[ -n "$matches" ]]; then
            echo "=== Pattern: $pattern ==="
            echo "$matches"
            echo ""
        fi
    done
} > "${OUTPUT_DIR}/users/suspicious_commands.txt" 2>/dev/null

sus_count=$(grep -c "^===" "${OUTPUT_DIR}/users/suspicious_commands.txt" 2>/dev/null || echo 0)
if [[ "$sus_count" -gt 0 ]]; then
    alert "Found $sus_count suspicious command patterns in shell history"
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
    for user in $(cut -d: -f1 /etc/passwd); do
        user_cron=$(crontab -u "$user" -l 2>/dev/null)
        if [[ -n "$user_cron" ]]; then
            echo "[$user]:"
            echo "$user_cron"
            echo ""
        fi
    done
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
    find /etc/systemd/system/ -name "*.service" -type f 2>/dev/null | while read -r unit; do
        echo "--- $unit ---"
        cat "$unit" 2>/dev/null
        echo ""
    done

    echo "=== Units in user directories ==="
    find /home/*/.config/systemd/ -name "*.service" -type f 2>/dev/null | while read -r unit; do
        echo "--- $unit ---"
        cat "$unit" 2>/dev/null
        echo ""
    done
} > "${OUTPUT_DIR}/persistence/custom_systemd.txt" 2>/dev/null

# Init scripts
collect "rc.local" persistence/rc_local.txt cat /etc/rc.local
collect "init.d scripts" persistence/initd.txt ls -la /etc/init.d/

# Shell profiles (login persistence)
info "Collecting: Shell profiles"
{
    for profile in /etc/profile /etc/bash.bashrc /etc/environment; do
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

# SUID/SGID changes
info "Collecting: SUID/SGID binaries"
find / -path /proc -prune -o -path /sys -prune -o \( -perm -4000 -o -perm -2000 \) -type f -print 2>/dev/null | \
    xargs ls -la 2>/dev/null > "${OUTPUT_DIR}/persistence/suid_sgid.txt"

# ===================================================================
# PHASE 5: LOGS
# ===================================================================
header "PHASE 5: LOGS"

# Auth logs
for authlog in /var/log/auth.log /var/log/secure; do
    if [[ -f "$authlog" ]]; then
        collect "Auth log ($(basename $authlog))" logs/auth.txt tail -5000 "$authlog"
        break
    fi
done

# Extract failed SSH attempts
info "Analyzing: Failed SSH attempts"
{
    echo "=== Failed SSH logins (last 5000 lines) ==="
    grep -i "failed\|invalid\|error" "${OUTPUT_DIR}/logs/auth.txt" 2>/dev/null | \
        grep -i "ssh\|sshd\|publickey\|password" | tail -100

    echo ""
    echo "=== Top source IPs for failed logins ==="
    grep -i "failed password" "${OUTPUT_DIR}/logs/auth.txt" 2>/dev/null | \
        grep -oP 'from \K[0-9.]+' | sort | uniq -c | sort -rn | head -20

    echo ""
    echo "=== Successful SSH logins ==="
    grep "Accepted" "${OUTPUT_DIR}/logs/auth.txt" 2>/dev/null | tail -50
} > "${OUTPUT_DIR}/logs/ssh_analysis.txt" 2>/dev/null

# Syslog / messages
for syslog in /var/log/syslog /var/log/messages; do
    if [[ -f "$syslog" ]]; then
        collect "Syslog ($(basename $syslog))" logs/syslog.txt tail -5000 "$syslog"
        break
    fi
done

# Kernel log
collect "Kernel log (dmesg)" logs/dmesg.txt dmesg -T

# Journalctl (last 24h)
if command -v journalctl &>/dev/null; then
    collect "Journal (24h)" logs/journal_24h.txt journalctl --since "24 hours ago" --no-pager
    collect "Journal errors" logs/journal_errors.txt journalctl -p err --since "7 days ago" --no-pager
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
        grep -E "useradd|usermod|groupadd|passwd" "${OUTPUT_DIR}/logs/audit.txt" 2>/dev/null | tail -20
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
            grep -iE "(union.*select|<script|\.\.\/|etc\/passwd|cmd=|exec\(|eval\(|base64)" "${OUTPUT_DIR}/logs/web_access.txt" 2>/dev/null | tail -30
            echo ""
            echo "=== 4xx/5xx errors ==="
            awk '$9 ~ /^[45]/' "${OUTPUT_DIR}/logs/web_access.txt" 2>/dev/null | tail -30
        } > "${OUTPUT_DIR}/logs/web_analysis.txt" 2>/dev/null
        break
    fi
done

if $FULL_MODE; then
    info "Collecting: Full log listing"
    find /var/log -type f -name "*.log" -o -name "*.log.*" 2>/dev/null | \
        xargs ls -la --sort=time 2>/dev/null > "${OUTPUT_DIR}/logs/log_inventory.txt"
fi

# ===================================================================
# PHASE 6: FILESYSTEM
# ===================================================================
header "PHASE 6: FILESYSTEM"

# Recently modified files (last 24h)
info "Collecting: Files modified in last 24h"
find / -path /proc -prune -o -path /sys -prune -o -path /dev -prune \
    -o -path /run -prune -o -mtime -1 -type f -print 2>/dev/null | \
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
    find / -maxdepth 1 -name ".*" -type f 2>/dev/null | xargs ls -la 2>/dev/null

    echo ""
    echo "=== Executables in /tmp, /dev/shm, /var/tmp ==="
    find /tmp /dev/shm /var/tmp -type f -executable 2>/dev/null | xargs ls -la 2>/dev/null
} > "${OUTPUT_DIR}/filesystem/suspicious_locations.txt" 2>/dev/null

exec_in_tmp=$(find /tmp /dev/shm /var/tmp -type f -executable 2>/dev/null | wc -l)
if [[ "$exec_in_tmp" -gt 0 ]]; then
    alert "Found $exec_in_tmp executable files in /tmp, /dev/shm, or /var/tmp"
fi

# World-writable files
collect "World-writable files" filesystem/world_writable.txt bash -c \
    'find / -path /proc -prune -o -path /sys -prune -o -path /dev -prune -o -perm -0002 -type f -print 2>/dev/null | head -200'

# Immutable files
info "Collecting: Immutable files"
find / -path /proc -prune -o -path /sys -prune -o -type f -print 2>/dev/null | \
    xargs lsattr 2>/dev/null | grep -E "^....i" > "${OUTPUT_DIR}/filesystem/immutable_files.txt" 2>/dev/null || true

# Mounted filesystems
collect "Mounts" filesystem/mounts.txt mount
collect "Disk usage" filesystem/df.txt df -h

if $FULL_MODE; then
    # Deleted but open files
    info "Collecting: Deleted but open files"
    lsof 2>/dev/null | grep "(deleted)" > "${OUTPUT_DIR}/filesystem/deleted_open.txt" 2>/dev/null || true
fi

# ===================================================================
# PHASE 7: TIMELINE
# ===================================================================
header "PHASE 7: TIMELINE GENERATION"

info "Generating event timeline..."
{
    echo "# Incident Response Timeline"
    echo "# Generated: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "# Host: $(hostname)"
    echo "# Format: TIMESTAMP | SOURCE | EVENT"
    echo "================================================================"

    # Auth events
    if [[ -f "${OUTPUT_DIR}/logs/auth.txt" ]]; then
        grep -E "(Accepted|Failed|session opened|session closed|sudo:)" "${OUTPUT_DIR}/logs/auth.txt" 2>/dev/null | \
            tail -200 | while read -r line; do
            echo "$line | AUTH | $line"
        done
    fi

    # Recent file modifications in critical dirs
    find /etc /usr/bin /usr/sbin /usr/local/bin -maxdepth 2 -mtime -7 -type f 2>/dev/null | while read -r f; do
        mod_time=$(stat -c '%y' "$f" 2>/dev/null | cut -d'.' -f1)
        echo "$mod_time | FILE_MOD | $f"
    done

    # New user accounts
    if [[ -f /etc/passwd ]]; then
        while IFS=: read -r user _ uid _ _ home _; do
            if [[ $uid -ge 1000 && -d "$home" ]]; then
                created=$(stat -c '%y' "$home" 2>/dev/null | cut -d'.' -f1)
                echo "$created | USER_CREATED | $user (UID: $uid)"
            fi
        done < /etc/passwd
    fi

    # New systemd services
    find /etc/systemd/system/ -name "*.service" -mtime -30 -type f 2>/dev/null | while read -r svc; do
        mod_time=$(stat -c '%y' "$svc" 2>/dev/null | cut -d'.' -f1)
        echo "$mod_time | SERVICE_ADD | $svc"
    done

} | sort > "${OUTPUT_DIR}/timeline/timeline.txt" 2>/dev/null

timeline_entries=$(wc -l < "${OUTPUT_DIR}/timeline/timeline.txt" 2>/dev/null || echo 0)
info "Timeline entries: $timeline_entries"

# ===================================================================
# PHASE 8: HASHING (optional)
# ===================================================================
if $HASH_MODE; then
    header "PHASE 8: EVIDENCE HASHING"
    info "Generating SHA-256 hashes for all collected evidence..."
    find "${OUTPUT_DIR}" -type f -not -name "hashes.sha256" | sort | while read -r f; do
        sha256sum "$f"
    done > "${OUTPUT_DIR}/hashes.sha256" 2>/dev/null
    hash_count=$(wc -l < "${OUTPUT_DIR}/hashes.sha256")
    found "Hashed $hash_count files -> ${OUTPUT_DIR}/hashes.sha256"
fi

# ===================================================================
# SUMMARY
# ===================================================================
header "COLLECTION COMPLETE"
echo ""

# Count collected files
total_files=$(find "${OUTPUT_DIR}" -type f | wc -l)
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

echo ""
echo -e "  ${BOLD}Evidence structure:${NC}"
echo "  ${OUTPUT_DIR}/"
echo "  ├── volatile/        Processes, memory, kernel modules"
echo "  ├── network/         Connections, routes, firewall"
echo "  ├── users/           Accounts, logins, history, SSH keys"
echo "  ├── persistence/     Cron, systemd, SUID, shell profiles"
echo "  ├── logs/            Auth, syslog, audit, web + analysis"
echo "  ├── filesystem/      Modified files, suspicious locations"
echo "  ├── timeline/        Event timeline"
if $HASH_MODE; then
echo "  └── hashes.sha256    Evidence integrity hashes"
else
echo "  └── collection_metadata.txt"
fi
echo ""

# Record completion
echo "Collection completed: $(date -u '+%Y-%m-%dT%H:%M:%SZ')" >> "${OUTPUT_DIR}/collection_metadata.txt"
echo "Alerts: $ALERTS" >> "${OUTPUT_DIR}/collection_metadata.txt"
echo "Files collected: $total_files" >> "${OUTPUT_DIR}/collection_metadata.txt"
