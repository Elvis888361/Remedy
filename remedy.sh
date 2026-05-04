#!/bin/bash
# sudo_audit.sh — Scan for sudo phishing/credential harvesting indicators
# Usage: ./sudo_audit.sh [output_log]
# Authorized security assessment use only

LOGFILE="${1:-sudo_audit_$(hostname)_$(date +%Y%m%d_%H%M%S).log}"
TERSE=false

# Parse options
[[ "$1" == "--terse" ]] && TERSE=true && LOGFILE="sudo_audit_$(hostname)_$(date +%Y%m%d_%H%M%S).log"

write_log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" | tee -a "$LOGFILE"
}

write_log "=== Sudo Phishing Audit — $(hostname) ==="
write_log "User: $(whoami) | UID: $(id -u)"
write_log ""

# ─── 1. PATH analysis ───
write_log "[1] PATH Priority Check"
while IFS= read -r dir; do
    # Check if any PATH directory comes before /usr/bin or /usr/sbin
    if [[ "$dir" != "/usr/bin" && "$dir" != "/usr/sbin" && "$dir" != "/bin" && "$dir" != "/sbin" ]]; then
        sudo_path="$dir/sudo"
        if [[ -x "$sudo_path" ]]; then
            write_log "  WARNING: Executable 'sudo' found in early PATH: $sudo_path"
            write_log "  $(ls -la "$sudo_path" 2>/dev/null)"
            write_log "  Hash: $(sha256sum "$sudo_path" 2>/dev/null | cut -d' ' -f1)"
        fi
    fi
done < <(echo "$PATH" | tr ':' '\n')

# ─── 2. Alias check ───
write_log ""
write_log "[2] Alias/Function Override Check"
for rc_file in "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.zshrc" "$HOME/.profile" "$HOME/.kshrc"; do
    if [[ -f "$rc_file" ]]; then
        while IFS= read -r line; do
            stripped=$(echo "$line" | sed 's/#.*//' | xargs)
            if echo "$stripped" | grep -qiE '(alias sudo=|function sudo|sudo\(\))'; then
                write_log "  SUSPICIOUS: sudo override in $rc_file"
                write_log "  -> $line"
            fi
            # Also alert on alias for commands commonly chained with sudo
            if echo "$stripped" | grep -qiE '(alias (passwd|su|chsh|pkexec|doas)=)'; then
                write_log "  SUSPICIOUS: Privilege-related alias in $rc_file"
                write_log "  -> $line"
            fi
        done < "$rc_file"
    fi
done

# ─── 3. Check for users with writeable PATH dirs ───
write_log ""
write_log "[3] Writeable PATH Directories"
while IFS= read -r dir; do
    if [[ -d "$dir" && -w "$dir" ]]; then
        # Check if we're not the owner (someone else's dir we can write to)
        owner=$(stat -c '%U' "$dir" 2>/dev/null)
        perms=$(stat -c '%A' "$dir" 2>/dev/null)
        if [[ "$owner" != "$(whoami)" ]] || [[ "$perms" == *"w"*"w"* ]]; then
            write_log "  WARNING: Writeable PATH directory: $dir ($perms, owner: $owner)"
        fi
    fi
done < <(echo "$PATH" | tr ':' '\n')

# ─── 4. Check for common phishing script names ───
write_log ""
write_log "[4] Known Phishing Script Names"
search_dirs=("$HOME/.local/bin" "$HOME/bin" "$HOME/.bin" "/tmp" "/dev/shm")
for d in "${search_dirs[@]}"; do
    if [[ -d "$d" ]]; then
        while IFS= read -r f; do
            name=$(basename "$f")
            # Check for sudo-like names
            if echo "$name" | grep -qiE '^(sudo|sudu|sdo|s3do|suod|su)$'; then
                write_log "  SUSPICIOUS: Found '$name' in $d"
                write_log "  $(ls -la "$f" 2>/dev/null)"
                write_log "  Hash: $(sha256sum "$f" 2>/dev/null | cut -d' ' -f1)"
                # Check if script reads password (read -s, /dev/tty, stty -echo)
                if head -50 "$f" 2>/dev/null | grep -qiE '(read -s|stty -echo|/dev/tty)'; then
                    write_log "  *** LIKELY CREDENTIAL HARVESTER — reads password input"
                fi
            fi
        done < <(find "$d" -maxdepth 1 -type f -executable 2>/dev/null)
    fi
done

# ─── 5. Verify real sudo integrity ───
write_log ""
write_log "[5] Real Sudo Integrity Check"
REAL_SUDO=$(which sudo 2>/dev/null || command -v sudo 2>/dev/null)
if [[ -x "/usr/bin/sudo" ]]; then
    write_log "  /usr/bin/sudo exists: YES"
    write_log "  Hash: $(sha256sum /usr/bin/sudo | cut -d' ' -f1)"
    write_log "  Size: $(stat -c '%s' /usr/bin/sudo) bytes"
    # Compare with dpkg checksum if available
    if command -v dpkg &>/dev/null; then
        dpkg_expected=$(dpkg --verify sudo 2>/dev/null | grep -v '^$' || echo "  (dpkg verify: clean — no output = no changes)")
        if [[ -n "$dpkg_expected" ]]; then
            write_log "  dpkg --verify sudo output:"
            dpkg --verify sudo | while IFS= read -r line; do
                write_log "    $line"
            done
        fi
    fi
fi

# ─── 6. Check running processes for suspicious sudo-like behavior ───
write_log ""
write_log "[6] Process Scan — Password Prompting Processes"
ps aux 2>/dev/null | grep -v grep | while IFS= read -r proc; do
    if echo "$proc" | grep -qiE '(read|stty|/dev/tty|passwd.*prompt)'; then
        pid=$(echo "$proc" | awk '{print $2}')
        cmd=$(echo "$proc" | awk '{for(i=11;i<=NF;i++) printf "%s ", $i; print ""}')
        write_log "  NOTE: Process $pid — $cmd"
    fi
done

# ─── 7. Summary ───
write_log ""
write_log "=== Audit Complete ==="
write_log "Log saved to: $LOGFILE"

if $TERSE; then
    # Machine-readable output for SIEM ingestion
    grep -E "(WARNING|SUSPICIOUS|LIKELY|NOTE:)" "$LOGFILE"
fi