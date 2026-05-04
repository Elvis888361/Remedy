# Sudo Phishing Detection & Defense Framework

**Authorized Security Assessment — Do Not Use Without Explicit Permission**

A layered defense framework for detecting and preventing sudo credential harvesting attacks on Linux systems. Designed for penetration testers and blue teams conducting authorized security assessments.

---

## Overview

Attackers commonly deploy fake `sudo` wrappers via PATH hijacking, shell aliases, or function overrides to capture plaintext passwords. This framework covers **5 detection layers** to identify and mitigate such attacks.

---

## Layer 1 — Scripted Checks (Automated Scanner)

Fast, portable bash script that audits a system for common sudo phishing indicators:

- **PATH analysis** — Detects writable or early-PATH directories containing a `sudo` executable
- **Alias/function overrides** — Scans `.bashrc`, `.zshrc`, `.profile`, etc. for `alias sudo=` or `function sudo`
- **Writable PATH directories** — Identifies directories any user can write to that appear before `/usr/bin`
- **Known phishing script names** — Searches `~/.local/bin`, `~/bin`, `/tmp`, `/dev/shm` for executables named `sudo`, `sudu`, `sdo`, `su`, etc.
- **Password input detection** — Inspects found scripts for `read -s`, `stty -echo`, or `/dev/tty` usage
- **Real sudo integrity** — Verifies `/usr/bin/sudo` hash and checks against `dpkg --verify`

**Usage:**
```bash
chmod +x sudo_audit.sh
./sudo_audit.sh                            # Output to timestamped log
./sudo_audit.sh --terse                    # Machine-readable for SIEM
./sudo_audit.sh /var/log/custom_audit.log  # Custom output path
Layer 2 — File Integrity Monitoring
Detect unauthorized modifications to /usr/bin/sudo or other critical binaries.

Using dpkg (Debian/Ubuntu)
bash



# Verify all managed files (ignore expected config changes)
dpkg --verify | grep -v '^??5??????'

# Specifically check sudo package
dpkg --verify sudo
Using auditd (All distros)
bash



# Watch sudo binary for write/attribute changes
auditctl -w /usr/bin/sudo -p wa -k sudo_integrity

# Watch for ptrace attacks on sudo
auditctl -a always,exit -S ptrace -F pid=/usr/bin/sudo -k sudo_ptrace

# Persist rules
echo "-w /usr/bin/sudo -p wa -k sudo_integrity" >> /etc/audit/rules.d/sudo.rules
Using AIDE/Tripwire
bash



# Install AIDE
apt install aide

# Initialize database
aideinit
mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db

# Check daily
aide --check
Layer 3 — Behavioral Detection
Monitor for processes reading /dev/tty that shouldn't be (only sudo, ssh, su, login should).

Real-time strace monitoring
bash



# Monitor bash for unexpected /dev/tty reads
strace -f -e trace=read,write -p $(pgrep -x bash) 2>&1 | grep "/dev/tty"

# or monitor all processes system-wide (noisy)
for pid in $(pgrep -x sudo); do
    strace -p $pid -e trace=read 2>&1 | grep -E "/dev/tty|passwd"
done
Process-based detection script
bash



#!/bin/bash
# Check all running processes reading terminal input
for pid in $(ls /proc/*/fd/ 2>/dev/null | grep -oP '\d+' | sort -u); do
    cmdline=$(cat /proc/$pid/cmdline 2>/dev/null | tr '\0' ' ')
    if [[ -n "$cmdline" ]]; then
        readlink /proc/$pid/fd/0 2>/dev/null | grep -q "/dev/tty\|/dev/pts" && \
            echo "$pid: $cmdline"
    fi
done
Layer 4 — Kernel-Level Mandatory Access Control (AppArmor/SELinux)
Prevent unauthorized binaries from reading terminal input at the kernel level*

AppArmor Profile
Create /etc/apparmor.d/local/usr.bin.sudo:




# Only /usr/bin/sudo can read terminal
/usr/bin/sudo {
    #include <abstractions/base>
    
    # Allow normal sudo operations
    /dev/tty rw,
    /dev/pts/* rw,
    
    # Deny everything else from reading terminal
    deny /dev/tty rw,
    deny /dev/pts/* rw,
}
Apply:

bash



apparmor_parser -r /etc/apparmor.d/usr.bin.sudo
aa-enforce /usr/bin/sudo
SELinux Policy (RHEL/CentOS/Fedora)
bash



# Create policy module
cat > sudo_terminal.te << 'EOF'
module sudo_terminal 1.0;

require {
    type sudo_t;
    type tty_device_t;
    class chr_file { read write };
}

# Only allow sudo_t to access terminal
allow sudo_t tty_device_t:chr_file { read write };
EOF

# Compile and load
checkmodule -M -m -o sudo_terminal.mod sudo_terminal.te
semodule_package -o sudo_terminal.pp -m sudo_terminal.mod
semodule -i sudo_terminal.pp
Layer 5 — Honeypot Canaries
Deploy tripwires that alert when a fake sudo is invoked.

Shell-level canary
Add to /etc/profile.d/sudo_honeypot.sh:

bash



#!/bin/bash
# Alerts if sudo resolves to anything other than /usr/bin/sudo
if [[ -n "$(command -v sudo)" && "$(command -v sudo)" != "/usr/bin/sudo" ]]; then
    logger -p auth.alert \
        "SUSPICIOUS: sudo resolved to $(command -v sudo) for user $(whoami) (UID: $(id -u))"
    echo "sudo: command not found" >&2
    exit 1
fi
Bash DEBUG trap (per-user detection)
bash



# Add to /etc/bash.bashrc
trap 'check_sudo' DEBUG

check_sudo() {
    if [[ "$BASH_COMMAND" == sudo* ]]; then
        real_sudo=$(command -v sudo)
        if [[ "$real_sudo" != "/usr/bin/sudo" ]]; then
            logger -p auth.alert \
                "CANARY TRIGGERED: sudo attempt via $real_sudo by $(whoami)"
        fi
    fi
}
Systemd path watcher
bash



# /etc/systemd/system/sudo-watcher.path
[Unit]
Description=Monitor sudo binary

[Path]
PathModified=/usr/bin/sudo

[Install]
WantedBy=multi-user.target

# /etc/systemd/system/sudo-watcher.service
[Unit]
Description=Sudo Integrity Alert

[Service]
Type=oneshot
ExecStart=/usr/bin/logger -p auth.alert "SUDO BINARY MODIFIED"
Detection Coverage Matrix


Attack Vector	Layer 1 Script	Layer 2 FIM	Layer 3 Behavior	Layer 4 LSM	Layer 5 Canary
PATH hijacking (fake sudo)	✅	❌	❌	❌	✅
Shell alias alias sudo=	✅	❌	❌	❌	✅
Function override sudo()	✅	❌	❌	❌	✅
Modified /usr/bin/sudo	✅	✅	❌	❌	✅
LD_PRELOAD hooking	❌	❌	✅	✅	❌
Kernel module interception	❌	❌	❌	✅	❌
ptrace injection into sudo	❌	✅ (auditd)	✅	✅	❌
SSH credential wrapper	❌	❌	✅	✅	❌
su/pkexec wrappers	❌ (extendable)	❌	✅	✅	❌
Recommended Deployment Order
Immediate — Deploy Layer 1 scanner and Layer 5 canaries (5 minutes)
Same day — Set up Layer 2 auditd rules and dpkg verification (10 minutes)
This week — Configure AppArmor/SELinux Layer 4 profiles (2+ hours)
Ongoing — Tune Layer 3 behavioral monitoring and integrate with SIEM
Extending Coverage
The Layer 1 script can be extended to audit additional privilege-bound binaries:

bash



# Add to the scan targets
PRIV_BINS=("sudo" "su" "ssh" "pkexec" "doas" "passwd" "chsh")
for bin in "${PRIV_BINS[@]}"; do
    # Check each binary against known good paths
    real_path=$(which $bin 2>/dev/null)
    expected_path="/usr/bin/$bin"
    if [[ "$real_path" != "$expected_path" ]]; then
        logger -p auth.alert "SUSPICIOUS: $bin resolves to $real_path (expected $expected_path)"
    fi
done
Authorized Use Only
This framework is intended for:

Authorized penetration tests with signed ROE
Defensive security assessments on owned/leased systems
Educational lab environments
Red/purple team exercises with explicit permission
Unauthorized use against systems you do not own or have written permission to test is illegal.

License
MIT — Use freely for authorized security assessments.






