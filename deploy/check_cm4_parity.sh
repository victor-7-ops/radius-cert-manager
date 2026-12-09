#!/usr/bin/env bash
# CM4 parity check (V2, PRODUCTION-READINESS.md §5 part A; W1 follow-up).
#
# freeradius1 and freeradius2 are a failover pair that keeps drifting:
# check_crl, the backup account name, a polkit rule, and the deployed
# site-agent code have each been found out of sync. A fix verified on one
# box is not verified on the other. This runs the same read-only commands
# on both and diffs the output -- it changes nothing.
#
# W1 (27 Nov 2026): the first version of this script compared the certs
# directory's files, but not the agent config that decides WHICH files
# matter. site_agent.py reads its cert/CA filenames from
# /opt/certmanager-agent/.env (SERVER_CERT_FILENAME, CA_CHAIN_FILENAME,
# etc, each defaulting if unset) -- the structural divergence that caused
# the 27 Nov outage lived there, not in the certs directory, and was
# invisible to this check. Added: a diff of the ca_file/certificate_file/
# private_key_file lines from each box's live mods-enabled/eap (not
# mods-available -- that's the template, mods-enabled is what's active).
#
# X6 (Round 10, 9 Dec 2026): the fr1-only CRL permission bug (02f2069)
# was single-box because fr1's .env overrides CA_CHAIN_FILENAME to
# real_ca_chain.pem and fr2's doesn't -- a difference the W1 version's
# "which keys are SET" diff would have caught (CA_CHAIN_FILENAME present
# on one box, absent on the other), but it could not have caught two
# boxes both setting the same key to two different values. Replaced the
# names-only listing below with "key=sha256(value)" per set key, so both
# shapes of drift show up in the same diff. SITE_TOKEN is still excluded
# entirely (not even its hash) -- it's the credential, never printed in
# any form.
#
# Run from a machine with SSH access to both boxes' admin accounts
# (never run by the AI assistant itself -- hand the output back for review).
#
# Requires a one-time NOPASSWD sudoers rule on each box for the exact
# read-only commands below -- see deploy/parity-check-sudoers.example.
# Without it, sudo's password prompt and this script's own output share
# one channel and the prompt silently swallows into the captured text
# instead of reaching your screen (confirmed live, 27 Nov 2026).
#
# Usage: ./check_cm4_parity.sh <host1-ssh-target> <host2-ssh-target>
# Example:
#   ./check_cm4_parity.sh topline-freeradius1@192.168.13.54 topline-freeradius2@192.168.13.102
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "Usage: $0 <host1-ssh-target> <host2-ssh-target>" >&2
  exit 1
fi

HOST1=$1
HOST2=$2

# ponytail: Git-Bash-on-Windows (MSYS) rewrites bare /etc/... style
# arguments into Windows paths before handing them to ssh, which silently
# mangles every absolute path embedded in the remote command below. This
# is a no-op on real Linux/macOS, where the variable is simply unused.
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL="*"

# ponytail: one remote command block run twice beats two hand-maintained
# lists that silently drift from each other -- the exact failure mode this
# script exists to catch.
read -r -d '' REMOTE_SCRIPT <<'EOF' || true
set -uo pipefail
echo "## freeradius version"
freeradius -v 2>&1 | head -1
echo "## check_crl / crl_file / ca_file (mods-available/eap template)"
sudo grep -nE "check_crl|crl_file|ca_file" /etc/freeradius/3.0/mods-available/eap 2>&1
echo "## LIVE cert file references (mods-enabled/eap)"
sudo grep -nE "ca_file|certificate_file|private_key_file" /etc/freeradius/3.0/mods-enabled/eap 2>&1
echo "## agent .env keys set, with a hash of each value (never the value itself; SITE_TOKEN excluded entirely)"
sudo grep -E '^[A-Z_]+=' /opt/certmanager-agent/.env 2>&1 | grep -v '^SITE_TOKEN=' | while IFS='=' read -r k v; do
  printf '%s=%s\n' "$k" "$(printf '%s' "$v" | sha256sum | cut -d' ' -f1)"
done | sort
echo "## relevant unit files"
systemctl list-unit-files 'site-agent*' 'certmanager*' 'backup*' 2>&1 | sort
echo "## certs dir ownership/modes"
sudo ls -la /etc/freeradius/3.0/certs 2>&1
echo "## deployed site-agent code hash"
sudo sha256sum /opt/certmanager-agent/site_agent.py 2>&1
echo "## polkit rules present"
sudo ls -la /etc/polkit-1/rules.d/ 2>&1
echo "## certmgr-agent account + groups"
id certmgr-agent 2>&1
echo "## accounts (admin login, backup account)"
getent passwd topline-freeradius1 topline-freeradius2 certmanager-backup 2>&1 | cut -d: -f1,3,4,6
echo "## backup tarball count"
ls ~/certmanager-backups/*.tar.gz 2>/dev/null | wc -l
true
EOF

TMP1=$(mktemp)
TMP2=$(mktemp)
trap 'rm -f "$TMP1" "$TMP2"' EXIT

# No -t: with the NOPASSWD sudoers rule (deploy/parity-check-sudoers.example)
# installed on both boxes, sudo never prompts, so no pty is needed. -t plus
# stdout redirection was what swallowed the sudo password prompt earlier
# (confirmed live, 27 Nov 2026) -- do not re-add it.
ssh "$HOST1" "$REMOTE_SCRIPT" > "$TMP1"
ssh "$HOST2" "$REMOTE_SCRIPT" > "$TMP2"

if diff -u --label "$HOST1" --label "$HOST2" "$TMP1" "$TMP2"; then
  echo "No differences found."
fi
