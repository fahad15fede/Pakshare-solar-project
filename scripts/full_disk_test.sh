#!/usr/bin/env bash
# Runs a group of four nodes whose data and logs are on small disks, fills the disks
# up, and checks that nothing crashes, breaks or gets lost.
# Linux only. Needs no root: the small disks exist only inside this script.
#
# Usage: scripts/full_disk_test.sh [path to electro-share binary]
set -u
cd "$(dirname "$0")/.."
BIN=$(realpath "${1:-target/release/electro-share}")
if [ -z "${IN_NAMESPACE:-}" ]; then
    IN_NAMESPACE=1 exec unshare --user --map-root-user --mount "$0" "$BIN"
fi
export ELECTRO_SHARE_FIRST_PORT=${ELECTRO_SHARE_FIRST_PORT:-7401}
# The hour does not end during the test, because that would add a block.
export ELECTRO_SHARE_HOUR_SECONDS=1000000000 ELECTRO_SHARE_CHECK_SECONDS=1
export ELECTRO_SHARE_BLOCK_MS=0 ELECTRO_SHARE_SETTLEMENT_SECONDS=1
work=$(mktemp -d)
cd "$work"
"$BIN" keygen 1 4 >/dev/null || exit 1
declare -A pids
failures=0

check() { # description, command...
    local text=$1; shift
    if "$@"; then echo "  ok      $text"; else echo "  FAILED  $text"; failures=$((failures + 1)); fi
}
declare -A id=([A]=Node_001 [B]=Node_002 [C]=Node_003 [D]=Node_004)
dir() { echo "data/${id[$1]}"; }
start() {
    "$BIN" node "${id[$1]}" >>"$(dir "$1")/node.log" 2>&1 &
    pids[$1]=$!
}
trade() { "$BIN" trade "$1" "${id[$2]}" 2>&1; }
# Leaves no free space at all.
fill() { cat /dev/zero >"$(dir "$1")/filler" 2>/dev/null; true; }
free_up() { rm "$(dir "$1")/filler"; }
alive() { local v; for v in "$@"; do kill -0 "${pids[$v]}" 2>/dev/null || return 1; done; }
blocks() { find "$(dir "$1")/chain" -maxdepth 1 -name 'block_*.json' | wc -l; }
wait_blocks() { # count, validators...
    local count=$1 v i; shift
    for i in $(seq 150); do
        for v in "$@"; do [ "$(blocks "$v")" -ge "$count" ] || { sleep 0.2; continue 2; }; done
        return 0
    done
    return 1
}
hash_of() { grep -o '"block_hash":"[^"]*","' "$1" | head -n 1; }
same_blocks() {
    local v f
    for v in B C D; do
        [ "$(blocks A)" = "$(blocks $v)" ] || return 1
        # Not the whole files, since each validator may have collected other votes.
        for f in "$(dir A)"/chain/block_*.json; do
            [ "$(hash_of "$f")" = "$(hash_of "$(dir $v)/chain/${f##*/}")" ] || return 1
        done
    done
}
no_partial_files() { # every saved file must be complete JSON
    python3 -I -c '
import glob, json, sys
for name in glob.glob("data/**/*.json", recursive=True):
    if not name.endswith("journal.json"): json.load(open(name))'
}
contains() { [[ $1 == *"$2"* ]]; }
trap 'kill -9 "${pids[@]}" 2>/dev/null; wait 2>/dev/null; cd /; umount "$work"/data/*; rm -r "$work"' EXIT

for v in A B C D; do
    mkdir -p "$(dir $v)"
    mount -t tmpfs -o size=2m tmpfs "$(dir $v)" || exit 1
    start $v
done
sleep 1

echo "One full disk"
trade 1 A >/dev/null
check "trade committed before the disk is full" wait_blocks 1 A B C D
fill B
answer=$(trade 2 B)
check "full validator refuses the trade and says why" contains "$answer" "No space left"
check "other validators accept a trade" contains "$(trade 3 A)" "accepted"
check "other validators commit it" wait_blocks 2 A C D
check "all validators still running" alive A B C D
check "no damaged files" no_partial_files
free_up B
trade 4 A >/dev/null
check "full validator catches up once there is space" wait_blocks 3 A B C D
check "it accepts trades again" contains "$(trade 5 B)" "accepted"
check "that trade is committed" wait_blocks 4 A B C D
check "chains are identical" same_blocks

echo "All disks full, with an accepted trade waiting"
# With only A running, its trade stays pending until the others are back.
for v in B C D; do kill -9 "${pids[$v]}"; done
wait "${pids[B]}" "${pids[C]}" "${pids[D]}" 2>/dev/null
check "A accepts a trade" contains "$(trade 6 A)" "accepted"
for v in A B C D; do fill $v; done
for v in B C D; do start $v; done
sleep 8
check "no block is added" test "$(blocks A)$(blocks B)$(blocks C)$(blocks D)" = 4444
check "new trade is refused" contains "$(trade 7 C)" "No space left"
check "all validators still running" alive A B C D
check "waiting trade is still saved" grep -q '"energy_wh":6,' data/Node_001/chain/pending/*.json
check "no damaged files" no_partial_files
for v in A B C D; do free_up $v; done
check "waiting trade is committed once there is space" wait_blocks 5 A B C D
sleep 1
check "chains are identical" same_blocks

echo "Log cannot be written"
kill -9 "${pids[B]}"; wait "${pids[B]}" 2>/dev/null
"$BIN" node Node_002 >/dev/full 2>&1 &
pids[B]=$!
sleep 1
check "validator starts anyway" alive B
check "it accepts a trade" contains "$(trade 8 B)" "accepted"
check "that trade is committed" wait_blocks 6 A B C D
check "no temporary files left" test -z "$(find data -name '*.tmp')"

echo "Full disk of a buyer"
kill -9 "${pids[B]}"; wait "${pids[B]}" 2>/dev/null
start B
sleep 1
total() { "$BIN" status Node_001 | awk '/total energy/ {gsub(/\./, "", $3); print $3 + 0}'; }
wait_total() {
    local i
    for i in $(seq 150); do [ "$(total)" = "$1" ] && return 0; sleep 0.2; done
    return 1
}
before=$(total)
"$BIN" reading Node_002 0 5000 >/dev/null
fill B
# The first few may still fit into the last block of the journal.
for i in $(seq 200); do
    answer=$("$BIN" reading Node_002 0 1 2>&1) || break
done
check "full node refuses readings and says why" contains "$answer" "No space left"
"$BIN" reading Node_001 5000 0 >/dev/null
sleep 3
check "no energy is settled without the buyer" test "$(total)" = "$before"
check "all nodes still running" alive A B C D
free_up B
check "all energy is settled once there is space" wait_total $((before + 5000))
sleep 2
check "exactly once" test "$(total)" = $((before + 5000))
check "nothing left over" contains "$("$BIN" status Node_001)" "sold, unsettled:   0 Wh"
check "no damaged files" no_partial_files

if [ $failures -eq 0 ]; then echo PASSED; else
    echo "FAILED: $failures"; for v in A B C D; do echo "--- $v"; tail -n 6 "$(dir $v)/node.log"; done; exit 1
fi
