#!/usr/bin/env bash
# Sets up a Linux KVM host for the smite#199 swarm experiment and runs it.
#
#   swarm_host.sh setup   install and build everything, then test Nyx with short campaigns
#   swarm_host.sh pilot   1 trial x 3 arms x 1 h
#   swarm_host.sh main    8 trials x 3 arms x 6 h
#   swarm_host.sh restore-test   5 min: is a VM replaced when a snapshot restore misses pages?
#   swarm_host.sh overnight   the restore test, then 4 trials x 2 arms x 1 h in ~/swarm/overnight
#   swarm_host.sh more   the restore test, then 8 more of the overnight trials in ~/swarm/more
#   swarm_host.sh steal-off   the restore test, then one more trial in ~/swarm/steal-off to count replaced VMs
#   swarm_host.sh long   the restore test, then 6 trials x 2 arms x 3 h in ~/swarm/long (about 1.5 days)
#   swarm_host.sh resume NAME   test VM recovery, then finish ~/swarm/NAME
#
# Run it inside tmux. Every step can be repeated; finished work is skipped.
# Everything lives in ~/swarm. System changes: apt packages, the docker and kvm
# groups for this user, and a reload of the KVM module with its VMware backdoor
# (needed by Nyx, gone after a reboot, turned on again by the next run).
#
# TARGET=lnd|ldk|cln|eclair picks the implementation (default lnd).
set -Eeuo pipefail

TARGET="${TARGET:-lnd}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$HOME/swarm"
AFL="$ROOT/AFLplusplus"
SMITE="$ROOT/smite"
CONFIG="$ROOT/$TARGET.toml"
SHAREDIR="$ROOT/sharedir-$TARGET"
AFL_COMMIT=d798677805de81b50aa8f45beb0342ae1617b9d8
SMITE_COMMIT=69a162cad03f677e39c3a0fc74b0344a37ecff9d
LOG="$ROOT/host.log"

step() { printf '\n=== %s\n' "$*"; }

enable_kvm_backdoor() {
    if ! grep -qi y /sys/module/kvm/parameters/enable_vmware_backdoor 2>/dev/null; then
        step "Reloading KVM with the VMware backdoor"
        "$SMITE/scripts/enable-vmware-backdoor.sh"
    fi
}

# Checks out one commit without the rest of the history.
checkout() {
    local dir="$1" url="$2" commit="$3"
    if [ "$(git -C "$dir" rev-parse HEAD 2>/dev/null)" != "$commit" ]; then
        git init -q "$dir"
        git -C "$dir" fetch -q --depth 1 "$url" "$commit"
        git -C "$dir" checkout -q FETCH_HEAD
    fi
}

install_packages() {
    step "Installing packages"
    sudo apt-get update -q
    sudo apt-get install -y -q build-essential git curl python3-dev python-is-python3 \
        python3-msgpack python3-jinja2 python3-matplotlib tmux automake autoconf \
        libtool libtool-bin cmake ninja-build pkg-config flex bison clang llvm-dev lld \
        libglib2.0-dev libpixman-1-dev libgtk-3-dev libcapstone-dev pax-utils cpio
    command -v docker >/dev/null || sudo apt-get install -y -q docker.io
    sudo usermod -aG docker,kvm "$USER"
}

# Whether the build that wrote this stamp used another version of the patch.
outdated() {
    [ "$(cat "$1" 2>/dev/null)" != "$(sha256sum <"$2")" ]
}

# Applies a patch in place of an earlier version of it.
repatch() {
    local dir="$1" patch="$2" file
    for file in $(git -C "$dir" apply --numstat "$patch" | cut -f3); do
        git -C "$dir" checkout -q -- "$file" 2>/dev/null || rm -f "$dir/$file"
    done
    git -C "$dir" apply "$patch"
}

build() {
    step "Fetching smite and AFL++"
    checkout "$SMITE" https://github.com/donihyun/smite.git "$SMITE_COMMIT"
    checkout "$AFL" https://github.com/AFLplusplus/AFLplusplus.git "$AFL_COMMIT"

    if [ ! -x "$AFL/afl-fuzz" ]; then
        step "Building AFL++"
        make -C "$AFL" -j"$(nproc)" all
    fi
    if outdated "$AFL/aflpp.patched" "$HERE/swarm-patches/aflpp.patch"; then
        step "Patching AFL++ to replace broken VMs"
        repatch "$AFL" "$HERE/swarm-patches/aflpp.patch"
        make -C "$AFL" -j"$(nproc)" afl-fuzz
        sha256sum <"$HERE/swarm-patches/aflpp.patch" >"$AFL/aflpp.patched"
    fi
    if [ ! -e "$AFL/libnyx.so" ]; then
        step "Building Nyx"
        # The build script refuses to run when CI is set.
        (cd "$AFL/nyx_mode" && env -u CI ./build_nyx_support.sh)
    fi
    if outdated "$AFL/libnyx.patched" "$HERE/swarm-patches/libnyx.patch"; then
        step "Patching libnyx to notice hung VMs and avoid the dirty ring bug"
        repatch "$AFL/nyx_mode/libnyx" "$HERE/swarm-patches/libnyx.patch"
        (cd "$AFL/nyx_mode/libnyx/libnyx" && cargo build --release)
        cp "$AFL/nyx_mode/libnyx/libnyx/target/release/liblibnyx.so" "$AFL/libnyx.so"
        sha256sum <"$HERE/swarm-patches/libnyx.patch" >"$AFL/libnyx.patched"
    fi

    if outdated "$AFL/qemu-nyx.patched" "$HERE/swarm-patches/qemu-nyx.patch"; then
        step "Patching QEMU-Nyx to verify snapshot restores, a few minutes"
        repatch "$AFL/nyx_mode/QEMU-Nyx" "$HERE/swarm-patches/qemu-nyx.patch"
        (cd "$AFL/nyx_mode/QEMU-Nyx" && NO_LTO=1 ./compile_qemu_nyx.sh static) >"$ROOT/qemu-build.log" 2>&1
        sha256sum <"$HERE/swarm-patches/qemu-nyx.patch" >"$AFL/qemu-nyx.patched"
    fi

    step "Building smitebot and the mutator"
    (cd "$SMITE" && cargo build --release -p smitebot -p smite-ir-mutator)
    cat >"$CONFIG" <<TOML
target = "$TARGET"
scenario = "ir"
aflpp_path = "$AFL"
smite_dir = "$SMITE"
runners = 4
output_dir = "$ROOT/unused-out"
sharedir = "$SHAREDIR"
TOML
}

experiment() {
    local out="$1"
    shift
    python3 "$HERE/swarm_experiment.py" run --out "$out" --sharedir "$SHAREDIR" \
        --afl-dir "$AFL" --smite-dir "$SMITE" "$@"
    python3 "$HERE/swarm_experiment.py" analyze --out "$out"
}

setup() {
    build
    enable_kvm_backdoor
    step "Checking the host"
    "$SMITE/target/release/smitebot" doctor "$CONFIG"
    step "Building the $TARGET image and measuring Nyx speed"
    "$SMITE/target/release/smitebot" bench-exec "$CONFIG" --iterations 200
    step "Short campaigns, 5 minutes per arm"
    experiment "$ROOT/smoke-$TARGET" --trials 1 --hours 0.0834 --sync-minutes 2 --snapshot-seconds 30
    free -h
    df -h "$ROOT"
    step "SETUP OK. Next: swarm_host.sh pilot"
}

resume() {
    [ -f "$ROOT/$1/settings.json" ] || { echo "No experiment in $ROOT/$1"; exit 1; }
    build
    enable_kvm_backdoor
    step "Testing VM recovery, about 5 minutes"
    rm -rf "$ROOT/recovery-test"
    python3 "$HERE/swarm_experiment.py" run --out "$ROOT/recovery-test" --sharedir "$SHAREDIR" \
        --afl-dir "$AFL" --smite-dir "$SMITE" --trials 1 --hours 0.05 --arms swarm-oneway \
        --snapshot-seconds 30 --test-recovery
    step "Recovery works. Finishing $ROOT/$1"
    experiment "$ROOT/$1" --resume
    step "DONE"
}

restore_test() {
    build
    enable_kvm_backdoor
    step "Testing snapshot restores, about 5 minutes"
    rm -rf "$ROOT/restore-test"
    python3 "$HERE/swarm_experiment.py" run --out "$ROOT/restore-test" --sharedir "$SHAREDIR" \
        --afl-dir "$AFL" --smite-dir "$SMITE" --trials 1 --hours "${TEST_HOURS:-0.05}" \
        --snapshot-seconds 60 --arms base-oneway --test-restore
    step "RESTORE TEST PASSED"
}

# pairs NAME FIRST LAST: one trial at a time, so that a report exists after every pair.
pairs() {
    local trial
    for trial in $(seq "$2" "$3"); do
        experiment "$ROOT/$1" --first-trial "$2" --trials "$trial" --hours "${HOURS_EACH:-1}" --seed "${SEED:-199}" --arms base-oneway,swarm-oneway ||
            echo "Trial $trial is incomplete"
    done
    step "DONE. Report: $ROOT/$1/report.md"
}

case "${1:-}" in setup | pilot | main | restore-test | overnight | more | steal-off | long) ;; resume) [ -n "${2:-}" ] || { echo "resume needs a name"; exit 1; } ;; *) sed -n '2,18s/^# \{0,1\}//p' "$0"; exit 1 ;; esac

mkdir -p "$ROOT"
if [ -z "${SWARM_IN_GROUPS:-}" ]; then
    [ ! -f "$HOME/.cargo/env" ] || . "$HOME/.cargo/env"
    command -v cargo >/dev/null || { echo "cargo not found; install Rust from https://rustup.rs"; exit 1; }
    [ "$1" != setup ] || install_packages
    # New group memberships normally need a new login; sg applies them now.
    export SWARM_IN_GROUPS=1 TARGET
    self="$(printf '%q ' "$HERE/$(basename "$0")" "$@")"
    exec sg docker -c "sg kvm -c $(printf '%q' "bash $self")"
fi

if pgrep -f "^$AFL/" >/dev/null; then
    echo "AFL++ is already running from $AFL. Stop it first: pkill -f '^$AFL/'"
    exit 1
fi

exec > >(tee -a "$LOG") 2>&1
trap 'echo "FAILED at line $LINENO. Log: $LOG"' ERR
case "$1" in
    setup) setup ;;
    pilot) enable_kvm_backdoor; experiment "$ROOT/pilot-$TARGET" --trials 1 --hours 1 ;;
    main) enable_kvm_backdoor; experiment "$ROOT/main-$TARGET" --trials 8 --hours 6 ;;
    resume) resume "$2" ;;
    restore-test) restore_test ;;
    overnight) restore_test; pairs overnight 1 4 ;;
    more) restore_test; pairs more 5 12 ;;
    steal-off) restore_test; pairs steal-off 13 13 ;;
    # With seed 212 each arm goes first in 3 of the 6 pairs.
    long) restore_test; HOURS_EACH="${HOURS_EACH:-3}" SEED="${SEED:-212}" pairs long 1 6 ;;
esac
