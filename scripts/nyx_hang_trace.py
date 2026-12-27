#!/usr/bin/env python3
"""Records what a hung QEMU-Nyx does, before it gets replaced.

    sudo python3 nyx_hang_trace.py /home/USER/swarm

First names the hypercall at the address that QEMU-Nyx reports when it loops.
Then watches the running AFL++ instances. When one stops making progress, it
traces that VM's KVM events for 50 ms, writes them to ROOT/hang-traces/ and
goes on. It changes nothing in the VMs or the campaign. Ends when no AFL++ has
run for 10 minutes, or after 12 hangs.

The deciding line is kvm_userspace_exit: KVM_EXIT_IO means that the guest runs
and makes hypercalls; KVM_EXIT_SHUTDOWN means that it dies with a triple fault
as soon as the snapshot is loaded.
"""

import collections
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

LOOP_RIP = 0x555555730369  # printed by synchronization_lock_crash_found()
PIE_BASE = 0x555555554000  # the guest runs without ASLR
MARKER = b"[NOT IN FUZZING LOOP]"
STALL_SECONDS = 15  # plot_data is normally written every 5 s; the VM is replaced after 30 s
TRACEFS = Path(os.environ.get("TRACEFS", "/sys/kernel/tracing"))
EVENTS = ["kvm_userspace_exit", "kvm_exit", "kvm_inj_exception", "kvm_page_fault", "kvm_pio"]


def name_loop_address(root):
    archive = next(root.glob("sharedir-*/container.tar"))
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["tar", "-xf", archive, "-C", tmp, "--wildcards", "*-scenario"], check=True)
        binary = next(Path(tmp).glob("*-scenario"))
        asm = subprocess.run(["objdump", "-d", "--no-show-raw-insn", binary], check=True, capture_output=True, text=True).stdout  # fmt: skip
    offset, function = LOOP_RIP - PIE_BASE, "?"
    print(f"{binary.name}: hypercalls near offset {offset:#x}")
    for line in asm.splitlines():
        if m := re.match(r"[0-9a-f]+ <(.*)>:", line):
            function = m[1]
        elif m := re.match(r" *([0-9a-f]+):\s+(.*)", line):
            address = int(m[1], 16)
            if address == offset or (abs(address - offset) < 0x400 and m[2].startswith("out ")):
                print(f"  {address:#x} {function}: {m[2]}{'   <== loop' if address == offset else ''}")


def runners(root):
    """Yields (afl pid, runner id, output dir) of the running AFL++ instances."""
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            args = (proc / "cmdline").read_bytes().decode(errors="replace").split("\0")
        except OSError:
            continue
        if args[0].startswith(str(root)) and args[0].endswith("/afl-fuzz") and "-o" in args:
            flag = "-M" if "-M" in args else "-S"
            yield int(proc.name), args[args.index(flag) + 1], Path(args[args.index("-o") + 1])


def child_vm(pid):
    for f in Path(f"/proc/{pid}/task").glob("*/children"):
        for child in f.read_text().split():
            return int(child)
    return None


def hang_reason(runner, out):
    with open(out.parent / f"runner-{runner}.log", "rb") as f:
        f.seek(max(0, f.seek(0, 2) - 4000))
        if f.read().count(MARKER) >= 10:
            return "crash loop"
    idle = time.time() - (out / runner / "plot_data").stat().st_mtime
    return f"silent for {idle:.0f} s" if idle > STALL_SECONDS else None


def trace(vm):
    inst = TRACEFS / "instances" / "nyx_hang"
    inst.mkdir(exist_ok=True)
    try:
        threads = [t.name for t in Path(f"/proc/{vm}/task").iterdir()]
        (inst / "set_event_pid").write_text(" ".join(threads))
        for event in EVENTS:
            enable = inst / "events" / "kvm" / event / "enable"
            if enable.exists():
                enable.write_text("1")
        (inst / "trace").write_text("")
        (inst / "tracing_on").write_text("1")
        time.sleep(0.05)
        (inst / "tracing_on").write_text("0")
        lines = (inst / "trace").read_text().splitlines()
    finally:
        inst.rmdir()
    return [line for line in lines if not line.startswith("#")]


def describe(vm, why):
    lines = trace(vm)
    exits = collections.Counter()
    for line in lines:
        if m := re.search(r"(kvm_\w+): (?:.*?reason (\S+))?", line):
            exits[" ".join(filter(None, m.groups()))] += 1
    states = []
    for t in Path(f"/proc/{vm}/task").iterdir():
        stat = (t / "stat").read_text().rsplit(")", 1)[1].split()
        states.append(f"{(t / 'comm').read_text().strip()}: {stat[0]}, {(t / 'wchan').read_text()}")
    head = [why, "", "Threads:", *states, "", "KVM events in 50 ms:"]
    head += [f"{n:7d} {name}" for name, n in exits.most_common(20)]
    return head, lines


def main():
    root = Path(sys.argv[1]).resolve()
    dest = root / "hang-traces"
    dest.mkdir(exist_ok=True)
    try:
        name_loop_address(root)
    except Exception as error:  # the watch below works without it
        print(f"could not look up the loop address: {error!r}")

    done, last_seen, healthy = set(), time.time(), False
    print("watching", flush=True)
    while len(done) < 12 and time.time() - last_seen < 600:
        for pid, runner, out in runners(root):
            last_seen = time.time()
            try:
                vm = child_vm(pid)
                if vm is None or vm in done or not (out / runner / "plot_data").exists():
                    continue
                why = hang_reason(runner, out)
                if why is None and healthy:
                    continue
                head, lines = describe(vm, f"runner {runner}, {out}: {why or 'healthy, for comparison'}")
            except (OSError, ProcessLookupError) as error:
                if not healthy and isinstance(error, PermissionError):
                    raise
                print(f"runner {runner}: {error!r}", flush=True)
                continue
            if why:
                done.add(vm)
            else:
                healthy = True
            name = f"{time.strftime('%m%d-%H%M%S')}-runner{runner}-{'hang' if why else 'healthy'}.txt"
            (dest / name).write_text("\n".join(head + [""] + lines[:3000]) + "\n")
            print(f"\n== {name}\n" + "\n".join(head + lines[:12]), flush=True)
        time.sleep(2)
    print("finished")


if __name__ == "__main__":
    if len(sys.argv) != 2 or shutil.which("objdump") is None:
        sys.exit(__doc__)
    main()
