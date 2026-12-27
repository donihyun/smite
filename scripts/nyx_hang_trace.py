#!/usr/bin/env python3
"""Records what a hung QEMU-Nyx does, before it gets replaced.

    sudo python3 nyx_hang_trace.py /home/USER/swarm

First names the hypercall at the address that QEMU-Nyx reports when it loops.
Then watches the running AFL++ instances. When one waits for its VM for too
long, it traces that VM's KVM events, compares the VM's memory with the snapshot
and writes both to ROOT/hang-traces/. It changes nothing in the VMs or the
campaign. Ends when no AFL++ has run for 10 minutes, or after 12 crash loops.

The deciding lines for a crash loop:
- kvm_userspace_exit KVM_EXIT_SHUTDOWN: the guest dies with a triple fault as
  soon as the snapshot is loaded. KVM_EXIT_IO: it runs and makes hypercalls.
- Pages that differ from the snapshot: the restore missed them. None: the memory
  is fine and the vCPU state is wrong.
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
SILENT_SECONDS = 8  # an execution ends after 2 s at most; the VM is replaced after 30 s
TRACEFS = Path(os.environ.get("TRACEFS", "/sys/kernel/tracing"))
EVENTS = ["kvm_userspace_exit", "kvm_exit", "kvm_inj_exception", "kvm_page_fault", "kvm_pio", "kvm_entry"]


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


def hang_reason(pid, runner, out, waits):
    with open(out.parent / f"runner-{runner}.log", "rb") as f:
        f.seek(max(0, f.seek(0, 2) - 4000))
        # Warnings before the last replacement came from an earlier VM.
        if f.read().split(b"NYX_RECOVERED")[-1].count(MARKER) >= 10:
            return "crash loop"
    # AFL++ sleeps at least once per execution, so a constant count means that
    # it still waits for the same one.
    status = Path(f"/proc/{pid}/status").read_text()
    count = re.search(r"^voluntary_ctxt_switches:\s+(\d+)", status, re.M)[1]
    if waits.get(pid, (None, 0))[0] != count:
        waits[pid] = (count, time.time())
    idle = time.time() - waits[pid][1]
    return f"silent for {idle:.0f} s" if idle > SILENT_SECONDS else None


def compare_memory(vm, save_to):
    """Compares guest RAM with the snapshot file that it is a private mapping of."""
    checked, different = 0, []
    maps = Path(f"/proc/{vm}/maps").read_text().splitlines()
    with open(f"/proc/{vm}/mem", "rb", 0) as mem, open(f"/proc/{vm}/pagemap", "rb", 0) as pagemap:
        for line in maps:
            fields = line.split(None, 5)
            if not line.endswith("fast_snapshot.mem_dump") or fields[1] != "rwxp":
                continue  # the snapshot itself, or its copy for incremental snapshots
            start, end = (int(x, 16) for x in fields[0].split("-"))
            base = int(fields[2], 16)
            pagemap.seek(start // 4096 * 8)
            entries = memoryview(pagemap.read((end - start) // 4096 * 8)).cast("Q")
            with open(fields[5], "rb", 0) as snapshot:
                for page, entry in enumerate(entries):
                    # Only pages that were ever written are no longer file pages.
                    if not entry >> 62 or entry >> 61 & 1:
                        continue
                    checked += 1
                    mem.seek(start + page * 4096)
                    snapshot.seek(base + page * 4096)
                    now, before = mem.read(4096), snapshot.read(4096)
                    if now != before:
                        different.append((base + page * 4096, now, before))
    if not checked:
        return ["Memory: not compared (this VM booted itself and has no snapshot mapping)"]
    if different:
        save_to.write_bytes(b"".join(o.to_bytes(8, "little") + a + b for o, a, b in different[:256]))
    lines = [f"Memory: {len(different)} of {checked} written pages differ from the snapshot"]
    for offset, now, before in different[:20]:
        bytes_changed = [i for i in range(4096) if now[i] != before[i]]
        first = bytes_changed[0] & ~7
        lines.append(f"  {offset:#x}: {len(bytes_changed)} bytes, first at +{first:#x}: {before[first:first + 8].hex()} -> {now[first:first + 8].hex()}")  # fmt: skip
    return lines


def trace(vm, events, seconds):
    inst = TRACEFS / "instances" / "nyx_hang"
    inst.mkdir(exist_ok=True)
    try:
        threads = [t.name for t in Path(f"/proc/{vm}/task").iterdir()]
        (inst / "set_event_pid").write_text(" ".join(threads))
        for event in events:
            enable = inst / "events" / "kvm" / event / "enable"
            if enable.exists():
                enable.write_text("1")
        (inst / "trace").write_text("")
        (inst / "tracing_on").write_text("1")
        time.sleep(seconds)
        (inst / "tracing_on").write_text("0")
        lines = (inst / "trace").read_text().splitlines()
    finally:
        inst.rmdir()
    return [line for line in lines if not line.startswith("#")]


def describe(vm, why, save_to):
    lines = trace(vm, EVENTS, 0.05)
    memory = compare_memory(vm, save_to)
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
    head += ["", *memory]
    if "silent" in why:  # does the 2 s timeout still interrupt the VM?
        slow = trace(vm, ["kvm_userspace_exit"], 5)
        head += ["", f"Exits to QEMU in 5 s: {len(slow)}", *slow[:10]]
    return head, lines


def main():
    root = Path(sys.argv[1]).resolve()
    dest = root / "hang-traces"
    dest.mkdir(exist_ok=True)
    try:
        name_loop_address(root)
    except Exception as error:  # the watch below works without it
        print(f"could not look up the loop address: {error!r}")

    done, waits, last_seen, healthy = set(), {}, time.time(), False
    print("watching", flush=True)
    while sum(kind == "loop" for _, kind in done) < 12 and time.time() - last_seen < 600:
        for pid, runner, out in runners(root):
            last_seen = time.time()
            try:
                vm = child_vm(pid)
                if vm is None or (vm, "loop") in done or not (out / runner / "plot_data").exists():
                    continue
                why = hang_reason(pid, runner, out, waits)
                kind = "loop" if why == "crash loop" else "silent"
                # A silent VM may still end up in a crash loop.
                if why and ((vm, kind) in done or kind == "silent" and len(done) >= 40):
                    continue
                if why is None and (healthy or runner == "0"):
                    continue
                name = f"{time.strftime('%m%d-%H%M%S')}-runner{runner}-{kind if why else 'healthy'}"
                text = f"runner {runner}, {out}: {why or 'healthy, for comparison'}"
                head, lines = describe(vm, text, dest / f"{name}.pages")
            except (OSError, ProcessLookupError) as error:
                if not healthy and isinstance(error, PermissionError):
                    raise
                print(f"runner {runner}: {error!r}", flush=True)
                continue
            if why:
                done.add((vm, kind))
            else:
                healthy = True
            (dest / f"{name}.txt").write_text("\n".join(head + [""] + lines[:3000]) + "\n")
            print(f"\n== {name}\n" + "\n".join(head + ["", *lines[:12]]), flush=True)
        time.sleep(1)
    print("finished")


if __name__ == "__main__":
    if len(sys.argv) != 2 or shutil.which("objdump") is None:
        sys.exit(__doc__)
    main()
