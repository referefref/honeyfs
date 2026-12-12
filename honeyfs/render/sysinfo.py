"""Text that describes the running machine: /proc files, df, mount, lscpu, ps.

Shared by the Linux and BusyBox renderers and by the Cowrie exporter, so the
files in the tree and the canned command output agree.
"""
from __future__ import annotations

import datetime as dt

from honeyfs.persona import Persona
from honeyfs.rng import Rng

FLAGS_INTEL = ("fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss "
               "syscall nx pdpe1gb rdtscp lm constant_tsc arch_perfmon rep_good nopl xtopology nonstop_tsc cpuid "
               "tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer "
               "aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch invpcid_single ssbd ibrs ibpb stibp "
               "fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid avx512f avx512dq rdseed adx smap clflushopt clwb "
               "avx512cd avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves arat pku ospke md_clear flush_l1d arch_capabilities")
FLAGS_AMD = ("fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht "
             "syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm constant_tsc rep_good nopl nonstop_tsc cpuid extd_apicid "
             "tsc_known_freq pni pclmulqdq ssse3 fma cx16 sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand "
             "hypervisor lahf_lm cmp_legacy cr8_legacy abm sse4a misalignsse 3dnowprefetch osvw topoext ssbd ibrs ibpb "
             "stibp vmmcall fsgsbase bmi1 avx2 smep bmi2 rdseed adx smap clflushopt clwb sha_ni xsaveopt xsavec "
             "xgetbv1 xsaves clzero xsaveerptr wbnoinvd arat umip rdpid")


def bogomips(p: Persona) -> str:
    return f"{p.cpu_mhz * 2:.2f}"


def cpuinfo(p: Persona) -> str:
    if p.family == "busybox":
        out = []
        if p.machine.startswith("arm"):
            for i in range(p.cores):
                out += [f"processor\t: {i}", f"model name\t: {p.cpu_model}", "BogoMIPS\t: 48.00",
                        "Features\t: half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt vfpd32 lpae evtstrm",
                        "CPU implementer\t: 0x41", "CPU architecture: 7", "CPU variant\t: 0x0", "CPU part\t: 0xc07",
                        "CPU revision\t: 5", ""]
            out += ["Hardware\t: Generic DT based system", "Revision\t: 0000", "Serial\t\t: 0000000000000000", ""]
        else:
            out += ["system type\t\t: MediaTek MT7621 ver:1 eco:3", "machine\t\t\t: " + (p.extra.get("model") or "Router")]
            for i in range(p.cores):
                out += [f"processor\t\t: {i}", "cpu model\t\t: MIPS 1004Kc V2.15", "BogoMIPS\t\t: 586.13",
                        "wait instruction\t: yes", "microsecond timers\t: yes", "tlb_entries\t\t: 32",
                        "extra interrupt vector\t: yes", "hardware watchpoint\t: yes, count: 4, address/irw mask: [0x0ffc, 0x0ffc, 0x0ffb, 0x0ffb]",
                        "isa\t\t\t: mips1 mips2 mips32r1 mips32r2", "ASEs implemented\t: mips16 dsp mt",
                        "shadow register sets\t: 1", f"kscratch registers\t: 0", f"package\t\t\t: 0",
                        f"core\t\t\t: {i // 2}", f"VPE\t\t\t: {i % 2}", "VCED exceptions\t\t: not available",
                        "VCEI exceptions\t\t: not available", ""]
        return "\n".join(out) + "\n"
    flags = FLAGS_AMD if p.cpu_vendor == "AuthenticAMD" else FLAGS_INTEL
    out = []
    for i in range(p.cores):
        out += [
            f"processor\t: {i}", f"vendor_id\t: {p.cpu_vendor}", f"cpu family\t: {p.cpu_family}",
            f"model\t\t: {p.cpu_model_id}", f"model name\t: {p.cpu_model}", f"stepping\t: {p.cpu_stepping}",
            "microcode\t: 0x" + ("5003604" if p.cpu_vendor == "GenuineIntel" else "a0011d1"),
            f"cpu MHz\t\t: {p.cpu_mhz:.3f}", f"cache size\t: {p.cpu_cache_kb} KB", "physical id\t: 0",
            f"siblings\t: {p.cores}", f"core id\t\t: {i}", f"cpu cores\t: {p.cores}", f"apicid\t\t: {i}",
            f"initial apicid\t: {i}", "fpu\t\t: yes", "fpu_exception\t: yes", "cpuid level\t: 22" if p.cpu_vendor == "GenuineIntel" else "cpuid level\t: 16",
            "wp\t\t: yes", f"flags\t\t: {flags}",
            "bugs\t\t: spectre_v1 spectre_v2 spec_store_bypass swapgs" + (" taa itlb_multihit mmio_stale_data retbleed gds" if p.cpu_vendor == "GenuineIntel" else " srso"),
            f"bogomips\t: {bogomips(p)}", "clflush size\t: 64", "cache_alignment\t: 64",
            "address sizes\t: 45 bits physical, 48 bits virtual" if p.cpu_vendor == "GenuineIntel" else "address sizes\t: 48 bits physical, 48 bits virtual",
            "power management:", "",
        ]
    return "\n".join(out) + "\n"


def mem_numbers(p: Persona) -> dict:
    r = Rng(p.seed, "meminfo")
    total = p.mem_kb
    used_frac = r.uniform(0.18, 0.62)
    free = int(total * r.uniform(0.04, 0.3))
    buffers = int(total * r.uniform(0.005, 0.03))
    cached = max(0, int(total * (1 - used_frac)) - free - buffers)
    avail = free + cached + buffers - int(total * 0.02)
    swap_total = p.swap_mb * 1024
    swap_free = swap_total - (int(swap_total * r.uniform(0, 0.08)) if swap_total else 0)
    shmem = int(total * r.uniform(0.001, 0.01))
    return dict(total=total, free=free, avail=max(free, avail), buffers=buffers, cached=cached,
                swap_total=swap_total, swap_free=swap_free, shmem=shmem,
                anon=int(total * used_frac * 0.7), slab=int(total * r.uniform(0.02, 0.06)))


def meminfo(p: Persona) -> str:
    m = mem_numbers(p)
    rows = [
        ("MemTotal", m["total"]), ("MemFree", m["free"]), ("MemAvailable", m["avail"]), ("Buffers", m["buffers"]),
        ("Cached", m["cached"]), ("SwapCached", 0), ("Active", int(m["anon"] * 0.6 + m["cached"] * 0.4)),
        ("Inactive", int(m["anon"] * 0.4 + m["cached"] * 0.6)), ("Active(anon)", int(m["anon"] * 0.55)),
        ("Inactive(anon)", int(m["anon"] * 0.45)), ("Active(file)", int(m["cached"] * 0.4)),
        ("Inactive(file)", int(m["cached"] * 0.6)), ("Unevictable", 0), ("Mlocked", 0),
        ("SwapTotal", m["swap_total"]), ("SwapFree", m["swap_free"]), ("Dirty", 132), ("Writeback", 0),
        ("AnonPages", m["anon"]), ("Mapped", int(m["cached"] * 0.15)), ("Shmem", m["shmem"]),
        ("KReclaimable", int(m["slab"] * 0.6)), ("Slab", m["slab"]), ("SReclaimable", int(m["slab"] * 0.6)),
        ("SUnreclaim", int(m["slab"] * 0.4)), ("KernelStack", 4096 + p.cores * 512), ("PageTables", int(m["anon"] * 0.01)),
        ("NFS_Unstable", 0), ("Bounce", 0), ("WritebackTmp", 0), ("CommitLimit", m["total"] // 2 + m["swap_total"]),
        ("Committed_AS", int(m["anon"] * 2.2)), ("VmallocTotal", 34359738367), ("VmallocUsed", 22000 + p.cores * 900),
        ("VmallocChunk", 0), ("Percpu", p.cores * 1024), ("HardwareCorrupted", 0), ("AnonHugePages", 0),
        ("ShmemHugePages", 0), ("ShmemPmdMapped", 0), ("FileHugePages", 0), ("FilePmdMapped", 0),
        ("HugePages_Total", 0), ("HugePages_Free", 0), ("HugePages_Rsvd", 0), ("HugePages_Surp", 0),
        ("Hugepagesize", 2048), ("Hugetlb", 0), ("DirectMap4k", 180000 + p.cores * 2000),
        ("DirectMap2M", int(m["total"] * 0.9)), ("DirectMap1G", 0),
    ]
    if p.family == "busybox":
        rows = rows[:22]
    out = []
    for k, v in rows:
        unit = " kB" if not k.startswith("HugePages_") else ""
        out.append(f"{k + ':':<16}{v:>8}{unit}")
    return "\n".join(out) + "\n"


def disk_layout(p: Persona) -> list:
    """(device, fstype, size_kb, used_kb, mountpoint) rows, root first."""
    r = Rng(p.seed, "disk")
    if p.family == "busybox":
        return [("/dev/root", "squashfs", 2560 + r.randint(0, 4000), 2560 + r.randint(0, 4000), "/"),
                ("tmpfs", "tmpfs", p.mem_kb // 2, r.randint(80, 900), "/tmp"),
                ("/dev/mtdblock6", "jffs2", 4096 + r.randint(0, 9000), r.randint(300, 2000),
                 "/overlay" if p.profile_id.endswith("router") else "/mnt/mtd")]
    size_kb = p.disk_gb * 1024 * 1024 - r.randint(1, 4) * 1024 * 1024
    used = int(size_kb * p.disk_used_pct / 100)
    rows = [(p.root_dev, p.root_fs, size_kb, used, "/")]
    if p.flavour == "rhel":
        rows.append((p.root_dev.replace("root", "home"), "xfs", size_kb // 3, int(size_kb // 3 * r.uniform(0.05, 0.4)), "/home"))
        rows.append(("/dev/sda1" if "nvme" not in p.root_dev else "/dev/nvme0n1p1", "xfs", 983040, r.randint(180000, 400000), "/boot"))
        rows.append(("/dev/sda2" if "nvme" not in p.root_dev else "/dev/nvme0n1p2", "vfat", 613184, 7288, "/boot/efi"))
    elif "mapper" in p.root_dev:
        rows.append(("/dev/sda2", "ext4", 1992552, r.randint(150000, 380000), "/boot"))
    elif p.virt == "aws":
        rows.append(("/dev/nvme0n1p15", "vfat", 106832, 6186, "/boot/efi"))
    return rows


def _df_size(kb: int) -> str:
    v = kb * 1024.0
    for unit in ["", "K", "M", "G", "T"]:
        if v < 1024 or unit == "T":
            if unit == "":
                return "0"
            return (f"{v:.1f}" if v < 10 else f"{v:.0f}") + unit
        v /= 1024.0
    return "0"


def tmpfs_rows(p: Persona) -> list:
    r = Rng(p.seed, "tmpfs")
    total = p.mem_kb
    if p.family == "busybox":
        return []
    rows = [("tmpfs", "tmpfs", total // 10, 1000 + r.randint(0, 2500), "/run"),
            ("tmpfs", "tmpfs", total // 2, 0, "/dev/shm"),
            ("tmpfs", "tmpfs", 5120, 0, "/run/lock")]
    if p.flavour == "debian" and p.extra.get("os_release", "").find("ubuntu") >= 0:
        rows.append(("tmpfs", "tmpfs", total // 10, 4, f"/run/user/{p.admin().uid}"))
    return rows


def df_output(p: Persona) -> str:
    rows = [disk_layout(p)[0]] + tmpfs_rows(p) + disk_layout(p)[1:]
    if p.family == "busybox":
        rows = disk_layout(p)
    width = max(14, max(len(r[0]) for r in rows) + 1)
    out = [f"{'Filesystem':<{width}}  Size  Used Avail Use% Mounted on"]
    for dev, fs, size, used, mnt in rows:
        avail = max(0, int(size * 0.95) - used) if fs in ("ext4",) else max(0, size - used)
        pct = 0 if size == 0 else int(round(used * 100.0 / max(1, used + avail)))
        out.append(f"{dev:<{width}} {_df_size(size):>5} {_df_size(used):>5} {_df_size(avail):>5} {pct:>3}% {mnt}")
    return "\n".join(out) + "\n"


def mounts(p: Persona) -> str:
    if p.family == "busybox":
        lines = ["/dev/root / squashfs ro,relatime 0 0", "proc /proc proc rw,nosuid,nodev,noexec,noatime 0 0",
                 "sysfs /sys sysfs rw,nosuid,nodev,noexec,noatime 0 0", "tmpfs /tmp tmpfs rw,nosuid,nodev,noatime 0 0",
                 f"/dev/mtdblock6 {disk_layout(p)[2][4]} jffs2 rw,noatime 0 0", "tmpfs /dev tmpfs rw,nosuid,relatime,size=512k,mode=755 0 0",
                 "devpts /dev/pts devpts rw,nosuid,noexec,relatime,mode=600,ptmxmode=000 0 0"]
        return "\n".join(lines) + "\n"
    lines = [
        "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0",
        "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0",
        f"udev /dev devtmpfs rw,nosuid,relatime,size={p.mem_kb // 2 - 4096}k,nr_inodes={p.mem_kb // 8},mode=755,inode64 0 0",
        "devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000 0 0",
        f"tmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,size={p.mem_kb // 10}k,mode=755,inode64 0 0",
    ]
    opts = "rw,relatime,attr2,inode64,logbufs=8,logbsize=32k,noquota" if p.root_fs == "xfs" else "rw,relatime"
    lines.append(f"{p.root_dev} / {p.root_fs} {opts} 0 0")
    lines += [
        "securityfs /sys/kernel/security securityfs rw,nosuid,nodev,noexec,relatime 0 0",
        "tmpfs /dev/shm tmpfs rw,nosuid,nodev,inode64 0 0",
        "tmpfs /run/lock tmpfs rw,nosuid,nodev,noexec,relatime,size=5120k,inode64 0 0",
        "cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot 0 0",
        "pstore /sys/fs/pstore pstore rw,nosuid,nodev,noexec,relatime 0 0",
        "bpf /sys/fs/bpf bpf rw,nosuid,nodev,noexec,relatime,mode=700 0 0",
        "systemd-1 /proc/sys/fs/binfmt_misc autofs rw,relatime,fd=29,pgrp=1,timeout=0,minproto=5,maxproto=5,direct 0 0",
        "mqueue /dev/mqueue mqueue rw,nosuid,nodev,noexec,relatime 0 0",
        "debugfs /sys/kernel/debug debugfs rw,nosuid,nodev,noexec,relatime 0 0",
        "tracefs /sys/kernel/tracing tracefs rw,nosuid,nodev,noexec,relatime 0 0",
        "configfs /sys/kernel/config configfs rw,nosuid,nodev,noexec,relatime 0 0",
    ]
    if p.flavour == "alpine":
        lines = [l for l in lines if "systemd" not in l and "cgroup2" not in l]
    for dev, fs, size, used, mnt in disk_layout(p)[1:]:
        o = "rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=ascii,shortname=mixed,errors=remount-ro" if fs == "vfat" else opts if fs == "xfs" else "rw,relatime"
        lines.append(f"{dev} {mnt} {fs} {o} 0 0")
    return "\n".join(lines) + "\n"


def uptime_text(p: Persona) -> str:
    up = p.now - p.boot_ts
    idle = up * p.cores * Rng(p.seed, "idle").uniform(0.85, 0.98)
    return f"{up:.2f} {idle:.2f}\n"


def loadavg(p: Persona) -> str:
    r = Rng(p.seed, "load")
    a = r.uniform(0.0, 0.6) * max(1, p.cores / 4)
    return f"{a:.2f} {a * r.uniform(0.8, 1.2):.2f} {a * r.uniform(0.7, 1.1):.2f} {r.randint(1, 3)}/{r.randint(180, 420)} {r.randint(2000, 90000)}\n"


def cmdline(p: Persona) -> str:
    if p.family == "busybox":
        return "console=ttyS0,57600 rootfstype=squashfs,jffs2\n"
    if p.flavour == "rhel":
        return (f"BOOT_IMAGE=(hd0,gpt2)/vmlinuz-{p.kernel_release} root={p.root_dev} ro crashkernel=1G-4G:192M,4G-64G:256M,64G-:512M "
                "resume=/dev/mapper/rl-swap rd.lvm.lv=rl/root rd.lvm.lv=rl/swap\n")
    if p.flavour == "alpine":
        return f"BOOT_IMAGE=/boot/vmlinuz-lts root=UUID={p.root_uuid} ro modules=sd-mod,usb-storage,ext4 quiet rootfstype=ext4\n"
    if p.virt == "aws":
        return f"BOOT_IMAGE=/boot/vmlinuz-{p.kernel_release} root=PARTUUID={p.root_uuid} ro console=tty1 console=ttyS0 nvme_core.io_timeout=4294967295 panic=-1\n"
    root = p.root_dev if "mapper" in p.root_dev else f"UUID={p.root_uuid}"
    tail = " ro quiet" if p.extra.get("os_release", "").find("ID=debian") >= 0 else " ro"
    return f"BOOT_IMAGE=/boot/vmlinuz-{p.kernel_release} root={root}{tail}\n"


def partitions(p: Persona) -> str:
    disk = "nvme0n1" if "nvme" in p.root_dev else ("vda" if "vda" in p.root_dev else "sda")
    total_blocks = p.disk_gb * 1024 * 1024
    sep = "p" if disk.startswith("nvme") else ""
    out = ["major minor  #blocks  name", ""]
    major = 259 if disk.startswith("nvme") else (252 if disk == "vda" else 8)
    out.append(f"{major:>4} {0:>8} {total_blocks:>10} {disk}")
    out.append(f"{major:>4} {1:>8} {total_blocks - 1050624:>10} {disk}{sep}1")
    out.append(f"{major:>4} {2:>8} {1048576:>10} {disk}{sep}2")
    if p.swap_mb:
        out.append(f"{253:>4} {1:>8} {p.swap_mb * 1024:>10} dm-1" if "mapper" in p.root_dev else f"{major:>4} {3:>8} {p.swap_mb * 1024:>10} {disk}{sep}3")
    return "\n".join(out) + "\n"


def swaps(p: Persona) -> str:
    out = ["Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority"]
    if p.swap_mb:
        name = "/swap.img" if p.extra.get("os_release", "").find("ubuntu") >= 0 else "/dev/dm-1"
        used = Rng(p.seed, "swap").randint(0, p.swap_mb * 40)
        out.append(f"{name:<40}{'file' if name.startswith('/swap') else 'partition'}\t\t{p.swap_mb * 1024}\t\t{used}\t\t-2")
    return "\n".join(out) + "\n"


def lscpu(p: Persona) -> str:
    rows = [
        ("Architecture:", "x86_64"), ("  CPU op-mode(s):", "32-bit, 64-bit"),
        ("  Address sizes:", "45 bits physical, 48 bits virtual" if p.cpu_vendor == "GenuineIntel" else "48 bits physical, 48 bits virtual"),
        ("  Byte Order:", "Little Endian"), ("CPU(s):", str(p.cores)), (f"  On-line CPU(s) list:", f"0-{p.cores - 1}"),
        ("Vendor ID:", p.cpu_vendor), ("  Model name:", p.cpu_model), ("    CPU family:", str(p.cpu_family)),
        ("    Model:", str(p.cpu_model_id)), ("    Thread(s) per core:", "1"), ("    Core(s) per socket:", str(p.cores)),
        ("    Socket(s):", "1"), ("    Stepping:", str(p.cpu_stepping)), ("    BogoMIPS:", bogomips(p)),
    ]
    if p.virt in ("vmware", "kvm", "hyperv", "aws"):
        vendor = {"vmware": "VMware", "kvm": "KVM", "hyperv": "Microsoft", "aws": "KVM"}[p.virt]
        rows += [("Virtualization features:", ""), ("  Hypervisor vendor:", vendor), ("  Virtualization type:", "full")]
    rows += [("Caches (sum of all):", ""), ("  L1d:", f"{32 * p.cores} KiB ({p.cores} instances)"),
             ("  L1i:", f"{32 * p.cores} KiB ({p.cores} instances)"), ("  L2:", f"{(1024 if p.cpu_vendor == 'GenuineIntel' else 512) * p.cores // 1024} MiB ({p.cores} instances)"),
             ("  L3:", f"{max(1, p.cpu_cache_kb // 1024)} MiB (1 instance)"), ("NUMA:", ""), ("  NUMA node(s):", "1"),
             ("  NUMA node0 CPU(s):", f"0-{p.cores - 1}")]
    return "\n".join(f"{k:<33}{v}".rstrip() for k, v in rows) + "\n"


def dmesg(p: Persona) -> str:
    r = Rng(p.seed, "dmesg")
    t = 0.0
    lines = []

    def add(msg: str, dt_: float = 0.0) -> None:
        nonlocal t
        t += dt_ if dt_ else r.uniform(0.00001, 0.004)
        lines.append(f"[{t:12.6f}] {msg}")

    add(p.kernel_version_line, 0.000001)
    add(f"Command line: {cmdline(p).strip()}")
    if p.family != "busybox":
        add("KERNEL supported cpus:")
        add("  Intel GenuineIntel" if p.cpu_vendor == "GenuineIntel" else "  AMD AuthenticAMD")
        add("x86/fpu: Supporting XSAVE feature 0x001: 'x87 floating point registers'")
        add("BIOS-provided physical RAM map:")
        hv = {"vmware": "DMI: VMware, Inc. VMware Virtual Platform/440BX Desktop Reference Platform, BIOS 6.00 11/12/2020",
              "kvm": f"DMI: QEMU {p.product_name}, BIOS rel-1.16.3-0-ga6ed6b701f0a-prebuilt.qemu.org 04/01/2014",
              "hyperv": "DMI: Microsoft Corporation Virtual Machine/Virtual Machine, BIOS Hyper-V UEFI Release v4.1 04/06/2022",
              "aws": f"DMI: Amazon EC2 {p.product_name}/, BIOS 1.0 10/16/2017",
              "bare": f"DMI: {p.product_name}, BIOS 2.19.1 06/28/2023"}[p.virt]
        add(hv)
        if p.virt != "bare":
            add("Hypervisor detected: " + {"vmware": "VMware", "kvm": "KVM", "hyperv": "Microsoft Hyper-V", "aws": "KVM"}[p.virt])
        add(f"Memory: {p.mem_kb - r.randint(150000, 300000)}K/{p.mem_kb + 200000}K available")
        add(f"smpboot: CPU0: {p.cpu_model} (family: 0x{p.cpu_family:x}, model: 0x{p.cpu_model_id:x}, stepping: 0x{p.cpu_stepping:x})", r.uniform(0.05, 0.2))
        add(f"smp: Brought up 1 node, {p.cores} CPUs", r.uniform(0.01, 0.05))
        disk = p.root_dev.split("/")[-1]
        add(f"sd 2:0:0:0: [sda] {p.disk_gb * 2097152} 512-byte logical blocks: ({p.disk_gb * 1.073741824:.1f} GB/{p.disk_gb} GiB)" if "sd" in p.root_dev or "mapper" in p.root_dev
            else f"nvme nvme0: {p.cores} /0/0 default/read/poll queues", r.uniform(0.5, 1.5))
        add(f"EXT4-fs ({disk}): mounted filesystem with ordered data mode. Quota mode: none." if p.root_fs == "ext4"
            else f"XFS (dm-0): Mounting V5 Filesystem", r.uniform(0.2, 0.8))
        add(f"{p.nic}: renamed from eth0" if p.nic != "eth0" else "hv_netvsc: eth0: VF slot 1 added", r.uniform(0.1, 0.5))
    else:
        add(f"CPU0 revision is: 0001992f (MIPS 1004Kc)" if "mips" in p.machine else "CPU: ARMv7 Processor [410fc075] revision 5 (ARMv7), cr=10c5387d")
        add(f"Memory: {p.mem_kb - 9000}K/{p.mem_kb}K available")
        add("squashfs: version 4.0 (2009/01/31) Phillip Lougher", r.uniform(0.5, 1.2))
        add("jffs2: version 2.2 (NAND) (SUMMARY) (LZMA) (RTIME) (CMODE_PRIORITY) (c) 2001-2006 Red Hat, Inc.")
        add(f"eth0: link up (1000Mbps/Full duplex)", r.uniform(2, 6))
    return "\n".join(lines) + "\n"


SYSTEM_PS = [
    ("root", "/sbin/init", "Ss"), ("root", "[kthreadd]", "S"), ("root", "[rcu_gp]", "I<"), ("root", "[rcu_par_gp]", "I<"),
    ("root", "[slub_flushwq]", "I<"), ("root", "[netns]", "I<"), ("root", "[kworker/0:0H-events_highpri]", "I<"),
    ("root", "[mm_percpu_wq]", "I<"), ("root", "[rcu_tasks_kthread]", "I"), ("root", "[ksoftirqd/0]", "S"),
    ("root", "[rcu_preempt]", "I"), ("root", "[migration/0]", "S"), ("root", "[cpuhp/0]", "S"), ("root", "[kdevtmpfs]", "S"),
    ("root", "[inet_frag_wq]", "I<"), ("root", "[kauditd]", "S"), ("root", "[khungtaskd]", "S"), ("root", "[oom_reaper]", "S"),
    ("root", "[writeback]", "I<"), ("root", "[kcompactd0]", "S"), ("root", "[ksmd]", "SN"), ("root", "[khugepaged]", "SN"),
    ("root", "[kblockd]", "I<"), ("root", "[kswapd0]", "S"), ("root", "[kworker/u4:1-events_unbound]", "I"),
]


def process_list(p: Persona) -> list:
    """Process rows for Cowrie's cmdoutput.json and for top."""
    r = Rng(p.seed, "ps")
    boot = p.zone.local(p.boot_ts)
    start = boot.strftime("%b%d") if p.now - p.boot_ts > 86400 else boot.strftime("%H:%M")
    rows = []
    pid = 1

    def add(user, cmd, stat="Ss", vsz=0, rss=0, mem=0.0, cpu=0.0, tty="?", st=None, cputime=None):
        nonlocal pid
        rows.append({"USER": user, "PID": pid, "CPU": cpu, "MEM": mem, "VSZ": vsz, "RSS": rss, "TTY": tty,
                     "STAT": stat, "START": st or start, "TIME": cputime if cputime is not None else round(r.uniform(0, 2.5), 2),
                     "COMMAND": cmd})
        pid += r.randint(1, 3) if pid < 40 else r.randint(3, 60)

    if p.family == "busybox":
        add("root", "init", "S", 1520, 280)
        for cmd in ["[kthreadd]", "[ksoftirqd/0]", "[kworker/0:0]", "[khelper]", "[kswapd0]", "[mtdblock0]"]:
            add("root", cmd, "SW", 0, 0)
        add("root", "/sbin/syslogd -C16", "S", 1520, 300)
        add("root", "/sbin/klogd", "S", 1520, 270)
        add("root", f"/usr/sbin/dropbear -F -P /var/run/dropbear.pid -p 22", "S", 1100, 410)
        if p.profile_id.endswith("router"):
            for cmd in ["/usr/sbin/dnsmasq -C /var/etc/dnsmasq.conf -k", "/usr/sbin/hostapd -s -g /var/run/hostapd/global",
                        "/usr/sbin/httpd -p 80 -h /www", "udhcpc -p /var/run/udhcpc-wan.pid -s /usr/share/udhcpc/default.script -f -t 0 -i eth0.2",
                        "/usr/sbin/ntpd -n -N -S /usr/sbin/ntpd-hotplug -p 0.pool.ntp.org"]:
                add("root", cmd, "S", r.randint(900, 4000), r.randint(300, 1800))
        else:
            for cmd in ["/app/bin/ipcam_main", "/app/bin/rtsp_server -p 554", "/usr/sbin/httpd -p 80 -h /var/www",
                        "/app/bin/onvif_srv", "/usr/sbin/ntpd -n -p pool.ntp.org"]:
                add("root", cmd, "S", r.randint(2000, 60000), r.randint(800, 15000))
        return rows

    def proc(user, cmd, stat="Ss", mem_mb=(4, 30)):
        rss = r.randint(mem_mb[0] * 1024, mem_mb[1] * 1024)
        vsz = rss * r.randint(2, 9)
        add(user, cmd, stat, vsz, rss, round(rss * 100.0 / max(1, p.mem_kb), 1), round(r.uniform(0, 0.4), 1))

    init = "/sbin/init" if p.flavour != "alpine" else "/sbin/init"
    if p.flavour == "rhel":
        init = "/usr/lib/systemd/systemd --switched-root --system --deserialize 31"
    elif p.flavour == "debian":
        init = "/sbin/init" if r.chance(0.5) else "/lib/systemd/systemd --system --deserialize 32"
    proc("root", init, "Ss", (9, 14))
    for user, cmd, stat in SYSTEM_PS[1:]:
        add(user, cmd, stat)
    for i in range(1, p.cores):
        add("root", f"[migration/{i}]", "S")
        add("root", f"[ksoftirqd/{i}]", "S")
    if p.flavour == "alpine":
        proc("root", "/sbin/syslogd -t -n", "S", (1, 2))
        proc("root", "/usr/sbin/crond -c /etc/crontabs -f", "S", (1, 2))
        proc("root", "sshd: /usr/sbin/sshd [listener] 0 of 10-100 startups", "Ss", (3, 6))
        for i in range(1, 2):
            proc("root", f"/sbin/getty 38400 tty{i}", "Ss+", (1, 1))
    else:
        proc("root", "/lib/systemd/systemd-journald" if p.flavour == "debian" else "/usr/lib/systemd/systemd-journald", "Ss", (20, 90))
        proc("root", "/lib/systemd/systemd-udevd" if p.flavour == "debian" else "/usr/lib/systemd/systemd-udevd", "Ss", (5, 9))
        if p.flavour == "debian":
            if p.extra.get("os_release", "").find("ubuntu") >= 0:
                proc("systemd-network", "/lib/systemd/systemd-networkd", "Ss", (6, 9))
                proc("systemd-resolve", "/lib/systemd/systemd-resolved", "Ss", (11, 14))
                proc("root", "/usr/libexec/accounts-daemon" if p.os_version != "24.04" else "/usr/libexec/polkitd --no-debug", "Ssl", (6, 9))
                proc("root", "/usr/sbin/cron -f -P", "Ss", (2, 3))
                proc("messagebus", "@dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only", "Ss", (4, 6))
                proc("root", "/usr/bin/python3 /usr/bin/networkd-dispatcher --run-startup-triggers", "Ss", (18, 22))
                proc("syslog", "/usr/sbin/rsyslogd -n -iNONE", "Ssl", (4, 7))
                proc("root", "/lib/systemd/systemd-logind" if p.os_version != "24.04" else "/usr/lib/systemd/systemd-logind", "Ss", (6, 8))
                proc("root", "/usr/libexec/udisks2/udisksd", "Ssl", (10, 13))
                proc("root", "/usr/sbin/ModemManager", "Ssl", (9, 12))
                if p.virt == "vmware":
                    proc("root", "/usr/bin/vmtoolsd", "Ssl", (7, 9))
                proc("root", "/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal", "Ssl", (18, 22))
            else:
                proc("systemd-timesync", "/lib/systemd/systemd-timesyncd", "Ssl", (6, 7))
                proc("root", "/usr/sbin/cron -f", "Ss", (2, 3))
                proc("messagebus", "/usr/bin/dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only", "Ss", (4, 5))
                proc("root", "/usr/sbin/rsyslogd -n -iNONE", "Ssl", (3, 5))
                proc("root", "/lib/systemd/systemd-logind", "Ss", (6, 8))
            if p.os_version == "24.04":
                proc("root", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", "Ss", (7, 9))
            else:
                proc("root", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", "Ss", (6, 8))
            proc("root", "/sbin/agetty -o -p -- \\u --noclear tty1 linux", "Ss+", (1, 2))
        else:
            proc("root", "/sbin/auditd", "S<sl", (2, 3))
            proc("dbus", "/usr/bin/dbus-broker-launch --scope system --audit", "Ss", (3, 5))
            proc("root", "/usr/sbin/irqbalance --foreground", "Ss", (3, 4))
            proc("root", "/usr/lib/systemd/systemd-logind", "Ss", (7, 9))
            proc("chrony", "/usr/sbin/chronyd -F 2", "S", (3, 4))
            proc("root", "/usr/sbin/NetworkManager --no-daemon", "Ssl", (15, 19))
            proc("root", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", "Ss", (7, 9))
            proc("root", "/usr/sbin/crond -n", "Ss", (2, 3))
            proc("root", "/usr/sbin/rsyslogd -n", "Ssl", (8, 14))
            proc("root", "/sbin/agetty -o -p -- \\u --noclear - linux", "Ss+", (1, 2))
            proc("polkitd", "/usr/lib/polkit-1/polkitd --no-debug", "Ssl", (20, 24))
    st = p.stack
    if p.role == "web-server":
        if st.get("web") == "nginx":
            proc("root", "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;", "Ss", (2, 4))
            user = "www-data" if p.flavour == "debian" else "nginx"
            for _ in range(min(4, p.cores)):
                proc(user, "nginx: worker process", "S", (5, 9))
        else:
            cmd = "/usr/sbin/apache2 -k start" if p.flavour == "debian" else "/usr/sbin/httpd -DFOREGROUND"
            proc("root", cmd, "Ss", (10, 14))
            for _ in range(5):
                proc("www-data" if p.flavour == "debian" else "apache", cmd, "S", (8, 40))
        if st.get("php"):
            v = p.extra.get("php", "8")
            proc("root", f"php-fpm: master process (/etc/php/{v}/fpm/php-fpm.conf)" if p.flavour == "debian" else "php-fpm: master process (/etc/php-fpm.conf)", "Ss", (18, 24))
            for _ in range(3):
                proc("www-data" if p.flavour == "debian" else "apache", "php-fpm: pool www", "S", (20, 60))
        if st.get("app") == "django":
            app = p.extra.get("app", "portal")
            proc(p.admin().name, f"/srv/{app}/venv/bin/python3 /srv/{app}/venv/bin/gunicorn --workers 3 --bind unix:/run/{app}.sock {app}.wsgi:application", "Ss", (30, 45))
            for _ in range(3):
                proc(p.admin().name, f"/srv/{app}/venv/bin/python3 /srv/{app}/venv/bin/gunicorn --workers 3 --bind unix:/run/{app}.sock {app}.wsgi:application", "S", (60, 110))
        if st.get("app") == "node":
            app = p.extra.get("app", "portal")
            proc(p.admin().name, f"node /srv/{app}/server.js", "Ssl", (60, 140))
    if p.role == "database-server":
        if st.get("db") == "postgresql":
            v = p.extra.get("pg_version", "14")
            binp = f"/usr/lib/postgresql/{v}/bin/postgres -D /var/lib/postgresql/{v}/main -c config_file=/etc/postgresql/{v}/main/postgresql.conf" if p.flavour == "debian" else "/usr/bin/postgres -D /var/lib/pgsql/data"
            proc("postgres", binp, "Ss", (25, 40))
            for w in ["checkpointer", "background writer", "walwriter", "autovacuum launcher", "logical replication launcher"]:
                proc("postgres", f"postgres: {v}/main: {w} " if p.flavour == "debian" else f"postgres: {w} ", "Ss", (3, 12))
        else:
            name = "mariadbd" if st.get("mysql_flavour") == "mariadb" else "mysqld"
            proc("mysql", f"/usr/sbin/{name}", "Ssl", (300, 900))
    if p.role == "mail-server":
        proc("root", "/usr/lib/postfix/sbin/master -w" if p.flavour == "debian" else "/usr/libexec/postfix/master -w", "Ss", (4, 5))
        proc("postfix", "qmgr -l -t unix -u", "S", (5, 6))
        proc("postfix", "pickup -l -t unix -u -c", "S", (5, 6))
        proc("root", "/usr/sbin/dovecot -F", "Ss", (2, 3))
        proc("dovecot", "dovecot/anvil", "S", (3, 4))
        proc("root", "dovecot/log", "S", (3, 4))
        proc("root", "dovecot/config", "S", (5, 7))
    if p.role == "file-server":
        proc("root", "/usr/sbin/smbd --foreground --no-process-group", "Ss", (18, 24))
        proc("root", "/usr/sbin/smbd --foreground --no-process-group", "S", (6, 8))
        proc("root", "/usr/sbin/nmbd --foreground --no-process-group", "Ss", (12, 15))
    if p.role == "ci-server":
        if st.get("ci") == "jenkins":
            proc("jenkins", f"/usr/bin/java -Djava.awt.headless=true -jar /usr/share/java/jenkins.war --webroot=/var/cache/jenkins/war --httpPort=8080", "Ssl", (700, 1600))
        else:
            proc("root", "/usr/bin/gitlab-runner run --working-directory /home/gitlab-runner --config /etc/gitlab-runner/config.toml --service gitlab-runner --user gitlab-runner", "Ssl", (30, 50))
    if st.get("docker"):
        proc("root", "/usr/bin/containerd", "Ssl", (40, 55))
        proc("root", "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock", "Ssl", (70, 110))
    if p.uptime < 86400 * 400:
        add("root", "[kworker/0:2-events]", "I", st=p.zone.local(p.now - r.randint(60, 3000)).strftime("%H:%M"))
    return rows


def top_output(p: Persona) -> str:
    rows = process_list(p)
    m = mem_numbers(p)
    up = p.now - p.boot_ts
    days, rem = divmod(up, 86400)
    hours, rem = divmod(rem, 3600)
    load = loadavg(p).split()[:3]
    now = p.zone.local(p.now)
    out = [f"top - {now:%H:%M:%S} up {days} days, {hours:2d}:{rem // 60:02d},  1 user,  load average: {load[0]}, {load[1]}, {load[2]}",
           f"Tasks: {len(rows) + 30} total,   1 running, {len(rows) + 29} sleeping,   0 stopped,   0 zombie",
           "%Cpu(s):  0.7 us,  0.3 sy,  0.0 ni, 98.9 id,  0.0 wa,  0.0 hi,  0.1 si,  0.0 st",
           f"MiB Mem : {m['total'] / 1024:8.1f} total, {m['free'] / 1024:8.1f} free, {(m['total'] - m['free'] - m['cached'] - m['buffers']) / 1024:8.1f} used, {(m['cached'] + m['buffers']) / 1024:8.1f} buff/cache",
           f"MiB Swap: {m['swap_total'] / 1024:8.1f} total, {m['swap_free'] / 1024:8.1f} free, {(m['swap_total'] - m['swap_free']) / 1024:8.1f} used. {m['avail'] / 1024:8.1f} avail Mem",
           "", "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND"]
    for row in rows[:20]:
        cmd = row["COMMAND"].split()[0].split("/")[-1].strip("[]:")
        out.append(f"{row['PID']:>7} {row['USER'][:8]:<8}  20   0 {row['VSZ']:>7} {row['RSS']:>6} {row['RSS'] // 3:>6} S   0.0 {row['MEM']:>5.1f}   0:{int(row['TIME']):02d}.{int(row['TIME'] * 100) % 100:02d} {cmd}")
    return "\n".join(out) + "\n"
