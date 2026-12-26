#!/usr/bin/env python3
"""Offline audit of a ZN-M2 candidate. Never execute target code or follow links into the host.

Python >= 3.11, pyelftools==0.33. Raw SquashFS and sysupgrade tar input also
require PySquashfsImage==0.9.0. An unsquashed directory must preserve links.
"""

import argparse
import base64
import hashlib
import io
import os
import posixpath
import re
import tarfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

# Reviewed OpenWrt v25.12.7, tag commit 9b2171e9c4934faed2e074f9075c26686b55b505.
# Each fingerprint covers the package Makefile and the entire patches directory.
RECIPES = {
    "uhttpd": (
        "network/services/uhttpd",
        "2026.11.05~93b05e0b-r3",
        "4306c9982e9e44c4d9a43dedaf8b3c53ac70a2d21bf07853364b3a476479d6ff",
    ),
    "procd": (
        "system/procd",
        "2026.03.13~58eb263d-r2",
        "7d8dde44c5d04603f5105340897d58b90a780ce2b0afa23f872f5649b168feb1",
    ),
    "rpcd": (
        "system/rpcd",
        "2026.10.04~d99f703e-r1",
        "21d4cbc2978e46bd78aaf07ef71b2a1729901c44f06e6c8325cf8dd68be6bc2d",
    ),
    "dropbear": (
        "network/services/dropbear",
        "2026.95-r2",
        "7907633988bbbdea692e37334904acbcf434fa90fe254e58bb88f6fda631026c",
    ),
    "dnsmasq-full": (
        "network/services/dnsmasq",
        "2.93-r6",
        "153538ca2b294b6bdfae8b2a95de38b23149161083b17528357571a5284f8aff",
    ),
}
WEB = "https://github.com/openwrt/uhttpd/security/advisories/"
OS = "https://github.com/openwrt/openwrt/security/advisories/"
ADVISORIES = [
    (WEB + "GHSA-788h-w5m4-j5xv", "uhttpd-mod-ubus", "ubus 列表响应边界", "93b05e0b"),
    (
        WEB + "GHSA-p2hf-3hpj-hfpc",
        "uhttpd",
        "断开请求后的脚本资源回收",
        "8e0d492 已包含在 93b05e0b",
    ),
    (
        OS + "GHSA-prm4-4v9v-r56r",
        "procd",
        "hotplug 环境变量限制",
        "0001、0002，4384418b / 3acd9fea",
    ),
    (
        OS + "GHSA-mj72-jhc6-x82j",
        "procd",
        "uevent 来源及设备路径检查",
        "0004、0005，088a402b / e9c33ebe",
    ),
]
SCRIPTS = {
    "00_uhttpd_ubus": "为 LuCI 启用 /ubus 前缀，需限制管理面",
    "10-cpufreq": "初始化平台 CPU 频率及调速策略",
    "10-fstab": "仅在缺失时检测块设备并创建挂载配置",
    "10_migrate-shadow": "迁移旧系统 口令字段至 shadow",
    "11_network-migrate-bridges": "迁移旧式桥接、端口与设备配置",
    "12_network-generate-ula": "为 auto 配置生成本地 IPv6 前缀",
    "14_migrate-dhcp-release": "迁移 DHCP 租约释放选项",
    "14_network-generate-duid": "生成 DHCP 默认 DUID",
    "15_migrate-time-zonename": "规范化时区名称",
    "15_odhcpd": "更新 DHCPv6、RA 和前缀状态目录",
    "15_smp_affinity.sh": "初始化中断亲和性选项",
    "30_luci-theme-argon": "迁移 Argon 配置和翻译，设置默认主题",
    "30_luci-theme-bootstrap": "注册 Bootstrap，仅在选项缺失时设置默认值",
    "30_uboot-envtools": "按板名生成 fw_env 工具映射，未执行烧写",
    "50-ddns-migrate-retry-count": "迁移 DDNS 域名和重试设置",
    "50-dnsmasq-migrate-ipset.sh": "将 dnsmasq 旧 ipset 选项迁移到新节",
    "50-dnsmasq-migrate-resolv-conf-auto.sh": "迁移 DNS 缓存 TTL / resolv 文件选项",
    "50-dropbear": "检测板级预置 SSH 公钥，条件导入并调整口令登录",
    "50-migrate-rpcd-ubus-sock.sh": "更新 rpcd 的 ubus 套接字路径",
    "50-root-pass" "wd": "仅在 board.json 提供凭据时设置 root 口令",
    "50_luci-mod-admin-full": "初始化 LuCI 诊断选项",
    "99-qca-nss-ecm": "迁移 ECM 配置节",
    "991_set-network.sh": "按 ULA 条件改 RA、DHCPv6、LAN /64、PD 和包转向",
    "992_set-nss-load.sh": "改 LuCI 的 NSS 负载显示逻辑",
    "993_set-ecm-conntrack.sh": "把连接跟踪上限改为 65535",
    "999_auto-restart.sh": "首启重载网络、odhcpd、rpcd，可能短暂断开",
    "gecoosac": "迁移数据库路径及 TLS 文件等默认值，默认禁用服务",
    "luci-gecoosac": "更新 ucitrack 关联并清 LuCI 缓存",
    "ubihealthd": "初始化闪存健康监测设置",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def recipe_hash(folder):
    h = hashlib.sha256()
    files = [
        folder / "Makefile",
        *sorted((folder / "patches").rglob("*"), key=lambda f: f.as_posix()),
    ]
    for f in files:
        if f.is_file():
            h.update(
                f.relative_to(folder).as_posix().encode()
                + b"\0"
                + hashlib.sha256(f.read_bytes()).digest()
            )
    return h.hexdigest(), len([f for f in files if f.is_file()])


class Image:
    """Read regular files and symlinks with POSIX semantics, including absolute image links."""

    def __init__(self, path):
        self.files, self.links, self.modes = {}, {}, {}
        self.source = path.name
        if path.is_dir():
            for directory, dirs, files in os.walk(path, followlinks=False):
                for name in dirs + files:
                    f = Path(directory) / name
                    k = "/" + f.relative_to(path).as_posix()
                    if f.is_symlink():
                        self.links[k] = os.readlink(f)
                    elif f.is_file():
                        self.files[k] = f.read_bytes()
                        self.modes[k] = f.stat().st_mode
            return
        from PySquashfsImage import SquashFsImage

        if path.suffix == ".bin":
            with tarfile.open(path) as archive:
                (member,) = [
                    m for m in archive if m.isfile() and m.name.endswith("/root")
                ]
                raw = archive.extractfile(member).read()
        else:
            raw = path.read_bytes()
        if raw[:4] != b"hsqs":
            raise ValueError("Expected a SquashFS root")
        self.source += f" / SquashFS SHA256 {sha(raw)}"
        image = SquashFsImage.from_bytes(raw)
        try:
            for f in image:
                k = str(f.path)
                if f.is_symlink:
                    self.links[k] = f.readlink()
                elif f.is_file:
                    self.files[k] = f.read_bytes()
                    self.modes[k] = f.mode
        finally:
            image.close()

    def resolve(self, path):
        for _ in range(40):
            parts = posixpath.normpath("/" + path.lstrip("/")).split("/")[1:]
            cur = ""
            for i, part in enumerate(parts):
                cur += "/" + part
                if cur in self.links:
                    path = posixpath.join(
                        posixpath.dirname(cur), self.links[cur], *parts[i + 1 :]
                    )
                    break
            else:
                return cur if cur in self.files else None
        return None

    def data(self, path):
        return self.files.get(self.resolve(path), b"")

    def text(self, path):
        return self.data(path).decode(errors="replace")

    def paths(self, prefix):
        return sorted(
            k for k in self.files.keys() | self.links.keys() if k.startswith(prefix)
        )


def apk_database(text):
    versions, checks = {}, {}
    for block in text.strip().split("\n\n"):
        record = dict(re.findall(r"(?m)^([PVf]):(.+)$", block))
        if "P" not in record:
            continue
        versions[record["P"]] = record["V"]
        folder = name = ""
        for tag, value in re.findall(r"(?m)^([FRZ]):(.*)$", block):
            if tag == "F":
                folder = value
            if tag == "R":
                name = value
            if tag == "Z" and name:
                checks["/" + posixpath.join(folder, name)] = (
                    record.get("f", ""),
                    value,
                )
    return versions, checks


def inspect_elf(fs, notes=None):
    entries = {}
    for path, data in fs.files.items():
        if not data.startswith(b"\x7fELF"):
            continue
        elf = ELFFile(io.BytesIO(data))
        needed = []
        paths = []
        interp = ""
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_INTERP":
                interp = seg.get_interp_name()
            if seg["p_type"] != "PT_DYNAMIC":
                continue
            for tag in seg.iter_tags():
                if tag.entry.d_tag == "DT_NEEDED":
                    needed.append(tag.needed)
                if tag.entry.d_tag in ("DT_RPATH", "DT_RUNPATH"):
                    paths.extend(
                        (
                            tag.runpath
                            if tag.entry.d_tag == "DT_RUNPATH"
                            else tag.rpath
                        ).split(":")
                    )
        entries[path] = (
            elf["e_machine"],
            elf.elfclass,
            elf["e_type"],
            interp,
            needed,
            paths,
        )
    errors = []
    edges = {}
    checked = 0
    default = (
        fs.text("/etc/ld-musl-aarch64.path").strip() or "/lib:/usr/local/lib:/usr/lib"
    )
    # musl searches the requesting object and its needed_by chain before
    # the system path. Walk each executable separately in loader order.
    from collections import deque

    defaults = re.split("[:\\n]", default)
    roots = []
    for path, (arch, bits, kind, interp, needed, paths) in sorted(entries.items()):
        if kind not in ("ET_EXEC", "ET_DYN"):
            continue
        if arch != "EM_AARCH64" or bits != 64:
            errors.append(f"{path} 架构异常 {arch}/{bits}")
        if interp or kind == "ET_EXEC":
            roots.append(path)
        edges[path] = {}
        checked += len(needed) + bool(interp)

    visited = set()
    for root in roots + sorted(edges):
        if root in visited and root not in roots:
            continue
        # Unreferenced DSOs have no observed caller. Test a possible plugin
        # context only where an executable actually searches this directory.
        context = ()
        folder = posixpath.dirname(root)
        if root not in roots and folder not in defaults:
            hosts = [p for p in roots if folder in entries[p][5]]
            if hosts:
                context = (folder,)
        queue = deque([(root, context)])
        seen = set()
        while queue:
            path, inherited = queue.popleft()
            if path in seen:
                continue
            seen.add(path)
            visited.add(path)
            arch, bits, _, interp, needed, paths = entries[path]
            origin = posixpath.dirname(path)
            own = [
                s.replace("$ORIGIN", origin).replace("${ORIGIN}", origin)
                for s in paths
                if s
            ]
            chain = tuple(dict.fromkeys([*own, *inherited]))
            for lib in ([interp] if interp else []) + needed:
                locations = (
                    [lib]
                    if lib.startswith("/")
                    else [
                        posixpath.join(q, lib)
                        for q in (*chain, *defaults)
                        if q.startswith("/")
                    ]
                )
                target = next((v for q in locations if (v := fs.resolve(q))), None)
                if (
                    context
                    and path == root
                    and target
                    and folder not in own
                    and posixpath.dirname(target) == folder
                    and notes is not None
                ):
                    notes.add(
                        f"{path} 无可执行入口的静态引用。仅在宿主搜索路径含 {folder} 时验证私有库可解析（如 {hosts[0]}），不保证独立加载。"
                    )
                edges[path][lib] = target
                if target not in entries:
                    errors.append(f"{root}: {path} 缺少有效对象 {lib}")
                elif entries[target][:3] != (arch, bits, "ET_DYN"):
                    errors.append(f"{path} → {target} 架构或类型不符")
                else:
                    queue.append((target, chain))
    return entries, edges, checked, errors


def closure(edges, root):
    seen = set()
    stack = [root]
    while stack:
        p = stack.pop()
        if p in seen:
            continue
        seen.add(p)
        stack.extend(q for q in edges.get(p, {}).values() if q)
    return seen - {root}


def sections(uci):
    for s in re.split(r"(?m)^\s*config\s+", uci)[1:]:
        opts = {}
        for k, v in re.findall(r"(?m)^\s*(?:option|list)\s+(\w+)\s+([^\n#]+)", s):
            val = v.strip().strip("'\"")
            opts[k] = (opts.get(k, "") + " " + val).strip()
        yield s.split()[0], opts


def active(s):
    return "\n".join(
        raw_line.strip()
        for raw_line in s.splitlines()
        if raw_line.strip() and not raw_line.lstrip().startswith("#")
    )


def audit(fs, manifest, source=None):
    pkgs = {
        s.split()[0]: s.split()[-1]
        for s in manifest.read_text(encoding="utf-8").splitlines()
        if s.strip()
    }
    installed, checks = apk_database(fs.text("/lib/apk/db/installed"))
    enhanced = "luci-theme-argon" in pkgs
    issues = []
    notes = []
    out = []

    def check(condition, reason):
        if not condition:
            issues.append(reason)
        return bool(condition)

    def line(s=""):
        out.append(s)

    check(bool(pkgs) and pkgs == installed, "APK 已安装数据库与 manifest 不同")
    check(
        not any(
            re.search(
                "ath11k|wpad|hostapd|ipq-wifi|lucky|fullcone|turboacc|shortcut-fe|kmod-mac80211",
                p,
            )
            for p in installed
        ),
        "存在禁用组件",
    )
    elf_notes = set()
    entries, edges, count, errors = inspect_elf(fs, elf_notes)
    issues.extend(errors)
    startup = fs.paths("/etc/rc.d/S")
    defaults = fs.paths("/etc/uci-defaults/")
    line("## 镜像与证据")
    line()
    line("- " + fs.source)
    line(
        f"- {len(pkgs)} 个清单包，APK 数据库 {len(installed)} 个。名称版本逐项一致为 {pkgs == installed}。manifest SHA256 为 {sha(manifest.read_bytes())}。"
    )
    line(
        f"- {len(fs.files)} 个普通文件、{len(fs.links)} 个符号链接、{len(startup)} 个启动入口、{len(defaults)} 个首启脚本。入口数量不等于常驻进程数。"
    )
    digest_ok = set()
    for p in edges:
        flag, value = checks.get(p, ("", ""))
        if "S" in flag and value.startswith("Q1"):
            if base64.b64decode(value[2:]) == hashlib.sha256(fs.files[p]).digest()[:20]:
                digest_ok.add(p)
            else:
                issues.append("ELF 与 APK 文件摘要不同 " + p)
    line(
        f"- APK 的 f:S / Q1 文件记录与镜像中 {len(digest_ok)} 个可执行文件或动态对象的 SHA256 前 160 位吻合。镜像内数据用于交叉核验，不能替代独立签名。"
    )
    line()
    line("## 依赖闭环")
    line()
    line(
        f"共读到 {len(entries)} 个 ELF，其中 {len(edges)} 个 EXEC / DYN。检查解释器和 DT_NEEDED 共 {count} 条，异常 {len(errors)} 条。逐文件处理符号链接、RPATH、RUNPATH、ORIGIN 与 musl 搜索路径，检查提供方为同架构同位宽动态对象。"
    )
    line()
    for note in sorted(elf_notes):
        line("- " + note)
    line("")
    line("| 程序 | ELF / 解释器 | 直接依赖与实际落点 | 递归对象 |")
    line("|---|---|---|---:|")
    paths = [
        "/usr/bin/gecoosac",
        "/usr/sbin/uhttpd",
        "/usr/lib/uhttpd_ubus.so",
        "/usr/sbin/miniupnpd",
        "/usr/bin/wg",
        "/usr/bin/ttyd",
        "/usr/sbin/smbd",
        "/usr/sbin/nlbwmon",
        "/sbin/procd",
        "/sbin/rpcd",
        "/usr/sbin/dropbear",
        "/usr/sbin/dnsmasq",
    ]
    for p in paths:
        q = fs.resolve(p)
        if not enhanced and p in paths[5:8] and not q:
            line(f"| {p} | 极简版未选装 | — | — |")
            continue
        if not check(q in edges, "找不到有效程序 " + p):
            continue
        check(q in digest_ok, "主程序缺少匹配的 APK 文件摘要 " + p)
        arch, bits, _kind, interp, needed, _dirs = entries[q]
        resolved = (
            "<br>".join(f"{j} → {edges[q][j] or '缺失'}" for j in needed)
            or "无 DT_NEEDED"
        )
        line(
            f"| {p} | {arch[3:]} {bits} / {interp or '无 PT_INTERP'} | {resolved} | {len(closure(edges, q))} |"
        )
    ac = fs.data(paths[0])
    check(
        sha(ac) == "66ef7f030954216fcf503bd4586cc3e87ba68f986f9718afc1fd16d6cd924ff0"
        and b"UPX!" not in ac,
        "AC 二进制与固定原件不一致或出现 UPX 标记",
    )
    line()
    line(
        "AC 可执行文件 SHA256 为 "
        + sha(ac)
        + "。动态依赖完整只说明镜像内可找到对应对象，不证明 ABI、符号版本、dlopen、内核模块、证书或运行时行为正常。AC 是固定的上游预编译二进制，无法据此证明内部代码安全。"
    )
    line()
    line("## 四项公告与源码对照")
    line()
    line(
        "基于 [25.12.7 公告](https://lists.openwrt.org/pipermail/openwrt-announce/2026-December/000092.html) 和 [官方对应提交](https://github.com/openwrt/openwrt/tree/9b2171e9c4934faed2e074f9075c26686b55b505/package)。只接受已审过的精确版本，其他版本转人工复核。"
    )
    line()
    line(
        "| 包 | 已安装版本 | Makefile 与补丁文件合计 | 对照官方 25.12.7 的组合 SHA256 |"
    )
    line("|---|---|---:|---|")
    proven = {}
    for pkg, (loc, ver, expected) in RECIPES.items():
        good = check(installed.get(pkg) == ver, "版本待复查 " + pkg)
        fingerprint, n = (
            recipe_hash(source / "package" / loc) if source else ("未提供源码", 0)
        )
        if source:
            good = (
                check(fingerprint == expected, "配方与已审查版本不一致 " + pkg) and good
            )
        proven[pkg] = good
        line(f"| {pkg} | {installed.get(pkg, '缺失')} | {n} | {fingerprint} |")
    proven["uhttpd-mod-ubus"] = (
        check(
            installed.get("uhttpd-mod-ubus") == RECIPES["uhttpd"][1],
            "缺少匹配的 ubus 模块版本",
        )
        and proven["uhttpd"]
    )
    line()
    line("| 公告 | 直接相关组件 | 修复点 | 版本与配方 |")
    line("|---|---|---|---|")
    for url, pkg, topic, fix in ADVISORIES:
        status = ("吻合" if source else "仅版本吻合") if proven[pkg] else "待查"
        line(
            f"| [{url.split('/')[-1]}]({url}) | {pkg} {installed.get(pkg, '缺失')} | {topic}，{fix} | {status} |"
        )
    line()
    line(
        "procd 的 r2 包含四个回移补丁，不能只看日期或 58eb263d。rpcd、Dropbear、dnsmasq-full 不属于这四项的直接修复目标。上表对照的是各包 Makefile 及整个 patches 目录，不将分支镜像等同于官方整版，不覆盖所有其他 CVE。"
    )
    if not source:
        notes.append("缺少源码目录，公告仅比对版本。")
    line()
    line("## 默认暴露面与凭据")
    line()
    shadow = fs.text("/etc/shadow")
    root = re.search(r"(?m)^root:([^:]*):", shadow)
    check(root and root[1] in ("", "!", "*", "!!"), "root 凭据状态异常或有预设哈希")
    blank = bool(root and root[1] == "")
    if blank:
        notes.append(
            "root 初始口令字段为空。首次上电必须只有一台直连电脑，先设强口令。"
        )
    check(
        not any(
            p.startswith("/etc/dropbear/")
            and (p.endswith(("_key", "authorized_keys")))
            and fs.data(p)
            for p in fs.files
        ),
        "预置 SSH 密钥",
    )
    check(
        not any(
            p.startswith("/etc/gecoosac/data.db/")
            or p.endswith((".key", ".pem"))
            and p.startswith("/etc/gecoosac/")
            for p in fs.files
        ),
        "预置 AC 数据或密钥材料",
    )
    for p in fs.paths("/etc/board.d/") + ["/etc/board.json"]:
        for s in active(fs.text(p)).splitlines():
            if re.search(r"root_pass[w]ord|ssh_authorized_key", s):
                check(
                    p == "/etc/board.d/05_fw_defaults"
                    and "/var/run/uboot-env/owrt_" in s
                    and "$(cat " in s,
                    "板级脚本提供凭据，需人工核查",
                )
    check(
        "zn,m2" not in fs.text("/etc/init.d/bootcount"), "本型号新增引导计数器写入分支"
    )
    line(
        "- 05_fw_defaults 可条件读取引导环境中的凭据，引导凭据脚本和 50-dropbear 可据此导入。bootcount 的写入分支针对其他型号。此处只核验镜像内脚本，实际引导环境独立核查。"
    )
    check(
        not any(
            s and not s.startswith("#") and s != "exit 0"
            for s in active(fs.text("/etc/rc.local")).splitlines()
        ),
        "rc.local 存在额外命令",
    )
    cron = [
        p
        for prefix in (
            "/etc/crontabs/",
            "/etc/cron.",
            "/var/spool/cron/",
            "/etc/crontab",
        )
        for p in fs.paths(prefix)
        if active(fs.text(p))
    ]
    check(not cron, "发现计划任务，需逐项核查")
    line(
        f"- root 状态为 {'空字段，先设强口令' if blank else '锁定或待核查'}。扫描板级预置凭据、authorized_keys、AC 数据、rc.local 和任务表。非空任务文件 {len(set(cron))} 个。"
    )
    line(
        "- 通用镜像的 uhttpd 默认仅监听双栈 HTTP 80（listen_https 默认注释，需由管理员生成含 IP SAN 证书并启用 443），首启脚本开放 /ubus。SSH 和 Web 均需物理隔离，首启完成前不能接交换机或 WAN。"
    )
    line()
    line("| 服务 | S 入口 | 配置与启动判据 |")
    line("|---|---|---|")
    for svc, cfg, opt in [
        ("gecoosac", "gecoosac", "enabled"),
        ("miniupnpd", "upnpd", "enabled"),
        ("ttyd", "ttyd", "enable"),
        ("samba4", "samba4", None),
    ]:
        s = [
            posixpath.basename(i)
            for i in startup
            if re.fullmatch(r"S\d+" + svc, posixpath.basename(i))
        ]
        if not fs.data("/etc/init.d/" + svc):
            check(not enhanced and svc in ("ttyd", "samba4"), "缺少 init 脚本 " + svc)
            line(f"| {svc} | — | 未安装 |")
            continue
        if enhanced:
            check(not s, svc + " 仍有自启链接")
        if opt:
            opts = [
                v.get(opt)
                for typ, v in sections(fs.text("/etc/config/" + cfg))
                if typ == cfg
            ]
            check(opts and all(x == "0" for x in opts), svc + " 默认配置未禁用")
            init = active(fs.text("/etc/init.d/" + svc))
            gate = {
                "gecoosac": '[ "$enabled" = "1" ] || return',
                "miniupnpd": '[ "$enabled" -eq 0 ] && return',
                "ttyd": '[ "$enable" = 0 ] && return',
            }[svc]
            check(gate in init, svc + " 缺少已审的开关判断")
            detail = (
                f"{opt}={','.join(str(v) for v in opts)}，init 开关检查 {gate in init}"
            )
        else:
            detail = "无 S 入口，另查首启脚本与共享" if not s else "发现自启"
            shares = [
                sec
                for sec, v in sections(fs.text("/etc/config/samba4"))
                if sec == "sambashare"
            ]
            check(not shares, "Samba 存在预设共享")
        line(f"| {svc} | {', '.join(s) or '无'} | {detail} |")
    if enhanced:
        tty = next(
            (v for k, v in sections(fs.text("/etc/config/ttyd")) if k == "ttyd"), {}
        )
        check(
            all(
                tty.get(k) == v
                for k, v in {
                    "interface": "@lan",
                    "port": "7681",
                    "command": "/bin/login",
                    "ipv6": "0",
                    "check_origin": "1",
                    "url_arg": "0",
                }.items()
            ),
            "ttyd 默认值异常",
        )
        argon = fs.text("/etc/uci-defaults/30_luci-theme-argon")
        check(
            "set luci.main.mediaurlbase=/luci-static/argon" in argon
            and fs.data("/usr/share/argon/config-integrated")
            and fs.data("/usr/share/luci/menu.d/luci-app-argon-config.json")
            and fs.data("/usr/lib/lua/luci/i18n/argon-config.zh-cn.lmo")
            and fs.data("/etc/uci-defaults/30_luci-theme-bootstrap"),
            "缺少 Argon 集成标记、设置入口、中文语言包、默认主题指令或应急主题",
        )
        line()
        line(
            "ttyd 默认停用，预设 @lan、IPv4、/bin/login、同源检查，禁止 URL 参数。Argon 由首启脚本设置，Bootstrap 仅补缺。最终主题、套接字和防火墙仍需上机确认。"
        )

    expected = {
        "Allow-DHCP-Renew": ("udp", "68", ""),
        "Allow-Ping": ("icmp", "", ""),
        "Allow-IGMP": ("igmp", "", ""),
        "Allow-DHCPv6": ("udp", "546", ""),
        "Allow-MLD": ("icmp", "", ""),
        "Allow-ICMPv6-Input": ("icmp", "", ""),
        "Allow-ICMPv6-Forward": ("icmp", "", "*"),
        "Allow-IPSec-ESP": ("esp", "", "lan"),
        "Allow-ISAKMP": ("udp", "500", "lan"),
    }
    line()
    line("### WAN 静态策略")
    line()
    line("| 默认放行项 | 协议 | 目的端口 | 目的区域 |")
    line("|---|---|---|---|")
    wan = 0
    for typ, v in sections(fs.text("/etc/config/firewall")):
        if typ == "zone" and v.get("name") == "wan":
            wan += 1
            check(
                v.get("input") in ("DROP", "REJECT")
                and v.get("forward") in ("DROP", "REJECT"),
                "WAN 默认输入或转发未拒绝",
            )
        if v.get("enabled") == "0":
            continue
        if typ == "defaults":
            check(
                v.get("input") in ("DROP", "REJECT")
                and v.get("forward") in ("DROP", "REJECT"),
                "全局防火墙允许未知输入或转发",
            )
        if typ in ("redirect", "nat") or typ == "forwarding" and v.get("src") != "lan":
            issues.append("需要复核额外的转发、NAT 或重定向")
        if (
            typ == "rule"
            and v.get("src", "*") in ("*", "wan")
            and v.get("target") == "ACCEPT"
        ):
            name = v.get("name", "-")
            spec = tuple(v.get(k, "") for k in ("proto", "dest_port", "dest"))
            check(expected.get(name) == spec, "未审过的 WAN 放行项 " + name)
            line(f"| {name} | {spec[0]} | {spec[1] or '—'} | {spec[2] or '本机'} |")
    check(wan == 1, "WAN 区数量异常")
    nft = [
        p
        for pref in ("/etc/nftables.d/", "/usr/share/nftables.d/")
        for p in fs.paths(pref)
        if p.endswith(".nft") and active(fs.text(p))
    ]
    for p in nft:
        s = active(fs.text(p))
        check(
            all(
                re.fullmatch(
                    r'(?:jump upnp_\w+ comment "[^"]+";|chain upnp_\w+ \{\})', raw_line
                )
                for raw_line in s.splitlines()
            ),
            "额外 nftables 规则 " + p,
        )
    line()
    line(
        f"发现 {len(nft)} 个非空 nft 片段。miniupnpd 的空链和跳转不等于已建立映射。默认防火墙还包含上述 ICMP、DHCP 和 IPsec 等例外，不能概括成 WAN 全部丢弃。没有公网主动测试。"
    )
    line()
    line("## 启动项")
    line()
    line("| 链接 | 解析到的脚本 | SHA256 前 16 位 |")
    line("|---|---|---|")
    for k in startup:
        target = fs.resolve(k)
        check(
            target and target.startswith("/etc/init.d/") and fs.modes[target] & 0o111,
            "无效启动项 " + k,
        )
        line(
            f"| {posixpath.basename(k)} | {target or '失效'} | {sha(fs.data(k))[:16]} |"
        )
    line()
    line("## 首启脚本逐项清单")
    line()
    line("| 名称 | 行为 | SHA256 前 16 位 |")
    line("|---|---|---|")
    for p in defaults:
        name = posixpath.basename(p)
        hint = SCRIPTS.get(name)
        if re.fullmatch(r"luci-i18n-[-a-z0-9]+-zh-cn", name):
            hint = "注册简体中文语言项"
        if not hint:
            issues.append("未分类首启脚本 " + name)
            hint = "需人工阅读"
        line(f"| {name} | {hint} | {sha(fs.data(p))[:16]} |")
    # Surface startup changes that require manual explanation, without printing credentials.
    sensitive = {
        "下载": r"\b(?:wget|curl|uclient-fetch)\s",
        "防火墙": r"\b(?:iptables|ip6tables|nft|fw[34])\s|uci\s+(?:-q\s+)?(?:set|add)\s+firewall",
        "口令或公钥": r"\b(?:(?:ch)?pass[w]d)\s+root|authorized_keys|root_pass[w]ord|/etc/shadow",
        "任务表": r"/etc/crontabs|crontab\s",
        "引导环境": r"\bfw_setenv\b|\bfw_loadenv\b",
        "服务切换": r"/etc/init.d/(?:samba4|ttyd|gecoosac|miniupnpd)\s+(?:enable|start|restart)\b",
    }
    line()
    line("## 启动路径中的敏感行为")
    line()
    watch = set(
        defaults
        + fs.paths("/etc/board.d/")
        + fs.paths("/etc/hotplug.d/")
        + fs.paths("/etc/init.d/")
        + ["/etc/rc.local"]
    )
    for p in sorted(watch):
        body = active(fs.text(p))
        flags = [k for k, rx in sensitive.items() if re.search(rx, body)]
        if flags:
            line(f"- {p}　{'、'.join(flags)}")
        if "服务切换" in flags and p in defaults:
            issues.append("首启切换受控服务 " + p)
        if "下载" in flags and p in defaults:
            issues.append("首启执行下载 " + p)
        if "任务表" in flags and p != "/etc/init.d/cron":
            issues.append("额外任务表变更 " + p)
        if "防火墙" in flags and p in defaults:
            issues.append("首启修改防火墙 " + p)
    line()
    line(
        "脚本行为按本次锁定版本归类。grep 类标记是阅读索引，不能证明条件分支一定执行。自启清单不覆盖由操作员稍后安装的服务、插件运行时调用或专有程序内部行为。"
    )
    line()
    line("## 上机保留项")
    line()
    line(
        "隔离直连设置口令，验证登录及 ACL 正反例、外网 IPv4 / IPv6、AC 数据和外接 AP、实际 USB 读写、拨号与 PD、NSS 连接计数和温度。增强版另测 ttyd TLS 与登录、Samba 停用、WoL、流量计数和两套主题切换。NSS 快路径可能使基于连接跟踪的流量统计偏低。"
    )
    verdict = (
        "发现待处理项"
        if issues
        else ("通过所列离线检查" if source else "镜像检查通过，待核源码")
    )
    intro = [
        "# ZN-M2 镜像安全审计 · " + ("增强版" if enhanced else "极简版"),
        "",
        "**" + verdict + "。不代表可直接刷写或已完成公网验证。**",
        "",
    ]
    intro += ["- 待处理　" + i for i in issues] + ["- 提醒　" + i for i in notes]
    return "\n".join(intro + [""] + out) + "\n", issues


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "root", type=Path, help="SquashFS, sysupgrade.bin, or extracted directory"
    )
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument(
        "--sources", type=Path, help="exact OpenWrt source tree, for recipe comparison"
    )
    parser.add_argument("--output", required=True, type=Path)
    opts = parser.parse_args()
    report, issues = audit(Image(opts.root), opts.manifest, opts.sources)
    opts.output.parent.mkdir(exist_ok=True, parents=True)
    opts.output.write_text(report, encoding="utf-8", newline="\n")
    print(opts.output, "findings:", len(issues))
    for issue in issues[:15]:
        print(issue)
    return 1 if issues else 0


if __name__ == "__main__":
    raise SystemExit(main())
