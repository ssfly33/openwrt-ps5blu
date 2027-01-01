#!/usr/bin/env python3
"""PS5 Blu-Point controller daemon for OpenWrt.

The daemon is started by /etc/init.d/ps5blu only after the LuCI page has set
the UCI option ``enabled``.  It resolves the configured target PS5, runs the
upstream DHCPv6 exploit, withdraws the fake router advertisement and restores
odhcpd, then sends the configured payloads to elfldr.

Without standby mode the armed flag is cleared right after the exploit process
exits so a reboot cannot leave the rogue RA/DHCPv6 server running by accident.
With standby mode the daemon stays armed and only runs the exploit when both
pldmgr (TCP 8084) and elfldr (TCP 9021) are closed on the target.  Either open
port means the PS5 is already jailbroken, so the daemon stays quiet and keeps
monitoring; when the ports disappear (for example after a PS5 reboot) it waits
for the target to come online and injects again.

A configurable delay before payload delivery gives the PS5 user time to log in
first.  PLDMGR starts its autoload immediately when launched, so sending it at
the user selection screen would start payloads before the home screen exists.
The LuCI page can end the wait early with a manual trigger.  An optional
minimum total startup time is measured from the start of the exploit (the
upstream `Exploit time` line), so faster upstream exploit releases do not
shorten the total time the PS5 has to reach its home screen.
"""

import glob
import gzip
import ipaddress
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time

BASE_DIR = "/usr/libexec/ps5blu"
EXPLOIT_PATH = os.path.join(BASE_DIR, "exploit.py")
FIRMWARES_PATH = os.path.join(BASE_DIR, "firmwares.json")
PAYLOAD_DIR = "/etc/ps5-blu-point/payloads"
STATE_DIR = "/tmp/ps5blu"
STATE_PATH = os.path.join(STATE_DIR, "state.json")
LOG_PATH = os.path.join(STATE_DIR, "run.log")
LOG_MAX_BYTES = 512 * 1024
PID_PATH = os.path.join(STATE_DIR, "pid")
CONFIG_NAME = "ps5blu"
ELFLOADER_PORT = 9021
PLDMGR_PORT = 8084
PAYLOAD_NOW_PATH = os.path.join(STATE_DIR, "payload_now")
STANDBY_POLL_INTERVAL = 5.0
STANDBY_FAILURE_COOLDOWN = 15.0
STANDBY_SUCCESS_COOLDOWN = 15.0
PORT_PROBE_TIMEOUT = 0.8
# A console waking from rest mode answers ARP/ICMP and DDP before the system
# UI, DHCPv6 client and payload ports are ready.  Injecting during that window
# made the exploit retry ASLR for ~66s and could freeze the console, and a
# resumed console may bring pldmgr/elfldr back a few seconds after wake.  After
# a standby -> awake transition wait this long, re-checking ports and DDP every
# WAKE_SETTLE_POLL seconds, before injecting.  The wait also counts toward
# payload_min_total, so the post-exploit payload wait is not added on top.
WAKE_SETTLE_SECONDS = 10.0
WAKE_SETTLE_POLL = 2.0
WAIT_TARGET_LOG_INTERVAL = 60.0
# PS5 device-discovery protocol (DDP, UDP 9302).  A console in rest mode with
# "Stay Connected to the Internet" enabled still answers ARP/ICMP while its
# payload ports are closed; injecting it is what froze the PS5 in issue #2.
# A plain SRCH gets "HTTP/1.1 620 Server Standby" from such a console, which
# lets the standby loop tell "rest mode" apart from "awake, not yet exploited".
# The probe is read-only and never wakes the console (WAKEUP needs the Remote
# Play user-credential and is not used here).
DDP_PORT = 9302
DDP_PROBE_TIMEOUT = 1.0
DDP_PROBE_RETRIES = 2
DDP_SRCH_PACKET = (
    b"SRCH * HTTP/1.1\n"
    b"device-discovery-protocol-version:00030010\n\x00"
)
DDP_STATE_TEXT = {
    "awake": "已开机",
    "standby": "待机中",
    "not_ready": "未就绪",
    "unknown": "未知",
}
# Failure handling: early failures (Solicit/ASLR/GOT leak) may be retried a
# couple of times quickly; once the Relapse kernel stage has been reached a
# failure is treated as "needs a cold boot" and no further injection is
# attempted until the PS5 has been power-cycled (or the user confirms it).
STANDBY_EARLY_RETRY_LIMIT = 2
STANDBY_EARLY_RETRY_COOLDOWN = 5.0
COLD_BOOT_MARKER_PATH = os.path.join(STATE_DIR, "needs_cold_boot.json")
LATE_STAGE_MARKERS = (
    "sending rop overwrite",
    "kernel_base",
    "tcp pivot",
    "relapse bootstrap",
    "mega shellcode",
    "relapse: done",
    "kernel exploit",
)

PAYLOAD_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.elf$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
EXPLOIT_TIME_RE = re.compile(r"Exploit time:\s*([0-9]+(?:\.[0-9]+)?)s")

log = logging.getLogger("ps5blu")
STOP = threading.Event()
_state = {}
_state_lock = threading.Lock()


class ConfigError(Exception):
    """The user-supplied configuration is not usable."""


class TargetError(Exception):
    """The target identity cannot be determined safely."""


class StopRequested(Exception):
    """The daemon received SIGTERM/SIGINT while waiting for the target."""


# ---------------------------------------------------------------------------
# Logging and state
# ---------------------------------------------------------------------------

def setup_logging(verbose=False):
    os.makedirs(STATE_DIR, exist_ok=True)
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(message)s", "%Y-%m-%d %H:%M:%S")
    for old_path in (LOG_PATH, LOG_PATH + ".1"):
        try:
            os.unlink(old_path)
        except OSError:
            pass
    try:
        file_handler = RotatingFileHandler(
            LOG_PATH, mode="a", maxBytes=LOG_MAX_BYTES, backupCount=1,
            encoding="utf-8"
        )
        file_handler.setFormatter(fmt)
        root.addHandler(file_handler)
    except OSError:
        pass
    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(fmt)
    root.addHandler(stream_handler)


def set_verbose(verbose):
    logging.getLogger().setLevel(logging.DEBUG if verbose else logging.INFO)


def effective_capabilities():
    try:
        with open("/proc/self/status", "r", encoding="ascii", errors="replace") as f:
            for line in f:
                if line.startswith("CapEff:"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return "unknown"


def raw_socket_permission_error():
    """Return a user-facing reason when the daemon cannot use raw sockets."""
    euid = os.geteuid()
    if euid != 0:
        return (
            "守护进程没有以 root 运行（euid=%d）。请通过 LuCI 开关或 "
            "/etc/init.d/ps5blu start 启动，不要用普通用户手动运行。"
            % euid
        )
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW,
                             socket.IPPROTO_ICMPV6)
        sock.close()
    except PermissionError:
        return (
            "raw socket 被拒绝：进程缺少 CAP_NET_RAW（uid=0，CapEff=%s）。"
            "真实 OpenWrt 以 root 运行通常可用；如果是 Docker/LXC/proot "
            "等受限环境，请授予 NET_RAW 或换到真实路由器。"
            % effective_capabilities()
        )
    except OSError as exc:
        return "无法创建 raw socket：%s" % exc
    return None


def _write_state_locked():
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        tmp_path = STATE_PATH + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(_state, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.replace(tmp_path, STATE_PATH)
    except OSError as exc:
        log.warning("写入状态文件失败：%s", exc)


def initialize_state():
    global _state
    now = int(time.time())
    _state = {
        "phase": "starting",
        "status": "running",
        "message": "正在启动...",
        "detail": "",
        "target_ip": "",
        "target_mac": "",
        "firmware": "",
        "iface": "",
        "timeout": 0,
        "payloads": [],
        "exploit_rc": None,
        "started": now,
        "updated": now,
        "ended": 0,
        "pid": os.getpid(),
        "auto_disable_failed": False,
        "needs_cold_boot": False,
        "failure_stage": "",
    }
    with _state_lock:
        _write_state_locked()


def update_state(**fields):
    with _state_lock:
        _state.update(fields)
        _state["updated"] = int(time.time())
        _write_state_locked()


def update_state_if_changed(**fields):
    """Update state only when a value actually changes.

    Standby mode polls the target continuously; avoiding a state-file write on
    every poll keeps flash wear down.  Returns True when something was written.
    """
    with _state_lock:
        changes = {
            key: value for key, value in fields.items()
            if _state.get(key) != value
        }
    if not changes:
        return False
    update_state(**changes)
    return True


def finalize(phase, status, message, **fields):
    fields.setdefault("ended", int(time.time()))
    update_state(phase=phase, status=status, message=message, **fields)


def write_pid():
    try:
        with open(PID_PATH, "w", encoding="ascii") as f:
            f.write("%d\n" % os.getpid())
    except OSError as exc:
        log.warning("写入 pid 文件失败：%s", exc)


def remove_pid():
    try:
        os.unlink(PID_PATH)
    except OSError:
        pass


def stop_signal(_signum, _frame):
    STOP.set()


# ---------------------------------------------------------------------------
# Cold-boot requirement after a failed kernel-stage (Relapse) injection
# ---------------------------------------------------------------------------

def read_cold_boot_marker():
    """Return the cold-boot requirement record, or None when none is pending."""
    try:
        with open(COLD_BOOT_MARKER_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else {}


def write_cold_boot_marker(stage, reason, target=None):
    record = {
        "since": int(time.time()),
        "stage": stage,
        "reason": (reason or "").strip()[:300],
        "target_ip": (target or {}).get("ip", ""),
        "target_mac": (target or {}).get("mac", ""),
    }
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        tmp_path = COLD_BOOT_MARKER_PATH + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(record, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.replace(tmp_path, COLD_BOOT_MARKER_PATH)
    except OSError as exc:
        log.warning("写入冷启动标记失败：%s", exc)
    update_state(needs_cold_boot=True, failure_stage=stage)
    return record


def clear_cold_boot_marker():
    try:
        os.unlink(COLD_BOOT_MARKER_PATH)
    except OSError:
        pass
    update_state(needs_cold_boot=False)


def cold_boot_message(marker=None):
    marker = marker if isinstance(marker, dict) else {}
    stage = marker.get("stage") or ""
    reason = (marker.get("reason") or "").strip()
    if stage == "relapse":
        text = (
            "内核阶段（Relapse）注入失败，已停止注入；请完全重启 PS5（冷启动）"
            "后自动恢复，或点击“已重启”按钮后继续。"
        )
    else:
        text = (
            "多次注入失败，已停止注入；请重启 PS5 后自动恢复，"
            "或点击“已重启”按钮后继续。"
        )
    if reason:
        text += "（%s）" % reason[:200]
    return text


def cold_boot_gate(cfg):
    """One-shot mode: block until a pending cold-boot requirement is satisfied.

    A failure in the kernel stage (Relapse) can leave the PS5 in a state where
    another attempt during the same boot is likely to fail again, so the daemon
    waits for the PS5 to go offline (reboot) and come back, or for the user to
    confirm the reboot from LuCI (which removes the marker file).
    """
    marker = read_cold_boot_marker()
    if marker is None:
        return True
    log.info("存在未完成的冷启动要求（stage=%s），等待 PS5 冷启动或用户确认",
             marker.get("stage") or "?")
    update_state(
        phase="needs_cold_boot",
        message=cold_boot_message(marker),
        needs_cold_boot=True,
    )
    seen_offline = False
    while not STOP.is_set():
        marker = read_cold_boot_marker()
        if marker is None:
            log.info("冷启动要求已由用户确认，继续")
            clear_cold_boot_marker()
            return True
        try:
            target, _unused = resolve_target(cfg)
        except TargetError:
            target = None
        online = bool(target is not None and ping_host(target["ip"]))
        if not online:
            if not seen_offline:
                log.info("PS5 已离线，等待重新上线以确认冷启动")
            seen_offline = True
            update_state_if_changed(
                message="%s（PS5 当前离线）" % cold_boot_message(marker)
            )
        elif seen_offline:
            log.info("检测到 PS5 已离线并重新上线，冷启动完成，清除冷启动要求")
            clear_cold_boot_marker()
            return True
        else:
            update_state_if_changed(
                message="%s（等待 PS5 完全重启：离线后重新上线）"
                % cold_boot_message(marker)
            )
        interruptible_sleep(2.0)
    return False


# ---------------------------------------------------------------------------
# UCI helpers
# ---------------------------------------------------------------------------

def ubus_call(method, payload):
    ubus = shutil.which("ubus") or "/bin/ubus"
    command = [ubus, "call", "uci", method, json.dumps(payload, ensure_ascii=False)]
    try:
        proc = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ConfigError("无法调用 ubus/uci：%s" % exc)
    stderr = proc.stderr.decode("utf-8", "replace").strip()
    if proc.returncode != 0:
        raise ConfigError("UCI %s 失败：%s" % (method, stderr or "ubus 返回非零"))
    stdout = proc.stdout.decode("utf-8", "replace").strip()
    if not stdout:
        return None
    try:
        return json.loads(stdout)
    except ValueError:
        return None


UCI_MAIN_KEYS = (
    "iface", "firmware", "target_ip", "target_mac", "timeout",
    "payload_wait", "payload_delay", "payload_start_delay",
    "payload_min_total", "pause_odhcpd", "standby", "ddp_gate",
    "verbose", "payloads",
)


def uci_cli_config():
    """Read ps5blu.main.* through the uci CLI (no ubus/ubusd dependency)."""
    uci = shutil.which("uci") or "/sbin/uci"
    if not uci or not os.path.exists(uci):
        return None
    values = {}
    for key in UCI_MAIN_KEYS:
        try:
            proc = subprocess.run(
                [uci, "-q", "get", "%s.main.%s" % (CONFIG_NAME, key)],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if proc.returncode != 0:
            continue
        text = proc.stdout.decode("utf-8", "replace").strip()
        if not text:
            continue
        values[key] = text.split() if key == "payloads" else text
    return values or None


def load_config(prefer_cli=False):
    """Read the ps5blu UCI config.

    The daemon normally asks ubus (``ubus call uci get``), which is the
    authoritative view.  When daemon.py is started from inside an rpcd ucode
    handler (``--preflight`` / ``--diagnostics``), rpcd itself serves the uci
    ubus object and cannot answer a nested call, so those modes read the same
    values through the ``uci`` CLI instead.
    """
    main = None
    if prefer_cli:
        main = uci_cli_config()
        if main is not None:
            return _build_config(main)
    try:
        raw = ubus_call("get", {"config": CONFIG_NAME})
    except ConfigError:
        raw = None
    if isinstance(raw, dict) and isinstance(raw.get("values"), dict):
        candidate = raw["values"].get("main")
        if isinstance(candidate, dict):
            main = candidate
    if main is None:
        main = uci_cli_config()
    if main is None:
        raise ConfigError("无法读取 UCI 配置 ps5blu")
    if not isinstance(main, dict):
        raise ConfigError("UCI 配置 ps5blu 缺少 main 段")
    return _build_config(main)


def _build_config(main):

    def text(name, default=""):
        value = main.get(name, default)
        if value is None:
            return ""
        if isinstance(value, list):
            return " ".join(str(item) for item in value)
        return str(value)

    def integer(name, default, low, high):
        value = main.get(name, default)
        if isinstance(value, list):
            raise ConfigError("配置项 %s 不是整数" % name)
        try:
            number = int(str(value).strip())
        except (TypeError, ValueError):
            raise ConfigError("配置项 %s 不是整数" % name)
        if not low <= number <= high:
            raise ConfigError("配置项 %s 必须在 %d-%d 之间" % (name, low, high))
        return number

    def boolean(name, default):
        value = main.get(name, default)
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return bool(value)
        if isinstance(value, str):
            return value.strip().lower() in ("1", "true", "yes", "on", "enabled")
        return bool(value)

    raw_payloads = main.get("payloads", [])
    if isinstance(raw_payloads, list):
        payloads = [str(item) for item in raw_payloads if str(item)]
    elif isinstance(raw_payloads, str) and raw_payloads:
        payloads = [raw_payloads]
    else:
        payloads = []

    return {
        "iface": text("iface", "br-lan").strip(),
        "firmware": text("firmware", "13.20").strip(),
        "target_ip": text("target_ip", "").strip(),
        "target_mac": text("target_mac", "").strip(),
        "timeout": integer("timeout", 900, 30, 86400),
        "payload_wait": integer("payload_wait", 45, 1, 600),
        "payload_delay": integer("payload_delay", 2, 0, 100),
        "payload_start_delay": integer("payload_start_delay", 20, 0, 600),
        "payload_min_total": integer("payload_min_total", 15, 0, 600),
        "pause_odhcpd": boolean("pause_odhcpd", True),
        "standby": boolean("standby", True),
        "ddp_gate": boolean("ddp_gate", False),
        "verbose": boolean("verbose", False),
        "payloads": payloads,
    }


# ---------------------------------------------------------------------------
# Configuration validation and target resolution
# ---------------------------------------------------------------------------

def normalize_mac(value):
    hex_digits = re.sub(r"[^0-9a-fA-F]", "", str(value or ""))
    if len(hex_digits) != 12:
        raise ValueError("MAC 地址长度无效")
    packed = bytes.fromhex(hex_digits)
    if packed == b"\x00" * 6 or (packed[0] & 1):
        raise ValueError("MAC 地址不是可用的单播地址")
    return ":".join("%02x" % byte for byte in packed)


def load_firmwares():
    try:
        with open(FIRMWARES_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        raise ConfigError("无法读取固件列表：%s" % exc)
    if isinstance(data, dict):
        data = data.get("firmwares", [])
    if not isinstance(data, list) or not data:
        raise ConfigError("固件列表为空")
    return [str(item) for item in data]


def validate_payload_name(name):
    if not isinstance(name, str) or not PAYLOAD_NAME_RE.fullmatch(name):
        raise ConfigError("负载名称无效：%s" % name)


def link_local_address(ifname):
    try:
        with open("/proc/net/if_inet6", "r", encoding="ascii", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 6 or parts[5] != ifname:
                    continue
                try:
                    address = ipaddress.IPv6Address(int(parts[0], 16))
                except ValueError:
                    continue
                if address.is_link_local:
                    return str(address)
    except OSError:
        pass
    return None


def validate_config(cfg):
    if not cfg["iface"] or not IFACE_RE.fullmatch(cfg["iface"]):
        raise ConfigError("网络接口名称无效")
    if not os.path.isdir("/sys/class/net/" + cfg["iface"]):
        raise ConfigError("网络接口 %s 不存在" % cfg["iface"])
    if not link_local_address(cfg["iface"]):
        raise ConfigError(
            "接口 %s 没有 IPv6 链路本地地址（fe80::），无法发送 RA/DHCPv6；"
            "请确认 LAN 至少启用了 IPv6 链路本地功能" % cfg["iface"]
        )

    firmwares = load_firmwares()
    if cfg["firmware"] not in firmwares:
        raise ConfigError("固件版本 %s 不在支持的完整越狱列表中" % cfg["firmware"])

    if cfg["target_ip"]:
        try:
            address = ipaddress.IPv4Address(cfg["target_ip"])
        except ValueError:
            raise ConfigError("目标 IPv4 地址格式无效")
        if (address.is_loopback or address.is_link_local
                or address.is_multicast or address.is_unspecified):
            raise ConfigError("目标 IPv4 地址必须是局域网单播地址")

    if cfg["target_mac"]:
        try:
            cfg["target_mac"] = normalize_mac(cfg["target_mac"])
        except ValueError:
            raise ConfigError("目标 MAC 地址无效（需为单播 MAC，例如 AA:BB:CC:DD:EE:FF）")

    if not cfg["target_ip"] and not cfg["target_mac"]:
        raise ConfigError("必须至少填写目标 IP 或目标 MAC")

    seen = set()
    for name in cfg["payloads"]:
        validate_payload_name(name)
        if name in seen:
            raise ConfigError("负载列表存在重复项：%s" % name)
        seen.add(name)
        path = os.path.join(PAYLOAD_DIR, name)
        try:
            stat = os.stat(path)
        except OSError:
            raise ConfigError("负载文件不存在：%s" % name)
        if not os.path.isfile(path) or stat.st_size <= 0:
            raise ConfigError("负载文件不是有效的非空文件：%s" % name)


def read_arp(ifname):
    entries = []
    try:
        with open("/proc/net/arp", "r", encoding="ascii", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return entries
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        ip_text, _hwtype, flags_text, mac_text, _mask, device = parts[:6]
        if device != ifname:
            continue
        try:
            if not (int(flags_text, 16) & 0x2):
                continue
        except ValueError:
            continue
        try:
            mac = normalize_mac(mac_text)
        except ValueError:
            continue
        try:
            ip = str(ipaddress.IPv4Address(ip_text))
        except ValueError:
            continue
        entries.append({"ip": ip, "mac": mac})
    return entries


def read_leases():
    now = time.time()
    entries = []
    for path in sorted(glob.glob("/tmp/dhcp.leases*")):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 5:
                continue
            try:
                expiry = int(parts[0])
            except ValueError:
                continue
            if expiry != 0 and expiry < now:
                continue
            try:
                mac = normalize_mac(parts[1])
                ip = str(ipaddress.IPv4Address(parts[2]))
            except ValueError:
                continue
            entries.append({"ip": ip, "mac": mac})
    return entries


def resolve_target(cfg):
    """Return ({"ip", "mac"}, None), (None, None) while waiting, or raise a conflict.

    ``target_ip``/``target_mac`` in the UCI configuration are the identity the
    user armed.  When both are supplied they must agree with the kernel ARP
    table.  When only one is supplied the missing half is learned from ARP;
    DHCP leases are only used as a hint for which IP to probe.  The target
    must have a complete ARP entry on the selected interface so that we do not
    start the rogue RA/DHCPv6 server for an offline or routed host.
    """
    explicit_ip = bool(cfg["target_ip"])
    explicit_mac = bool(cfg["target_mac"])
    ip = cfg["target_ip"]
    mac = cfg["target_mac"]
    arp = read_arp(cfg["iface"])
    leases = read_leases()

    if explicit_ip and explicit_mac:
        for entry in arp:
            if entry["ip"] == ip and entry["mac"] != mac:
                raise TargetError(
                    "IP %s 的 ARP 记录属于其他 MAC %s，与目标 MAC %s 不符"
                    % (ip, entry["mac"], mac)
                )
            if entry["mac"] == mac and entry["ip"] != ip:
                raise TargetError(
                    "MAC %s 的 ARP 记录为 IP %s，与设定的目标 IP %s 不符"
                    % (mac, entry["ip"], ip)
                )
        if not any(entry["ip"] == ip and entry["mac"] == mac for entry in arp):
            return None, None
        for lease in leases:
            if lease["ip"] == ip and lease["mac"] != mac:
                raise TargetError(
                    "DHCP 租约显示 IP %s 属于其他 MAC %s，与目标 MAC %s 不符"
                    % (ip, lease["mac"], mac)
                )
        return {"ip": ip, "mac": mac}, None

    if explicit_ip:
        matches = {entry["mac"] for entry in arp if entry["ip"] == ip}
        if not matches:
            return None, None
        if len(matches) > 1:
            raise TargetError("IP %s 在 ARP 中有多个 MAC，请同时填写目标 MAC" % ip)
        actual_mac = next(iter(matches))
        for lease in leases:
            if lease["ip"] == ip and lease["mac"] != actual_mac:
                log.warning(
                    "DHCP 租约与 ARP 不一致：%s 的租约 MAC 为 %s，ARP 为 %s；按 ARP 继续",
                    ip, lease["mac"], actual_mac,
                )
        return {"ip": ip, "mac": actual_mac}, None

    if explicit_mac:
        matches = [entry for entry in arp if entry["mac"] == mac]
        if not matches:
            return None, None
        ips = {entry["ip"] for entry in matches}
        if len(ips) > 1:
            lease_ips = {lease["ip"] for lease in leases if lease["mac"] == mac}
            preferred = [entry for entry in matches if entry["ip"] in lease_ips]
            if len({entry["ip"] for entry in preferred}) == 1:
                return {"ip": preferred[0]["ip"], "mac": mac}, None
            raise TargetError(
                "MAC %s 在 ARP 中有多个 IP（%s），请同时填写目标 IP"
                % (mac, ", ".join(sorted(ips)))
            )
        return {"ip": matches[0]["ip"], "mac": mac}, None

    return None, None


def ping_host(ip):
    """Return True when the target answers a single ICMP echo request.

    The caller does not require ping for target *discovery* (ARP is used for
    that), but the standby loop uses it as a cheap liveness check before it
    starts the exploit.
    """
    ping = shutil.which("ping") or "ping"
    try:
        proc = subprocess.run(
            [ping, "-c", "1", "-W", "1", ip],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=4,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def probe_tcp_port(ip, port, timeout=PORT_PROBE_TIMEOUT):
    """Check whether ``ip:port`` accepts a TCP connection.

    Connect by numeric address without getaddrinfo(); python3-light on OpenWrt
    can lack the idna codec and fail getaddrinfo even for IPv4 literals.
    The socket is closed immediately.  This is only a port-presence check; no
    data is sent.
    """
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        return True
    except OSError:
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def probe_standby_ports(ip):
    """Return (pldmgr_open, elfldr_open).

    pldmgr is checked first: when its HTTP port is open the PS5 is already
    jailbroken and there is no need to touch elfldr, whose server logs a short
    receive error for every zero-byte probe connection.
    """
    pldmgr_open = probe_tcp_port(ip, PLDMGR_PORT)
    elfldr_open = False
    if not pldmgr_open:
        elfldr_open = probe_tcp_port(ip, ELFLOADER_PORT)
    return pldmgr_open, elfldr_open


def probe_ddp_status(ip, port=DDP_PORT, timeout=DDP_PROBE_TIMEOUT,
                     retries=DDP_PROBE_RETRIES):
    """Query the PS5 device-discovery protocol (DDP, UDP 9302).

    Returns {"state", "code", "detail"} where state is one of:
      "awake"     HTTP 200 Ok -- the console is up and reachable;
      "standby"   HTTP 620 Server Standby -- rest mode while still on the
                  network (the state that must never be injected);
      "not_ready" a short non-HTTP reply, e.g. the 3-byte 70 d8 13 sent when
                  the console sits on the "not turned off properly" screen;
      "unknown"   no reply or an unrecognised reply.
    """
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        for _attempt in range(max(1, retries)):
            try:
                sock.send(DDP_SRCH_PACKET)
                data = sock.recv(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            text = data.decode("utf-8", "replace")
            match = re.search(r"HTTP/1\.[01]\s+(\d{3})", text)
            code = int(match.group(1)) if match else None
            if code == 200:
                return {"state": "awake", "code": 200, "detail": "HTTP 200 Ok"}
            if code == 620:
                return {"state": "standby", "code": 620,
                        "detail": "HTTP 620 Server Standby"}
            if code is None and len(data) <= 8:
                return {"state": "not_ready", "code": None,
                        "detail": "非标准回复 %s（可能停在“上次未正常关机”提示界面）"
                        % data.hex()}
            first = (text.strip().splitlines() or ["无法解析的 DDP 回复"])[0]
            return {"state": "unknown", "code": code, "detail": first[:120]}
    except OSError:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    return {"state": "unknown", "code": None, "detail": "无回复（超时）"}


def wait_for_target(cfg):
    last_ping = 0.0
    last_log = time.monotonic()
    while True:
        if STOP.is_set():
            raise StopRequested()
        result, _unused = resolve_target(cfg)
        if result is not None:
            return result

        now = time.monotonic()
        if now - last_ping >= 2:
            leases = read_leases()
            arp = read_arp(cfg["iface"])
            ping_ip = cfg["target_ip"]
            if not ping_ip and cfg["target_mac"]:
                for entry in arp:
                    if entry["mac"] == cfg["target_mac"]:
                        ping_ip = entry["ip"]
                        break
                if not ping_ip:
                    for lease in leases:
                        if lease["mac"] == cfg["target_mac"]:
                            ping_ip = lease["ip"]
                            break
            if ping_ip:
                ping_host(ping_ip)
            last_ping = time.monotonic()

        if now - last_log >= WAIT_TARGET_LOG_INTERVAL:
            log.info("等待目标 PS5 上线...")
            last_log = now

        time.sleep(1)


# ---------------------------------------------------------------------------
# odhcpd and RA housekeeping
# ---------------------------------------------------------------------------

def service_running(name):
    pidof = shutil.which("pidof") or "pidof"
    try:
        proc = subprocess.run(
            [pidof, name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def pause_odhcpd():
    init_script = "/etc/init.d/odhcpd"
    if not os.path.exists(init_script) or not service_running("odhcpd"):
        return False
    log.info("暂停 odhcpd，避免与注入期间的 RA/DHCPv6 竞争...")
    try:
        subprocess.run(
            [init_script, "stop"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("停止 odhcpd 失败：%s", exc)
    for _ in range(30):
        if not service_running("odhcpd"):
            break
        time.sleep(0.1)
    if service_running("odhcpd"):
        log.warning("odhcpd 仍在运行；注入期间可能与其竞争")
        return False
    log.info("odhcpd 已暂停")
    return True


def restore_odhcpd():
    init_script = "/etc/init.d/odhcpd"
    if not os.path.exists(init_script):
        return
    log.info("恢复 odhcpd...")
    try:
        proc = subprocess.run(
            [init_script, "start"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            log.warning("恢复 odhcpd 返回 %s；请检查 /etc/init.d/odhcpd", proc.returncode)
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("恢复 odhcpd 失败：%s", exc)


def _child_env():
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def cleanup_ra(ifname):
    log.info("发送 RA 撤回通告（清除临时路由/前缀）...")
    try:
        proc = subprocess.run(
            [
                sys.executable,
                "-u",
                EXPLOIT_PATH,
                "--iface",
                ifname,
                "--cleanup-ra",
            ],
            cwd=BASE_DIR,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=20,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_child_env(),
            check=False,
        )
        if proc.stdout:
            for line in proc.stdout.splitlines():
                if line.strip():
                    log.info("[cleanup] %s", line)
        if proc.returncode != 0:
            log.warning("RA 撤回命令退出码 %s", proc.returncode)
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("发送 RA 撤回失败：%s", exc)


# ---------------------------------------------------------------------------
# Exploit process
# ---------------------------------------------------------------------------

def exploit_command(cfg, target):
    command = [
        sys.executable,
        "-u",
        EXPLOIT_PATH,
        "--iface", cfg["iface"],
        "--firmware", cfg["firmware"],
        "--target-mac", target["mac"],
        "--transport", "raw",
        "--ra-profile", "auto",
        "--payload", "relapse",
    ]
    if cfg["verbose"]:
        command.append("-v")
    return command


def spawn_exploit(cfg, target):
    return subprocess.Popen(
        exploit_command(cfg, target),
        cwd=BASE_DIR,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        bufsize=1,
        universal_newlines=True,
        start_new_session=True,
        env=_child_env(),
    )


def terminate_process_group(proc):
    if proc is None:
        return
    if proc.poll() is not None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=3)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        pass


def milestone_message(line):
    low = line.strip().lower()
    if "solicit from" in low:
        return "已收到目标 PS5 的 DHCPv6 Solicit"
    if "aslr" in low and ("bypass" in low or "leak" in low):
        return "正在探测 KASLR..."
    if "sending rop overwrite" in low:
        return "正在发送 ROP 覆盖..."
    if "kernel_base" in low:
        return "已获得内核基址，正在构建 kernel payload..."
    if "tcp pivot" in low:
        return "已建立 TCP pivot"
    if "relapse bootstrap" in low:
        return "正在发送 relapse bootstrap..."
    if "kernel exploit" in low:
        return "内核漏洞利用成功，正在等待 elfldr..."
    if "exploit failed" in low:
        return "漏洞利用失败"
    return None


def run_exploit(proc, timeout_seconds):
    result = {
        "rc": None,
        "success": False,
        "stopped": False,
        "timed_out": False,
        "error": None,
        "last_line": "",
        "exploit_elapsed": None,
        "reached_relapse": False,
        "failure_stage": "",
    }

    def reader():
        try:
            for raw_line in proc.stdout:
                line = raw_line.rstrip("\r\n")
                if not line:
                    continue
                log.info("[exploit] %s", line)
                result["last_line"] = line
                match = EXPLOIT_TIME_RE.search(line)
                if match:
                    result["exploit_elapsed"] = float(match.group(1))
                low = line.strip().lower()
                if any(marker in low for marker in LATE_STAGE_MARKERS):
                    result["reached_relapse"] = True
                stage = milestone_message(line)
                if stage:
                    update_state(message=stage)
        except (OSError, ValueError) as exc:
            log.debug("读取注入输出失败：%s", exc)

    thread = threading.Thread(target=reader, name="exploit-output", daemon=True)
    thread.start()

    deadline = time.monotonic() + timeout_seconds
    while True:
        rc = proc.poll()
        if rc is not None:
            break
        if STOP.is_set():
            result["stopped"] = True
            terminate_process_group(proc)
            break
        if time.monotonic() >= deadline:
            result["timed_out"] = True
            terminate_process_group(proc)
            break
        time.sleep(0.2)

    rc = proc.wait()
    thread.join(timeout=5)
    if thread.is_alive():
        log.warning("注入输出读取线程未及时退出")
    result["rc"] = rc
    result["success"] = (
        rc == 0 and not result["timed_out"] and not result["stopped"]
    )
    if result["success"] or result["stopped"]:
        result["failure_stage"] = ""
    else:
        result["failure_stage"] = (
            "relapse" if result["reached_relapse"] else "early"
        )
    if result["timed_out"]:
        result["error"] = "注入超时（%d 秒）" % timeout_seconds
    elif result["stopped"]:
        result["error"] = "已停止注入"
    elif not result["success"]:
        last = (result["last_line"] or "无输出").strip()
        result["error"] = "注入进程退出码 %s；最后输出：%s" % (rc, last[:300])
    return result


def disable_service():
    try:
        ubus_call(
            "set",
            {
                "config": CONFIG_NAME,
                "section": "main",
                "values": {"enabled": "0"},
            },
        )
        ubus_call("commit", {"config": CONFIG_NAME})
        log.info("已自动关闭注入（UCI enabled=0）")
        return True
    except (ConfigError, OSError, subprocess.SubprocessError) as exc:
        log.warning("自动关闭注入（UCI enabled=0）失败：%s", exc)
        return False


def inject(cfg, target, auto_disable=True):
    result = {
        "success": False,
        "stopped": False,
        "timed_out": False,
        "rc": None,
        "error": None,
        "last_line": "",
        "exploit_elapsed": None,
        "auto_disable_failed": False,
        "failure_stage": "",
    }
    proc = None
    paused = False

    def maybe_disable():
        if not auto_disable:
            return False
        failed = not disable_service()
        if failed:
            update_state(auto_disable_failed=True)
        return failed

    try:
        if STOP.is_set():
            result["stopped"] = True
            return result

        if cfg["pause_odhcpd"]:
            paused = pause_odhcpd()
        if STOP.is_set():
            result["stopped"] = True
            return result

        update_state(phase="injecting", message="正在注入 PS5...")
        try:
            proc = spawn_exploit(cfg, target)
        except Exception as exc:  # noqa: BLE001 - report any launch failure
            log.exception("无法启动注入进程")
            result["error"] = "无法启动注入进程：%s" % exc
            result["auto_disable_failed"] = maybe_disable()
            return result

        try:
            outcome = run_exploit(proc, cfg["timeout"])
        except Exception as exc:  # noqa: BLE001 - do not leave the exploit alive
            log.exception("执行注入进程时出现异常")
            result["error"] = "执行注入进程失败：%s" % exc
            terminate_process_group(proc)
            result["auto_disable_failed"] = maybe_disable()
            return result

        result.update(outcome)
        if not result["stopped"]:
            result["auto_disable_failed"] = maybe_disable()
        return result
    finally:
        if proc is not None:
            if proc.poll() is None:
                terminate_process_group(proc)
            update_state(phase="cleanup", message="正在撤回 RA 并恢复 odhcpd...")
            cleanup_ra(cfg["iface"])
        if paused:
            restore_odhcpd()


# ---------------------------------------------------------------------------
# Payload delivery via elfldr (TCP 9021)
# ---------------------------------------------------------------------------

def interruptible_sleep(seconds):
    deadline = time.monotonic() + max(0.0, seconds)
    while time.monotonic() < deadline:
        if STOP.is_set():
            return
        time.sleep(min(0.2, max(0.0, deadline - time.monotonic())))


def send_payload(name, ip, window):
    """Send one ELF to elfldr.

    Returns (ok, error_message, connected).  The connection is only attempted
    within ``window`` seconds; the payload is streamed as-is (gzip-compressed
    built-ins are decompressed on the fly) and terminated with a TCP half-close,
    which is what `nc -q0` does in the upstream docs.
    """
    path = os.path.join(PAYLOAD_DIR, name)
    deadline = time.monotonic() + max(0.0, window)
    sock = None
    last_error = None

    while sock is None:
        if STOP.is_set():
            return False, "已停止（尚未连接 elfldr）", False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            # Connect by numeric IPv4 address without getaddrinfo(): OpenWrt's
            # python3-light may lack the idna codec, which makes getaddrinfo
            # fail even for literals (and consequently socket.create_connection).
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(min(1.0, max(0.1, remaining)))
            sock.connect((ip, ELFLOADER_PORT))
        except OSError as exc:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
                sock = None
            last_error = exc
            time.sleep(min(0.2, max(0.0, deadline - time.monotonic())))

    if sock is None:
        message = "连接 elfldr %s:%d 超时（%d 秒）" % (ip, ELFLOADER_PORT, window)
        if last_error is not None:
            message += "：%s" % last_error
        return False, message, False

    log.info("已连接 elfldr，开始发送负载 %s", name)
    f = None
    stream = None
    try:
        sock.settimeout(20)
        f = open(path, "rb")
        magic = f.read(2)
        f.seek(0)
        stream = (gzip.GzipFile(fileobj=f, mode="rb")
                  if magic == b"\x1f\x8b" else f)
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            sock.sendall(chunk)
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
    except FileNotFoundError:
        return False, "负载文件不存在：%s" % name, True
    except OSError as exc:
        return False, "向 elfldr 发送负载失败：%s" % exc, True
    finally:
        if stream is not None and stream is not f:
            try:
                stream.close()
            except OSError:
                pass
        if f is not None:
            try:
                f.close()
            except OSError:
                pass
        try:
            sock.close()
        except OSError:
            pass
    return True, "", True


def send_payloads(cfg, target, keep_armed=False):
    names = list(cfg["payloads"])
    results = []
    suffix = "返回待机监控。" if keep_armed else "注入已关闭。"
    if not names:
        return results, "success", "破解成功；未配置自启动负载。" + suffix

    update_state(phase="sending_payloads", message="破解成功，正在等待 elfldr 并发送负载...")
    for index, name in enumerate(names):
        if STOP.is_set():
            results.append({"name": name, "ok": False, "error": "已停止，未发送"})
            for rest in names[index + 1:]:
                results.append({"name": rest, "ok": False, "error": "已停止，未发送"})
            return results, "partial", "已停止：负载未全部发送。" + suffix

        window = cfg["payload_wait"] if index == 0 else 5
        update_state(
            message="发送负载 (%d/%d)：%s" % (index + 1, len(names), name)
        )
        log.info("发送负载 %d/%d：%s", index + 1, len(names), name)
        ok, error, _connected = send_payload(name, target["ip"], window)
        results.append({"name": name, "ok": ok, "error": error or ""})
        if not ok:
            log.warning("负载 %s 发送失败：%s", name, error)
            for rest in names[index + 1:]:
                results.append({"name": rest, "ok": False, "error": "前一负载失败，未发送"})
            success_count = sum(1 for item in results if item["ok"])
            return (
                results,
                "partial",
                "负载发送失败（%d/%d 成功）。%s"
                % (success_count, len(names), suffix),
            )
        if index < len(names) - 1:
            interruptible_sleep(cfg["payload_delay"])

    if all(item["ok"] for item in results) and len(results) == len(names):
        return (
            results,
            "success",
            "破解成功，已发送 %d 个负载。%s" % (len(names), suffix),
        )
    return results, "partial", "部分负载未发送。" + suffix


def compute_payload_wait_seconds(cfg, exploit_elapsed=None, pre_elapsed=0.0):
    """Return the post-exploit wait, honoring the minimum total startup time.

    pre_elapsed is time the console was already given before this injection
    (the rest-mode wake settle window).  It counts toward payload_min_total so
    the settle wait and the payload wait are not added on top of each other.
    """
    configured = max(0.0, float(cfg.get("payload_start_delay", 0) or 0))
    minimum_total = max(0.0, float(cfg.get("payload_min_total", 0) or 0))
    if minimum_total <= 0:
        return configured
    elapsed = max(0.0, float(exploit_elapsed or 0.0)) + max(
        0.0, float(pre_elapsed or 0.0)
    )
    return max(configured, minimum_total - elapsed)


def wait_before_payloads(cfg, exploit_elapsed=None, pre_elapsed=0.0):
    """Give the PS5 user time to log in before an ELF can start its autoload.

    PLDMGR starts its autoload sequence as soon as it is launched.  On a cold
    boot the exploit can finish while the console is still on the user
    selection screen, so an ELF chain that needs the home screen is started too
    early.  Wait a configurable amount of time; the LuCI page can trigger the
    wait to end immediately.  Returns False when the service was stopped.
    """
    delay = compute_payload_wait_seconds(cfg, exploit_elapsed, pre_elapsed)
    if delay <= 0:
        return True

    try:
        os.unlink(PAYLOAD_NOW_PATH)
    except OSError:
        pass

    deadline = time.monotonic() + delay
    last_remaining = None
    if exploit_elapsed is None:
        timing = "破解耗时未知"
    else:
        timing = "本次破解耗时 %.1f 秒" % exploit_elapsed
    if pre_elapsed and pre_elapsed > 0:
        timing += " + 待机唤醒等待 %.0f 秒" % pre_elapsed
    log.info(
        "负载启动前等待 %.1f 秒（%s；最短累计启动时间 %.0f 秒），"
        "请先登录 PS5；也可在 LuCI 点击“立即发送负载”",
        delay, timing, float(cfg.get("payload_min_total", 0) or 0),
    )

    while True:
        if STOP.is_set():
            return False

        if os.path.exists(PAYLOAD_NOW_PATH):
            try:
                os.unlink(PAYLOAD_NOW_PATH)
            except OSError:
                pass
            log.info("收到手动发送负载请求，跳过剩余等待")
            return True

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break

        display = int(remaining + 0.999)
        if display != last_remaining:
            update_state(
                phase="payload_wait",
                message=(
                    "破解成功，等待 %d 秒后发送负载：请先在 PS5 上按 PS 键登录并"
                    "进入主界面；等待期间可点击“立即发送负载”跳过。" % display
                ),
            )
            last_remaining = display

        interruptible_sleep(min(1.0, remaining))

    log.info("负载启动前等待结束，开始发送负载")
    return True


# ---------------------------------------------------------------------------
# Standby monitoring
# ---------------------------------------------------------------------------

def run_standby(cfg):
    """Keep the service armed and only inject while the PS5 ports are closed.

    The loop is deliberately one-directional: an open pldmgr/elfldr port means
    "jailbroken, do nothing"; a closed port falls through to the ordinary
    online check and injection.  It never sends RAs while simply monitoring.
    """
    log.info(
        "待机监控模式：pldmgr=%d elfldr=%d 轮询=%.0fs",
        PLDMGR_PORT, ELFLOADER_PORT, STANDBY_POLL_INTERVAL,
    )
    next_inject = 0.0
    last_visible = None
    early_failures = 0
    cold_boot_pending = False
    seen_offline = False
    cold_boot_offline_logged = False
    standby_seen = False
    wake_settle_until = 0.0
    wake_settle_elapsed = 0.0

    def show(phase, message, **fields):
        nonlocal last_visible
        visible = (phase, message)
        changed = update_state_if_changed(
            phase=phase, message=message, **fields
        )
        if changed and visible != last_visible:
            log.info("%s", message)
        if visible != last_visible:
            last_visible = visible

    show("waiting_target", "待机监控：等待目标 PS5 上线...")

    while not STOP.is_set():
        # Cold-boot gate: after a kernel-stage (Relapse) failure, or after
        # repeated early failures, do not inject again until the PS5 has been
        # power-cycled (offline -> online) or the user confirmed the reboot
        # from LuCI (which removes the marker file).
        marker = read_cold_boot_marker()
        if marker is not None:
            cold_boot_pending = True
            try:
                probe_target, _unused = resolve_target(cfg)
            except TargetError:
                probe_target = None
            online = bool(
                probe_target is not None and ping_host(probe_target["ip"])
            )
            if not online:
                seen_offline = True
                if not cold_boot_offline_logged:
                    log.info("待机监控：PS5 已离线，等待重新上线以确认冷启动")
                    cold_boot_offline_logged = True
                show(
                    "needs_cold_boot",
                    "待机监控：%s（PS5 当前离线）" % cold_boot_message(marker),
                    needs_cold_boot=True,
                )
                interruptible_sleep(2.0)
                continue
            if not seen_offline:
                show(
                    "needs_cold_boot",
                    "待机监控：%s（等待 PS5 完全重启：离线后重新上线）"
                    % cold_boot_message(marker),
                    needs_cold_boot=True,
                )
                interruptible_sleep(2.0)
                continue
            log.info("待机监控：PS5 已离线并重新上线，冷启动完成，清除冷启动要求")
            clear_cold_boot_marker()
            cold_boot_pending = False
            seen_offline = False
            cold_boot_offline_logged = False
            early_failures = 0
            next_inject = 0.0
        elif cold_boot_pending:
            log.info("待机监控：冷启动要求已由用户确认，继续监控")
            update_state_if_changed(needs_cold_boot=False, failure_stage="")
            cold_boot_pending = False
            seen_offline = False
            cold_boot_offline_logged = False
            early_failures = 0
            next_inject = 0.0

        try:
            target, _unused = resolve_target(cfg)
        except TargetError as exc:
            log.error("目标解析失败：%s", exc)
            show(
                "standby",
                "待机监控：目标解析失败，稍后重试：%s" % exc,
                target_ip="", target_mac="",
            )
            interruptible_sleep(10.0)
            continue

        if target is None:
            show("waiting_target", "待机监控：等待目标 PS5 上线...")
            wake_settle_until = 0.0
            wake_settle_elapsed = 0.0
            try:
                target = wait_for_target(cfg)
            except StopRequested:
                finalize("stopped", "stopped", "已手动停止（待机监控阶段）。")
                log.info("待机监控阶段收到停止信号")
                return 0
            except TargetError as exc:
                log.error("目标解析失败：%s", exc)
                show(
                    "standby",
                    "待机监控：目标解析失败，稍后重试：%s" % exc,
                    target_ip="", target_mac="",
                )
                interruptible_sleep(10.0)
                continue

        update_state_if_changed(target_ip=target["ip"], target_mac=target["mac"])

        if STOP.is_set():
            break

        # Port presence is the primary standby signal.  This works even when
        # the PS5's IPv4 stack does not answer ICMP, and it never sends RA or
        # DHCPv6 traffic: a plain TCP connect-and-close is enough.
        pldmgr_open, elfldr_open = probe_standby_ports(target["ip"])
        if pldmgr_open or elfldr_open:
            port_text = (
                "pldmgr 端口 %d" % PLDMGR_PORT if pldmgr_open
                else "elfldr 端口 %d" % ELFLOADER_PORT
            )
            show("standby", "待机监控：%s 在线，暂停注入" % port_text)
            wake_settle_until = 0.0
            wake_settle_elapsed = 0.0
            interruptible_sleep(STANDBY_POLL_INTERVAL)
            continue

        if not ping_host(target["ip"]):
            show("waiting_target", "待机监控：等待目标 PS5 上线...")
            wake_settle_until = 0.0
            wake_settle_elapsed = 0.0
            interruptible_sleep(2.0)
            continue

        # Rest-mode gate (issue #2), opt-in via ddp_gate.  A console in rest
        # mode with "Stay Connected to the Internet" enabled answers ARP/ICMP
        # with its ports closed, so ping alone cannot tell it from a
        # booted-but-unexploited PS5.  DDP can: 620 Server Standby (or a
        # not-ready reply) means the console must not be injected.  "awake"
        # proceeds, and "unknown" (DDP/Remote Play unavailable) keeps the
        # legacy port/ping behaviour so a disabled discovery service never
        # blocks normal use.  When ddp_gate is off the probe is skipped
        # entirely and the original fast port/ping path is used.
        if cfg.get("ddp_gate"):
            ddp = probe_ddp_status(target["ip"])
        else:
            ddp = {"state": "disabled", "detail": "未启用 DDP 待机检测"}
        if ddp["state"] in ("standby", "not_ready"):
            standby_seen = True
            wake_settle_until = 0.0
            wake_settle_elapsed = 0.0
            show(
                "standby",
                "待机监控：PS5 处于%s（DDP %s），暂停注入"
                % (DDP_STATE_TEXT[ddp["state"]], ddp["detail"]),
            )
            interruptible_sleep(STANDBY_POLL_INTERVAL)
            continue

        now = time.monotonic()
        if standby_seen:
            # PS5 just left rest mode.  Wait for the system to settle and
            # re-check pldmgr/elfldr + DDP on every loop iteration (ports open
            # or DDP back to 620/not_ready keeps it in standby); only inject
            # once the settle window has passed with both ports still closed.
            if wake_settle_until <= 0.0:
                wake_settle_until = now + WAKE_SETTLE_SECONDS
                log.info(
                    "待机监控：PS5 已从待机唤醒，等待 %.0f 秒让系统就绪并复查端口/DDP",
                    WAKE_SETTLE_SECONDS,
                )
            if now < wake_settle_until:
                remaining = int(wake_settle_until - now + 0.999)
                show(
                    "standby",
                    "待机监控：PS5 已从待机唤醒，等待系统就绪（剩余 %d 秒），"
                    "就绪后复查端口再决定是否注入..." % remaining,
                )
                interruptible_sleep(
                    min(WAKE_SETTLE_POLL, max(0.5, wake_settle_until - now))
                )
                continue
            standby_seen = False
            wake_settle_until = 0.0
            wake_settle_elapsed = WAKE_SETTLE_SECONDS
            log.info("待机监控：待机唤醒稳定等待结束，端口仍未监听，开始注入")

        if now < next_inject:
            interruptible_sleep(min(1.0, max(0.0, next_inject - now)))
            continue

        if STOP.is_set():
            break
        show(
            "preparing",
            "端口 %d/%d 均未监听，准备注入..."
            % (PLDMGR_PORT, ELFLOADER_PORT),
        )
        log.info("待机监控：目标在线且端口均关闭，开始注入")
        result = inject(cfg, target, auto_disable=False)
        if result["stopped"]:
            finalize(
                "stopped", "stopped", "已手动停止（注入阶段）。",
                exploit_rc=result.get("rc"),
            )
            log.info("待机监控：注入阶段收到停止信号")
            return 0

        if not result["success"]:
            message = result.get("error") or "注入失败（退出码 %s）" % result.get("rc")
            stage = result.get("failure_stage") or "early"
            if stage == "relapse":
                marker = write_cold_boot_marker("relapse", message, target)
                log.error("待机监控：注入失败（内核阶段 Relapse）：%s", message)
                show(
                    "needs_cold_boot",
                    "注入失败（内核阶段），已停止注入；%s"
                    % cold_boot_message(marker),
                    exploit_rc=result.get("rc"),
                    failure_stage=stage,
                )
                seen_offline = False
                cold_boot_offline_logged = False
                cold_boot_pending = True
                interruptible_sleep(1.0)
                continue
            early_failures += 1
            if early_failures >= STANDBY_EARLY_RETRY_LIMIT:
                marker = write_cold_boot_marker(
                    "early",
                    "早期阶段连续 %d 次注入失败：%s" % (early_failures, message),
                    target,
                )
                log.error(
                    "待机监控：注入连续失败 %d 次，停止自动重试：%s",
                    early_failures, message,
                )
                show(
                    "needs_cold_boot",
                    "注入连续失败 %d 次，已停止注入；%s"
                    % (early_failures, cold_boot_message(marker)),
                    exploit_rc=result.get("rc"),
                    failure_stage=stage,
                )
                seen_offline = False
                cold_boot_offline_logged = False
                cold_boot_pending = True
                interruptible_sleep(1.0)
                continue
            log.error(
                "待机监控：注入失败（早期阶段，第 %d/%d 次）：%s",
                early_failures, STANDBY_EARLY_RETRY_LIMIT, message,
            )
            show(
                "cooldown",
                "注入失败（早期阶段，第 %d/%d 次），稍后重试：%s"
                % (early_failures, STANDBY_EARLY_RETRY_LIMIT, message),
                exploit_rc=result.get("rc"),
                failure_stage=stage,
            )
            next_inject = time.monotonic() + STANDBY_EARLY_RETRY_COOLDOWN
            interruptible_sleep(1.0)
            continue

        log.info("待机监控：注入成功")
        early_failures = 0
        settle_elapsed = wake_settle_elapsed
        wake_settle_elapsed = 0.0
        if STOP.is_set():
            finalize(
                "stopped", "stopped",
                "破解成功，但已收到停止请求；未发送负载。",
                exploit_rc=0,
            )
            return 0

        if cfg["payloads"]:
            if not wait_before_payloads(
                cfg, result.get("exploit_elapsed"), settle_elapsed
            ):
                finalize(
                    "stopped", "stopped",
                    "已手动停止（等待发送负载阶段）。",
                    exploit_rc=0, payloads=[],
                )
                log.info("待机监控：负载等待阶段收到停止信号")
                return 0
            payload_results, status, message = send_payloads(
                cfg, target, keep_armed=True
            )
            if STOP.is_set():
                finalize(
                    "stopped", "stopped", message,
                    exploit_rc=0, payloads=payload_results,
                )
                log.info("待机监控：负载阶段收到停止信号")
                return 0
            if status != "success":
                log.warning("待机监控：负载阶段未完全成功：%s", message)
            show(
                "standby", message,
                exploit_rc=0, payloads=payload_results,
                needs_cold_boot=False, failure_stage="",
            )
        else:
            show(
                "standby", "破解成功；未配置自启动负载。返回待机监控。",
                exploit_rc=0, payloads=[],
                needs_cold_boot=False, failure_stage="",
            )

        next_inject = time.monotonic() + STANDBY_SUCCESS_COOLDOWN
        interruptible_sleep(1.0)

    finalize("stopped", "stopped", "已停止待机监控。")
    log.info("待机监控结束")
    return 0


# ---------------------------------------------------------------------------
# Main flow
# ---------------------------------------------------------------------------

def run_daemon(cfg):
    update_state(
        iface=cfg["iface"],
        firmware=cfg["firmware"],
        target_ip=cfg["target_ip"],
        target_mac=cfg["target_mac"],
        timeout=cfg["timeout"],
        payloads=[],
    )
    log.info(
        "配置：iface=%s firmware=%s target_ip=%s target_mac=%s payloads=%s "
        "timeout=%s payload_start_delay=%s payload_min_total=%s "
        "pause_odhcpd=%s standby=%s ddp_gate=%s",
        cfg["iface"], cfg["firmware"], cfg["target_ip"] or "(自动)",
        cfg["target_mac"] or "(自动)", ", ".join(cfg["payloads"]) or "(无)",
        cfg["timeout"], cfg["payload_start_delay"], cfg["payload_min_total"],
        "yes" if cfg["pause_odhcpd"] else "no",
        "yes" if cfg["standby"] else "no",
        "yes" if cfg["ddp_gate"] else "no",
    )

    if cfg["standby"]:
        return run_standby(cfg)

    if not cold_boot_gate(cfg):
        finalize("stopped", "stopped", "已手动停止（等待冷启动阶段）。")
        log.info("等待冷启动阶段收到停止信号")
        return 0

    update_state(phase="waiting_target", message="等待目标 PS5 上线...")
    try:
        target = wait_for_target(cfg)
    except StopRequested:
        finalize("stopped", "stopped", "已手动停止（等待目标阶段，未开始注入）")
        log.info("等待目标阶段收到停止信号")
        return 0
    except TargetError as exc:
        log.error("目标解析失败：%s", exc)
        failed_to_disable = not disable_service()
        if failed_to_disable:
            update_state(auto_disable_failed=True)
        finalize(
            "failed", "failed", "目标解析失败：%s" % exc,
            auto_disable_failed=failed_to_disable,
        )
        return 1

    update_state(
        target_ip=target["ip"],
        target_mac=target["mac"],
        phase="preparing",
        message="已锁定目标 IP %s / MAC %s，准备注入..." % (target["ip"], target["mac"]),
    )
    log.info("目标锁定：IP=%s MAC=%s", target["ip"], target["mac"])

    result = inject(cfg, target)
    auto_disable_failed = bool(result.get("auto_disable_failed"))

    if result["stopped"]:
        message = "已手动停止（注入进程已终止）。"
        if auto_disable_failed:
            message += "警告：自动关闭 UCI enabled 失败。"
        finalize(
            "stopped", "stopped", message,
            exploit_rc=result.get("rc"),
            auto_disable_failed=auto_disable_failed,
        )
        log.info("注入阶段收到停止信号")
        return 0

    if not result["success"]:
        message = result.get("error") or "注入失败（退出码 %s）" % result.get("rc")
        stage = result.get("failure_stage") or "early"
        if stage == "relapse":
            marker = write_cold_boot_marker("relapse", message, target)
            message += "；" + cold_boot_message(marker)
        if auto_disable_failed:
            message += "；警告：自动关闭 UCI enabled 失败，请手动关闭"
        finalize(
            "failed", "failed", message,
            exploit_rc=result.get("rc"),
            auto_disable_failed=auto_disable_failed,
            failure_stage=stage,
        )
        log.error("注入失败：%s", message)
        return 1

    if STOP.is_set():
        message = "破解成功，但已收到停止请求：未发送负载。注入已关闭。"
        if auto_disable_failed:
            message += "警告：自动关闭 UCI enabled 失败，请手动关闭。"
        finalize(
            "stopped", "stopped", message,
            exploit_rc=0,
            auto_disable_failed=auto_disable_failed,
        )
        log.info("破解成功，但收到停止请求，跳过负载")
        return 0

    if not cfg["payloads"]:
        message = "破解成功；未配置自启动负载。注入已关闭。"
        if auto_disable_failed:
            message += "警告：自动关闭 UCI enabled 失败，请手动关闭。"
        finalize(
            "success", "success", message,
            exploit_rc=0,
            payloads=[],
            auto_disable_failed=auto_disable_failed,
            needs_cold_boot=False, failure_stage="",
        )
        log.info("破解成功，未配置负载")
        return 0

    if not wait_before_payloads(cfg, result.get("exploit_elapsed")):
        message = "破解成功，但已收到停止请求：未发送负载。注入已关闭。"
        if auto_disable_failed:
            message += "警告：自动关闭 UCI enabled 失败，请手动关闭。"
        finalize(
            "stopped", "stopped", message,
            exploit_rc=0,
            auto_disable_failed=auto_disable_failed,
            payloads=[],
        )
        log.info("负载等待阶段收到停止信号")
        return 0

    payload_results, status, message = send_payloads(cfg, target)
    if auto_disable_failed:
        message += " 警告：自动关闭 UCI enabled 失败，请手动关闭。"
    finalize(
        status, status, message,
        exploit_rc=0,
        payloads=payload_results,
        auto_disable_failed=auto_disable_failed,
        needs_cold_boot=False, failure_stage="",
    )
    log.info("负载阶段结束：status=%s", status)
    return 0 if status == "success" else 1


# ---------------------------------------------------------------------------
# Preflight check and diagnostic bundle (never performs an injection)
# ---------------------------------------------------------------------------

def _preflight_add(checks, name, ok, detail="", hint=""):
    checks.append({
        "name": name,
        "ok": bool(ok),
        "detail": detail,
        "hint": hint,
    })


def _daemon_pid_alive(pid_path):
    try:
        with open(pid_path, "r", encoding="ascii") as f:
            pid = int(f.read().strip())
        os.kill(pid, 0)
        return pid
    except (OSError, ValueError):
        return None


def _read_text(path, limit=200000):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""


def _run_capture(command, timeout=10):
    try:
        proc = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return "(执行失败：%s)" % exc
    return proc.stdout.decode("utf-8", "replace").strip()


def run_preflight():
    """Check router-side prerequisites without starting an injection."""
    checks = []
    now = int(time.time())

    error = raw_socket_permission_error()
    _preflight_add(
        checks, "raw socket (CAP_NET_RAW)", error is None,
        error or "可用",
        "" if error is None else "需要以 root 运行；受限环境请授予 NET_RAW",
    )

    cfg = None
    try:
        cfg = load_config(prefer_cli=True)
        validate_config(cfg)
        _preflight_add(
            checks, "UCI 配置", True,
            "iface=%s firmware=%s target_ip=%s target_mac=%s standby=%s ddp_gate=%s"
            % (cfg["iface"], cfg["firmware"], cfg["target_ip"] or "(自动)",
               cfg["target_mac"] or "(自动)", "yes" if cfg["standby"] else "no",
               "yes" if cfg["ddp_gate"] else "no"),
        )
    except ConfigError as exc:
        _preflight_add(checks, "UCI 配置", False, str(exc), "在页面上修正配置后再试")

    if cfg is not None:
        link_local = link_local_address(cfg["iface"])
        _preflight_add(
            checks, "接口 %s IPv6 link-local" % cfg["iface"], bool(link_local),
            link_local or "未找到 link-local 地址",
            "" if link_local else "确认接口存在且 IPv6 已启用",
        )
        for tool in ("ubus", "uci", "ping", "curl"):
            path = shutil.which(tool)
            _preflight_add(
                checks, "依赖 %s" % tool, bool(path), path or "未找到",
                "" if path else "安装缺失的依赖",
            )
        odhcpd_running = service_running("odhcpd")
        conflict = odhcpd_running and not cfg["pause_odhcpd"]
        _preflight_add(
            checks, "odhcpd 冲突", not conflict,
            "odhcpd %s，pause_odhcpd=%s"
            % ("运行中" if odhcpd_running else "未运行",
               "1" if cfg["pause_odhcpd"] else "0"),
            "建议开启“注入时暂停 odhcpd”，否则 RA/DHCPv6 会互相竞争"
            if conflict else "",
        )
        missing = [
            name for name in cfg["payloads"]
            if not os.path.isfile(os.path.join(PAYLOAD_DIR, name))
        ]
        _preflight_add(
            checks, "自启动负载", not missing,
            ("缺失：%s" % ", ".join(missing)) if missing
            else (", ".join(cfg["payloads"]) or "(无)"),
            "重新上传缺失的负载文件" if missing else "",
        )
        try:
            target, _unused = resolve_target(cfg)
        except TargetError as exc:
            target = None
            _preflight_add(
                checks, "目标解析", False, str(exc),
                "检查目标 IP/MAC 是否一致",
            )
        else:
            if target is None:
                _preflight_add(
                    checks, "目标解析", False,
                    "ARP/租约中未找到目标 %s / %s"
                    % (cfg["target_ip"] or "(自动)", cfg["target_mac"] or "(自动)"),
                    "确认 PS5 已开机并与路由器在同一二层网络",
                )
            else:
                _preflight_add(
                    checks, "目标解析", True,
                    "IP %s / MAC %s" % (target["ip"], target["mac"]),
                )
                online = ping_host(target["ip"])
                _preflight_add(
                    checks, "目标可达 (ping)", online,
                    "在线" if online else "ping 无响应",
                )
                pldmgr_open, elfldr_open = probe_standby_ports(target["ip"])
                busy = pldmgr_open or elfldr_open
                _preflight_add(
                    checks, "PS5 端口 %d/%d" % (PLDMGR_PORT, ELFLOADER_PORT),
                    True,
                    "pldmgr=%s elfldr=%s%s"
                    % ("开放" if pldmgr_open else "关闭",
                       "开放" if elfldr_open else "关闭",
                       "（PS5 已越狱，待机模式下会暂停注入）" if busy else ""),
                )
                if cfg["ddp_gate"]:
                    ddp = probe_ddp_status(target["ip"])
                    ddp_ok = ddp["state"] in ("awake", "unknown")
                    if ddp["state"] == "standby":
                        ddp_hint = (
                            "PS5 处于待机状态（保持网络连接时仍会应答 ping）；"
                            "待机监控会暂停注入，开机后自动继续"
                        )
                    elif ddp["state"] == "not_ready":
                        ddp_hint = "PS5 未就绪（可能停在“上次未正常关机”提示界面），请在 PS5 上处理后重启"
                    elif ddp["state"] == "unknown":
                        ddp_hint = (
                            "无 DDP 回复：可能已关机、待机且未保持网络，或 DDP 服务不可用；"
                            "待机监控将沿用端口/ping 判断"
                        )
                    else:
                        ddp_hint = ""
                    _preflight_add(
                        checks, "DDP 状态 (UDP %d)" % DDP_PORT, ddp_ok,
                        "%s · %s" % (DDP_STATE_TEXT[ddp["state"]], ddp["detail"]),
                        ddp_hint,
                    )
                else:
                    _preflight_add(
                        checks, "DDP 待机检测 (UDP %d)" % DDP_PORT, True,
                        "已关闭（遵循旧行为，不探测 DDP）",
                        "PS5 开启了“保持网络连接”时建议开启，避免待机时被误注入",
                    )
        marker = read_cold_boot_marker()
        _preflight_add(
            checks, "冷启动要求", marker is None,
            cold_boot_message(marker) if marker is not None else "无",
            "重启 PS5，或点击页面上的“已重启”按钮"
            if marker is not None else "",
        )
        try:
            os.makedirs(STATE_DIR, exist_ok=True)
            probe = os.path.join(STATE_DIR, ".preflight")
            with open(probe, "w", encoding="ascii") as f:
                f.write("ok\n")
            os.unlink(probe)
            _preflight_add(checks, "状态目录 %s" % STATE_DIR, True, "可写")
        except OSError as exc:
            _preflight_add(checks, "状态目录 %s" % STATE_DIR, False, str(exc))

    other_pid = _daemon_pid_alive("/tmp/ps5blu-test/pid")
    if other_pid:
        _preflight_add(
            checks, "测试版守护进程", False,
            "ps5blu-test 正在运行 (pid %d)" % other_pid,
            "先关闭测试版开关，再开启正式版",
        )
    else:
        _preflight_add(checks, "测试版守护进程", True, "未运行")

    return {
        "ok": all(item["ok"] for item in checks),
        "checks": checks,
        "timestamp": now,
        "plugin_version": _read_text(os.path.join(BASE_DIR, "version")).strip(),
    }


def _sanitize_macs(text):
    def _mask(match):
        parts = match.group(0).replace("-", ":").split(":")
        return ":".join(parts[:3] + ["xx", "xx", "xx"])
    return re.sub(r"(?i)\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}\b", _mask, text)


def run_diagnostics():
    """Write a sanitized diagnostic bundle to /www and return its URL."""
    ts = int(time.time())
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(ts))
    lines = []

    def section(title, body=""):
        lines.append("")
        lines.append("===== %s =====" % title)
        if body:
            lines.append(str(body).rstrip())

    version = _read_text(os.path.join(BASE_DIR, "version")).strip()
    upstream_raw = _read_text(os.path.join(BASE_DIR, "upstream.json"))
    try:
        upstream = json.loads(upstream_raw) if upstream_raw else {}
    except ValueError:
        upstream = {}
    pid = _daemon_pid_alive(PID_PATH)

    section("生成时间", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)))
    section("插件版本", version or "(未知)")
    section(
        "内置上游快照",
        "%s @ %s (%s)"
        % (upstream.get("repo", "?"), upstream.get("commit", "?"),
           upstream.get("tag") or "no tag"),
    )
    section("内核", _run_capture(["uname", "-a"]))
    section("系统版本", _read_text("/etc/openwrt_release").strip())
    section("守护进程", ("运行中 (pid %d)" % pid) if pid else "未运行")
    section("状态文件", _read_text(STATE_PATH).strip() or "(无)")
    section("冷启动标记", _read_text(COLD_BOOT_MARKER_PATH).strip() or "(无)")
    section("UCI 配置 ps5blu", _run_capture(["uci", "show", "ps5blu"]))

    try:
        cfg = load_config(prefer_cli=True)
    except ConfigError as exc:
        cfg = None
        section("UCI 配置解析", "失败：%s" % exc)
    if cfg is not None:
        iface = cfg["iface"]
        section(
            "接口 %s IPv6 地址" % iface,
            _run_capture(["ip", "-6", "addr", "show", "dev", iface])
            or _read_text("/proc/net/if_inet6").strip(),
        )
        section(
            "邻居表",
            _run_capture(["ip", "neigh", "show"])
            or _read_text("/proc/net/arp").strip(),
        )
        section("接口链路", _run_capture(["ip", "link", "show", "dev", iface]))
        odhcpd_pid = _run_capture(["pidof", "odhcpd"])
        section("odhcpd", ("运行中 (pid %s)" % odhcpd_pid) if odhcpd_pid else "未运行")
        section("防火墙 nftables", _run_capture(["nft", "list", "ruleset"])[:6000])
        section("防火墙 uci", _run_capture(["uci", "show", "firewall"])[:4000])
        try:
            target, _unused = resolve_target(cfg)
        except TargetError as exc:
            target = None
            section("目标解析", "失败：%s" % exc)
        if target:
            section("目标解析", "IP %s / MAC %s" % (target["ip"], target["mac"]))
            section("目标 ping", "在线" if ping_host(target["ip"]) else "无响应")
            pldmgr_open, elfldr_open = probe_standby_ports(target["ip"])
            section(
                "目标端口",
                "pldmgr=%d %s, elfldr=%d %s"
                % (PLDMGR_PORT, "开放" if pldmgr_open else "关闭",
                   ELFLOADER_PORT, "开放" if elfldr_open else "关闭"),
            )
            ddp = probe_ddp_status(target["ip"])
            section(
                "DDP 状态 (UDP %d)" % DDP_PORT,
                "%s · %s%s"
                % (DDP_STATE_TEXT[ddp["state"]], ddp["detail"],
                   "" if cfg.get("ddp_gate") else "（DDP 待机检测未启用）"),
            )
        elif target is None:
            section("目标解析", "未找到目标")
        section("日志（最后 32KB）", _read_text(LOG_PATH)[-32768:])

    text = _sanitize_macs("\n".join(lines) + "\n")
    filename = "ps5blu-diag-%s.txt" % stamp
    written = None
    for path in (os.path.join("/www", filename),
                 os.path.join(STATE_DIR, filename)):
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            written = path
            break
        except OSError:
            continue
    if written is None:
        return {"ok": False, "error": "无法写入诊断文件"}
    if written.startswith("/www/"):
        try:
            names = sorted(
                name for name in os.listdir("/www")
                if name.startswith("ps5blu-diag-") and name.endswith(".txt")
            )
            for name in names[:-2]:
                try:
                    os.unlink(os.path.join("/www", name))
                except OSError:
                    pass
        except OSError:
            pass
    url = ("/" + filename) if written.startswith("/www/") else ""
    return {
        "ok": True,
        "file": written,
        "url": url,
        "size": len(text.encode("utf-8")),
        "sections": [line for line in lines if line.startswith("=====")],
        "preview": text[:1500],
    }


def main():
    if "--preflight" in sys.argv[1:]:
        logging.getLogger().addHandler(logging.NullHandler())
        os.makedirs(STATE_DIR, exist_ok=True)
        print(json.dumps(run_preflight(), ensure_ascii=False, indent=2))
        return 0
    if "--diagnostics" in sys.argv[1:]:
        logging.getLogger().addHandler(logging.NullHandler())
        os.makedirs(STATE_DIR, exist_ok=True)
        print(json.dumps(run_diagnostics(), ensure_ascii=False, indent=2))
        return 0
    os.makedirs(STATE_DIR, exist_ok=True)
    setup_logging()
    signal.signal(signal.SIGTERM, stop_signal)
    signal.signal(signal.SIGINT, stop_signal)
    try:
        os.chdir(BASE_DIR)
    except OSError as exc:
        log.error("无法进入 %s：%s", BASE_DIR, exc)
        return 1
    write_pid()
    initialize_state()
    permission_error = raw_socket_permission_error()
    if permission_error:
        log.error("权限检查失败：%s", permission_error)
        failed_to_disable = not disable_service()
        finalize(
            "failed", "failed", "无法使用 raw socket，请查看详情。",
            detail=permission_error,
            auto_disable_failed=failed_to_disable,
        )
        return 1
    try:
        cfg = load_config()
        set_verbose(cfg["verbose"])
        validate_config(cfg)
        return run_daemon(cfg)
    except ConfigError as exc:
        log.error("配置错误：%s", exc)
        failed_to_disable = not disable_service()
        finalize(
            "failed", "failed", "配置错误：%s" % exc,
            detail=str(exc),
            auto_disable_failed=failed_to_disable,
        )
        return 2
    except StopRequested:
        finalize("stopped", "stopped", "已手动停止。")
        return 0
    except Exception as exc:  # noqa: BLE001 - keep the service from hanging armed
        log.exception("守护进程未处理的异常")
        failed_to_disable = not disable_service()
        finalize(
            "failed", "failed", "内部错误：%s" % exc,
            detail=str(exc),
            auto_disable_failed=failed_to_disable,
        )
        return 1
    finally:
        remove_pid()
        log.info("PS5 Blu-Point daemon 退出")


if __name__ == "__main__":
    sys.exit(main())
