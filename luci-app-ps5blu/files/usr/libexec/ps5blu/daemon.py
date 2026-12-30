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
WAIT_TARGET_LOG_INTERVAL = 60.0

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


def load_config():
    raw = ubus_call("get", {"config": CONFIG_NAME})
    if not isinstance(raw, dict) or not isinstance(raw.get("values"), dict):
        raise ConfigError("无法读取 UCI 配置 ps5blu")
    main = raw["values"].get("main")
    if not isinstance(main, dict):
        raise ConfigError("UCI 配置 ps5blu 缺少 main 段")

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


def compute_payload_wait_seconds(cfg, exploit_elapsed=None):
    """Return the post-exploit wait, honoring the minimum total startup time."""
    configured = max(0.0, float(cfg.get("payload_start_delay", 0) or 0))
    minimum_total = max(0.0, float(cfg.get("payload_min_total", 0) or 0))
    if minimum_total <= 0:
        return configured
    elapsed = max(0.0, float(exploit_elapsed or 0.0))
    return max(configured, minimum_total - elapsed)


def wait_before_payloads(cfg, exploit_elapsed=None):
    """Give the PS5 user time to log in before an ELF can start its autoload.

    PLDMGR starts its autoload sequence as soon as it is launched.  On a cold
    boot the exploit can finish while the console is still on the user
    selection screen, so an ELF chain that needs the home screen is started too
    early.  Wait a configurable amount of time; the LuCI page can trigger the
    wait to end immediately.  Returns False when the service was stopped.
    """
    delay = compute_payload_wait_seconds(cfg, exploit_elapsed)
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
            interruptible_sleep(STANDBY_POLL_INTERVAL)
            continue

        if not ping_host(target["ip"]):
            show("waiting_target", "待机监控：等待目标 PS5 上线...")
            interruptible_sleep(2.0)
            continue

        now = time.monotonic()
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
            log.error("待机监控：注入失败：%s", message)
            show(
                "cooldown", "注入失败，稍后重试：%s" % message,
                exploit_rc=result.get("rc"),
            )
            next_inject = time.monotonic() + STANDBY_FAILURE_COOLDOWN
            interruptible_sleep(1.0)
            continue

        log.info("待机监控：注入成功")
        if STOP.is_set():
            finalize(
                "stopped", "stopped",
                "破解成功，但已收到停止请求；未发送负载。",
                exploit_rc=0,
            )
            return 0

        if cfg["payloads"]:
            if not wait_before_payloads(cfg, result.get("exploit_elapsed")):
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
            )
        else:
            show(
                "standby", "破解成功；未配置自启动负载。返回待机监控。",
                exploit_rc=0, payloads=[],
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
        "pause_odhcpd=%s standby=%s",
        cfg["iface"], cfg["firmware"], cfg["target_ip"] or "(自动)",
        cfg["target_mac"] or "(自动)", ", ".join(cfg["payloads"]) or "(无)",
        cfg["timeout"], cfg["payload_start_delay"], cfg["payload_min_total"],
        "yes" if cfg["pause_odhcpd"] else "no",
        "yes" if cfg["standby"] else "no",
    )

    if cfg["standby"]:
        return run_standby(cfg)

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
        if auto_disable_failed:
            message += "；警告：自动关闭 UCI enabled 失败，请手动关闭"
        finalize(
            "failed", "failed", message,
            exploit_rc=result.get("rc"),
            auto_disable_failed=auto_disable_failed,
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
    )
    log.info("负载阶段结束：status=%s", status)
    return 0 if status == "success" else 1


def main():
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
