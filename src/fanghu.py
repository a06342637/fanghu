#!/usr/bin/env python3
"""Root-owned, isolated OpenSSH authentication protection. Python 3.6+; no shell eval."""
import argparse
import contextlib
import datetime
import fcntl
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True

VERSION = "1.1.0"
BASE = Path("/etc/fanghu")
CFG = BASE / "fail2ban"
DATA = Path("/var/lib/fanghu")
LOG = Path("/var/lib/fanghu-logs")
RUN = Path("/run/fanghu")
LIB = Path("/usr/local/lib/fanghu")
BACKUP = Path("/var/backups/fanghu")
MANIFEST = DATA / "install.json"
ENGINE = LIB / "fanghu.py"
CONTROL = LIB / "console.py"
LAUNCHER = Path("/usr/local/bin/fanghu")
SOCKET = RUN / "fail2ban.sock"
JAIL = "fanghu-sshd"
FINDTIME = 600
BANTIME = 172800
MAXRETRY = 3
SSH_BLOCK = "# BEGIN FANGHU MANAGED INCLUDE\nInclude /etc/fanghu/sshd.conf\n# END FANGHU MANAGED INCLUDE\n"
SAFE_ENV = dict(os.environ, PATH="/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin", LC_ALL="C", PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1")
_control = None


class Error(Exception):
    pass


def control():
    global _control
    if _control is None:
        spec = importlib.util.spec_from_file_location("fanghu_console", Path(__file__).with_name("console.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _control = module
    return _control


def note(kind, detail, ip="", store=True):
    # Audit failure must not undo an IP DROP rule that already succeeded.
    try:
        control().audit(sys.modules[__name__], kind, detail, ip, store=store)
    except (Error, OSError, ValueError, sqlite3.Error):
        print("中文审计记录暂时不可用，请检查磁盘和日志权限。", file=sys.stderr)


def run(args, check=True, input_text=None, timeout=45):
    try:
        result = subprocess.run([str(a) for a in args], input=input_text,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                universal_newlines=True, env=SAFE_ENV, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Error("执行命令失败：{}：{}".format(args[0], exc))
    if check and result.returncode:
        raise Error("命令失败：{}\n{}".format(" ".join(map(str, args)),
                    (result.stderr or result.stdout).strip()[-3000:]))
    return result


def executable(name):
    result = shutil.which(name, path=SAFE_ENV["PATH"])
    if not result:
        raise Error("缺少必要程序：{}".format(name))
    return result


def trusted_dir(path, mode=0o700):
    path = Path(path)
    # Check every parent before touching files, including root-owned symlinks.
    for parent in reversed([path] + list(path.parents)):
        if parent.exists() or parent.is_symlink():
            st = parent.lstat()
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
                raise Error("目录不安全（必须由 root 管理且不可由其他用户写入）：{}".format(parent))
        else:
            parent.mkdir(mode=mode if parent == path else 0o755)
    os.chmod(str(path), mode)


def safe_file(path, must_exist=False):
    path = Path(path)
    if path.exists() or path.is_symlink():
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise Error("文件不安全（必须是 root 所有的普通文件）：{}".format(path))
    elif must_exist:
        raise Error("文件不存在：{}".format(path))


def atomic_write(path, content, mode=0o600):
    path = Path(path)
    trusted_dir(path.parent, 0o755 if path.parent in (Path("/usr/local/bin"), Path("/etc/ssh"), Path("/etc/init.d"), Path("/etc/logrotate.d"), Path("/etc/systemd/system")) else 0o700)
    safe_file(path)
    payload = content.encode("utf-8") if isinstance(content, str) else content
    fd, temporary = tempfile.mkstemp(prefix=".fanghu-", dir=str(path.parent))
    try:
        os.fchmod(fd, mode)
        if path.exists():
            os.fchown(fd, 0, path.stat().st_gid)
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, str(path))
        if shutil.which("restorecon", path=SAFE_ENV["PATH"]):
            run(["restorecon", str(path)], check=False)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


@contextlib.contextmanager
def lock(name):
    trusted_dir(RUN)
    target = RUN / name
    fd = os.open(str(target), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        st = os.fstat(fd)
        if st.st_uid != 0 or not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077:
            raise Error("锁文件权限不安全")
        deadline = time.monotonic() + (20 if name == "firewall.lock" else 0)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise Error("另一个操作正在运行，请稍后重试")
                time.sleep(0.05)
        yield
    finally:
        os.close(fd)


def read_manifest(required=True):
    safe_file(MANIFEST)
    if not MANIFEST.exists():
        if required:
            raise Error("尚未安装 fanghu")
        return None
    try:
        value = json.loads(MANIFEST.read_text(encoding="utf-8"))
        if value.get("owner") != "fanghu" or value.get("schema") != 1:
            raise ValueError("不是受支持的安装记录")
        if value.get("firewall") not in ("nftables", "iptables") or value.get("service") not in ("systemd", "openrc") or value.get("backend") not in ("systemd", "polling"):
            raise ValueError("后端类型无效")
        if not isinstance(value.get("allow"), list) or not value["allow"]:
            raise ValueError("白名单无效")
        for item in value["allow"]:
            address(item, True)
        ssh_path = value.get("ssh_config")
        if not isinstance(ssh_path, str) or not Path(ssh_path).is_absolute() or any(c in ssh_path for c in "\n\r"):
            raise ValueError("SSH 配置路径无效")
        return value
    except (ValueError, KeyError) as exc:
        raise Error("安装记录损坏：{}".format(exc))


def save_manifest(value):
    atomic_write(MANIFEST, json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def address(value, network=False):
    if not isinstance(value, str) or len(value) > 64 or re.search(r"[^0-9a-fA-F:./]", value):
        raise Error("IP/CIDR 格式不合法")
    try:
        parsed = ipaddress.ip_network(value, strict=False) if network else ipaddress.ip_address(value)
        if not network and isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped:
            parsed = parsed.ipv4_mapped
        return parsed
    except ValueError:
        raise Error("IP/CIDR 格式不合法：{}".format(value))


def ignored(ip, manifest):
    return any(ip in address(net, True) for net in manifest["allow"] if ip.version == address(net, True).version)


def client(*args, **kwargs):
    return run([executable("fail2ban-client"), "-c", CFG, "-s", SOCKET] + list(args), **kwargs)


class Service:
    def __init__(self, kind=None):
        self.kind = kind or ("systemd" if Path("/run/systemd/system").is_dir() else "openrc" if shutil.which("rc-service", path=SAFE_ENV["PATH"]) else None)
        if self.kind not in ("systemd", "openrc"):
            raise Error("需要正在运行的 systemd 或 OpenRC；容器请通过测试工具验证")

    def active(self, name):
        command = ["systemctl", "is-active", "--quiet", name] if self.kind == "systemd" else ["rc-service", name, "status"]
        return run(command, check=False).returncode == 0

    def enabled(self, name):
        if self.kind == "systemd":
            return run(["systemctl", "is-enabled", "--quiet", name], check=False).returncode == 0
        return Path("/etc/runlevels/default/" + name).is_symlink()

    def command(self, operation, name="fanghu"):
        if self.kind == "systemd":
            run(["systemctl", operation, name], timeout=90)
        elif operation in ("enable", "disable"):
            run(["rc-update", "add" if operation == "enable" else "del", name, "default"])
        else:
            run(["rc-service", name, operation], timeout=90)

    def refresh(self):
        if self.kind == "systemd":
            run(["systemctl", "daemon-reload"])

    def ssh_name(self):
        for name in ("ssh", "sshd"):
            if self.active(name):
                return name
        raise Error("没有正在运行的 OpenSSH 服务；请先正常配置并启动 SSH")


def nft_description():
    result = run([executable("nft"), "-j", "list", "table", "inet", "fanghu"], check=False)
    if result.returncode:
        # Do not confuse a permissions/kernel error with an absent table.
        probe = run([executable("nft"), "-j", "list", "tables"], check=False)
        if probe.returncode:
            raise Error("无法操作 nftables：" + probe.stderr.strip())
        return None
    try:
        objects = json.loads(result.stdout)["nftables"]
        chains, sets, rules = [], [], []
        for obj in objects:
            if "chain" in obj:
                chain = obj["chain"]
                if chain.get("type") != "filter" or chain.get("hook") != "input" or chain.get("prio") != -10 or chain.get("policy") != "accept":
                    raise ValueError("链的挂载点已改变")
                chains.append(chain["name"])
            elif "set" in obj:
                entry = obj["set"]
                if entry.get("type") != {"ban4": "ipv4_addr", "ban6": "ipv6_addr"}.get(entry["name"]):
                    raise ValueError("地址集合类型已改变")
                sets.append(entry["name"])
            elif "rule" in obj:
                rule = obj["rule"]
                marker = rule.get("comment")
                family = {"fanghu-managed-ipv4": "ip", "fanghu-managed-ipv6": "ip6"}.get(marker)
                target = {"ip": "@ban4", "ip6": "@ban6"}.get(family)
                expected = [{"match": {"op": "==", "left": {"payload": {"protocol": family, "field": "saddr"}}, "right": target}}, {"drop": None}]
                if rule.get("chain") != "fanghu_input" or rule.get("expr") != expected:
                    raise ValueError("阻断规则已改变")
                rules.append(marker)
            elif not any(k in obj for k in ("metainfo", "table", "element")):
                raise ValueError("存在未知对象")
        if chains != ["fanghu_input"] or sorted(sets) != ["ban4", "ban6"] or sorted(rules) != ["fanghu-managed-ipv4", "fanghu-managed-ipv6"]:
            raise ValueError("专属表中存在其他规则或对象")
        return objects
    except (ValueError, KeyError, TypeError):
        raise Error("inet fanghu 表与本工具规则不符，拒绝修改或删除")


def iptables_tool(version):
    return executable("iptables" if version == 4 else "ip6tables")


def iptables_chain(version, required=False):
    tool = iptables_tool(version)
    chain = "FANGHU" + str(version)
    result = run([tool, "-w", "5", "-S", chain], check=False)
    if result.returncode:
        run([tool, "-w", "5", "-S", "INPUT"])
        if required:
            raise Error("缺少防火墙链：" + chain)
        return False
    for line in result.stdout.splitlines():
        if line.startswith("-N " + chain):
            continue
        if not line.startswith("-A " + chain + " -s ") or "--comment fanghu-ban" not in line or not line.endswith(" -j DROP"):
            raise Error("{} 包含非本工具规则，拒绝清理".format(chain))
    return True


def firewall(operation, value=None, duration=None, emit_event=True, restored=False):
    manifest = read_manifest()
    with lock("firewall.lock"):
        backend = manifest["firewall"]
        ip = address(value) if value is not None else None
        if operation == "ban" and (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ignored(ip, manifest)):
            raise Error("拒绝封禁回环、未指定、多播或白名单地址")
        if backend == "nftables":
            present = nft_description()
            if operation == "prepare":
                if not present:
                    run([executable("nft"), "-f", "-"], input_text=(
                        "add table inet fanghu\n"
                        "add set inet fanghu ban4 { type ipv4_addr; }\n"
                        "add set inet fanghu ban6 { type ipv6_addr; }\n"
                        "add chain inet fanghu fanghu_input { type filter hook input priority -10; policy accept; }\n"
                        'add rule inet fanghu fanghu_input ip saddr @ban4 drop comment "fanghu-managed-ipv4"\n'
                        'add rule inet fanghu fanghu_input ip6 saddr @ban6 drop comment "fanghu-managed-ipv6"\n'))
            elif operation == "stop":
                if present:
                    run([executable("nft"), "delete", "table", "inet", "fanghu"])
            elif operation == "check":
                if not present:
                    raise Error("防火墙专属表未加载")
            elif operation == "flush":
                if present:
                    run([executable("nft"), "-f", "-"], input_text="flush set inet fanghu ban4\nflush set inet fanghu ban6\n")
            elif operation in ("ban", "unban"):
                if not present:
                    if operation == "unban":
                        return
                    raise Error("防火墙专属表未加载")
                target = "ban" + str(ip.version)
                verb = "add" if operation == "ban" else "delete"
                result = run([executable("nft"), verb, "element", "inet", "fanghu", target, "{", str(ip), "}"], check=False)
                if result.returncode and not ((operation == "ban" and "File exists" in result.stderr) or (operation == "unban" and "No such file" in result.stderr)):
                    raise Error("封禁规则更新失败：" + result.stderr.strip())
        elif backend == "iptables":
            versions = (ip.version,) if ip else (4, 6)
            for version in versions:
                tool, chain = iptables_tool(version), "FANGHU" + str(version)
                present = iptables_chain(version)
                jump = ["INPUT", "-m", "comment", "--comment", "fanghu-managed", "-j", chain]
                linked = present and run([tool, "-w", "5", "-C"] + jump, check=False).returncode == 0
                if operation == "prepare":
                    if not present:
                        run([tool, "-w", "5", "-N", chain])
                    if not linked:
                        run([tool, "-w", "5", "-I", "INPUT", "1"] + jump[1:])
                    else:
                        input_rules = [line for line in run([tool, "-w", "5", "-S", "INPUT"]).stdout.splitlines() if line.startswith("-A INPUT ")]
                        if not input_rules or input_rules[0] != "-A " + " ".join(jump):
                            run([tool, "-w", "5", "-D"] + jump)
                            run([tool, "-w", "5", "-I", "INPUT", "1"] + jump[1:])
                elif operation == "check":
                    if not linked:
                        raise Error("防火墙链未加载：" + chain)
                    input_rules = [line for line in run([tool, "-w", "5", "-S", "INPUT"]).stdout.splitlines() if line.startswith("-A INPUT ")]
                    if not input_rules or input_rules[0] != "-A " + " ".join(jump):
                        raise Error("本工具链前存在其他 INPUT 规则，可能绕过封禁：" + chain)
                elif operation == "stop":
                    if present:
                        if linked:
                            run([tool, "-w", "5", "-D"] + jump)
                        run([tool, "-w", "5", "-F", chain])
                        run([tool, "-w", "5", "-X", chain])
                elif operation == "flush":
                    if present:
                        run([tool, "-w", "5", "-F", chain])
                elif operation in ("ban", "unban"):
                    if not present:
                        if operation == "unban":
                            continue
                        raise Error("防火墙链未加载：" + chain)
                    rule = [chain, "-s", str(ip), "-m", "comment", "--comment", "fanghu-ban", "-j", "DROP"]
                    exists = run([tool, "-w", "5", "-C"] + rule, check=False).returncode == 0
                    if operation == "ban" and not exists:
                        run([tool, "-w", "5", "-A"] + rule)
                    elif operation == "unban" and exists:
                        run([tool, "-w", "5", "-D"] + rule)
        else:
            raise Error("未知防火墙后端")
    if emit_event and operation == "ban":
        seconds = BANTIME if duration is None else int(duration)
        if restored:
            note("恢复封禁", "已恢复未到期的 IP 封禁，原到期时间继续有效", str(ip))
        else:
            note("封禁", "已封禁全部入站访问，封禁时长 {} 秒，到期自动解除".format(seconds), str(ip))
    elif emit_event and operation == "unban":
        note("解封", "已解除本工具的 IP 封禁", str(ip))


def choose_firewall(requested, existing):
    if existing:
        if requested != "auto" and requested != existing["firewall"]:
            raise Error("已有安装不能直接切换防火墙后端；请先卸载")
        return existing["firewall"]
    if requested in ("auto", "nftables") and shutil.which("nft", path=SAFE_ENV["PATH"]):
        result = run(["nft", "-j", "list", "tables"], check=False)
        if result.returncode == 0:
            objects = json.loads(result.stdout)["nftables"]
            if any(o.get("table", {}).get("name") == "fanghu" and o["table"].get("family") == "inet" for o in objects):
                raise Error("已存在 inet fanghu 表，拒绝接管")
            return "nftables"
    if requested == "nftables":
        raise Error("nftables 不可用")
    for version in (4, 6):
        if iptables_chain(version):
            raise Error("已存在 FANGHU{} 链，拒绝接管".format(version))
    return "iptables"


def log_backend(explicit, existing):
    if explicit:
        path = Path(explicit)
        if not path.is_absolute() or any(c in str(path) for c in "\n\r%"):
            raise Error("日志路径必须是无特殊配置字符的绝对路径")
        safe_file(path, True)
        return "polling", str(path)
    if existing:
        return existing["backend"], existing.get("logpath")
    try:
        if Path("/run/systemd/system").is_dir() and importlib.util.find_spec("systemd.journal"):
            return "systemd", None
    except (ImportError, ValueError):
        pass
    for path in ("/var/log/auth.log", "/var/log/secure", "/var/log/messages"):
        candidate = Path(path)
        if candidate.is_file():
            safe_file(candidate, True)
            with candidate.open("rb") as stream:
                stream.seek(max(0, candidate.stat().st_size - 262144))
                tail = stream.read(262144).decode("utf-8", errors="replace")
            if "sshd" in tail:
                return "polling", path
    raise Error("找不到可靠的 SSH 认证日志；请启用认证日志，或使用 --logpath 指定 root 所有的日志文件")


def config_text(manifest):
    log_line = "" if manifest["backend"] == "systemd" else "logpath = {} tail\n".format(manifest["logpath"])
    return ("[DEFAULT]\nignoreip = {}\nusedns = no\nallowipv6 = yes\n"
            "[{}]\nenabled = true\nfilter = fanghu-auth\nbackend = {}\n{}"
            "maxretry = 3\nfindtime = 600\nbantime = 172800\n"
            "bantime.increment = false\naction = fanghu-firewall\n".format(
                " ".join(manifest["allow"]), JAIL, manifest["backend"], log_line))


def templates(manifest):
    python = executable("python3")
    f2b_server, f2b_client = executable("fail2ban-server"), executable("fail2ban-client")
    command = "{} {} firewall".format(python, ENGINE)
    # Password-only final sshd messages: never count PAM/invalid-user/disconnect duplicates.
    filter_text = ("[INCLUDES]\nbefore = common.conf\n[DEFAULT]\n_daemon = sshd(?:-session)?\n"
                   "[Definition]\nfailregex = ^%(__prefix_line)sFailed (?:pass[w]ord|keyboard-interactive(?:/pam)?) for .+ from <HOST> port \\d+(?: ssh\\d+)?(?: \\[preauth\\])?\\s*$\n"
                   "ignoreregex =\nmaxlines = 1\njournalmatch = _SYSTEMD_UNIT=ssh.service + _SYSTEMD_UNIT=sshd.service + _COMM=sshd + _COMM=sshd-session\n")
    action_text = ("[Definition]\nactionstart = {0} prepare\nactionstop = {0} stop\n"
                   "actioncheck = {0} check\nactionflush = {0} flush\n"
                   "actionban = {0} ban <ip> <bantime> <restored>\nactionunban = {0} unban <ip>\n"
                   "[Init]\nactionstart_on_demand = false\ntimeout = 30\n".format(command))
    main_text = ("[DEFAULT]\nloglevel = INFO\nlogtarget = /var/lib/fanghu-logs/internal/fail2ban.log\n"
                 "socket = /run/fanghu/fail2ban.sock\npidfile = /run/fanghu/fail2ban.pid\n"
                 "dbfile = /var/lib/fanghu/fail2ban.sqlite3\ndbpurgeage = 604800\n"
                 "dbmaxmatches = 3\nallowipv6 = yes\n[Definition]\n[Thread]\n")
    args = "-c /etc/fanghu/fail2ban -s /run/fanghu/fail2ban.sock -p /run/fanghu/fail2ban.pid"
    if manifest["service"] == "systemd":
        unit = Path("/etc/systemd/system/fanghu.service")
        service_text = ("[Unit]\nDescription=Fanghu SSH authentication protection\nAfter=network.target\n"
                        "[Service]\nType=simple\nRuntimeDirectory=fanghu\nRuntimeDirectoryMode=0700\n"
                        "RuntimeDirectoryPreserve=yes\nExecStartPre={0} prepare\n"
                        "ExecStart={4} {5} serve\nExecStop={3} {2} stop\n"
                        "ExecStopPost={0} stop\nRestart=always\nRestartSec=5\n"
                        "TimeoutStopSec=60\nUMask=0077\nNoNewPrivileges=true\nPrivateTmp=true\n"
                        "ProtectHome=true\nProtectSystem=full\n"
                        "[Install]\nWantedBy=multi-user.target\n".format(command, f2b_server, args, f2b_client, python, ENGINE))
        unit_mode = 0o644
    else:
        unit = Path("/etc/init.d/fanghu")
        service_text = ("#!/sbin/openrc-run\nname=\"fanghu\"\ndescription=\"SSH authentication protection\"\n"
                        "supervisor=\"supervise-daemon\"\ncommand=\"{}\"\n"
                        "command_args=\"{} serve\"\nrespawn_delay=5\nrespawn_max=0\n"
                        "output_log=\"/var/lib/fanghu-logs/internal/supervisor.log\"\nerror_log=\"/var/lib/fanghu-logs/internal/supervisor.log\"\n"
                        "depend() {{ need net; after firewall; }}\n"
                        "start_pre() {{ checkpath -d -m 0700 /run/fanghu; {} prepare; }}\n"
                        "stop_post() {{ {} stop; }}\n".format(python, ENGINE, command, command))
        unit_mode = 0o755
    common = Path("/etc/fail2ban/filter.d/common.conf")
    safe_file(common, True)
    logrotate = ("/var/lib/fanghu-logs/*.log /var/lib/fanghu-logs/internal/*.log {{\n  weekly\n  rotate 8\n  compress\n  delaycompress\n"
                 "  missingok\n  notifempty\n  create 0600 root root\n  sharedscripts\n"
                 "  postrotate\n    {} -c /etc/fanghu/fail2ban -s /run/fanghu/fail2ban.sock flushlogs >/dev/null 2>&1 || true\n"
                 "  endscript\n}}\n".format(f2b_client))
    return {
        CONTROL: (Path(__file__).with_name("console.py").read_bytes(), 0o700),
        ENGINE: (Path(__file__).read_bytes(), 0o700),
        LAUNCHER: ("#!/bin/sh\nexport PYTHONIOENCODING=utf-8 PYTHONDONTWRITEBYTECODE=1\nexec {} {} \"$@\"\n".format(python, ENGINE), 0o755),
        CFG / "fail2ban.conf": (main_text, 0o600),
        CFG / "jail.conf": (config_text(manifest), 0o600),
        CFG / "filter.d/common.conf": (common.read_bytes(), 0o600),
        CFG / "filter.d/fanghu-auth.conf": (filter_text, 0o600),
        CFG / "action.d/fanghu-firewall.conf": (action_text, 0o600),
        BASE / "sshd.conf": ("# Managed by fanghu\nPermitEmptyPasswords no\nLoginGraceTime 30\nMaxStartups 10:30:60\nLogLevel VERBOSE\n", 0o600),
        Path("/etc/logrotate.d/fanghu"): (logrotate, 0o644),
        unit: (service_text, unit_mode),
    }


def remove_ssh_block(text):
    if text.count(SSH_BLOCK) != 1:
        raise Error("SSH 中的 fanghu 标记已改变，拒绝猜测性修改；请按 README 手动恢复")
    return text.replace(SSH_BLOCK, "", 1)


def health(manifest):
    client("ping")
    for key, expected in (("maxretry", MAXRETRY), ("findtime", FINDTIME), ("bantime", BANTIME)):
        actual = client("get", JAIL, key).stdout.strip()
        if actual != str(expected):
            raise Error("防护规则没有生效：{}={}".format(key, actual))
    firewall("check")
    executable("sshd")
    run(["sshd", "-t", "-f", manifest["ssh_config"]])
    effective = run(["sshd", "-T", "-f", manifest["ssh_config"]]).stdout.lower()
    for setting in ("permitemptypasswords no", "logingracetime 30", "maxstartups 10:30:60", "loglevel verbose"):
        if setting not in effective.splitlines():
            raise Error("SSH 附加设置未生效：" + setting)
    service = Service(manifest["service"])
    if not service.active("fanghu") or not service.enabled("fanghu"):
        raise Error("防护服务未运行或未设置开机启动")
    control().heartbeat(sys.modules[__name__])


def snapshot(paths):
    values = {}
    for path in paths:
        safe_file(path)
        values[path] = (path.read_bytes(), stat.S_IMODE(path.stat().st_mode)) if path.exists() else None
    return values


def restore(values):
    errors = []
    for path, value in values.items():
        try:
            if value is None:
                safe_file(path)
                if path.exists():
                    path.unlink()
            else:
                atomic_write(path, *value)
        except (Exception, KeyboardInterrupt) as exc:
            errors.append("{}：{}".format(path, exc))
    return errors


def install(args):
    with lock("management.lock"):
        existing = read_manifest(False)
        service = Service()
        ssh_name = service.ssh_name()
        ssh_path = Path(args.ssh_config or (existing or {}).get("ssh_config", "/etc/ssh/sshd_config"))
        if not ssh_path.is_absolute() or any(c in str(ssh_path) for c in "\n\r"):
            raise Error("SSH 配置路径不合法")
        # Parent paths must also be root-owned and non-writable to other users.
        trusted_dir(ssh_path.parent, stat.S_IMODE(ssh_path.parent.stat().st_mode))
        safe_file(ssh_path, True)
        run([executable("sshd"), "-t", "-f", ssh_path])
        if existing and str(ssh_path) != existing["ssh_config"]:
            raise Error("升级时不能更换 SSH 配置路径")
        backend, logpath = log_backend(args.logpath, existing)
        allow = list((existing or {}).get("allow", ["127.0.0.0/8", "::1/128"]))
        for value in args.allow_ip:
            net = str(address(value, True))
            if net not in allow:
                allow.append(net)
        manifest = {"owner": "fanghu", "schema": 1, "version": VERSION,
                    "firewall": choose_firewall(args.firewall, existing), "service": service.kind,
                    "backend": backend, "logpath": logpath, "allow": allow,
                    "ssh_config": str(ssh_path), "ssh_service": ssh_name}
        files = templates(manifest)
        if not existing:
            for path in (BASE, DATA, LIB):
                if path.exists() and any(path.iterdir()):
                    raise Error("目录已存在且非空，拒绝覆盖：{}".format(path))
            for path in files:
                if path.exists() or path.is_symlink():
                    raise Error("目标文件已存在，拒绝接管：{}".format(path))
        else:
            for path in (BASE, DATA, LIB):
                trusted_dir(path)
        old = snapshot(list(files) + [ssh_path, MANIFEST])
        ssh_text = ssh_path.read_text(encoding="utf-8")
        if existing:
            remove_ssh_block(ssh_text)
        elif "FANGHU MANAGED INCLUDE" in ssh_text:
            raise Error("检测到遗留 SSH 标记，请先检查并恢复")
        previous_active = service.active("fanghu") if existing else False
        previous_enabled = service.enabled("fanghu") if existing else False
        previous_activity = (DATA / "activity.sqlite3").exists()
        trusted_dir(BACKUP)
        backup_name = datetime.datetime.now(datetime.timezone.utc).strftime("sshd-%Y%m%dT%H%M%S-") + str(os.getpid()) + ".conf"
        atomic_write(BACKUP / backup_name, old[ssh_path][0])
        print("正在配置独立防护服务，请稍候……", flush=True)
        service_touched = False
        try:
            # Stop the old daemon before replacing runtime modules it may invoke.
            if existing and previous_active:
                service_touched = True
                service.command("stop")
            for path in (BASE, DATA, LOG, LIB):
                trusted_dir(path)
            trusted_dir(LOG / "internal")
            # Keep older English diagnostics separate from the Chinese main log.
            for path in list(LOG.iterdir()):
                if re.fullmatch(r"(?:fail2ban|service)\.log(?:\.\d+)?(?:\.gz)?", path.name):
                    safe_file(path, True)
                    target = LOG / "internal" / ("legacy-" + str(os.getpid()) + "-" + path.name)
                    safe_file(target)
                    if target.exists():
                        raise Error("诊断备份文件已存在，拒绝覆盖：" + str(target))
                    os.replace(str(path), str(target))
            manifest["files"] = [str(p) for p in files]
            manifest["hashes"] = {str(p): hashlib.sha256((v[0].encode("utf-8") if isinstance(v[0], str) else v[0])).hexdigest() for p, v in files.items()}
            save_manifest(manifest)
            for path, value in files.items():
                atomic_write(path, *value)
            if not existing:
                atomic_write(ssh_path, SSH_BLOCK + ssh_text, old[ssh_path][1])
            run(["sshd", "-t", "-f", ssh_path])
            client("-t")
            service.refresh()
            service_touched = True
            service.command("enable")
            service.command("start")
            for attempt in range(30):
                try:
                    health(manifest)
                    break
                except (Error, OSError, sqlite3.Error):
                    time.sleep(0.5)
            health(manifest)
            service.command("reload", ssh_name)
        except (Exception, KeyboardInterrupt) as exc:
            errors = []
            if service_touched:
                try:
                    service.command("stop")
                except Exception as stop_exc:
                    errors.append(str(stop_exc))
            if MANIFEST.exists():
                try:
                    firewall("stop")
                except Exception as fw_exc:
                    errors.append(str(fw_exc))
            if service_touched and not previous_enabled:
                try:
                    service.command("disable")
                except Exception as disable_exc:
                    errors.append(str(disable_exc))
            errors.extend(restore(old))
            if existing and not previous_activity:
                for name in ("activity.sqlite3", "activity.sqlite3-wal", "activity.sqlite3-shm", "activity.sqlite3-journal"):
                    path = DATA / name
                    try:
                        safe_file(path)
                        if path.exists():
                            path.unlink()
                    except Exception as cleanup_exc:
                        errors.append(str(cleanup_exc))
            if not existing and not errors:
                for root in (BASE, LIB, DATA):
                    try:
                        verified_removal(root, [root])
                    except Exception as cleanup_exc:
                        errors.append(str(cleanup_exc))
            try:
                service.refresh()
                run(["sshd", "-t", "-f", ssh_path])
                service.command("reload", ssh_name)
                if previous_active:
                    service.command("start")
            except Exception as recovery_exc:
                errors.append(str(recovery_exc))
            details = "；".join(errors) if errors else "本次文件及规则修改已撤销"
            raise Error("安装失败：{}\n回滚结果：{}\n日志：/var/lib/fanghu-logs/；SSH 备份：{}".format(exc, details, BACKUP))
        print("\n安装成功：fanghu 防护服务正在运行，已设置开机启动。")
        print("防护规则：同一 IP 在 10 分钟内累计 3 次密码失败，封禁全部入站访问 48 小时。")
        print("地址支持：IPv4、IPv6；防火墙：{}；日志来源：{}。".format(manifest["firewall"], manifest["logpath"] or "systemd journal"))
        print("白名单：{}".format("、".join(manifest["allow"])))
        print("查看状态：fanghu status  |  封禁列表：fanghu list  |  手动解封：fanghu unban <IP>")
        print("一键卸载：fanghu uninstall  |  完整检查：fanghu doctor")
        print("日志：/var/lib/fanghu-logs/；SSH 备份：/var/backups/fanghu/。")
        print("进入中文交互控制台：fanghu；最近攻击：fanghu attacks；中文日志：fanghu logs。")
        note("安装完成", "版本 {} 已安装，服务及中文日志监控运行正常".format(VERSION))


def banned_ips():
    output = client("get", JAIL, "banip").stdout
    found = []
    for token in output.split():
        try:
            found.append(str(address(token)))
        except Error:
            pass
    return found


def list_bans():
    read_manifest()
    ips = banned_ips()
    if not ips:
        print("当前没有被封禁的 IP。")
        return
    database = DATA / "fail2ban.sqlite3"
    safe_file(database, True)
    connection = sqlite3.connect("file:{}?mode=ro".format(database), uri=True)
    try:
        for ip in ips:
            row = connection.execute("SELECT timeofban, bantime FROM bans WHERE jail=? AND ip=? ORDER BY timeofban DESC LIMIT 1", (JAIL, ip)).fetchone()
            end = datetime.datetime.fromtimestamp(row[0] + row[1]).astimezone().isoformat(timespec="seconds") if row else "状态尚未写入数据库"
            print("封禁 IP：{}  |  解封时间：{}".format(ip, end))
    finally:
        connection.close()


def allow_change(operation, value):
    net = address(value, True)
    runtime_value = str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
    with lock("management.lock"):
        manifest = read_manifest()
        protected = ("127.0.0.0/8", "::1/128")
        if operation == "remove" and str(net) in protected:
            raise Error("不能删除回环地址白名单")
        previous = snapshot([MANIFEST, CFG / "jail.conf"])
        values = manifest["allow"]
        if (operation == "add" and str(net) in values) or (operation == "remove" and str(net) not in values):
            print("白名单无需变更：{}".format(net))
            return
        if operation == "add" and str(net) not in values:
            values.append(str(net))
        elif operation == "remove" and str(net) in values:
            values.remove(str(net))
        runtime_applied = False
        try:
            manifest["hashes"][str(CFG / "jail.conf")] = hashlib.sha256(config_text(manifest).encode("utf-8")).hexdigest()
            save_manifest(manifest)
            atomic_write(CFG / "jail.conf", config_text(manifest))
            client("-t")
            client("set", JAIL, "addignoreip" if operation == "add" else "delignoreip", runtime_value)
            runtime_applied = True
            if operation == "add":
                for ip in banned_ips():
                    parsed = address(ip)
                    if parsed.version == net.version and parsed in net:
                        client("set", JAIL, "unbanip", ip)
        except Exception as exc:
            errors = restore(previous)
            if runtime_applied:
                try:
                    client("set", JAIL, "delignoreip" if operation == "add" else "addignoreip", runtime_value)
                except Error as revert_exc:
                    errors.append(str(revert_exc))
            raise Error("白名单更新失败：{}；回滚结果：{}".format(exc, "；".join(errors) if errors else "配置与运行规则已恢复"))
        print("白名单已{}：{}".format("添加" if operation == "add" else "移除", net))
        note("白名单管理", "白名单已{} {}".format("添加" if operation == "add" else "移除", net))


def verified_removal(path, roots):
    path = Path(path)
    if path.is_symlink():
        raise Error("拒绝删除符号链接：{}".format(path))
    resolved = path.resolve()
    if not any(resolved == root or root in resolved.parents for root in roots):
        raise Error("清理路径超出本工具目录：{}".format(path))
    if path.is_dir():
        trusted_dir(path)
        for child in path.iterdir():
            verified_removal(child, roots)
        path.rmdir()
    elif path.exists():
        safe_file(path)
        path.unlink()


def uninstall():
    with lock("management.lock"):
        manifest = read_manifest(False)
        if not manifest:
            print("当前未安装 fanghu，无需卸载。")
            return
        control()  # Keep the audit writer loaded before removing its source file.
        ssh_path = Path(manifest["ssh_config"])
        safe_file(ssh_path, True)
        original = snapshot([ssh_path])
        cleaned = remove_ssh_block(ssh_path.read_text(encoding="utf-8"))
        # Validate restored SSH BEFORE stopping protection or deleting anything.
        atomic_write(ssh_path, cleaned, original[ssh_path][1])
        try:
            run([executable("sshd"), "-t", "-f", ssh_path])
        except Exception:
            restore(original)
            raise
        service = Service(manifest["service"])
        try:
            service.command("reload", manifest["ssh_service"])
            service.command("stop")
            firewall("stop")
            service.command("disable")
        except Exception:
            restore(original)
            run(["sshd", "-t", "-f", ssh_path], check=False)
            run(["systemctl", "reload", manifest["ssh_service"]] if service.kind == "systemd" else ["rc-service", manifest["ssh_service"], "reload"], check=False)
            raise
        external = [LAUNCHER, Path("/etc/logrotate.d/fanghu"),
                    Path("/etc/systemd/system/fanghu.service") if service.kind == "systemd" else Path("/etc/init.d/fanghu")]
        retained = []
        for path in external:
            safe_file(path)
            if path.exists():
                expected = manifest["hashes"].get(str(path))
                if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
                    retained.append(str(path))
                else:
                    path.unlink()
        # Remove only recorded project files. Keep administrator-added/changed files.
        for item in manifest["files"]:
            path = Path(item)
            if path in external:
                continue
            if not any(root == path or root in path.parents for root in (BASE, LIB)):
                raise Error("安装记录包含非本工具路径：" + str(path))
            safe_file(path)
            if path.exists():
                if hashlib.sha256(path.read_bytes()).hexdigest() == manifest["hashes"].get(str(path)):
                    path.unlink()
                else:
                    retained.append(str(path))
        for name in ("fail2ban.sqlite3", "fail2ban.sqlite3-wal", "fail2ban.sqlite3-shm", "fail2ban.sqlite3-journal", "activity.sqlite3", "activity.sqlite3-wal", "activity.sqlite3-shm", "activity.sqlite3-journal", "install.json"):
            path = DATA / name
            safe_file(path)
            if path.exists():
                path.unlink()
        for path in (CFG / "filter.d", CFG / "action.d", CFG, BASE, LIB, DATA):
            if path.exists():
                if path.is_symlink():
                    raise Error("拒绝清理符号链接目录：" + str(path))
                if not any(path.iterdir()):
                    path.rmdir()
                else:
                    retained.append(str(path))
        service.refresh()
        # Keep /run/fanghu (the held lock), audit logs and backups. No dependency autoremove.
        print("\n卸载完成：防护服务及开机启动已移除，本工具封禁已解除，SSH 附加设置已撤销。")
        print("日志和备份已保留：/var/lib/fanghu-logs/、/var/backups/fanghu/；共享依赖包已保留。")
        if retained:
            print("以下文件已被管理员修改，为避免误删而保留，请检查：" + "、".join(retained))
        note("卸载完成", "服务与自身 IP 封禁已移除；既有端口放行规则及日志已保留", store=False)


class ChineseParser(argparse.ArgumentParser):
    def error(self, message):
        raise Error("命令参数错误：{}；请执行 fanghu --help 查看用法。".format(message))


def parser():
    value = ChineseParser(description="fanghu：Linux SSH 防爆破管理工具")
    value.add_argument("--version", action="version", version="fanghu " + VERSION)
    commands = value.add_subparsers(dest="command")
    command = commands.add_parser("install", help="无交互安装")
    command.add_argument("--allow-ip", action="append", default=[], metavar="IP/CIDR")
    command.add_argument("--logpath", metavar="PATH")
    command.add_argument("--ssh-config", metavar="PATH")
    command.add_argument("--firewall", choices=("auto", "nftables", "iptables"), default="auto")
    for name in ("status", "doctor", "list", "uninstall"):
        commands.add_parser(name)
    commands.add_parser("console", help="中文交互控制台")
    commands.add_parser("serve", help=argparse.SUPPRESS)
    command = commands.add_parser("attacks", help="最近攻击 IP 统计")
    command.add_argument("--hours", type=int, choices=(1, 24, 168), default=24)
    command.add_argument("--limit", type=int, default=20)
    command = commands.add_parser("logs", help="查看中文日志")
    command.add_argument("--lines", type=int, default=50)
    command = commands.add_parser("upgrade", help="在线升级，保留白名单与封禁到期信息")
    command.add_argument("--check", action="store_true")
    command = commands.add_parser("ports", help="现有防火墙端口管理")
    command.add_argument("operation", choices=("status", "allow"), default="status", nargs="?")
    command.add_argument("ports", nargs="?")
    command.add_argument("--protocol", choices=("tcp", "udp"), default="tcp")
    command.add_argument("--zone")
    command = commands.add_parser("unban")
    command.add_argument("ip")
    command = commands.add_parser("allow")
    command.add_argument("operation", choices=("add", "remove"))
    command.add_argument("network")
    command = commands.add_parser("firewall", help=argparse.SUPPRESS)
    command.add_argument("operation", choices=("prepare", "stop", "check", "flush", "ban", "unban"))
    command.add_argument("ip", nargs="?")
    command.add_argument("duration", type=float, nargs="?")
    command.add_argument("restored", type=int, choices=(0, 1), nargs="?", default=0)
    return value


def main():
    os.umask(0o077)
    try:
        args = parser().parse_args()
        if not args.command:
            if sys.stdin.isatty():
                args.command = "console"
            else:
                parser().print_help()
                return 2
        if os.name != "posix" or os.geteuid() != 0:
            raise Error("请在 Linux 上使用 root 权限运行（或使用 sudo）")
        if args.command == "install":
            install(args)
        elif args.command == "console":
            return control().console(sys.modules[__name__])
        elif args.command == "serve":
            return control().serve(sys.modules[__name__])
        elif args.command == "attacks":
            control().recent(sys.modules[__name__], args.hours, args.limit)
        elif args.command == "logs":
            control().logs(sys.modules[__name__], args.lines)
        elif args.command == "upgrade":
            control().upgrade(sys.modules[__name__], args.check)
        elif args.command == "ports":
            if args.operation == "allow":
                if not args.ports:
                    raise Error("缺少端口，例如 fanghu ports allow 80,443")
                control().open_ports(sys.modules[__name__], args.ports, args.protocol, args.zone)
            else:
                control().port_status(sys.modules[__name__])
        elif args.command == "firewall":
            if args.operation in ("ban", "unban") and not args.ip:
                raise Error("缺少 IP 参数")
            if args.duration is not None and not 1 <= args.duration <= 31536000:
                raise Error("封禁时长参数不合法")
            firewall(args.operation, args.ip, args.duration, restored=bool(args.restored))
        elif args.command in ("status", "doctor"):
            manifest = read_manifest()
            health(manifest)
            print("检查通过：防护服务运行正常，开机启动已启用，防火墙规则已加载。")
            print("规则：10 分钟内 3 次密码失败 → 全部入站访问封禁 48 小时；支持 IPv4、IPv6。")
            print("白名单：" + "、".join(manifest["allow"]))
            print("日志：" + (manifest["logpath"] or "systemd journal") + "；防护日志：/var/lib/fanghu-logs/")
            other = run(["fail2ban-client", "ping"], check=False)
            if other.returncode == 0:
                print("提示：系统另有 Fail2ban 实例，已有策略可能叠加更严格的封禁。")
        elif args.command == "list":
            list_bans()
        elif args.command == "unban":
            ip = str(address(args.ip))
            read_manifest()
            client("set", JAIL, "unbanip", ip)
            print("解封完成：{}；后续仍按防护规则计数。".format(ip))
        elif args.command == "allow":
            allow_change(args.operation, args.network)
        elif args.command == "uninstall":
            uninstall()
        return 0
    except (Error, OSError, ValueError, sqlite3.Error) as exc:
        print("\n操作失败：{}".format(exc), file=sys.stderr)
        print("请检查 /var/lib/fanghu-logs/；SSH 备份位于 /var/backups/fanghu/。", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n操作已中断，请运行 fanghu doctor 检查状态。", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
