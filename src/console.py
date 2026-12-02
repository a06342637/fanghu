"""Chinese console, audit trail and supervision; Linux Python 3.6+, stdlib only."""
import datetime
import os
from pathlib import Path
import re
import signal
import sqlite3
import subprocess
import tempfile
import time
import urllib.request

UPDATE_URL = "https://raw.githubusercontent.com/a06342637/fanghu/main/install.sh"
FOUND = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d+\s+fail2ban\.filter\s+\[\d+\]:\s+INFO\s+\[fanghu-sshd\]\s+Found (\S+) -")
_schema_ready = set()


def safe_text(value):
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(value))[:1000]


def db(core):
    core.trusted_dir(core.DATA)
    path = core.DATA / "activity.sqlite3"
    core.safe_file(path)
    new_database = not path.exists()
    connection = sqlite3.connect(str(path), timeout=15)
    os.chmod(str(path), 0o600)
    if new_database or str(path) not in _schema_ready:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts REAL NOT NULL, kind TEXT NOT NULL, ip TEXT NOT NULL, detail TEXT NOT NULL)")
        connection.execute("CREATE INDEX IF NOT EXISTS events_time ON events(ts)")
        connection.execute("CREATE TABLE IF NOT EXISTS cursor (id INTEGER PRIMARY KEY, device INTEGER, inode INTEGER, position INTEGER)")
        connection.execute("CREATE TABLE IF NOT EXISTS runtime (id INTEGER PRIMARY KEY, ts REAL)")
        connection.commit()
        _schema_ready.add(str(path))
    return connection


def log_line(core, kind, ip, detail, timestamp):
    core.trusted_dir(core.LOG)
    path = core.LOG / "fanghu.log"
    core.safe_file(path)
    when = datetime.datetime.fromtimestamp(timestamp).astimezone().isoformat(timespec="seconds")
    line = "{} 【{}】{}{}\n".format(when, safe_text(kind), ("IP=" + ip + "；") if ip else "", safe_text(detail))
    fd = os.open(str(path), os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, line.encode("utf-8"))
    finally:
        os.close(fd)


def audit(core, kind, detail, ip="", timestamp=None, store=True):
    if ip:
        ip = str(core.address(ip))
    timestamp = time.time() if timestamp is None else timestamp
    if store:
        connection = db(core)
        try:
            connection.execute("INSERT INTO events(ts,kind,ip,detail) VALUES(?,?,?,?)", (timestamp, kind, ip, safe_text(detail)))
            connection.commit()
        finally:
            connection.close()
    log_line(core, kind, ip, detail, timestamp)


def ingest(core):
    """Advance the durable log cursor and events in one transaction (no restart duplicates)."""
    path = core.LOG / "internal/fail2ban.log"
    if not path.exists():
        return
    core.safe_file(path, True)
    st = path.stat()
    connection = db(core)
    added = []
    try:
        row = connection.execute("SELECT device,inode,position FROM cursor WHERE id=1").fetchone()
        position = row[2] if row and row[:2] == (st.st_dev, st.st_ino) and row[2] <= st.st_size else 0
        with path.open("rb") as stream:
            stream.seek(position)
            for _ in range(256):
                before = stream.tell()
                raw = stream.readline(65536)
                if not raw or not raw.endswith(b"\n"):
                    stream.seek(before)
                    break
                match = FOUND.match(raw.decode("utf-8", errors="replace"))
                if match:
                    try:
                        ip = str(core.address(match.group(2)))
                        timestamp = datetime.datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S").timestamp()
                    except (ValueError, core.Error):
                        continue
                    if timestamp >= time.time() - 7 * 86400:
                        detail = "检测到 SSH 密码认证失败"
                        connection.execute("INSERT INTO events(ts,kind,ip,detail) VALUES(?,?,?,?)", (timestamp, "认证失败", ip, detail))
                        added.append((ip, detail, timestamp))
            connection.execute("INSERT OR REPLACE INTO cursor(id,device,inode,position) VALUES(1,?,?,?)", (st.st_dev, st.st_ino, stream.tell()))
        connection.commit()
    finally:
        connection.close()
    for ip, detail, timestamp in added:
        log_line(core, "认证失败", ip, detail, timestamp)


def pulse(core, prune=False):
    connection = db(core)
    try:
        connection.execute("INSERT OR REPLACE INTO runtime(id,ts) VALUES(1,?)", (time.time(),))
        if prune:
            connection.execute("DELETE FROM events WHERE ts < ?", (time.time() - 7 * 86400,))
            connection.execute("DELETE FROM events WHERE id < COALESCE((SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET 99999),0)")
        connection.commit()
    finally:
        connection.close()


def heartbeat(core):
    path = core.DATA / "activity.sqlite3"
    core.safe_file(path, True)
    connection = sqlite3.connect("file:{}?mode=ro".format(path), uri=True)
    try:
        row = connection.execute("SELECT ts FROM runtime WHERE id=1").fetchone()
        if not row or time.time() - row[0] > 15:
            raise core.Error("中文日志监控没有运行，请重启 fanghu 服务")
    finally:
        connection.close()


def serve(core):
    """Supervise Fail2ban and its audit reader together; the console is independent."""
    core.read_manifest()
    core.trusted_dir(core.LOG / "internal")
    stopped = [False]
    def stopping(_signal, _frame):
        stopped[0] = True
    signal.signal(signal.SIGTERM, stopping)
    signal.signal(signal.SIGINT, stopping)
    pulse(core, True)
    audit(core, "服务启动", "防爆破服务与中文日志监控已启动")
    out_path = core.LOG / "internal/service.log"
    core.safe_file(out_path)
    fd = os.open(str(out_path), os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    process = None
    try:
        with os.fdopen(fd, "ab", buffering=0) as output:
            process = subprocess.Popen([core.executable("fail2ban-server"), "-xf", "-c", str(core.CFG), "-s", str(core.SOCKET), "-p", str(core.RUN / "fail2ban.pid"), "start"], stdout=output, stderr=output, env=core.SAFE_ENV, start_new_session=True)
            next_prune = time.monotonic() + 3600
            while not stopped[0] and process.poll() is None:
                ingest(core)
                pruning = time.monotonic() >= next_prune
                pulse(core, pruning)
                if pruning:
                    next_prune = time.monotonic() + 3600
                time.sleep(0.5)
            ingest(core)
            return_code = process.poll()
            if not stopped[0] and return_code not in (None, 0):
                audit(core, "服务异常", "底层防爆破进程异常退出，服务管理器将尝试重启")
                return 1
            return 0
    finally:
        if process is not None and process.poll() is None:
            core.client("stop", check=False)
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        audit(core, "服务停止", "防爆破服务已停止，封禁到期信息保留在数据库中")


def recent(core, hours=24, limit=20):
    core.read_manifest()
    if hours not in (1, 24, 168) or not 1 <= limit <= 100:
        raise core.Error("时间范围应为 1、24 或 168 小时，条数应为 1 至 100")
    path = core.DATA / "activity.sqlite3"
    if not path.exists():
        print("尚无攻击统计，请等待新的认证日志。")
        return
    core.safe_file(path, True)
    connection = sqlite3.connect("file:{}?mode=ro".format(path), uri=True)
    try:
        start = time.time() - hours * 3600
        totals = connection.execute("SELECT COUNT(*),COUNT(DISTINCT ip) FROM events WHERE kind='认证失败' AND ts>=?", (start,)).fetchone()
        bans = connection.execute("SELECT COUNT(*) FROM events WHERE kind='封禁' AND ts>=?", (start,)).fetchone()[0]
        rows = connection.execute("SELECT ip,COUNT(*),MAX(ts) FROM events WHERE kind='认证失败' AND ts>=? GROUP BY ip ORDER BY COUNT(*) DESC,MAX(ts) DESC LIMIT ?", (start, limit)).fetchall()
        try:
            active = set(core.banned_ips())
            online = True
        except core.Error:
            active, online = set(), False
        print("最近 {} 小时：认证失败 {} 次，来源 IP {} 个，封禁事件 {} 次。".format(hours, totals[0], totals[1], bans))
        if not rows:
            print("这个时间范围内没有记录到爆破失败事件。")
        for ip, count, timestamp in rows:
            status = "正在封禁" if ip in active else "当前未封禁" if online else "服务离线，状态未知"
            when = datetime.datetime.fromtimestamp(timestamp).astimezone().strftime("%m-%d %H:%M:%S %z")
            print("{:<39} {:>6} 次  最近：{}  {}".format(ip, count, when, status))
    finally:
        connection.close()


def logs(core, lines=50):
    if not 1 <= lines <= 2000:
        raise core.Error("日志行数应为 1 至 2000")
    path = core.LOG / "fanghu.log"
    if not path.exists():
        print("暂时没有中文运行日志。")
        return
    core.safe_file(path, True)
    with path.open("rb") as stream:
        stream.seek(max(0, path.stat().st_size - 1024 * 1024))
        text = stream.read().decode("utf-8", errors="replace")
    for line in text.splitlines()[-lines:]:
        print(safe_text(line))


def fetch_installer(core):
    try:
        with urllib.request.urlopen(UPDATE_URL, timeout=30) as response:
            source = response.read(1024 * 1024 + 1)
    except Exception as exc:
        raise core.Error("无法下载升级入口，请检查网络、证书或 GitHub 连接：{}".format(exc))
    if len(source) > 1024 * 1024:
        raise core.Error("升级入口大小异常，拒绝执行")
    text = source.decode("utf-8")
    version = re.search(r"^VERSION=(\d+\.\d+\.\d+)$", text, re.M)
    if not version or not re.search(r"^ENGINE_SHA256=[0-9a-f]{64}$", text, re.M) or not re.search(r"^CONSOLE_SHA256=[0-9a-f]{64}$", text, re.M):
        raise core.Error("升级入口格式或源码校验信息不完整，拒绝执行")
    return version.group(1), source


def upgrade(core, check_only=False, source=None):
    manifest = core.read_manifest()
    latest, source = fetch_installer(core) if source is None else source
    current = manifest["version"]
    print("当前安装版本：{}；仓库最新版本：{}。".format(current, latest))
    if tuple(map(int, latest.split("."))) <= tuple(map(int, current.split("."))):
        print("当前已是最新版本，或远端版本较旧，无需升级。")
        return False
    if check_only:
        print("发现新版本，可在控制台选择在线升级，或执行 fanghu upgrade。")
        return True
    core.trusted_dir(core.RUN / "updates")
    with tempfile.TemporaryDirectory(prefix="upgrade-", dir=str(core.RUN / "updates")) as directory:
        path = Path(directory) / "install.sh"
        core.atomic_write(path, source, 0o600)
        # The verified installer retains white lists, ban expiry and rolls back on failure.
        result = subprocess.run([core.executable("sh"), str(path)], env=core.SAFE_ENV)
        if result.returncode:
            audit(core, "升级失败", "在线升级未完成，请查看诊断日志与安装回滚结果")
            raise core.Error("升级失败，原安装与回滚结果见以上中文提示")
    audit(core, "升级完成", "已升级到版本 {}，原有白名单与封禁到期信息已保留".format(latest))
    print("升级完成：{}。".format(latest))
    return True


def parse_ports(value):
    if not isinstance(value, str) or len(value) > 300:
        raise ValueError("端口输入过长")
    result = []
    for token in value.split(","):
        token = token.strip()
        if not re.fullmatch(r"[0-9]{1,5}(?:-[0-9]{1,5})?", token):
            raise ValueError("请输入端口或范围，例如 80,443,8000-8010")
        numbers = [int(v) for v in token.split("-")]
        if any(n < 1 or n > 65535 for n in numbers) or numbers[0] > numbers[-1]:
            raise ValueError("端口必须在 1 至 65535 之间，范围不可倒序")
        normalized = "-".join(map(str, numbers))
        if normalized not in result:
            result.append(normalized)
    return result


def manager(core):
    found = []
    if core.shutil.which("firewall-cmd", path=core.SAFE_ENV["PATH"]) and core.run(["firewall-cmd", "--state"], check=False).returncode == 0:
        found.append("firewalld")
    if core.shutil.which("ufw", path=core.SAFE_ENV["PATH"]) and "Status: active" in core.run(["ufw", "status"], check=False).stdout:
        found.append("ufw")
    if len(found) > 1:
        raise core.Error("同时启用了 UFW 与 firewalld，请先明确现有防火墙策略")
    return found[0] if found else None


def listening(core):
    rows = []
    for protocol, option in (("tcp", "-lnt"), ("udp", "-lnu")):
        result = core.run([core.executable("ss"), "-H", option])
        for line in result.stdout.splitlines():
            fields = line.split()
            if len(fields) < 5:
                continue
            local = fields[3]
            host, _, port = local.rpartition(":")
            if port.isdigit() and 1 <= int(port) <= 65535:
                rows.append((protocol, int(port), safe_text(host.strip("[]"))))
    return sorted(set(rows), key=lambda row: (row[1], row[0], row[2]))


def port_status(core):
    active = manager(core)
    print("端口策略：保留服务器已有放行规则，只对被封禁的攻击 IP 增加拒绝访问。")
    print("现有管理型防火墙：{}。".format(active or "未启用；fanghu 不会自动启用"))
    print("以下为本机监听端口，监听不代表已对公网开放：")
    for protocol, port, host in listening(core):
        print("  {:>5}/{}  监听地址：{}".format(port, protocol, host))
    if active == "firewalld":
        print("默认区域：" + safe_text(core.run(["firewall-cmd", "--get-default-zone"]).stdout.strip()))
        zones = active_zones(core)
        print("当前活动区域：" + ("、".join(zones) if zones else "未分配，使用默认区域"))


def active_zones(core):
    output = core.run(["firewall-cmd", "--get-active-zones"]).stdout
    return [line.strip() for line in output.splitlines() if not line.startswith(" ") and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", line.strip())]


def restore_filters(core):
    core.firewall("prepare")
    for ip in core.banned_ips():
        core.firewall("ban", ip, emit_event=False)
    core.firewall("check")


def open_ports(core, value, protocol="tcp", zone=None):
    core.read_manifest()
    try:
        ports = parse_ports(value)
    except ValueError as exc:
        raise core.Error(str(exc))
    if protocol not in ("tcp", "udp"):
        raise core.Error("协议必须为 tcp 或 udp")
    active = manager(core)
    if not active:
        raise core.Error("未启用 UFW/firewalld，无需额外放通；现有系统或云端规则需在其管理处调整。不会为开端口启用新的防火墙")
    if active == "firewalld":
        if not zone:
            zones = active_zones(core)
            if len(zones) > 1:
                raise core.Error("有多个活动区域，请明确指定 --zone：" + "、".join(zones))
            zone = zones[0] if zones else core.run(["firewall-cmd", "--get-default-zone"]).stdout.strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", zone):
            raise core.Error("firewalld 区域名称不合法")
        if zone not in core.run(["firewall-cmd", "--get-zones"]).stdout.split():
            raise core.Error("firewalld 区域不存在")
    try:
        for port in ports:
            if active == "ufw":
                core.run(["ufw", "allow", port.replace("-", ":") + "/" + protocol])
            else:
                argument = "--add-port=" + port + "/" + protocol
                core.run(["firewall-cmd", "--zone=" + zone, "--permanent", argument])
                core.run(["firewall-cmd", "--zone=" + zone, argument])
    finally:
        # A manager reload must never let its port ACCEPT rules bypass attacker bans.
        restore_filters(core)
    audit(core, "端口放通", "通过 {} 放通 {} / {}；攻击 IP 封禁仍然有效".format(active, ",".join(ports), protocol))
    print("已在 {} 放通 {} / {}。被封禁 IP 仍不能访问；公网连通还受云安全组等规则影响。".format(active, ",".join(ports), protocol))


def console(core):
    manifest = core.read_manifest()
    while True:
        print("\n" + "═" * 56)
        print("  FANGHU 防爆破管理控制台   v{}".format(manifest["version"]))
        print("  策略：10 分钟 3 次密码失败 → 封禁全部入站 48 小时")
        print("  端口：沿用现有放行规则；仅过滤攻击 IP")
        print("─" * 56)
        print("  1  防护状态与完整检查      2  最近攻击 IP 统计")
        print("  3  当前封禁与解封时间      4  手动解封 IP")
        print("  5  白名单管理              6  检查更新 / 在线升级")
        print("  7  端口查看 / 一键放通     8  查看中文日志")
        print("  9  重启防护服务           99  一键卸载")
        print("  0  退出控制台（后台防护继续运行）")
        try:
            choice = input("请选择编号：").strip()
            if choice == "0":
                print("控制台已退出，后台防护继续运行。")
                return 0
            if choice == "1":
                core.health(manifest)
                print("检查通过：服务、开机启动、IP 封禁和中文日志监控运行正常。")
                print("白名单：" + "、".join(manifest["allow"]))
            elif choice == "2":
                hours = input("时间范围：1 / 24 / 168 小时 [24]：").strip() or "24"
                recent(core, int(hours))
            elif choice == "3":
                core.list_bans()
            elif choice == "4":
                ip = str(core.address(input("请输入要解封的 IP：").strip()))
                core.client("set", core.JAIL, "unbanip", ip)
                print("解封完成：" + ip)
            elif choice == "5":
                print("当前白名单：" + "、".join(manifest["allow"]))
                operation = input("1 添加 / 2 移除，其他返回：").strip()
                if operation in ("1", "2"):
                    core.allow_change("add" if operation == "1" else "remove", input("请输入 IP 或 CIDR：").strip())
                    manifest = core.read_manifest()
            elif choice == "6":
                latest, source = fetch_installer(core)
                available = upgrade(core, True, (latest, source))
                if available and input("输入 y 开始升级，其他返回：").strip().lower() == "y":
                    upgrade(core, source=(latest, source))
                    # Restart only this console with the new code; service is already upgraded.
                    os.execve(core.executable("python3"), [core.executable("python3"), str(core.ENGINE), "console"], core.SAFE_ENV)
            elif choice == "7":
                port_status(core)
                if input("输入 1 放通指定端口，其他返回：").strip() == "1":
                    ports = input("端口，例如 80,443,8000-8010：").strip()
                    protocol = input("协议 tcp / udp [tcp]：").strip() or "tcp"
                    zone = None
                    if manager(core) == "firewalld":
                        zone = input("firewalld 区域（回车自动选择唯一活动区域）：").strip() or None
                    open_ports(core, ports, protocol, zone)
            elif choice == "8":
                logs(core)
            elif choice == "9":
                core.Service(manifest["service"]).command("restart")
                for _ in range(30):
                    try:
                        core.health(manifest)
                        break
                    except core.Error:
                        time.sleep(0.5)
                core.health(manifest)
                print("服务重启完成，原有封禁到期信息已恢复。")
            elif choice == "99":
                if input("确认卸载请输入“卸载”，其他返回：").strip() == "卸载":
                    core.uninstall()
                    return 0
            else:
                print("编号无效，请选择菜单中显示的编号。")
        except (EOFError, KeyboardInterrupt):
            print("\n控制台已退出；若中断了管理操作，请执行 fanghu doctor 检查状态。")
            return 0
        except (core.Error, OSError, ValueError, sqlite3.Error) as exc:
            print("操作失败：" + safe_text(exc))
        try:
            input("按回车返回主菜单……")
        except (EOFError, KeyboardInterrupt):
            return 0
