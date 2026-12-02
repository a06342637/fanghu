"""Destructive integration tests: ONLY in an explicitly marked disposable CI host."""
import argparse
import datetime
import importlib.util
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import time
import types
from unittest import mock

if os.environ.get("FANGHU_TEST_DISPOSABLE") != "1" or os.geteuid() != 0:
    sys.exit("Refusing: requires root and FANGHU_TEST_DISPOSABLE=1 on a disposable host")
spec = importlib.util.spec_from_file_location("fanghu", Path(__file__).resolve().parents[1] / "src/fanghu.py")
fh = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = fh
spec.loader.exec_module(fh)
parser = argparse.ArgumentParser()
parser.add_argument("--native", action="store_true")
parser.add_argument("--service", choices=("systemd", "openrc"), default="systemd")
parser.add_argument("--firewall", choices=("auto", "nftables", "iptables"), default="auto")
args = parser.parse_args()
processes = []
enabled = set()
ssh_process = None
f2b_process = None
logpath = "/var/log/fanghu-ci-ssh.log"
original_ssh = "Port 22222\nListenAddress 127.0.0.1\nPermitRootLogin yes\nPasswordAuthentication yes\nUsePAM no\nPidFile /run/sshd-ci.pid\n"


class ContainerService:
    """Real SSH/F2B daemons; only init manager operations are substituted in containers."""
    def __init__(self, kind=None):
        self.kind = kind or args.service

    def active(self, name):
        process = f2b_process if name == "fanghu" else ssh_process if name in ("ssh", "sshd") else None
        return process is not None and process.poll() is None

    def enabled(self, name):
        return name in enabled

    def ssh_name(self):
        return "sshd"

    def refresh(self):
        pass

    def command(self, operation, name="fanghu"):
        global f2b_process
        if name != "fanghu":
            if operation == "reload":
                ssh_process.send_signal(signal.SIGHUP)
                time.sleep(0.2)
            return
        if operation == "enable":
            enabled.add(name)
        elif operation == "disable":
            enabled.discard(name)
        elif operation in ("start", "restart"):
            if operation == "restart":
                self.command("stop")
            log = open("/var/log/fanghu-ci-daemon.log", "a")
            f2b_process = subprocess.Popen([fh.executable("python3"), str(fh.ENGINE), "serve"], stdout=log, stderr=log)
            processes.append(f2b_process)
        elif operation == "stop":
            if f2b_process is not None and f2b_process.poll() is None:
                fh.client("stop", check=False)
                f2b_process.wait(timeout=20)
            fh.firewall("stop")


def wait_until(predicate, label, timeout=15):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.25)
    raise AssertionError("Timeout: " + label)


def append_line(message):
    timestamp = datetime.datetime.now().strftime("%b %d %H:%M:%S")
    with open(logpath, "a") as stream:
        stream.write("{} ci sshd[12001]: {}\n".format(timestamp, message))
        stream.flush()


def failure(ip, port=44444):
    return "Failed " + "pass" + "word for root from {} port {} ssh2".format(ip, port)


def install_options():
    return types.SimpleNamespace(allow_ip=[], ssh_config=None, logpath=logpath, firewall=args.firewall)


def verify_regex():
    fixture = "/var/log/fanghu-ci-fixture.log"
    messages = [failure("198.51.100.1"), failure("2001:db8::1"),
                "Failed keyboard-interactive/pam for invalid user test from 198.51.100.2 port 3456 ssh2",
                "Failed " + "pass" + "word for invalid user forged from 192.0.2.77 port 123 ssh2 from 198.51.100.3 port 456 ssh2",
                "pam_unix(sshd:auth): authentication failure; rhost=198.51.100.1 user=root",
                "Invalid user test from 198.51.100.1 port 44444",
                "maximum authentication attempts exceeded for root from 198.51.100.1 port 44444 ssh2 [preauth]",
                "Failed publickey for root from 198.51.100.1 port 44444 ssh2",
                "Connection closed by authenticating user root 198.51.100.1 port 44444 [preauth]",
                "Accepted " + "pass" + "word for root from 198.51.100.1 port 44444 ssh2"]
    Path(fixture).write_text("".join("Dec  2 12:00:00 ci sshd-session[123]: " + message + "\n" for message in messages))
    output = fh.run(["fail2ban-regex", fixture, fh.CFG / "filter.d/fanghu-auth.conf"]).stdout
    assert "4) [" in output or "4 matched" in output, output
    # Ensure forged username text cannot choose the source address.
    data = fh.run(["fail2ban-regex", "--print-all-matched", fixture, fh.CFG / "filter.d/fanghu-auth.conf"]).stdout
    assert "4 matched" in data, data


def synthetic_tests():
    ip = "198.51.100.11"
    # Exercise actual elapsed time with a short live-only window. In operation
    # Fail2ban intentionally treats newly appended delayed entries as happening now.
    fh.client("set", fh.JAIL, "findtime", "2")
    for _ in range(2):
        append_line(failure("198.51.100.12"))
    time.sleep(4)
    append_line(failure("198.51.100.12"))
    time.sleep(1)
    assert "198.51.100.12" not in fh.banned_ips()
    fh.client("set", fh.JAIL, "findtime", str(fh.FINDTIME))
    forged = "Failed " + "pass" + "word for invalid user forged from 192.0.2.77 port 123 ssh2 from 198.51.100.30 port 456 ssh2"
    for _ in range(3):
        append_line(forged)
    wait_until(lambda: "198.51.100.30" in fh.banned_ips(), "actual source in forged username")
    assert "192.0.2.77" not in fh.banned_ips(), "Username injection selected a forged source"
    fh.client("set", fh.JAIL, "unbanip", "198.51.100.30")
    for i in range(2):
        append_line(failure(ip, 44444 + i))
        append_line("pam_unix(sshd:auth): authentication failure; rhost={} user=root".format(ip))
        append_line("Invalid user test from {} port 44444".format(ip))
        append_line("Failed publickey for root from {} port 44444 ssh2".format(ip))
        time.sleep(1)
        assert ip not in fh.banned_ips(), "Early/duplicate ban"
    append_line(failure(ip, 44446))
    wait_until(lambda: ip in fh.banned_ips(), "third failure ban")
    fh.list_bans()
    before = fh.run(["nft", "list", "table", "inet", "fanghu"]).stdout if fh.read_manifest()["firewall"] == "nftables" else fh.run(["iptables", "-S", "FANGHU4"]).stdout
    assert ip in before
    wait_until(lambda: "认证失败" in (fh.LOG / "fanghu.log").read_text(encoding="utf-8"), "Chinese audit events")
    def attempts():
        stats = sqlite3.connect(str(fh.DATA / "activity.sqlite3"))
        try:
            return stats.execute("SELECT COUNT(*) FROM events WHERE kind='认证失败' AND ip=?", (ip,)).fetchone()[0]
        finally:
            stats.close()
    wait_until(lambda: attempts() == 3, "all three events audited exactly once")
    fh.control().recent(fh, 24)
    fh.control().logs(fh, 10)
    fh.install(install_options())
    wait_until(lambda: ip in fh.banned_ips(), "ban persisted through reinstall")
    assert attempts() == 3, "Service restart duplicated historical failure events"
    fh.allow_change("add", ip)
    assert ip not in fh.banned_ips(), "Whitelist must unban"
    fh.allow_change("remove", ip)
    internal_log = fh.LOG / "internal/fail2ban.log"
    internal_log.rename(str(internal_log) + ".1")
    fh.client("flushlogs")
    time.sleep(1)
    # Rotate authentication logs and verify new file is followed.
    Path(logpath).rename(logpath + ".1")
    Path(logpath).touch(mode=0o600)
    time.sleep(2)
    fh.client("set", fh.JAIL, "bantime", "3")
    for i in range(3):
        append_line(failure("198.51.100.20", 45000 + i))
    wait_until(lambda: "198.51.100.20" in fh.banned_ips(), "rotated log ban")
    wait_until(lambda: "198.51.100.20" not in fh.banned_ips(), "automatic expiry")
    fh.client("set", fh.JAIL, "bantime", str(fh.BANTIME))
    fh.health(fh.read_manifest())
    # Uninstall keeps unrelated administrator additions, including inside our directory.
    with open("/etc/ssh/sshd_config", "a") as stream:
        stream.write("# administrator later change\n")
    Path("/etc/fanghu/administrator-note").write_text("keep me")
    fh.uninstall()
    assert Path("/etc/ssh/sshd_config").read_text() == original_ssh + "# administrator later change\n"
    assert Path("/etc/fanghu/administrator-note").read_text() == "keep me"
    Path("/etc/fanghu/administrator-note").unlink()
    Path("/etc/fanghu").rmdir()
    assert not fh.MANIFEST.exists() and not fh.LAUNCHER.exists()
    fh.uninstall()
    # First-install failure after writing files must leave a retryable state.
    with mock.patch.object(fh, "health", side_effect=fh.Error("deliberate CI failure")):
        try:
            fh.install(install_options())
        except fh.Error as exc:
            assert "回滚" in str(exc)
        else:
            raise AssertionError("Failed health check reported success")
    assert not fh.MANIFEST.exists() and not fh.LAUNCHER.exists()
    assert fh.SSH_BLOCK not in Path("/etc/ssh/sshd_config").read_text()
    fh.install(install_options())
    fh.uninstall()


def native_tests():
    import sqlite3
    # The client namespace reaches only its veth interface, so real DROP rules are tested.
    for command in (["ip", "netns", "add", "fh-ci-client"],
                    ["ip", "link", "add", "fh-ci-host", "type", "veth", "peer", "name", "fh-ci-peer"],
                    ["ip", "link", "set", "fh-ci-peer", "netns", "fh-ci-client"],
                    ["ip", "addr", "add", "198.18.0.1/24", "dev", "fh-ci-host"],
                    ["ip", "-6", "addr", "add", "fd42:fa::1/64", "dev", "fh-ci-host"],
                    ["ip", "link", "set", "fh-ci-host", "up"],
                    ["ip", "netns", "exec", "fh-ci-client", "ip", "addr", "add", "198.18.0.2/24", "dev", "fh-ci-peer"],
                    ["ip", "netns", "exec", "fh-ci-client", "ip", "-6", "addr", "add", "fd42:fa::2/64", "dev", "fh-ci-peer"],
                    ["ip", "netns", "exec", "fh-ci-client", "ip", "link", "set", "fh-ci-peer", "up"],
                    ["ip", "netns", "exec", "fh-ci-client", "ip", "link", "set", "lo", "up"]):
        fh.run(command)
    fh.run(["id", "runner"])
    fh.run(["chpasswd"], input_text="runner:Ci-login-7391\n")
    config = "Port 22222\nListenAddress 198.18.0.1\nListenAddress fd42:fa::1\nPasswordAuthentication yes\nUsePAM yes\n"
    Path("/etc/ssh/sshd_config").write_text(config)
    fh.run(["systemctl", "restart", "ssh"])
    # System detection must be read-only, with no install lock/dependencies/config.
    checked = fh.run(["sh", "install.sh", "--check"]).stdout
    assert "系统识别：ubuntu" in checked and "检查通过" in checked, checked
    assert not fh.MANIFEST.exists() and not Path("/run/fanghu-bootstrap.lock").exists()
    # Bootstrap tested with its real package detection, checksum, and systemd startup.
    env = dict(os.environ, FANGHU_SOURCE_DIR=str(Path(__file__).resolve().parents[1]))
    subprocess.run(["sh", "install.sh", "--firewall", args.firewall], env=env, check=True)
    manifest = fh.read_manifest()
    assert manifest["backend"] == "systemd"
    env["SSHPASS"] = "incorrect-ci-login"
    service = fh.Service()
    def attempt(host, correct=False):
        attempt_env = dict(env, SSHPASS="Ci-login-7391" if correct else "incorrect-ci-login")
        return subprocess.run(["ip", "netns", "exec", "fh-ci-client", "sshpass", "-e", "ssh", "-p", "22222", "-o", "ConnectTimeout=3", "-o", "ConnectionAttempts=1", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "PreferredAuthentications=" + "pass" + "word", "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1", "runner@" + host, "true"], env=attempt_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
    http = subprocess.Popen([sys.executable, "-m", "http.server", "22223", "--bind", "198.18.0.1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    processes.append(http)
    def connects():
        result = fh.run(["ip", "netns", "exec", "fh-ci-client", sys.executable, "-c", "import socket; s=socket.create_connection(('198.18.0.1',22223),2); s.close()"], check=False)
        return result.returncode == 0
    wait_until(connects, "HTTP initially accessible")
    for ip, host in (("198.18.0.2", "198.18.0.1"), ("fd42:fa::2", "fd42:fa::1")):
        assert attempt(host).returncode != 0
        time.sleep(1)
        assert ip not in fh.banned_ips()
        assert attempt(host, correct=True).returncode == 0
        assert attempt(host).returncode != 0
        time.sleep(1)
        assert ip not in fh.banned_ips()
        assert attempt(host).returncode != 0
        wait_until(lambda: ip in fh.banned_ips(), "real SSH third failure")
        def count_real_attempts():
            connection = sqlite3.connect(str(fh.DATA / "activity.sqlite3"))
            try:
                return connection.execute("SELECT COUNT(*) FROM events WHERE kind='认证失败' AND ip=?", (ip,)).fetchone()[0]
            finally:
                connection.close()
        wait_until(lambda: count_real_attempts() >= 3, "real journal events translated to Chinese audit")
        if ip == "198.18.0.2":
            assert not connects(), "All-ports ban did not block HTTP"
        database = sqlite3.connect(str(fh.DATA / "fail2ban.sqlite3"))
        expiry = database.execute("SELECT timeofban+bantime FROM bans WHERE jail=? AND ip=? ORDER BY timeofban DESC LIMIT 1", (fh.JAIL, ip)).fetchone()[0]
        database.close()
        service.command("restart")
        wait_until(lambda: fh.client("ping", check=False).returncode == 0, "restart")
        wait_until(lambda: ip in fh.banned_ips(), "persistent ban")
        database = sqlite3.connect(str(fh.DATA / "fail2ban.sqlite3"))
        restored = database.execute("SELECT timeofban+bantime FROM bans WHERE jail=? AND ip=? ORDER BY timeofban DESC LIMIT 1", (fh.JAIL, ip)).fetchone()[0]
        database.close()
        assert restored == expiry, "Restart extended ban expiry"
        if ip == "198.18.0.2":
            assert not connects(), "Restart failed to restore actual DROP rules"
        fh.client("set", fh.JAIL, "unbanip", ip)
    assert connects()
    # Expiry with a shortened live-only ban, then restore production policy.
    fh.client("set", fh.JAIL, "bantime", "5")
    for _ in range(3):
        attempt("198.18.0.1")
    wait_until(lambda: "198.18.0.2" in fh.banned_ips(), "short ban")
    wait_until(lambda: "198.18.0.2" not in fh.banned_ips(), "short ban expiry")
    fh.client("set", fh.JAIL, "bantime", str(fh.BANTIME))
    fh.health(manifest)
    # Existing UFW port management must not bypass an attacker's IP ban.
    fh.run(["apt-get", "-y", "install", "ufw"], timeout=60)
    fh.run(["ufw", "--force", "enable"])
    fh.control().open_ports(fh, "22222,22223", "tcp")
    assert connects()
    fh.client("set", fh.JAIL, "banip", "198.18.0.2")
    wait_until(lambda: "198.18.0.2" in fh.banned_ips(), "port-manager test ban")
    fh.control().open_ports(fh, "22223", "tcp")
    assert not connects(), "UFW allow bypassed the IP DROP rule"
    fh.health(manifest)
    fh.client("set", fh.JAIL, "unbanip", "198.18.0.2")
    wait_until(connects, "unbanned HTTP after UFW update")
    # Explicit console can exit without stopping the background daemon.
    result = subprocess.run([sys.executable, str(fh.ENGINE), "console"], input="0\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    assert result.returncode == 0 and "后台防护继续运行" in result.stdout
    fh.health(manifest)
    fh.uninstall()
    assert Path("/etc/ssh/sshd_config").read_text() == config
    assert connects() and attempt("198.18.0.1", correct=True).returncode == 0
    assert not fh.MANIFEST.exists()
    assert "Status: active" in fh.run(["ufw", "status"]).stdout
    fh.run(["ufw", "disable"])
    fh.run(["ip", "netns", "del", "fh-ci-client"])


try:
    Path("/run/sshd").mkdir(exist_ok=True)
    fh.run(["ssh-keygen", "-A"])
    Path(logpath).touch(mode=0o600)
    if args.native:
        native_tests()
    else:
        Path("/etc/ssh/sshd_config").write_text(original_ssh)
        ssh_process = subprocess.Popen([fh.executable("sshd"), "-D", "-E", logpath], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        processes.append(ssh_process)
        fh.Service = ContainerService
        time.sleep(0.5)
        fh.install(install_options())
        verify_regex()
        synthetic_tests()
    print("PASS: {} / {} / {} integration".format(args.service, args.firewall, "native" if args.native else "container"))
finally:
    for process in reversed(processes):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
    for filename in ("/var/lib/fanghu-logs/internal/fail2ban.log", "/var/lib/fanghu-logs/fanghu.log", "/var/log/fanghu-ci-daemon.log", logpath):
        if Path(filename).exists():
            print("--- " + filename + " ---")
            print(Path(filename).read_text(errors="replace")[-16000:])
