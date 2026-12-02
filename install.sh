#!/bin/sh
# POSIX sh bootstrap. Run the fully downloaded script, never a partial pipe.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin
export PATH
umask 077
VERSION=1.0.1
# Updated by tools/sync_hash.py before each release.
ENGINE_SHA256=a33ebaed80aadcf5f65234c86651dc43f67727c0aa28c50ac18bae8ae1685cd6
SOURCE_URL="https://raw.githubusercontent.com/a06342637/fanghu/v${VERSION}/src/fanghu.py"
workdir=''
bootstrap_locked=0
success=0
operation=安装
if [ "${1:-}" = --check ]; then operation=检查; fi
cleanup() {
    result=$?
    trap - EXIT HUP INT TERM
    if [ -n "$workdir" ] && [ -d "$workdir" ]; then
        # mktemp creates this exact directory; never use a user-supplied deletion path.
        case "$workdir" in /tmp/fanghu-bootstrap.*) rm -f -- "$workdir/fanghu.py"; rmdir -- "$workdir" 2>/dev/null || true;; esac
    fi
    if [ "$bootstrap_locked" -eq 1 ]; then rmdir /run/fanghu-bootstrap.lock 2>/dev/null || true; fi
    if [ "$success" -ne 1 ]; then
        printf '\n%s未完成：请检查以上错误，修复后可重新执行。\n' "$operation" >&2
        printf '不会因下载失败执行不完整代码；日志和恢复方式见 README。\n' >&2
        [ "$result" -ne 0 ] || result=1
    fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
die() { printf '\n%s失败：%s\n' "$operation" "$*" >&2; exit 1; }
[ "$(uname -s)" = Linux ] || die '仅支持 Linux 服务器。'
if [ "$operation" = 安装 ]; then
    [ "$(id -u)" -eq 0 ] || die '需要 root 权限；请使用 root 账户或 sudo -n。'
else
    [ "$#" -eq 1 ] || die '--check 不接受其他参数。'
fi
[ -f /etc/os-release ] || die '无法识别服务器发行版。'
# Parse only the ID field; do not source/execute an OS metadata file.
os_id=$(sed -n 's/^ID=//p' /etc/os-release | head -n 1 | tr -d '"')
case "$os_id" in
    ubuntu|debian) manager=apt ;;
    rhel|rocky|almalinux|centos|fedora) manager=dnf ;;
    opensuse-leap|opensuse-tumbleweed) manager=zypper ;;
    alpine) manager=apk ;;
    *) die "暂不支持的发行版：$os_id；不执行系统修改。" ;;
esac
os_version=$(sed -n 's/^VERSION_ID=//p' /etc/os-release | head -n 1 | tr -d '"')
if [ "$manager" = dnf ] && [ "$os_id" != fedora ]; then
    case "$os_version" in 8|8.*|9|9.*|10|10.*) ;; *) die 'RHEL 系仅支持 8、9、10。';; esac
fi
if [ -d /run/systemd/system ]; then
    init_kind=systemd
    systemctl is-active --quiet ssh || systemctl is-active --quiet sshd || die '没有正在运行的 SSH 服务，请先正常配置并启动 OpenSSH。'
elif command -v rc-service >/dev/null 2>&1; then
    init_kind=OpenRC
    rc-service sshd status >/dev/null 2>&1 || rc-service ssh status >/dev/null 2>&1 || die '没有正在运行的 SSH 服务，请先正常配置并启动 OpenSSH。'
else
    die '需要正常运行的 systemd 或 OpenRC，不支持普通无 init 容器。'
fi
command -v sshd >/dev/null 2>&1 || die '未安装 OpenSSH 服务端，请先配置可正常登录的 SSH。'
package_name=$manager
if [ "$manager" = apt ]; then package_name=apt-get; fi
if [ "$manager" = dnf ] && ! command -v dnf >/dev/null 2>&1; then package_name=yum; fi
command -v "$package_name" >/dev/null 2>&1 || die "缺少系统包管理器：$package_name。"
printf '系统识别：%s %s；架构：%s。\n' "$os_id" "${os_version:-未知版本}" "$(uname -m)"
printf '自动选择：包管理器 %s；启动方式 %s；SSH 服务运行正常。\n' "$package_name" "$init_kind"
if [ "$operation" = 检查 ]; then
    success=1
    printf '检查通过：本机基础安装条件符合要求，安装时将自动选择对应方案。\n'
    exit 0
fi
mkdir /run/fanghu-bootstrap.lock 2>/dev/null || die '已有安装程序正在运行；若上次被强制终止，请确认没有安装进程后删除 /run/fanghu-bootstrap.lock 空目录。'
bootstrap_locked=1
printf '正在准备 fanghu %s，系统：%s，全程无需交互……\n' "$VERSION" "$os_id"

install_packages() {
    case "$manager" in
        apt)
            export DEBIAN_FRONTEND=noninteractive
            export NEEDRESTART_MODE=l
            apt-get -o Acquire::Retries=3 update
            apt-get -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confold -y --no-install-recommends install python3 python3-systemd fail2ban nftables iptables ca-certificates curl logrotate
            ;;
        dnf)
            if command -v dnf >/dev/null 2>&1; then pm=dnf; else pm=yum; fi
            if [ "$os_id" != fedora ]; then
                # EPEL is the maintained distribution package source for Fail2ban on EL.
                el_major=$(sed -n 's/^VERSION_ID=//p' /etc/os-release | head -n 1 | tr -d '"' | cut -d . -f 1)
                case "$el_major" in 8|9|10) ;; *) die 'RHEL 系仅支持 8、9、10。';; esac
                "$pm" -y install "https://dl.fedoraproject.org/pub/epel/epel-release-latest-${el_major}.noarch.rpm"
            fi
            # curl-minimal already supports HTTPS; do not replace conflicting packages.
            if ! command -v curl >/dev/null 2>&1; then "$pm" -y install curl; fi
            "$pm" -y install python3 python3-systemd fail2ban nftables iptables ca-certificates logrotate
            ;;
        zypper)
            zypper --non-interactive refresh
            zypper --non-interactive install python3 python3-systemd fail2ban nftables iptables ca-certificates curl logrotate
            ;;
        apk)
            apk add python3 fail2ban fail2ban-openrc nftables iptables ip6tables ca-certificates curl logrotate
            ;;
    esac
}

# Distribution package installers may auto-start the default Fail2ban instance.
# Record its existence; never stop/disable an instance that was already installed.
had_fail2ban=0
if command -v fail2ban-server >/dev/null 2>&1; then had_fail2ban=1; fi
install_packages
if [ "$had_fail2ban" -eq 0 ]; then
    if [ -d /run/systemd/system ]; then
        systemctl disable --now fail2ban >/dev/null 2>&1 || true
    elif command -v rc-service >/dev/null 2>&1; then
        rc-service fail2ban stop >/dev/null 2>&1 || true
        rc-update del fail2ban default >/dev/null 2>&1 || true
    fi
fi
workdir=$(mktemp -d /tmp/fanghu-bootstrap.XXXXXXXXXX)
# A local source mode is only for an explicitly selected, root-invoked checkout/CI.
if [ -n "${FANGHU_SOURCE_DIR:-}" ]; then
    [ -f "$FANGHU_SOURCE_DIR/src/fanghu.py" ] || die '本地源码缺少 src/fanghu.py。'
    cp -- "$FANGHU_SOURCE_DIR/src/fanghu.py" "$workdir/fanghu.py"
else
    curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 3 --connect-timeout 20 --max-time 180 "$SOURCE_URL" -o "$workdir/fanghu.py"
fi
actual=$(sha256sum "$workdir/fanghu.py" | cut -d ' ' -f 1)
[ "$actual" = "$ENGINE_SHA256" ] || die '源码 SHA-256 校验失败，拒绝执行。请下载同一发布版本的完整安装器。'
python3 "$workdir/fanghu.py" install "$@"
success=1
