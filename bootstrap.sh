#!/bin/sh
# This loader can prepare HTTPS download tools before fetching the installer.
set -eu
if [ "$(uname -s)" != Linux ] || [ "$(id -u)" -ne 0 ]; then
    echo "请在 Linux 服务器使用 root 运行。" >&2
    exit 1
fi
if ! command -v curl >/dev/null 2>&1 || { [ ! -s /etc/ssl/certs/ca-certificates.crt ] && [ ! -s /etc/pki/tls/certs/ca-bundle.crt ] && [ ! -s /etc/ssl/ca-bundle.pem ]; }; then
    packages=ca-certificates
    if ! command -v curl >/dev/null 2>&1; then packages="ca-certificates curl"; fi
    echo "正在自动准备 HTTPS 下载工具与证书……"
    # Both package names are fixed constants, never supplied by user input.
    # shellcheck disable=SC2086
    if command -v apt-get >/dev/null 2>&1; then
        export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
        apt-get -o Acquire::Retries=3 update
        apt-get -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confold -y install $packages
    elif command -v dnf >/dev/null 2>&1; then
        dnf -y install $packages
    elif command -v yum >/dev/null 2>&1; then
        yum -y install $packages
    elif command -v zypper >/dev/null 2>&1; then
        zypper --non-interactive install $packages
    elif command -v apk >/dev/null 2>&1; then
        apk add $packages
    else
        echo "没有受支持的包管理器，无法准备下载工具。" >&2
        exit 1
    fi
fi
if [ "${1:-}" = --prepare-only ]; then
    echo "下载工具准备完成：curl 与 HTTPS 证书已可用。"
    exit 0
fi
if [ -n "${FANGHU_SOURCE_DIR:-}" ]; then
    script=$(cat "$FANGHU_SOURCE_DIR/install.sh")
else
    url=https://raw.githubusercontent.com/a06342637/fanghu/main/install.sh
    script=$(curl -fsSL --retry 3 --connect-timeout 20 --max-time 180 "$url") || script=$(wget -qO- "$url") || { echo "下载失败，请检查网络或软件源。" >&2; exit 1; }
fi
exec sh -c "$script" sh "$@"
