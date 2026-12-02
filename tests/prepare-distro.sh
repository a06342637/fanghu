#!/bin/sh
# Exercise the real installer's dependency function on a disposable container.
set -eu
[ "${FANGHU_TEST_DISPOSABLE:-}" = 1 ] && [ "$(id -u)" -eq 0 ] || exit 1
had_ufw=0
had_firewalld=0
command -v ufw >/dev/null 2>&1 && had_ufw=1
command -v firewall-cmd >/dev/null 2>&1 && had_firewalld=1
os_id=$(sed -n 's/^ID=//p' /etc/os-release | head -n 1 | tr -d '"')
case "$os_id" in
    ubuntu|debian) manager=apt ;;
    rhel|rocky|almalinux|centos|fedora) manager=dnf ;;
    opensuse-leap|opensuse-tumbleweed) manager=zypper ;;
    alpine) manager=apk ;;
    *) exit 1 ;;
esac
temporary=$(mktemp /tmp/fanghu-ci-packages.XXXXXXXX)
trap 'rm -f -- "$temporary"' EXIT
# Only the root-invoked, checked-out installer function is sourced, never user input.
sed -n '/^install_packages() {$/,/^}$/p' install.sh > "$temporary"
. "$temporary"
install_packages
for tool in sudo wget curl vim ifconfig zip unzip ss; do command -v "$tool" >/dev/null 2>&1 || { echo "Missing required tool: $tool" >&2; exit 1; }; done
if [ "$had_ufw" -eq 0 ] && command -v ufw >/dev/null 2>&1; then echo 'Unexpected UFW installation' >&2; exit 1; fi
if [ "$had_firewalld" -eq 0 ] && command -v firewall-cmd >/dev/null 2>&1; then echo 'Unexpected firewalld installation' >&2; exit 1; fi
case "$manager" in
    apt) DEBIAN_FRONTEND=noninteractive apt-get install -y openssh-server ;;
    dnf) "$pm" -y install openssh-server ;;
    zypper) zypper --non-interactive install openssh ;;
    apk) apk add openssh ;;
esac
