#!/bin/sh
# Exercise the real installer's dependency function on a disposable container.
set -eu
[ "${FANGHU_TEST_DISPOSABLE:-}" = 1 ] && [ "$(id -u)" -eq 0 ] || exit 1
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
case "$manager" in
    apt) DEBIAN_FRONTEND=noninteractive apt-get install -y openssh-server ;;
    dnf) "$pm" -y install openssh-server ;;
    zypper) zypper --non-interactive install openssh ;;
    apk) apk add openssh ;;
esac
