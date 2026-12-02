# FANGHU · Linux SSH 防爆破管理工具

中文交互控制台、自动依赖准备、攻击 IP 统计、中文审计日志及在线升级。

默认策略：同一 IP 在 **10 分钟内累计 3 次密码认证失败**，封禁其 **全部入站访问 48 小时**。支持 IPv4、IPv6，到期自动解封；服务或服务器重启后恢复未到期封禁。

**端口沿用服务器现有放行规则，默认只过滤攻击 IP。** 不启用新的 UFW/firewalld，不设置全局默认拒绝，不改 SSH 端口、root 登录、密码或密钥登录方式。

## 一键安装

在要保护的 **Linux 服务器**使用 root，复制以下整段一次执行。即使没有 curl、wget，也会先用本机包管理器准备 curl 和证书，再下载本仓库安装器：

<!-- fanghu:entry:start -->
```sh
sh -c '
set -eu
if [ "$(uname -s)" != Linux ] || [ "$(id -u)" -ne 0 ]; then
    echo "请在 Linux 服务器使用 root 运行。" >&2
    exit 1
fi
if ! command -v curl >/dev/null 2>&1 || { [ ! -s /etc/ssl/certs/ca-certificates.crt ] && [ ! -s /etc/pki/tls/certs/ca-bundle.crt ] && [ ! -s /etc/ssl/ca-bundle.pem ]; }; then
    packages=ca-certificates
    if ! command -v curl >/dev/null 2>&1; then packages="ca-certificates curl"; fi
    echo "正在自动准备 HTTPS 下载工具与证书……"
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
'
```
<!-- fanghu:entry:end -->

这是一条 `sh -c` 命令，多行排版便于检查。整段照抄即可，不需要填 `XXX`、临时文件名或仓库地址。安装阶段无交互，只有进入管理控制台才有菜单。

**你使用 Debian/Ubuntu 时，也可以用这条简短命令：**

```sh
sh -c 'set -e; command -v curl >/dev/null 2>&1 || { apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y install curl ca-certificates; }; script=$(curl -fsSL https://raw.githubusercontent.com/a06342637/fanghu/main/install.sh) || { echo "下载失败，请检查网络。" >&2; exit 1; }; exec sh -c "$script"'
```

需要有可访问的软件源与 GitHub、正在运行的 OpenSSH，以及 systemd 或 OpenRC。普通用户应先通过自己的管理员方式取得 root。自动安装 sudo 只提供工具，不授予用户 sudo 权限，不改 sudoers；安装脚本不会等待 sudo 密码。

安装器检测并补齐缺少的 **sudo、wget、curl、vim、net-tools、zip、unzip**，同时准备 Python、Fail2ban、日志轮转和必要的 IP 过滤工具。已有 curl-minimal 会复用；工具可用时不会为它强制换包。RHEL 系使用 EPEL 的 Fail2ban 服务端包，不使用会引入 firewalld 的完整元包。

安装器先完整下载源码，再分别校验管理程序和控制台模块的 SHA-256；失败不会执行下载残片。安装失败返回非零退出码并给中文提示，配置或服务启动失败时尝试回滚。

## 中文交互控制台

安装后执行：

```sh
fanghu
```

或显式进入：

```sh
fanghu console
```

菜单提供：

```text
FANGHU 防爆破管理控制台
策略：10 分钟 3 次密码失败 → 全部入站封禁 48 小时
端口：沿用现有放行规则；仅过滤攻击 IP

1  防护状态与完整检查      2  最近攻击 IP 统计
3  当前封禁与解封时间      4  手动解封 IP
5  白名单管理              6  检查更新 / 在线升级
7  端口查看 / 一键放通     8  查看中文日志
9  重启防护服务           99  一键卸载
0  退出控制台（后台防护继续运行）
```

退出控制台、关闭 SSH 会话不会停止后台防护。卸载菜单需要输入“卸载”确认；直接执行 `fanghu uninstall` 仍为无交互卸载。

## 最近攻击与中文日志

按最近 **1 小时、24 小时或 7 天**查看来源 IP、失败次数、最后发生时间及当前封禁状态。统计来自 Fail2ban 实际匹配的 SSH 认证失败事件，不用用户名中的文字推测来源地址，也不通过外部服务上传 IP 查询位置。

```sh
fanghu attacks
fanghu attacks --hours 1
fanghu attacks --hours 168 --limit 50
fanghu list
fanghu logs --lines 100
```

中文主日志位于 `/var/lib/fanghu-logs/fanghu.log`，示例：

```text
2026-12-03T08:10:01+08:00 【认证失败】IP=203.0.113.8；检测到 SSH 密码认证失败
2026-12-03T08:10:05+08:00 【封禁】IP=203.0.113.8；已封禁全部入站访问，封禁时长 172800 秒，到期自动解除
2026-12-03T09:00:00+08:00 【恢复封禁】IP=203.0.113.8；已恢复未到期的 IP 封禁，原到期时间继续有效
2026-12-05T08:10:05+08:00 【解封】IP=203.0.113.8；已解除本工具的 IP 封禁
```

日志时间带服务器当地时区偏移。恢复封禁不会当作新认证失败重复统计。攻击数据库保留最近 7 天，定时限制到最近 10 万条事件；文本日志每周轮转，保留 8 份。数据库与日志目录由 root 管理。

主日志和控制台使用中文。SSH 系统原始日志保持原样；Fail2ban 底层原始诊断记录放在 `internal/` 子目录，保留原始内容用于排查，不作为中文控制台的默认日志。

规则是 10 分钟内**累计** 3 次，不要求连续；中间成功登录不清零之前的失败。同一 IP 的不同账号合并计数。只匹配最终密码失败事件，不把对应 PAM、无效用户名、断连日志重复累计；公钥失败不计入。文件日志延迟写入时，Fail2ban 按观察到事件的时间处理，服务器时间及日志服务应保持正常。

## 在线升级

控制台选 **6**，检查版本后确认升级。也可使用命令：

```sh
fanghu upgrade --check
fanghu upgrade
```

只执行更高版本的升级，保留已有白名单、未到期封禁、攻击统计和 SSH 设置。升级通过 HTTPS 获取本仓库安装入口，下载完整代码并校验两个源码文件的哈希；失败按安装器结果回滚，不强制降级。

**从旧版本 1.0.x 升级：**旧版本没有交互控制台，先重新运行上面的安装命令，之后执行 `fanghu`。固定版本也可从 `v1.1.0` 标签安装；不要混用不同版本的安装器和源码。

## 端口与已有防火墙

默认只使用底层 nft/iptables 过滤攻击 IP，不启动新的管理型防火墙。优先复用已有 nft 工具；没有可用工具时补齐 iptables/ip6tables 工具。不会执行 `flush ruleset`、清空 INPUT、设置全局 DROP 或关闭当前放行端口。

**现在能访问的端口保留原有规则。** 不把所有“正在监听”的端口自动暴露到公网：监听的数据库或本机服务可能原本就受到限制。

如果服务器已经启用了 **UFW 或 firewalld**，控制台选 **7** 可以查看监听端口、放通指定端口或范围：

```sh
fanghu ports status
fanghu ports allow 80,443 --protocol tcp
fanghu ports allow 8000-8010 --protocol tcp
fanghu ports allow 51820 --protocol udp
fanghu ports allow 443 --protocol tcp --zone public
```

协议支持 tcp、udp；firewalld 自动选择唯一活动区域；没有活动区域时使用默认区域，有多个活动区域时必须明确指定目标。UFW/firewalld 没有启用时，不会为了开端口启用新防火墙。原生 nft/iptables 的其他手工策略应由其原管理方式配置，工具不猜测修改；云安全组、路由器和上游网络规则不由本机脚本控制。

每次放通端口后重新加载本工具正在封禁的 IP，使端口 ACCEPT 规则不会绕过攻击 IP 封禁。控制台明确开放的端口在卸载后保留，避免卸载导致管理员连接被关闭。端口操作的成功表示本机防火墙规则已提交，公网连通仍受云端等其他规则约束。

## 常用命令、白名单与卸载

| 命令 | 用途 |
| --- | --- |
| `fanghu` / `fanghu console` | 中文交互管理 |
| `fanghu status` / `fanghu doctor` | 检查服务、规则、开机启动及中文日志监控 |
| `fanghu attacks` | 最近 24 小时攻击统计 |
| `fanghu list` | 当前封禁与解封时间 |
| `fanghu unban 203.0.113.8` | 手动解封 |
| `fanghu allow add 203.0.113.8` | 添加白名单并解除对应封禁 |
| `fanghu allow add 203.0.113.0/24` | 添加网段白名单 |
| `fanghu allow remove 203.0.113.8` | 移除白名单 |
| `fanghu upgrade` | 在线升级 |
| `fanghu logs` | 查看中文主日志 |
| `fanghu uninstall` | 无交互一键卸载 |

示例 IP 是文档地址，添加白名单时换成自己的管理 IP。默认只豁免 `127.0.0.0/8` 和 `::1/128`，不会自动永久豁免安装者的公网 IP。共享家庭、公司或 VPN 出口被封时，同出口其他用户也会受影响。

卸载停止独立服务、取消开机启动、解除自身封禁并撤销 SSH 附加配置，清理自身程序和数据库。保留既有防火墙策略、管理者明确开放的端口、共享依赖包、中文日志与 SSH 备份。管理员后来添加或改动的文件会保留并给中文提示。

误封后通过云厂商控制台/VNC/串口进入服务器，执行 `fanghu unban <你的IP>` 或加入白名单。不要用唯一的登录出口 IP 测试封禁。

## 安装选项与故障恢复

查看固定版本代码后安装：

```sh
git clone --branch v1.1.0 https://github.com/a06342637/fanghu.git
cd fanghu
sh install.sh --check
FANGHU_SOURCE_DIR="$PWD" sh install.sh
```

`--check` 只读检查基础条件，不准备依赖。安装可指定参数：

```sh
sh install.sh --allow-ip 203.0.113.8
sh install.sh --logpath /var/log/secure
sh install.sh --ssh-config /etc/ssh/custom-sshd.conf
sh install.sh --firewall iptables
```

日志文件必须由 root 管理且不可由其他用户写入。优先选择 journal，否则选择一个认证日志来源。没有可靠日志会明确失败。自定义 SSH 配置必须确实是当前 SSH 服务使用的文件；不支持非标准服务名称。指定 nftables 后端需要该工具已可用，默认不会为此引入 nftables 服务包。

安装前备份 SSH 配置、加载前验证；失败尽量撤销本次配置、规则和启动项。软件包、EPEL、日志及备份可能保留。强制断电或 `kill -9` 无法执行回滚，请从服务器控制台检查状态。

如果 SSH 中的本工具标记被管理员改坏，工具会拒绝猜测性恢复。对照 `/var/backups/fanghu/` 的备份，从当前 SSH 配置移除 `# BEGIN FANGHU MANAGED INCLUDE`、`Include /etc/fanghu/sshd.conf`、`# END FANGHU MANAGED INCLUDE` 三行，保留自己的其他修改。执行 `sshd -t` 通过后，再用 `systemctl reload ssh`、`systemctl reload sshd` 或 `rc-service sshd reload` 加载。

已有的 Fail2ban、云安全策略或其他防火墙可能叠加更严格限制。其他软件重置过滤规则后，请运行 `fanghu doctor` 检查。

## 兼容、目录和测试

| 系统系列 | 包管理器 | 后台启动 |
| --- | --- | --- |
| Ubuntu / Debian | apt | systemd |
| RHEL / Rocky / AlmaLinux / CentOS Stream 8、9、10 | dnf / yum + EPEL | systemd |
| Fedora | dnf | systemd |
| openSUSE Leap / Tumbleweed | zypper | systemd |
| Alpine（需 community 软件源） | apk | OpenRC |

使用仍受维护、提供 OpenSSH 与 Fail2ban 的版本。需要支持所选 IP 过滤工具的 Linux 内核。普通无 init 容器、Dropbear、CentOS 7、Amazon Linux、SLES、Windows 不在支持范围；本工具也不替代大流量 DDoS 防护。

| 路径 | 内容 |
| --- | --- |
| `/usr/local/bin/fanghu` | 管理入口 |
| `/usr/local/lib/fanghu/` | 管理程序与控制台模块 |
| `/etc/fanghu/` | 独立 Fail2ban、SSH 附加配置 |
| `/var/lib/fanghu/` | 安装记录、封禁数据库、攻击事件与日志游标 |
| `/run/fanghu/` | 私有 socket、PID、锁与升级临时目录 |
| `/var/lib/fanghu-logs/fanghu.log` | 中文主日志 |
| `/var/lib/fanghu-logs/internal/` | 底层诊断日志 |
| `/var/backups/fanghu/` | SSH 配置备份 |

代码使用标准库及参数数组调用系统命令，不把控制台输入拼接为 shell 命令。IP、CIDR、端口、协议、区域和路径经过校验；拒绝危险符号链接及可由普通用户写入的程序路径。使用独立过滤链/表、操作锁、原子文件写入、持久化日志游标。日志不主动记录密码或密钥，底层 OpenSSH 可能记录账号、IP 和公钥指纹。

GitHub Actions 验证最小 Debian 没有 curl/wget 时的工具准备；在 Ubuntu 原生 systemd 上验证真实 SSH、IPv6、全部入站封禁、服务重启、中文事件、已有 UFW 放通端口后封禁仍有效及卸载。多发行版容器使用真实 SSH、Fail2ban、过滤规则和中文监控验证计数、日志轮转、重装与回滚；容器替代 init 操作，不等同于每种发行版的真实开机测试。

开发检查：

```sh
python3 tools/sync_hash.py --check
python3 tools/sync_entry.py --check
shellcheck install.sh bootstrap.sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

**不要在生产服务器执行 `tests/integration.py`**：它会改写 SSH、设置临时 CI 账号密码、建立测试网络，并在 CI 中启用 UFW 验证已有防火墙场景。
