# fanghu：Linux 一键 SSH 防爆破

同一 IP 在 **10 分钟内累计输错 3 次密码**，封禁该 IP 的**全部入站访问 48 小时**，到期自动解封。支持 IPv4、IPv6，安装无需交互，安装后立即运行并设置开机启动。

使用独立的 Fail2ban 实例；保留现有 SSH 端口、密码登录、root 登录和密钥登录方式。增加空密码禁用、30 秒认证超时、未认证并发连接限制。安装、管理和卸载的结果都有中文提示。

> 本工具保护 Linux OpenSSH，不包含网站、面板、FTP、数据库或 Windows；不能替代云端 DDoS 防护。仅在自己管理的服务器上安装。

## 一键安装

**以下命令在要保护的 Linux 服务器上执行。**本地 Windows 目录只是源码仓库，不是安装目标。服务器必须已经安装并正常运行 OpenSSH，并有 systemd 或 OpenRC。

**所有支持的 Linux 系统使用同一条命令，直接使用本仓库地址。用 root 整行照抄，无需修改参数：**

```sh
sh -c 'url=https://raw.githubusercontent.com/a06342637/fanghu/main/install.sh; script=$(curl -fsSL "$url") || script=$(wget -qO- "$url") || { echo "下载失败，请检查网络及 curl/wget。" >&2; exit 1; }; exec sh -c "$script"'
```

这行命令先尝试 curl，失败时自动尝试 wget；只在完整下载成功后执行。脚本先下载到内存，命令里没有临时文件名、`XXXXXXXX` 或需要手动填写的仓库地址。服务器需要至少有 curl、wget 中的一种，并能访问 GitHub。

使用已配置免密 sudo 的普通用户：

```sh
sudo -n sh -c 'url=https://raw.githubusercontent.com/a06342637/fanghu/main/install.sh; script=$(curl -fsSL "$url") || script=$(wget -qO- "$url") || { echo "下载失败，请检查网络及 curl/wget。" >&2; exit 1; }; exec sh -c "$script"'
```

`sudo -n` 不会等待输入密码，权限不足时直接退出；没有免密 sudo 时先使用管理员方式进入 root。

### 自动识别服务器

运行后会用中文显示本机发行版、版本、CPU 架构、包管理器、启动方式和 SSH 服务状态。例如：

```text
系统识别：ubuntu 24.04；架构：x86_64。
自动选择：包管理器 apt-get；启动方式 systemd；SSH 服务运行正常。
正在准备 fanghu 1.0.1，系统：ubuntu，全程无需交互……
```

Ubuntu/Debian 自动使用 apt；RHEL/Rocky/AlmaLinux/CentOS Stream/Fedora 自动使用 dnf 或 yum；openSUSE 自动使用 zypper；Alpine 自动使用 apk。无需自己选择系统命令。安装器会自动准备 Python、Fail2ban、防火墙、curl 和证书等依赖，并复用可用的 curl-minimal。

系统或启动方式不支持、SSH 没有运行时，会提前用中文提示失败。Alpine 需要启用官方 community 软件源，并运行 OpenRC、OpenSSH 和认证日志服务。

安装器从本仓库取得固定版本的管理程序并校验内置 SHA-256。`main/install.sh` 是最新安装入口，内部版本及哈希匹配后才执行管理程序。若希望使用固定版本，将入口 URL 中的 `main` 改为 `v1.0.1` 即可。

### 下载后安装、指定白名单

也可以先下载固定版本，查看代码后安装：

```sh
git clone --branch v1.0.1 https://github.com/a06342637/fanghu.git
cd fanghu
FANGHU_SOURCE_DIR="$PWD" sh install.sh
```

进入上面的源码目录后，可先检查服务器基础安装条件（不安装依赖、不修改防护配置）：

```sh
sh install.sh --check
```

建议将固定管理出口 IP 加入白名单。对已完整下载的安装器使用：

```sh
sh install.sh --allow-ip 203.0.113.8 --allow-ip 2001:db8:1234::/64
```

以上是文档示例地址，需换成自己的管理 IP。支持多次指定 `--allow-ip`。默认白名单只有 `127.0.0.0/8` 和 `::1/128`，不会自动永久放行安装者 IP。

高级参数：

```sh
sh install.sh --logpath /var/log/secure
sh install.sh --ssh-config /etc/ssh/custom-sshd.conf
sh install.sh --firewall iptables
```

`--logpath` 必须是 root 所有、不可由其他用户写入的普通日志文件。日志默认优先使用 systemd journal，否则从认证日志中选择一个来源。没有可靠日志时安装明确失败。自定义 SSH 配置必须确实是当前运行服务使用的配置；非标准服务名称暂不支持。

## 安装结束的中文提示

只有 Fail2ban 规则、SSH 配置、防火墙、运行状态和开机启动检查通过，才输出：

```text
安装成功：fanghu 防护服务正在运行，已设置开机启动。
防护规则：同一 IP 在 10 分钟内累计 3 次密码失败，封禁全部入站访问 48 小时。
地址支持：IPv4、IPv6；防火墙：nftables；日志来源：systemd journal。
白名单：127.0.0.0/8、::1/128
查看状态：fanghu status  |  封禁列表：fanghu list  |  手动解封：fanghu unban <IP>
一键卸载：fanghu uninstall  |  完整检查：fanghu doctor
日志：/var/lib/fanghu-logs/；SSH 备份：/var/backups/fanghu/。
```

实际会显示所选后端、日志和白名单。软件源、Fail2ban 等第三方程序的原始输出可能是英文，安装器最后提供中文结果。失败返回非零退出码，不显示“安装成功”。

## 查看、解封和白名单

以下管理命令需要 root，普通用户可加 `sudo -n`。

| 命令 | 用途 |
| --- | --- |
| `fanghu status` | 查看运行状态、规则、白名单 |
| `fanghu doctor` | 检查服务、开机启动、防火墙及 SSH 配置 |
| `fanghu list` | 查看正在封禁的 IP 和当地时间的解封日期 |
| `fanghu unban 203.0.113.8` | 立即解封指定 IP |
| `fanghu allow add 203.0.113.8` | 添加白名单，并解除该地址已有封禁 |
| `fanghu allow add 203.0.113.0/24` | 添加整个网段白名单 |
| `fanghu allow remove 203.0.113.8` | 移除白名单 |
| `fanghu uninstall` | 一键卸载，无确认提示 |

规则是 **10 分钟内累计 3 次**，并非必须连续失败。中间成功登录不会清零之前的失败。同一 IP 的不同账号合并计数。只统计 OpenSSH 最终密码认证失败日志，不把对应 PAM、无效用户名、断连日志再次算作错误；公钥失败不计入。

文件日志在运行中延迟写入时，Fail2ban 按观察到事件的时间处理，因此应保持服务器时间及日志服务正常。48 小时从触发封禁时起计算，不递增；重启恢复剩余封禁时间，不重新开始 48 小时。生效范围是本机 INPUT 入站流量，包括现有连接的后续入站数据包；转发到容器的 FORWARD 流量及出站流量不在本工具范围内。

系统中已有的 Fail2ban、防火墙或云安全规则会继续生效，可能实施更严格的限制。`fanghu doctor` 会提示另外运行的默认 Fail2ban 实例。不要用正在登录服务器的唯一出口 IP 测试封禁。

## 一键卸载和误封恢复

```sh
fanghu uninstall
```

或：

```sh
sudo -n fanghu uninstall
```

卸载会停止独立服务、取消开机启动、解除自身封禁并撤销 SSH 附加配置；不清空其他防火墙规则，不自动卸载共享依赖。日志和 SSH 备份保留在 `/var/lib/fanghu-logs/`、`/var/backups/fanghu/`。管理员后来添加或修改的文件会保留并在中文结果中列出。

若被误封，请通过云厂商网页控制台/VNC/串口控制台进入服务器，再执行 `fanghu unban <你的公网IP>`，或加入白名单。家庭、公司、VPN 等共享出口 IP 被封时，同一出口的其他用户也会受到影响。

**SSH 配置标记被手工改坏时**，工具会拒绝猜测性卸载。控制台恢复步骤：

1. 查看 `/var/backups/fanghu/` 的安装前备份，与当前 `/etc/ssh/sshd_config` 对照。
2. 从当前配置移除仅属于本工具的三行：`# BEGIN FANGHU MANAGED INCLUDE`、`Include /etc/fanghu/sshd.conf`、`# END FANGHU MANAGED INCLUDE`，保留自己后来添加的其他设置。
3. 执行 `sshd -t`，通过后再用 `systemctl reload ssh`、`systemctl reload sshd` 或 `rc-service sshd reload` 加载。
4. 在确认配置正确后处理工具遗留文件。不要直接覆盖整份 SSH 配置或清空防火墙。

安装失败会尝试撤销本次配置、规则及启动项修改。软件包、EPEL 软件源、日志和备份可能保留，便于排查及重新安装。若回滚存在异常，末尾会明确列出。强制断电或 `kill -9` 无法运行回滚，请从控制台检查状态及备份。

## 系统兼容与维护

| 系列 | 包管理器 | 启动方式 |
| --- | --- | --- |
| Ubuntu / Debian | apt | systemd |
| RHEL / Rocky / AlmaLinux / CentOS Stream 8、9、10 | dnf / yum + EPEL | systemd |
| Fedora | dnf | systemd |
| openSUSE Leap / Tumbleweed | zypper | systemd |
| Alpine | apk，需 community | OpenRC |

使用仍受维护、提供 OpenSSH 和 Fail2ban 的版本。不支持无 init 的普通 Docker 容器、Dropbear、CentOS 7、Amazon Linux、SLES 或 Windows；安装器发现不支持的发行版会提前退出。没有 IPv6 防火墙能力时不会静默宣称双栈防护成功。云防火墙与其他软件重置本机规则后，应运行 `fanghu doctor` 检查。

重复执行安装器会重新验证及安装，不重复创建服务。升级可重新执行上面的统一命令，或使用新的固定发布版本安装器；不要混用不同版本的安装器与源码。已有安装不支持直接切换防火墙后端，需先卸载再重新安装。

目录布局：

| 服务器路径 | 内容 |
| --- | --- |
| `/usr/local/bin/fanghu` | 管理命令入口 |
| `/usr/local/lib/fanghu/` | root 所有的管理程序 |
| `/etc/fanghu/` | 独立 Fail2ban 与 SSH 附加配置 |
| `/var/lib/fanghu/` | 安装记录与封禁数据库 |
| `/run/fanghu/` | 私有 socket、PID、操作锁 |
| `/var/lib/fanghu-logs/` | 日志，logrotate 每周轮转，保留 8 份 |
| `/var/backups/fanghu/` | 安装前 SSH 配置备份 |

## 代码安全与测试

- 管理程序使用 Python 标准库和参数数组调用系统命令，不使用 `eval` 或 `shell=True` 执行用户输入。
- 严格校验 IP/CIDR、配置路径、文件归属和权限；拒绝危险符号链接。操作锁防止并发修改，文件使用原子写入。
- 防火墙有独立命名空间，发现同名外部规则时拒绝接管；清理范围受安装记录和固定目录约束。
- 修改 SSH 前备份、加载前验证；保留登录方式和端口，不通过修改密码实现防护。
- 源码哈希固定在安装器中，可检查下载完整性。哈希不能替代对仓库和发布版本的信任；可先查看固定版本代码再运行。
- 日志不主动记录密码或密钥；OpenSSH 自身可能记录账号、来源 IP 和公钥指纹，日志存放在 /var/lib/fanghu-logs 私有目录，避免 /var/log 常见的日志组写权限，目录仅 root 可访问。

GitHub Actions 检查脚本语法、源码哈希、输入安全，并在 Ubuntu 原生 systemd 环境验证真实 SSH 第三次失败、其他端口阻断、IPv6、自动解封、重启恢复和卸载。在多个发行版容器中使用真实 SSH、Fail2ban 和防火墙验证日志计数、日志轮转、重复安装和失败回滚；容器测试替代 init 操作，不等同于每种发行版的真实开机测试。

开发检查：

```sh
python3 tools/sync_hash.py --check
sh -n install.sh
shellcheck install.sh
python3 -m unittest discover -s tests -p test_security.py -v
```

**不要在生产服务器运行 `tests/integration.py`**：该测试会改写 SSH 配置、设置临时 CI 账号密码并建立网络命名空间，仅适用于显式标记的临时 CI 环境。
