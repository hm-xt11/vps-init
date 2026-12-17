#!/usr/bin/env bash
# Debian 12 跨厂商通用安全加固与 BBR 初始化脚本（仅含清单 8 项勾选项）
# 涵盖：
#   1. 创建普通 sudo 用户 & 设置 sudo 密码
#   2. 写入 SSH 公钥（权限 700/600）
#   3. 禁用 SSH 密码登录与 root 远程登录（00-hardening.conf 抢占优先顺序 + sshd -T 实效校验）
#   4. 修改 SSH 端口（自动适配传统 ssh.service 与 ssh.socket 模式）
#   5. 配置并启用 UFW 防火墙（默认拒绝入站，放行新 SSH 端口及 80/443）
#   6. 安装并启用 Fail2ban（Debian 12 systemd 后端 + 递增封禁）
#   7. 开启安全自动更新（unattended-upgrades）
#   8. 开启 TCP BBR（自动检测内核/虚拟化支持）
#
# 用法（以 root 执行）：
#   bash debian12-init.sh
# 可选环境变量预设：
#   EXTRA_PORTS="80/tcp 443/tcp" bash debian12-init.sh

set -euo pipefail

# ---------------- 辅助函数 ----------------
info()  { printf '\n\033[1;34m[INFO]\033[0m %s\n' "$*"; }
ok()    { printf '\033[1;32m[OK]\033[0m %s\n' "$*"; }
warn()  { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
die()   { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

# ---------------- 环境检查 ----------------
[[ "${EUID}" -eq 0 ]] || die "请以 root 身份运行此脚本。"

EXTRA_PORTS="${EXTRA_PORTS:-80/tcp 443/tcp}"
SSH_DROPIN="/etc/ssh/sshd_config.d/00-hardening.conf"
SSH_MAIN="/etc/ssh/sshd_config"

# ---------------- 交互参数采集 ----------------
read -rp "新管理用户名 [ops]: " U
U="${U:-ops}"
[[ "${U}" =~ ^[a-z_][a-z0-9_-]*$ ]] || die "用户名格式无效：${U}"

read -rp "新 SSH 端口 [2222]: " P
P="${P:-2222}"
[[ "${P}" =~ ^[0-9]+$ && "${P}" -ge 1024 && "${P}" -le 65535 ]] || die "端口无效，请输入 1024-65535 之间的数字。"

read -rp "粘贴 SSH 公钥 (ssh-ed25519 / ssh-rsa ...): " KEY
[[ -n "${KEY}" && "${KEY}" =~ ^(ssh-|ecdsa-|sk-ssh-|sk-ecdsa-) ]] || die "公钥格式无效，已中止。"

# ---------------- 1. 安装必需组件 ----------------
info "1/7 安装 sudo、ufw、fail2ban、python3-systemd、unattended-upgrades..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq sudo ufw fail2ban python3-systemd unattended-upgrades
ok "必需组件安装完成。"

# ---------------- 2. 创建管理用户并部署公钥 ----------------
info "2/7 配置管理用户 ${U} 与 SSH 公钥..."
if ! id "${U}" >/dev/null 2>&1; then
  adduser --disabled-password --gecos "" "${U}"
  echo "请为 ${U} 设置 sudo 提权密码（建议 12 位以上，输入时不会回显）："
  passwd "${U}"
else
  warn "用户 ${U} 已存在，保留现有密码。"
fi
usermod -aG sudo "${U}"

USER_HOME="$(getent passwd "${U}" | cut -d: -f6)"
install -d -m 700 -o "${U}" -g "${U}" "${USER_HOME}/.ssh"
if ! grep -qxF "${KEY}" "${USER_HOME}/.ssh/authorized_keys" 2>/dev/null; then
  printf '%s\n' "${KEY}" >> "${USER_HOME}/.ssh/authorized_keys"
fi
chown "${U}:${U}" "${USER_HOME}/.ssh/authorized_keys"
chmod 600 "${USER_HOME}/.ssh/authorized_keys"
[[ -s "${USER_HOME}/.ssh/authorized_keys" ]] || die "authorized_keys 为空，已中止。"
ok "用户 ${U} 与 SSH 公钥配置完成。"

# ---------------- 3. 跨厂商通用 SSH 加固与校验 ----------------
info "3/7 写入 SSH 加固配置（${SSH_DROPIN}）并校验生效参数..."
mkdir -p /etc/ssh/sshd_config.d

# 确认主配置确实包含 Include /etc/ssh/sshd_config.d/*.conf
if ! grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' "${SSH_MAIN}"; then
  warn "主配置 ${SSH_MAIN} 未启用 Include，正在备份并在文件顶部插入..."
  cp -a "${SSH_MAIN}" "${SSH_MAIN}.bak.$(date +%Y%m%d%H%M%S)"
  printf 'Include /etc/ssh/sshd_config.d/*.conf\n\n' | cat - "${SSH_MAIN}" > "${SSH_MAIN}.tmp"
  mv "${SSH_MAIN}.tmp" "${SSH_MAIN}"
fi

# 使用 00- 前缀确保在 First Match Wins 下优先于 50-cloud-init.conf / 99-nokvm.conf 等文件
cat > "${SSH_DROPIN}" <<EOF
Port ${P}
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
EOF

# 语法校验
if ! sshd -t; then
  rm -f "${SSH_DROPIN}"
  die "sshd 语法校验失败，已回滚 ${SSH_DROPIN}。"
fi

# 校验 sshd 实际生效值（防止被主配置 Include 之前或其他 00- 文件覆盖）
check_effective() {
  local key="$1" expected="$2" actual
  actual="$(sshd -T | awk -v k="${key}" '$1 == k {print $2; exit}')"
  if [[ "${actual}" != "${expected}" ]]; then
    warn "SSH 参数生效值冲突：${key} 期望=${expected}，实际=${actual}"
    warn "请排查以下文件中是否存在更靠前的同名配置："
    grep -rnEi "^[[:space:]]*${key}[[:space:]]+" "${SSH_MAIN}" /etc/ssh/sshd_config.d/ 2>/dev/null || true
    return 1
  fi
}

SSH_OK=1
check_effective "port" "${P}" || SSH_OK=0
check_effective "permitrootlogin" "no" || SSH_OK=0
check_effective "passwordauthentication" "no" || SSH_OK=0
check_effective "kbdinteractiveauthentication" "no" || SSH_OK=0
check_effective "pubkeyauthentication" "yes" || SSH_OK=0
if [[ "${SSH_OK}" -ne 1 ]]; then
  die "检测到 SSH 参数被其他配置覆盖，已中止（未重启 SSH、未启用 UFW）。请清理上述冲突后重跑。"
fi
ok "SSH 配置语法与实际生效参数校验通过。"

# ---------------- 4. 配置 Fail2ban（systemd 后端 + 递增封禁） ----------------
info "4/7 配置并启动 Fail2ban（递增封禁）..."
cat > /etc/fail2ban/jail.local <<EOF
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1
bantime = 10m
bantime.increment = true
bantime.factor = 2
bantime.maxtime = 1w
findtime = 10m
maxretry = 5
backend = systemd

[sshd]
enabled = true
port = ${P}
EOF
systemctl enable --now fail2ban
systemctl restart fail2ban
ok "Fail2ban 已启动（首次封 10m，累犯翻倍，上限 1w）。"

# ---------------- 5. 开启安全自动更新 ----------------
info "5/7 配置 Debian 安全自动更新..."
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
systemctl enable --now unattended-upgrades
ok "unattended-upgrades 已启用。"

# ---------------- 6. 开启 TCP BBR ----------------
info "6/7 检查并开启 TCP BBR..."
modprobe tcp_bbr 2>/dev/null || true
if sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then
  cat > /etc/sysctl.d/99-bbr.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
  sysctl --system >/dev/null
  ok "BBR 已启用：$(sysctl -n net.ipv4.tcp_congestion_control)"
else
  warn "当前内核/虚拟化环境不支持 BBR（$(uname -r)），已跳过。"
fi

# ---------------- 7. 配置 UFW 并应用 SSH 监听（兼容 ssh.socket） ----------------
info "7/7 配置 UFW 防火墙并应用 SSH 端口 ${P}..."
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw allow "${P}/tcp" >/dev/null
for rule in ${EXTRA_PORTS}; do
  ufw allow "${rule}" >/dev/null
done
ufw --force enable >/dev/null

# 检测是否启用了 ssh.socket（Socket Activation）
if systemctl is-enabled --quiet ssh.socket 2>/dev/null || systemctl is-active --quiet ssh.socket 2>/dev/null; then
  info "检测到 ssh.socket 模式，写入 systemd socket override..."
  mkdir -p /etc/systemd/system/ssh.socket.d
  cat > /etc/systemd/system/ssh.socket.d/listen.conf <<EOF
[Socket]
ListenStream=
ListenStream=${P}
EOF
  systemctl daemon-reload
  # 若 ssh.service 已在运行，systemd 会拒绝重启 ssh.socket，需先停 ssh.service（不会断开当前会话）
  systemctl stop ssh.service 2>/dev/null || systemctl stop sshd.service 2>/dev/null || true
  systemctl restart ssh.socket
  ok "ssh.socket 已切换至端口 ${P}。"
else
  systemctl reload ssh 2>/dev/null || systemctl reload sshd
  ok "ssh 服务已重载并切换至端口 ${P}。"
fi

# ---------------- 完成汇总 ----------------
info "全部配置完成！"
printf '  - 管理用户: %s\n' "${U}"
printf '  - SSH 端口: %s\n' "${P}"
printf '  - 额外放行: %s\n' "${EXTRA_PORTS}"
printf '  - BBR 状态: %s\n' "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo 'N/A')"
printf '  - Fail2ban: %s\n' "$(systemctl is-active fail2ban)"
printf '  - 自动更新: %s\n' "$(systemctl is-active unattended-upgrades)"
warn "请勿关闭当前 root 窗口！先确认云厂商安全组已放行 ${P}/tcp，然后新开终端实测："
printf '  ssh -p %s %s@<你的VPS_IP>\n' "${P}" "${U}"
printf '  登录后执行 sudo -v 确认提权正常，再关闭本窗口。\n'
