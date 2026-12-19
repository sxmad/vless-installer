# vless-installer

[简体中文](README.zh-CN.md) · [English](README.md)

一条命令安装 VLESS + REALITY + XTLS Vision。使用带 systemd、Python 3 和 curl 的 Debian 12/13 或 Ubuntu 22.04/24.04，支持 x86_64 和 ARM64。

## 一键安装

把 `proxy.example.com` 换成指向 VM 的域名（A 记录）或公网 IPv4。首次安装默认使用 **TCP 443**。请确认端口空闲，GCP 和主机防火墙已放行该端口。

```bash
curl -fsSL https://raw.githubusercontent.com/sxmad/vless-installer/main/install.sh | sudo bash -s -- proxy.example.com
```

安装成功后用小火箭扫描二维码或复制 `vless://` 链接。终端太窄时可用 `/etc/vless/vless-1.png`。链接汇总在 `/etc/vless/links.txt`。每个用户单独一张码。节点备注只用绑定域名（如 `hk0.mofatizi.com`），直接用 IPv4 安装时显示该 IP。

- 如果 Trojan 或网站已占用 TCP 443，在命令末尾加 `--port 8443` 并放行 TCP 8443。HY2 的 UDP 443 可与 TCP 443 共存。已有安装和迁移恢复默认沿用原端口。
- 首次安装自动生成 UUID。加 `--add-uuid "旧UUID1,旧UUID2"` 可同时导入旧用户。VLESS 不使用六位密码。命令参数可能进入历史记录。
- REALITY 的 TLS 目标在本机，证书由 Xray 本地生成。不需要邮箱、TCP 80 或外部网站。浏览器直接访问不会显示受信任的网页。自检通过后仍需从手机验证公网连通性。

## 本机管理

```bash
sudo vless check                  # 逐个用户做本机握手和 TLS 校验
sudo vless links                  # 刷新链接和二维码
sudo vless add-user               # 新增随机 UUID
sudo vless add-user --add-uuid "旧UUID1,旧UUID2"
sudo vless remove-user "要删除的UUID"
sudo vless --port 443             # 先放行新端口，改完重新扫码
sudo vless reinstall --yes        # 保留端口、用户和密钥
sudo vless uninstall --dry-run
sudo vless uninstall --yes        # 删除服务、配置、密钥和导出文件
```

手动管理时用 `sudoedit /etc/vless/config.json` 编辑 `users` 数组，再运行 `sudo vless apply`。不要直接编辑生成的 `xray.json`。二维码、链接和配置均含凭据，请妥善保管。

**迁移 VM** 时先安全备份 `/etc/vless/config.json`，在新 VM 上将其存为 `/root/vless.json`（权限 600）。首次安装命令末尾加 `--restore /root/vless.json`。保持域名和端口不变并更新 DNS 后可继续使用原节点。仅导入 UUID 不会迁移 REALITY 密钥。

## 离线安装

脚本内置二维码、systemd 服务和自检。联网安装只从 GitHub 下载本脚本及 [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)，校验 ZIP 和二进制的 SHA-256。无需 apt、pip 或其他安装脚本。

预先复制 `install.sh` 和对应架构的官方 ZIP 到服务器即可离线安装。ARM64 请换成 `Xray-linux-arm64-v8a.zip`。

```bash
sudo bash install.sh proxy.example.com --core-zip ./Xray-linux-64.zip
```
