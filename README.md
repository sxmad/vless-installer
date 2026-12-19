# vless-installer

[简体中文](README.zh-CN.md) · [English](README.md)

Install VLESS + REALITY + XTLS Vision on Debian 12/13 or Ubuntu 22.04/24.04 with systemd, Python 3 and curl. Supports x86_64 and ARM64.

## Install

Replace `proxy.example.com` with a DNS name pointing to the VM (A record) or its public IPv4. Fresh installs default to **TCP 443**. Make sure it is free and allowed in both cloud and host firewalls.

```bash
curl -fsSL https://raw.githubusercontent.com/sxmad/vless-installer/main/install.sh | sudo bash -s -- proxy.example.com
```

Scan the QR in Shadowrocket or import the `vless://` link. A narrow terminal may only show the link. Find one PNG per user in `/etc/vless/vless-1.png`, `vless-2.png`, etc. All links are in `/etc/vless/links.txt`. Links and QR codes use only the configured hostname or IPv4 address as the node label.

- If Trojan or a website already uses TCP 443, append `--port 8443` and allow TCP 8443. HY2 can use UDP 443 alongside TCP 443. Existing and restored installations keep their saved port by default.
- A fresh install generates a UUID. Append `--add-uuid "UUID1,UUID2"` to also import existing users. VLESS uses UUIDs. Arguments may appear in shell history.
- Xray generates its own local certificate and serves the REALITY TLS target on loopback. No email, port 80 or external website is required. Direct browser access will not serve a trusted website. Test public reachability on your phone after the local check.

## Local management

```bash
sudo vless check                  # Authenticate each user and verify local TLS
sudo vless links                  # Refresh links and QR codes
sudo vless add-user               # Generate another UUID
sudo vless add-user --add-uuid "UUID1,UUID2"
sudo vless remove-user "UUID"
sudo vless --port 443             # Allow the port first, then rescan
sudo vless reinstall --yes        # Preserve port, users and keys
sudo vless uninstall --dry-run
sudo vless uninstall --yes        # Remove service, configuration, keys and exports
```

To edit users manually, run `sudoedit /etc/vless/config.json`, change the `users` array and run `sudo vless apply`. The installer regenerates `xray.json`. Keep configurations, links and QR codes private.

**Moving to a new VM** requires a secure backup of `/etc/vless/config.json`. Copy it to `/root/vless.json` (mode 600) on the new VM and append `--restore /root/vless.json` to the first install command. Retain the hostname and port and update DNS to keep existing clients working. UUIDs alone do not restore REALITY keys.

## Offline install

The script includes QR generation, the service definition and the local test. The only online downloads are this script and [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) from GitHub. The installer verifies the SHA-256 of both the ZIP and the executable. It uses no apt, pip or third-party installer.

Copy `install.sh` and the official ZIP to the server. For ARM64 substitute `Xray-linux-arm64-v8a.zip`.

```bash
sudo bash install.sh proxy.example.com --core-zip ./Xray-linux-64.zip
```
