#!/usr/bin/env bash
set -euo pipefail
if [[ ! -x /usr/bin/python3 ]]; then
  echo 'Requires /usr/bin/python3 (3.9+) with the standard library.' >&2
  exit 1
fi
# The same source becomes the offline management command on the VM.
exec /usr/bin/python3 -I -c 'import sys; SOURCE=sys.stdin.read(); exec(compile(SOURCE,"vless","exec"))' "$@" <<'PYTHON'
#!/usr/bin/python3 -I
"""Install VLESS + REALITY + XTLS Vision using only Xray and the OS."""
import argparse
import contextlib
import fcntl
import hashlib
import io
import ipaddress
import json
import os
import platform
import re
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile
import zlib
from pathlib import Path
from urllib.parse import urlencode

VERSION = "v26.11.9"
# Official archive SHA-256 followed by the digest of its uncompressed xray.
ARCHIVES = {
    "x86_64": ("64", "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
               "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d"),
    "aarch64": ("arm64-v8a", "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be",
                "c2d1e66a130556d32089adcf38202fcb6f9027e41fb456cc2cda9a5fabdc093a"),
}
DIR = Path("/etc/vless")
CONFIG, SERVER = DIR / "config.json", DIR / "xray.json"
CORE = Path("/usr/local/lib/vless-installer/xray")
COMMAND = Path("/usr/local/sbin/vless")
UNIT = Path("/etc/systemd/system/vless.service")
LOOP = "127.0.0.1"
TEST_IP = "192.0.2.1"
FLOW = "xtls-rprx-vision"
DEFAULT_PORT = 443
SERVICE = """# Managed by sxmad/vless-installer
[Unit]
Description=VLESS REALITY Vision
After=network.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
DynamicUser=yes
LoadCredential=xray.json:/etc/vless/xray.json
ExecStart=/usr/local/lib/vless-installer/xray run -c %d/xray.json
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ProtectKernelTunables=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
"""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def core_bytes(archive=None):
    spec = ARCHIVES.get(platform.machine())
    require(spec, "Supported Linux architectures: x86_64 and aarch64.")
    arch, digest, binary_digest = spec
    if not archive and CORE.is_file():
        cached = CORE.read_bytes()
        if hashlib.sha256(cached).hexdigest() == binary_digest:
            return cached
    with tempfile.TemporaryDirectory() as tmp:
        if not archive:
            archive = Path(tmp) / "core.zip"
            url = f"https://github.com/XTLS/Xray-core/releases/download/{VERSION}/Xray-linux-{arch}.zip"
            print(f"Downloading Xray {VERSION} ({arch})", flush=True)
            subprocess.run(["curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
                            "--retry", "2", "--connect-timeout", "15", "--max-time", "180",
                            "-o", str(archive), url], check=True)
        # Hash the same bytes we extract, even if a supplied path is replaced.
        data = Path(archive).read_bytes()
        require(hashlib.sha256(data).hexdigest() == digest, "Xray ZIP SHA-256 mismatch.")
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            binary = z.read("xray")
        require(hashlib.sha256(binary).hexdigest() == binary_digest, "Xray binary SHA-256 mismatch.")
        return binary


def core_output(*args):
    p = subprocess.run([str(CORE), *args], capture_output=True, text=True, timeout=15)
    require(p.returncode == 0, "Xray key or certificate generation failed.")
    return p.stdout


def endpoint(host):
    host = host.lower()
    if re.fullmatch(r"[0-9.]+", host):
        return str(ipaddress.IPv4Address(host))
    require(len(host) <= 253 and "." in host and all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
        for part in host.split(".")), "Specify the VM's DNS name or IPv4 address.")
    return host


def sni(cfg):
    return "node.invalid" if re.fullmatch(r"[0-9.]+", cfg["host"]) else cfg["host"]


def user_id(value):
    require(isinstance(value, str) and re.fullmatch(
        r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", value),
        "Use canonical UUIDs, e.g. the output of uuidgen. VLESS does not use passwords.")
    u = uuid.UUID(value)
    require(u.int, "The zero UUID is not allowed.")
    return str(u)


def validate(cfg):
    cfg["host"] = endpoint(cfg["host"])
    for name in ("port", "local_port"):
        require(type(cfg[name]) is int and 1 <= cfg[name] <= 65535, f"Invalid {name}.")
    require(cfg["port"] != cfg["local_port"], "Local TLS port conflicts with listener.")
    for name in ("public_key", "private_key"):
        require(re.fullmatch("[A-Za-z0-9_-]{43}", cfg[name]), f"Invalid {name}.")
    require(re.fullmatch("[0-9a-f]{16}", cfg["short_id"]), "Invalid short_id.")
    require(isinstance(cfg["users"], list) and cfg["users"], "At least one user is required.")
    cfg["users"] = list(dict.fromkeys(user_id(u) for u in cfg["users"]))


def free_port(exclude=0):
    with socket.socket() as sock:
        sock.bind((LOOP, 0))
        port = sock.getsockname()[1]
    return port if port != exclude else free_port(exclude)


def new_identity(host, port):
    keys = dict(line.split(": ", 1) for line in core_output("x25519").splitlines() if ": " in line)
    return {"host": host, "port": port, "users": [str(uuid.uuid4())],
            "private_key": keys["PrivateKey"], "public_key": keys["Password (PublicKey)"],
            "short_id": secrets.token_hex(8), "local_port": free_port(port)}


def server_config(cfg):
    # No ACME, third-party target or TLS helper daemon. The local HTTP inbound
    # only performs TLS. Its requests are unconditionally routed to blackhole.
    name, port = sni(cfg), cfg["local_port"]
    cert = json.loads(core_output("tls", "cert", "-domain", name, "-json",
                                  "-file", "", "-expire", "87600h"))
    dest = f"{LOOP}:{port}"
    reality = {"target": dest, "privateKey": cfg["private_key"], "serverNames": [name],
               "shortIds": [cfg["short_id"]]}
    tls = {"minVersion": "1.3", "alpn": ["h2", "http/1.1"], "certificates": [cert]}
    clients = [{"id": uid, "flow": FLOW} for uid in cfg["users"]]
    return {
        "log": {"loglevel": "error", "access": "none"},
        "inbounds": [
            {"tag": "vless", "listen": "0.0.0.0", "port": cfg["port"], "protocol": "vless",
             "settings": {"clients": clients, "decryption": "none"},
             "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": reality}},
            {"tag": "local", "listen": LOOP, "port": port, "protocol": "http", "settings": {},
             "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": tls}},
        ],
        "outbounds": [
            {"tag": "public", "protocol": "freedom"},
            {"tag": "deny", "protocol": "blackhole"},
            {"tag": "probe", "protocol": "freedom", "settings": {
                "redirect": dest, "finalRules": [
                    {"action": "allow", "ip": [LOOP], "port": port, "network": "tcp"},
                    {"action": "block"}]}},
        ],
        "routing": {"rules": [
            {"type": "field", "inboundTag": ["local"], "outboundTag": "deny"},
            {"type": "field", "inboundTag": ["vless"], "network": "tcp", "ip": [TEST_IP],
             "port": 443, "outboundTag": "probe"},
        ]},
    }


def node_link(cfg, uid):
    params = {"encryption": "none", "security": "reality", "type": "tcp", "flow": FLOW,
              "sni": sni(cfg), "fp": "chrome", "pbk": cfg["public_key"], "sid": cfg["short_id"]}
    return f"vless://{uid}@{cfg['host']}:{cfg['port']}?{urlencode(params)}#{cfg['host']}"


def client_config(cfg, uid, port):
    user = {"id": uid, "encryption": "none", "flow": FLOW}
    reality = {"serverName": sni(cfg), "password": cfg["public_key"], "fingerprint": "chrome",
               "shortId": cfg["short_id"]}
    return {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": LOOP, "port": port, "protocol": "tunnel",
                      "settings": {"address": TEST_IP, "port": 443, "network": "tcp"}}],
        "outbounds": [{"protocol": "vless", "settings": {"vnext": [
            {"address": LOOP, "port": cfg["port"], "users": [user]}]},
            "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": reality}}],
    }


def connect(port, process=None):
    for _ in range(60):
        if process is not None and process.poll() is not None:
            break
        try:
            return socket.create_connection((LOOP, port), timeout=5)
        except ConnectionRefusedError:
            time.sleep(.05)
    raise ValueError(f"Xray did not start listening on TCP {port}.")


def verify(cfg, server):
    # Authenticate through the running service. Only the dedicated test route
    # can reach this internal TLS listener. Trust only its generated certificate.
    tls = server["inbounds"][1]["streamSettings"]["tlsSettings"]
    pem = "\n".join(tls["certificates"][0]["certificate"])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=pem)
    with connect(cfg["local_port"]):
        pass
    for i, uid in enumerate(cfg["users"], 1):
        port = free_port()
        client = client_config(cfg, uid, port)
        with subprocess.Popen([str(CORE), "run", "-c", "stdin:"], stdin=subprocess.PIPE,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
            try:
                process.stdin.write(json.dumps(client).encode())
                process.stdin.close()
                with connect(port, process) as stream:
                    with ctx.wrap_socket(stream, server_hostname=sni(cfg)) as sock:
                        require(sock.getpeercert(True) == ssl.PEM_cert_to_DER_cert(pem),
                                "Unexpected local TLS certificate.")
            except OSError as exc:
                raise ValueError(f"Local authentication failed for user #{i}: {exc}") from exc
            finally:
                process.kill()
        print(f"OK VLESS + REALITY + Vision TCP {cfg['port']} user #{i} (local)")


# Byte-mode QR, level L, mask 0. The selected versions cover the full URI
# length range including a 253-byte hostname in the authority, SNI and label.
def codewords(data, capacity, blocks, ecc):
    payload = bytearray(((4 << (8 * len(data) + 20)) | (len(data) << (8 * len(data) + 4))
                         | (int.from_bytes(data, "big") << 4)).to_bytes(len(data) + 3, "big"))
    payload.extend((b"\xec\x11" * capacity)[:capacity - len(payload)])

    def mul(a, b):
        product = 0
        while b:
            if b & 1:
                product ^= a
            a = (a << 1) ^ (0x11d if a & 128 else 0)
            b >>= 1
        return product

    # Reed-Solomon generator in GF(256), then interleave short blocks first.
    generator, root = [1], 1
    for _ in range(ecc):
        generator = [a ^ mul(b, root) for a, b in zip(generator + [0], [0] + generator)]
        root = mul(root, 2)
    segments, checks = [], []
    size, extra = divmod(capacity, blocks)
    for i in range(blocks):
        length = size + int(i >= blocks - extra)
        part, payload = payload[:length], payload[length:]
        segments.append(part)
        rem = [0] * ecc
        for byte in part:
            factor = byte ^ rem[0]
            rem = [a ^ mul(factor, b) for a, b in zip(rem[1:] + [0], generator[1:])]
        checks.append(rem)
    return bytes(row[j] for rows in (segments, checks) for j in range(len(rows[-1]))
                 for row in rows if j < len(row))


def qr_matrix(link):
    data = link.encode("ascii")
    specs = [(10, 274, 4, 18, [6, 28, 50]), (12, 370, 4, 24, [6, 32, 58]),
             (15, 523, 6, 22, [6, 26, 48, 70]), (20, 861, 8, 28, [6, 34, 62, 90]),
             (22, 1006, 9, 28, [6, 26, 50, 74, 98])]
    version, capacity, blocks, ecc, centers = next(v for v in specs if len(data) + 3 <= v[1])
    words = codewords(data, capacity, blocks, ecc)
    n = 17 + 4 * version
    grid = [[None] * n for _ in range(n)]
    for i in range(n):
        grid[6][i] = grid[i][6] = i % 2 == 0

    def square(x, y, radius, black):
        for j in range(max(0, y - radius), min(n, y + radius + 1)):
            for i in range(max(0, x - radius), min(n, x + radius + 1)):
                grid[j][i] = max(abs(x - i), abs(y - j)) in black

    for x, y in [(3, 3), (n - 4, 3), (3, n - 4)]:
        square(x, y, 4, (0, 1, 3))
    for x in centers:
        for y in centers:
            if (x, y) not in [(6, 6), (6, n - 7), (n - 7, 6)]:
                square(x, y, 2, (0, 2))
    # BCH version and format information, both copies.
    rem = version << 12
    while rem.bit_length() >= 13:
        rem ^= 0x1f25 << (rem.bit_length() - 13)
    for i in range(18):
        x, y = n - 11 + i % 3, i // 3
        grid[x][y] = grid[y][x] = ((version << 12 | rem) >> i) & 1
    for i in range(15):
        bit = (0x77c4 >> i) & 1
        if i < 8:
            grid[i + (i >= 6)][8] = grid[8][n - 1 - i] = bit
        else:
            grid[8][14 - i + (i == 8)] = grid[n - 15 + i][8] = bit
    grid[n - 8][8] = True
    bits = ((byte >> i) & 1 for byte in words for i in range(7, -1, -1))
    for pair, right in enumerate(range(n - 1, 0, -2)):
        right -= int(right <= 6)
        for y in (range(n) if pair % 2 else reversed(range(n))):
            for x in (right, right - 1):
                if grid[y][x] is None:
                    grid[y][x] = next(bits, 0) ^ ((x + y) % 2 == 0)
    border = [0] * (n + 8)
    return [border] * 4 + [[0] * 4 + row + [0] * 4 for row in grid] + [border] * 4


def png(grid, scale=6):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    n = len(grid) * scale
    rows = b"".join((b"\0" + b"".join((b"\0" if bit else b"\xff") * scale
                                      for bit in row)) * scale for row in grid)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def atomic(path, data, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)


def qr_files():
    return [p for p in DIR.glob("vless-*.png") if re.fullmatch(r"vless-[1-9][0-9]*\.png", p.name)]


def export(cfg):
    links = []
    print(f"Config: {CONFIG}   Links: {DIR / 'links.txt'}")
    for i, uid in enumerate(cfg["users"], 1):
        link = node_link(cfg, uid)
        grid = qr_matrix(link)
        path = DIR / f"vless-{i}.png"
        atomic(path, png(grid))
        print(f"\n#{i}  {path}\n{link}")
        links.append(link)
        if sys.stdout.isatty() and os.get_terminal_size().columns >= len(grid):
            # Set explicit foreground/background so light and dark terminals scan alike.
            for a, b in zip(grid[::2], grid[1::2] + [grid[-1]]):
                print("\033[30;47m" + "".join(" ▀▄█"[x + 2*y] for x, y in zip(a, b)) + "\033[0m")
    atomic(DIR / "links.txt", ("\n".join(links) + "\n").encode())
    for path in qr_files():
        if int(path.stem[6:]) > len(links):
            path.unlink()


def system(*args, check=True):
    return subprocess.run(["systemctl", *args], check=check, stdout=subprocess.DEVNULL,
                          timeout=60).returncode == 0


def status(action):
    return system(action, "--quiet", UNIT.name, check=False)


def ensure_port(host, port):
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
        except OSError as exc:
            raise ValueError(f"Cannot bind TCP {port}. Choose another --port. {exc}") from exc


def read_config(path):
    require(path.is_file(), f"Missing configuration: {path}")
    cfg = json.loads(path.read_text())
    validate(cfg)
    return cfg


def encoded(obj):
    return (json.dumps(obj, indent=2) + "\n").encode()


def check_running(cfg):
    require(status("is-active"), "vless.service is inactive. Inspect journalctl -u vless.service.")
    verify(cfg, json.loads(SERVER.read_text()))


def installed():
    for path in (DIR, CORE.parent, UNIT, COMMAND, CORE, CONFIG, SERVER):
        require(not path.is_symlink(), f"Refusing to manage symlink {path}.")
    if UNIT.exists():
        require(UNIT.read_text().startswith("# Managed by sxmad/vless-installer\n"),
                f"Unmanaged service at {UNIT}.")
        return True
    require(not any(p.exists() for p in (CORE, COMMAND, DIR, Path("/run/systemd/system/vless.service"),
                                          Path("/usr/lib/systemd/system/vless.service"))),
            "Found unmanaged files or missing service. Inspect /etc/vless and vless.service first.")
    return False


def remove_empty_dirs():
    for path in (DIR, CORE.parent):
        with contextlib.suppress(OSError):
            path.rmdir()


def uninstall():
    system("disable", "--now", UNIT.name)
    require(not status("is-active"), "Service still active. Files kept.")
    for p in [*qr_files(), DIR / "links.txt", CONFIG, SERVER, COMMAND, CORE, UNIT]:
        p.unlink(missing_ok=True)
    remove_empty_dirs()
    system("daemon-reload")
    print("Uninstalled vless.service and its managed credentials.")


@contextlib.contextmanager
def transaction(existing):
    # Keep only an in-memory snapshot, including the exact last running JSON.
    active = existing and status("is-active")
    enabled = existing and status("is-enabled")
    previous = {p: (p.read_bytes(), p.stat().st_mode & 0o777) if p.exists() else None
                for p in (CORE, COMMAND, UNIT, CONFIG, SERVER)}
    changed_service = False

    def restart():
        nonlocal changed_service
        changed_service = True
        system("daemon-reload")
        system("enable", UNIT.name)
        system("restart", UNIT.name)

    try:
        yield restart
    except BaseException:
        print("Install failed. Restoring previous files and service state.", file=sys.stderr)
        if changed_service:
            system("stop", UNIT.name, check=False)
            if not enabled:
                system("disable", UNIT.name, check=False)
        for p, old in previous.items():
            if old is None:
                p.unlink(missing_ok=True)
            else:
                atomic(p, *old)
        if changed_service:
            system("daemon-reload")
            if active:
                system("start", UNIT.name)
        remove_empty_dirs()
        raise


def install(args, existing):
    cfg = read_config(CONFIG) if existing else None
    if args.restore:
        cfg = read_config(args.restore)
        cfg["local_port"] = free_port(args.port or cfg["port"])
    if not cfg:
        require(args.host, "Supply the VM domain or IPv4 on first install.")
    if existing and args.host and args.host != cfg["host"]:
        require(args.action == "reinstall", "To change the address use reinstall HOST --yes.")
    port = args.port or (cfg["port"] if cfg else DEFAULT_PORT)
    running = existing and status("is-active")
    old_inbounds = json.loads(SERVER.read_text())["inbounds"] if running and SERVER.exists() else []
    if not old_inbounds or port not in [i["port"] for i in old_inbounds]:
        ensure_port("0.0.0.0", port)
    binary = core_bytes(args.core_zip)
    DIR.mkdir(mode=0o700, exist_ok=True)
    DIR.chmod(0o700)
    for path in (CORE.parent, COMMAND.parent):
        if not path.exists():
            path.mkdir(parents=True)
            path.chmod(0o755)
    with transaction(existing) as restart:
        new_binary = not CORE.exists() or CORE.read_bytes() != binary
        if new_binary:
            atomic(CORE, binary, 0o755)
        if not cfg:
            cfg = new_identity(args.host, port)
        cfg["host"] = args.host or cfg["host"]
        cfg["port"] = port
        if port == cfg["local_port"]:
            cfg["local_port"] = free_port(port)
        if not old_inbounds or cfg["local_port"] != old_inbounds[1]["port"]:
            try:
                ensure_port(LOOP, cfg["local_port"])
            except ValueError:
                cfg["local_port"] = free_port(port)
        if args.action == "remove-user":
            require(args.user in cfg["users"], "Unknown UUID.")
            cfg["users"].remove(args.user)
        if args.action == "add-user" and not args.ids:
            cfg["users"].append(str(uuid.uuid4()))
        cfg["users"].extend(args.ids)
        validate(cfg)
        # Repeating the same command does not interrupt active connections.
        unchanged = (running and not new_binary and not args.core_zip and args.action == "install" and
                     CONFIG.read_bytes() == encoded(cfg) and UNIT.read_text() == SERVICE and
                     COMMAND.is_file() and COMMAND.read_text() == source_text() and
                     old_inbounds and [u["id"] for u in old_inbounds[0]["settings"]["clients"]] == cfg["users"]
                     and old_inbounds[0]["port"] == port)
        if unchanged:
            check_running(cfg)
            if not status("is-enabled"):
                system("enable", UNIT.name)
        else:
            server = server_config(cfg)
            result = subprocess.run([str(CORE), "run", "-test", "-c", "stdin:"],
                                    input=encoded(server), capture_output=True, timeout=20)
            require(result.returncode == 0, "Xray rejected the generated configuration.")
            atomic(CONFIG, encoded(cfg))
            atomic(SERVER, encoded(server))
            atomic(COMMAND, source_text().encode(), 0o700)
            atomic(UNIT, SERVICE.encode(), 0o644)
            restart()
            check_running(cfg)
    export(cfg)
    print(f"Allow TCP {port} in cloud and host firewalls. Test from Shadowrocket.")


def source_text():
    return SOURCE if "SOURCE" in globals() else Path(__file__).read_text()


def parse(argv):
    actions = ("install", "reinstall", "set-port", "check", "links", "passwords",
               "add-user", "remove-user", "apply", "uninstall")
    parser = argparse.ArgumentParser(prog="vless", allow_abbrev=False,
        description=f"VLESS + REALITY + Vision. Default TCP {DEFAULT_PORT}. No email or ACME.",
        usage="vless [install] HOST [--port PORT] [--add-uuid UUID,...]\n"
              "       vless [--port PORT] | check | links | apply | add-user [--add-uuid UUID,...]\n"
              "       vless remove-user UUID | reinstall [HOST] --yes | uninstall --yes")
    parser.add_argument("value", nargs="?", metavar="HOST_OR_UUID")
    parser.add_argument("--domain", dest="host")
    parser.add_argument("--port", type=int)
    parser.add_argument("--add-uuid", action="append", default=[], metavar="UUID,...")
    parser.add_argument("--restore", type=Path, help="Import a saved config.json on a new VM")
    parser.add_argument("--core-zip", type=Path, help=f"Local verified Xray {VERSION} ZIP")
    parser.add_argument("--yes", "-y", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    action = argv.pop(0) if argv and argv[0] in actions else "install"
    args = parser.parse_args(argv)
    args.action = action
    if action == "remove-user":
        args.user = user_id(args.value)
    elif args.value:
        require(not args.host, "Provide the host only once.")
        args.host = args.value
    if args.host is not None:
        args.host = endpoint(args.host)
    if args.port is not None:
        require(1 <= args.port <= 65535, "Port must be 1-65535.")
    if action not in ("install", "reinstall"):
        require(not (args.host or args.restore or args.core_zip), "Unexpected installation arguments.")
        require(not args.port or action == "set-port", "Use --port separately.")
        require(not args.add_uuid or action == "add-user", "Use add-user --add-uuid UUID,...")
    require(action != "set-port" or args.port, "Specify --port.")
    require(action not in ("reinstall", "uninstall") or args.yes or args.dry_run,
            "Add --yes to confirm or --dry-run to preview.")
    args.ids = [user_id(u) for group in args.add_uuid for u in group.split(",")]
    return args


def main(argv):
    args = parse(argv)
    if args.dry_run:
        # Do not label an existing or restored listener with the fresh-install default.
        port = args.port
        if port is None and args.action in ("install", "reinstall") and not args.restore and not DIR.exists():
            port = DEFAULT_PORT
        print(f"{args.action} vless: {CONFIG} host={args.host or '(saved)'} TCP {port or '(saved)'}")
        return
    require(os.geteuid() == 0, "Run with sudo or as root.")
    require(Path("/run/systemd/system").exists(), "Requires a systemd host.")
    with open("/run/vless-installer.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("Another VLESS operation is in progress.") from None
        existing = installed()
        if args.action == "uninstall":
            if existing:
                uninstall()
            else:
                print("VLESS is not installed.")
            return
        require(existing or args.action in ("install", "reinstall"), "VLESS is not installed.")
        require(not existing or not args.restore, "--restore is only for a fresh VM.")
        if args.action == "check":
            check_running(read_config(CONFIG))
        elif args.action in ("links", "passwords"):
            cfg = read_config(CONFIG)
            check_running(cfg)
            export(cfg)
        else:
            install(args, existing)


if __name__ == "__main__":
    os.umask(0o077)
    os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    try:
        main(sys.argv[1:])
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, OSError, subprocess.SubprocessError,
            zipfile.BadZipFile) as exc:
        sys.exit(f"vless: {exc}")
PYTHON
