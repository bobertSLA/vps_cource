import ipaddress
import json
import re
import uuid
from pathlib import Path


EXTENSIONS = {"wireguard": ".conf", "openvpn": ".ovpn", "vless": ".json"}


def lab_address(value):
    ip = ipaddress.IPv4Address(value)
    if not any(ip in ipaddress.ip_network(net) for net in
               ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise ValueError("use an isolated RFC1918 endpoint")
    return ip


def _validate_wireguard_keys(*keys):
    for key in keys:
        if not re.fullmatch(r"[A-Za-z0-9+/]{43}=", key):
            raise ValueError("invalid WireGuard key")


def _validate_device_id(ident):
    if not 1 <= ident <= 253:
        raise ValueError("device ID out of range")


def wireguard(ident, local_key, server_key, ip):
    _validate_wireguard_keys(local_key, server_key)
    _validate_device_id(ident)

    template = """[Interface]
PrivateKey = {local_key}
Address = 10.18.0.{address}/32

[Peer]
PublicKey = {server_key}
Endpoint = {endpoint}:51820
AllowedIPs = 10.18.0.0/24
"""
    return template.format(
        local_key=local_key,
        address=ident + 1,
        server_key=server_key,
        endpoint=lab_address(ip)
    )


def openvpn(certificate, ca, local_key, ip):
    if not ("BEGIN CERTIFICATE" in certificate and "BEGIN CERTIFICATE" in ca
            and "PRIVATE KEY-----" in local_key):
        raise ValueError("certificate, CA and local private key are required")
    if any("<" in field or ">" in field for field in (certificate, ca, local_key)):
        raise ValueError("invalid PEM block")
    return (f"client\ndev tun\nproto udp4\nremote {lab_address(ip)} 1194\n"
            "remote-cert-tls server\nverify-x509-name openvpn.lab.test name\n"
            "route-nopull\nroute 10.8.0.0 255.255.255.0\n"
            f"<ca>\n{ca.strip()}\n</ca>\n<cert>\n{certificate.strip()}\n</cert>\n"
            f"<key>\n{local_key.strip()}\n</key>\n")


def reality(credential, key, short_id, ip, name="tls.lab.test"):
    if not name.endswith(".test") or not re.fullmatch(r"[a-z0-9.-]+", name):
        raise ValueError("test DNS name required")
    if not re.fullmatch(r"[0-9a-f]{16}", short_id):
        raise ValueError("use a 16-digit hex short ID")
    return {
        "inbounds": [{"protocol": "tun", "settings": {"name": "tunlabx",
                     "gateway": ["10.77.0.1/32"], "autoSystemRoutingTable": ["10.77.0.10/32"],
                     "mtu": 1400}}],
        "outbounds": [{"protocol": "vless", "settings": {"vnext": [{
            "address": str(lab_address(ip)), "port": 8443, "users": [{
                "id": str(uuid.UUID(credential)), "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
            "streamSettings": {"network": "raw", "security": "reality",
                               "realitySettings": {"serverName": name, "fingerprint": "chrome",
                                                   "password": key, "shortId": short_id}}}],
    }


def write_private(path, content):
    with path.open("x", encoding="utf-8") as output:
        output.write(content)


def validate(protocol, filename):
    path = Path(filename).resolve()
    if not path.is_file() or path.suffix.lower() != EXTENSIONS[protocol]:
        raise ValueError(f"expected a local {EXTENSIONS[protocol]} file")
    return path


def main():
    import argparse
    import os
    parser = argparse.ArgumentParser(description="Build a client profile locally")
    parser.add_argument("protocol", choices=EXTENSIONS)
    parser.add_argument("device_id", type=int)
    parser.add_argument("host")
    parser.add_argument("access_data", type=Path, help="saved JSON from GET devices/{id}/keys")
    parser.add_argument("output", type=Path)
    parser.add_argument("--private-key-file", type=Path)
    parser.add_argument("--server-key")
    parser.add_argument("--short-id")
    args = parser.parse_args()
    data = json.loads(args.access_data.read_text())
    if data["device_id"] != args.device_id:
        parser.error("access data is for another device")
    os.umask(0o077)
    if args.protocol in ("wireguard", "openvpn") and not args.private_key_file:
        parser.error("--private-key-file is required")
    if args.protocol == "wireguard":
        content = wireguard(args.device_id, args.private_key_file.read_text().strip(),
                            args.server_key or "", args.host)
    elif args.protocol == "openvpn":
        content = openvpn(data["certificate"], data["ca"], args.private_key_file.read_text(), args.host)
    else:
        content = json.dumps(reality(data["material"], args.server_key or "", args.short_id or "", args.host), indent=2)
    write_private(args.output, content)


if __name__ == "__main__":
    main()
