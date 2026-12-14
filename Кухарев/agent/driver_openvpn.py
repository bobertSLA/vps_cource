import csv
import os
import re
from pathlib import Path

from agent.main import command


class OpenVPN:
    def __init__(self, path, run=command):
        self.path = path.resolve()
        self.run = run
        self.config = self.path / "ca.cnf"

    def openssl(self, *args):
        return self.run(os.getenv("OPENSSL", "openssl"), *args)

    def ca(self, *args):
        return self.openssl("ca", "-batch", "-config", str(self.config), *args)

    def initialize(self):
        if self.config.exists():
            raise ValueError("PKI already initialized")
        self.path.mkdir(mode=0o700, parents=True, exist_ok=True)
        for directory in ("issued", "ccd"):
            (self.path / directory).mkdir(mode=0o700, exist_ok=True)
        (self.path / "index.txt").touch()
        (self.path / "serial").write_text("01\n")
        (self.path / "crlnumber").write_text("01\n")
        self.config.write_text(f"""[ca]
default_ca = lab
[lab]
dir = "{self.path.as_posix()}"
database = $dir/index.txt
new_certs_dir = $dir/issued
certificate = $dir/ca.crt
private_key = $dir/ca.key
serial = $dir/serial
crlnumber = $dir/crlnumber
default_md = sha256
default_days = 7
default_crl_days = 30
policy = names
copy_extensions = none
[names]
commonName = supplied
[client]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
[server]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
""", encoding="ascii")
        self.openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
                     "-subj", "/CN=coursework-ca", "-addext", "basicConstraints=critical,CA:TRUE",
                     "-keyout", str(self.path / "ca.key"), "-out", str(self.path / "ca.crt"))
        request = self.path / "server.csr"
        self.openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=openvpn.lab.test",
                     "-keyout", str(self.path / "server.key"), "-out", str(request))
        self.ca("-rand_serial", "-extensions", "server", "-in", str(request),
                "-out", str(self.path / "server.crt"), "-notext")
        self.crl()

    def crl(self):
        temporary = self.path / "next.crl"
        self.ca("-gencrl", "-out", str(temporary))
        temporary.replace(self.path / "clients.crl")

    def serial(self, name):
        matches = [row for row in csv.reader((self.path / "index.txt").read_text().splitlines(), delimiter="\t")
                   if len(row) == 6 and row[5] == "/CN=" + name]
        return matches[-1] if matches else None

    def issue(self, device):
        name = f"device-{device['id']}"
        certificate = self.path / (name + ".crt")

        existing = self.serial(name)
        if existing and existing[0] != "V":
            raise ValueError("certificate is no longer valid")

        if existing and not certificate.exists():
            archived = self.path / "issued" / (existing[3] + ".pem")
            certificate.write_bytes(archived.read_bytes())

        if not certificate.exists():
            self._sign_certificate(device, name, certificate)

        return self._extract_certificate(certificate)

    def _sign_certificate(self, device, name, certificate):
        csr = self.path / "request.csr"
        csr.write_text(device["material"], encoding="ascii")
        try:
            self.openssl("req", "-verify", "-noout", "-in", str(csr))
            self.ca("-rand_serial", "-extensions", "client", "-in", str(csr), "-subj",
                    "/CN=" + name, "-out", str(certificate), "-notext")
        finally:
            csr.unlink(missing_ok=True)

    def _extract_certificate(self, certificate):
        content = certificate.read_text()
        match = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                          content, re.DOTALL)
        if not match:
            raise ValueError("no certificate generated")
        return {"certificate": match[0], "ca": (self.path / "ca.crt").read_text()}

    def apply(self, device):
        result = self.issue(device)
        ccd = self.path / "ccd" / f"device-{device['id']}"
        ccd.write_text(f"ifconfig-push 10.8.0.{device['id'] + 1} 255.255.255.0\n", encoding="ascii")
        return result

    def remove(self, device):
        name = f"device-{device['id']}"
        (self.path / "ccd" / name).unlink(missing_ok=True)
        if device["desired"] == "revoked":
            record = self.serial(name)
            if record and record[0] != "R":
                self.ca("-revoke", str(self.path / "issued" / (record[3] + ".pem")))
            self.crl()
        self.run("systemctl", "restart", "coursework-openvpn.service")

    def samples(self):
        status = self.path / "status.tsv"
        if not status.exists():
            return []
        rows = list(csv.reader(status.read_text().splitlines(), delimiter="\t"))
        result = []
        for row in rows:
            if len(row) >= 13 and row[0] == "CLIENT_LIST" and re.fullmatch(r"device-[0-9]+", row[1]):
                ident = int(row[1].removeprefix("device-"))
                result.append((ident, row[8] + ":" + row[10], int(row[5]) + int(row[6])))
        return result


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Initialize the lab CA")
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    OpenVPN(args.directory).initialize()
