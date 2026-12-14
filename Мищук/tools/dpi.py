"""Extract passive ClientHello observations from a user-supplied lab capture."""

import argparse
import csv
import subprocess
import sys


FIELDS = ("frame.number", "tcp.stream", "tls.handshake.extensions_server_name",
          "tls.handshake.extensions_alpn_str", "tls.handshake.ciphersuite",
          "tls.handshake.extension.type", "tls.handshake.ja3", "tls.handshake.ja4")


def extract(path, port):
    argv = ["tshark", "-r", path, "-d", f"tcp.port=={port},tls",
            "-Y", "tls.handshake.type == 1", "-T", "fields", "-E", "aggregator=,"]
    for field in FIELDS:
        argv.extend(("-e", field))
    result = subprocess.run(argv, check=True, capture_output=True, text=True, timeout=60)
    return list(csv.reader(result.stdout.splitlines(), delimiter="\t"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap")
    parser.add_argument("port", type=int, choices=range(1, 65536), metavar="PORT")
    args = parser.parse_args()
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(FIELDS)
    writer.writerows(extract(args.pcap, args.port))


if __name__ == "__main__":
    main()