import argparse
import json

from clients.profile import EXTENSIONS
from clients.session import Session, device_status


def main():
    parser = argparse.ArgumentParser(description="Isolated tunnel lab client")
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("check", "connect"):
        command = sub.add_parser(action)
        command.add_argument("protocol", choices=EXTENSIONS)
        command.add_argument("filename")
    sub.add_parser("status").add_argument("device_id", type=int)
    args = parser.parse_args()
    if args.action == "status":
        print(json.dumps(device_status(args.device_id), ensure_ascii=False))
        return
    session = Session()
    session.load(args.protocol, args.filename)
    if args.action == "check":
        print("Profile imported:", session.profile.name)
        return
    try:
        session.start()
        print(session.status())
        input("Enter to disconnect… ")
    except (KeyboardInterrupt, EOFError):
        pass
    finally:
        session.stop()


if __name__ == "__main__":
    main()