"""Local outbox worker. Each message has a deterministic delivery ID."""

import os
import time
from contextlib import closing
from pathlib import Path

from control.core import Store
from control.ports import BlobStore


def deliver(store, root):
    files = BlobStore(root / "outbox")
    root.mkdir(exist_ok=True, parents=True)
    with closing(store.connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        mail = db.execute("SELECT id,body FROM outbox WHERE kind='mail' AND delivered=0").fetchall()
        for row in mail:
            files.put(f"{row['id']}.json", row["body"].encode())
        db.execute("UPDATE outbox SET delivered=1 WHERE kind IN ('mail','alert')")
        events = db.execute("SELECT body FROM outbox WHERE kind='alert' AND delivered=1 ORDER BY id").fetchall()
        staged = root / ".events.tmp"
        staged.write_text("".join(row["body"] + "\n" for row in events), encoding="utf-8")
        staged.replace(root / "events.log")
        return len(mail)


if __name__ == "__main__":
    if os.getenv("MODE", "dev") != "dev":
        raise SystemExit("Local adapters require MODE=dev")
    print("adapter=stub mailer alerts", flush=True)
    os.umask(0o077)
    store = Store(os.getenv("LAB_DB", "lab.sqlite"))
    while True:
        deliver(store, Path(os.getenv("OUTBOX_STATE", "state/outbox-worker")))
        time.sleep(2)