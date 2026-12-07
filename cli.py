import argparse
import os
import re
import sqlite3
from getpass import getpass
from pathlib import Path

from tornado.ioloop import IOLoop

from pipelines.api.server import initialize, make_app


def main():
    parser = argparse.ArgumentParser(description="Run the pipeline login game.")
    parser.add_argument("--database", type=Path, default=Path("game.sqlite3"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8888)
    parser.add_argument("--ask-password", action="store_true",
                        help="set the player password interactively")
    parser.add_argument("--ask-admin-password", action="store_true",
                        help="set the admin password interactively")
    args = parser.parse_args()
    flag = os.environ.pop("FLAG", "")
    if not re.fullmatch(r"orca\{[0-9a-f]{32}\}", flag):
        parser.error("FLAG must contain the platform-issued flag for this attempt.")
    password = None
    if args.ask_password:
        password = getpass("New player password: ")
        if not password:
            parser.error("Enter a nonempty password.")
    admin_password = None
    if args.ask_admin_password:
        admin_password = getpass("New admin password: ")
        if not admin_password:
            parser.error("Enter a nonempty admin password.")
    try:
        issued = initialize(args.database, flag, password, admin_password=admin_password)
        if issued and password is None:
            print(f"First login: player / {issued}", flush=True)
        app = make_app(args.database)
        server = app.listen(args.port, address=args.host)
    except (sqlite3.Error, OSError) as error:
        parser.exit(1, f"Could not start the game: {error}\n")
    print(f"Open http://{args.host}:{args.port}/", flush=True)
    try:
        IOLoop.current().start()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
