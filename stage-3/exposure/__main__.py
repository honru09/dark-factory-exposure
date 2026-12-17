"""CLI entrypoint for the Exposure Stage 3 HTTP service."""

from __future__ import annotations

import os
import signal
import sys
import threading

from .server import create_server


def main() -> None:
    host = os.environ.get("HOST", "0.0.0.0")
    port_raw = os.environ.get("PORT", "8080")
    try:
        port = int(port_raw)
    except ValueError:
        print(f"Invalid PORT value: {port_raw!r}", file=sys.stderr)
        sys.exit(2)
    data_dir = os.environ.get("DATA_DIR", "./data")

    server = create_server(host, port, data_dir)

    def _shutdown(signum: int, _frame: object) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    print(f"Exposure service listening on {host}:{port}", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
