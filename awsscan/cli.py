"""Command line entry point.

    awsscan            start the dashboard (same as `awsscan dashboard`)
    awsscan demo       start the dashboard against a simulated AWS account
"""

from __future__ import annotations

import argparse
import multiprocessing
import os
import socket
import sys
import threading
import urllib.request
import webbrowser
from pathlib import Path

from awsscan import __version__
from awsscan.settings import (
    DEFAULT_DEMO_PORT,
    DEFAULT_PORT,
    HOST,
    Settings,
    default_data_dir,
    isolate_aws_environment,
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="awsscan",
        description="Scan your AWS account for security misconfigurations from a dashboard on this computer.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command")
    for name, help_text, port in (
        ("dashboard", "Start the dashboard (the default).", DEFAULT_PORT),
        ("demo", "Start the dashboard against a simulated AWS account. Nothing touches real AWS.", DEFAULT_DEMO_PORT),
    ):
        command = commands.add_parser(name, help=help_text, description=help_text)
        command.add_argument("--port", type=int, default=port, help=f"port on 127.0.0.1 (default: {port})")
        command.add_argument("--no-browser", action="store_true", help="don't open the browser automatically")
        command.add_argument("--data-dir", type=Path, default=None,
                             help=f"folder for the scan database (default: {default_data_dir()})")
    return parser


def _port_is_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        if os.name != "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((HOST, port))
        except OSError:
            return False
    return True


def _dashboard_running_on(port: int) -> bool:
    """True if this port already serves the scanner's dashboard (for example, started twice)."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never send this to a proxy
    try:
        with opener.open(f"http://{HOST}:{port}/", timeout=3) as response:
            return b"AWS Misconfiguration Scanner" in response.read(50_000)
    except (OSError, ValueError):
        return False


def main(argv: list[str] | None = None) -> int:
    multiprocessing.freeze_support()
    args_list = list(sys.argv[1:] if argv is None else argv)
    if not args_list or (args_list[0].startswith("-") and args_list[0] not in ("-h", "--help", "--version")):
        args_list.insert(0, "dashboard")
    args = _parser().parse_args(args_list)

    if not 1024 <= args.port <= 65535:
        print("Choose a port between 1024 and 65535.", file=sys.stderr)
        return 2
    data_dir = (args.data_dir or default_data_dir()).expanduser().resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    # Before boto3 or Prowler are imported: only the keys typed into the
    # dashboard may be used, never local profiles or environment credentials.
    isolate_aws_environment(data_dir)

    if not _port_is_free(args.port):
        if _dashboard_running_on(args.port):
            url = f"http://{HOST}:{args.port}/"
            print(f"The dashboard is already running at {url}")
            if not args.no_browser:
                webbrowser.open(url)
            return 0
        print(f"Port {args.port} is already in use by another program. Start with another port, for example:"
              f"\n  awsscan {args.command} --port {args.port + 10}", file=sys.stderr)
        return 1

    import uvicorn

    from awsscan.web.app import create_app

    settings = Settings(data_dir=data_dir, demo=args.command == "demo", port=args.port)
    app = create_app(settings)
    url = f"http://{HOST}:{args.port}/"
    print(f"AWS Misconfiguration Scanner {__version__}{' (demo mode)' if settings.demo else ''}")
    print(f"Dashboard:  {url}   (only reachable from this computer)")
    print(f"Scan data:  {settings.db_path}")
    print("Press Ctrl+C to stop.")
    if not args.no_browser:
        threading.Timer(1.5, webbrowser.open, args=(url,)).start()
    uvicorn.run(app, host=HOST, port=args.port, log_level="warning", access_log=False, server_header=False,
                proxy_headers=False)
    return 0
