# edgescan/registry.py
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path
from typing import Callable, List

ROOT = Path(__file__).resolve().parents[1]


def _python() -> str:
    return sys.executable or "python3"


def _clients_dir() -> Path:
    return ROOT / "clients"


def _connect_entry(args: argparse.Namespace) -> int:
    script = _clients_dir() / "connect_scanner.py"
    cmd = [_python(), str(script)]
    passthrough: List[str] = getattr(args, "passthrough", [])
    cmd.extend(passthrough)
    env = os.environ.copy()
    return subprocess.call(cmd, env=env)


def register_cli(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "connect",
        help="Run CONNECT tunnel scanner (forwards args to clients/connect_scanner.py)",
    )
    p.add_argument(
        "passthrough",
        nargs=argparse.REMAINDER,
        help="Arguments after '--' are forwarded to the underlying scanner",
    )
    p.set_defaults(func=_connect_entry)


def run(ns: argparse.Namespace) -> int:
    func: Callable[[argparse.Namespace], int] = getattr(ns, "func")
    return func(ns)
