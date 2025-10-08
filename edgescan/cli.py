#!/usr/bin/env python3
import argparse
import sys

# Import the module as "dispatch" so we can call dispatch.register_cli / dispatch.run
from edgescan import registry as dispatch


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="edgescan",
        description="Edge/Ingress scanners (unified CLI)",
    )
    sub = parser.add_subparsers(dest="cmd")
    dispatch.register_cli(sub)

    args = parser.parse_args()
    if not getattr(args, "cmd", None):
        parser.print_help()
        return 1
    return dispatch.run(args)


if __name__ == "__main__":
    sys.exit(main())
