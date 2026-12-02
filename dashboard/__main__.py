"""Generate the standalone dashboard from recorded reports."""

import argparse
from pathlib import Path

from .generator import ROOT, generate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository containing reports and fixtures")
    parser.add_argument("--output", type=Path, default=ROOT / "docs/index.html")
    args = parser.parse_args()
    generate(args.root, args.output)
    print(f"Generated {args.output}")


if __name__ == "__main__":
    main()
