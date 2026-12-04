"""Command line: python -m dac <validate|convert|deploy>"""
import argparse
import sys

from .validate import validate_all
from .convert import build_all
from .deploy import deploy, from_env


def main():
    parser = argparse.ArgumentParser(prog="dac", description="Detection-as-code toolkit")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate", help="lint all rules")
    sub.add_parser("convert", help="build KQL + Sentinel payloads into build/")
    d = sub.add_parser("deploy", help="push built rules to Microsoft Sentinel")
    d.add_argument("--dry-run", action="store_true", help="show what would happen")
    d.add_argument("--prune", action="store_true", help="delete managed rules that no longer exist in Git")
    args = parser.parse_args()

    if args.cmd == "validate":
        errors = validate_all()
        for e in errors:
            print(f"ERROR {e}")
        print("All rules valid." if not errors else f"{len(errors)} problem(s) found.")
        sys.exit(1 if errors else 0)

    if args.cmd == "convert":
        for s in build_all():
            print(f"{s['level']:<8} {s['title']}  [{', '.join(s['techniques'])}]")
        print("Wrote build/kql and build/sentinel")

    if args.cmd == "deploy":
        sub_id, rg, ws = from_env() if not args.dry_run else ("SUB", "RG", "WS")
        deploy(sub_id, rg, ws, dry_run=args.dry_run, prune=args.prune)


if __name__ == "__main__":
    main()
