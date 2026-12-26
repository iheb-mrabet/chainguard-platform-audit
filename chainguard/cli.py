"""Local developer interface. Imported reports are not authenticated attestations."""
import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys

from .adapters import SCANNERS, ReportError, load_report
from .detect import detect
from .model import ScanEvidence, ScanStatus
from .policy import ENVIRONMENTS, evaluate


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="chainguard-lab")
    sub = parser.add_subparsers(dest="command", required=True)
    inventory = sub.add_parser("detect", help="inventory repository manifests")
    inventory.add_argument("repository", type=Path)
    gate = sub.add_parser("evaluate", help="evaluate trusted local scanner reports")
    gate.add_argument("--environment", choices=ENVIRONMENTS, required=True)
    for scanner in SCANNERS:
        gate.add_argument(f"--{scanner}", type=Path)
    args = parser.parse_args(argv)
    if args.command == "detect":
        try:
            print(json.dumps({"technologies": detect(args.repository)}, indent=2))
            return 0
        except ValueError:
            print("repository inventory failed", file=sys.stderr)
            return 2
    evidence = []
    for scanner in SCANNERS:
        path = getattr(args, scanner)
        if path is None:
            continue
        try:
            evidence.append(load_report(scanner, path))
        except ReportError:
            evidence.append(ScanEvidence(scanner, ScanStatus.ERROR))
    result = evaluate(args.environment, evidence)
    print(json.dumps(asdict(result), indent=2))
    return 0 if result.outcome == "ALLOW" else 1


if __name__ == "__main__":
    raise SystemExit(main())
