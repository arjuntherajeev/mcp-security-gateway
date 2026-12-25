"""Human-operated local terminal interface; never wire this into MCP."""

import argparse
import json
import sys
from gateway_lab.gateway import Gateway, normalized_id


def show(obj):
    print(json.dumps(obj, indent=2, ensure_ascii=True))


def main():
    parser = argparse.ArgumentParser(description="Local human operator for the CTI lab")
    sub = parser.add_subparsers(dest="operation", required=True)
    for name in ("requests", "audit", "blocklist"):
        sub.add_parser(name)
    for action in ("approve", "reject"):
        cmd = sub.add_parser(action)
        cmd.add_argument("request_id")
    args = parser.parse_args()
    gateway = Gateway()
    if args.operation in ("requests", "audit", "blocklist"):
        table = "simulated_blocklist" if args.operation == "blocklist" else args.operation
        show(gateway.store.snapshot(table))
        return 0

    try:
        request_id = normalized_id(args.request_id)
    except ValueError:
        show({"status": "denied", "code": "invalid_request_id"})
        return 1
    row = gateway.store.request(request_id)
    if row is None:
        show({"status": "denied", "code": "request_not_found"})
        return 1
    show(row)
    print("This changes only local simulated approval state.")
    if not sys.stdin.isatty():
        print("An interactive operator terminal is required.", file=sys.stderr)
        return 1
    expected = f"{args.operation.upper()} {request_id}"
    if input(f"Review the exact domain and reason. Type {expected}: ").strip() != expected:
        print("Cancelled.")
        return 1
    result = gateway.operator_review(request_id, approve=args.operation == "approve")
    show(result)
    return 0 if result["status"] in ("approved", "rejected") else 1


if __name__ == "__main__":
    raise SystemExit(main())
