"""Run the fail and repair stages from separate server-side processes."""
import argparse
import hashlib
import json
import os
import sys

from zsvirt_sandbox import SandboxClient, SandboxError

INPUT_PATH = "utilization.csv"
INPUT = b"machine,utilization\nalpha,11\nbeta,13\ngamma,18\n"
READ = "import csv; rows=csv.DictReader(open('utilization.csv', newline='')); "
DIGEST = hashlib.sha256(INPUT).hexdigest()


def run(client, args):
    if args.stage == "fail":
        receipt = client.create(args.template, key=f"{args.run}-create",
                                ttl_seconds=600, reference=args.run)
        sandbox_id = receipt["sandboxId"]
        # Keep the ID available for recovery even when a subsequent step fails.
        print(sandbox_id, file=sys.stderr, flush=True)
        client.wait_ready(sandbox_id)
        digest = client.write_file(sandbox_id, INPUT_PATH, INPUT, key=f"{args.run}-input")
        result = client.execute(sandbox_id, ["python3", "-c", READ + "print(sum(int(r['wrong']) for r in rows))"],
                                key=f"{args.run}-fail")
        if (result["state"] != "Exited" or result["exitCode"] in (None, 0)
                or "KeyError" not in result["stderr"]):
            raise RuntimeError("expected the script to fail on the wrong column")
    else:
        sandbox_id = args.sandbox_id
        client.wait_ready(sandbox_id)
        digest = hashlib.sha256(client.read_file(sandbox_id, INPUT_PATH)).hexdigest()
        if digest != args.input_digest or digest != DIGEST:
            raise RuntimeError("input digest changed")
        result = client.execute(sandbox_id, ["python3", "-c", READ + "print(sum(int(r['utilization']) for r in rows))"],
                                key=f"{args.run}-repair")
        if (result["state"] != "Exited" or result["executionId"] == args.failed_execution_id
                or result["exitCode"] != 0 or result["stdout"].strip() != "42"):
            raise RuntimeError("expected a new successful execution with total 42")
        client.destroy(sandbox_id, key=f"{args.run}-destroy")
        client.wait_reclaimed(sandbox_id)
    return dict(sandboxId=sandbox_id, inputDigest=digest, executionId=result["executionId"],
                state=result["state"], exitCode=result["exitCode"],
                total=42 if args.stage == "repair" else None, reclaimed=args.stage == "repair")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", help="Use one unique run name and reuse it for recovery")
    stages = parser.add_subparsers(dest="stage", required=True)
    stages.add_parser("fail").add_argument("--template", default="agent-linux-v3")
    repair = stages.add_parser("repair")
    repair.add_argument("sandbox_id")
    repair.add_argument("failed_execution_id")
    repair.add_argument("input_digest")
    args = parser.parse_args()
    try:
        client = SandboxClient(os.environ["ZSVIRT_SANDBOX_ENDPOINT"],
                               lambda: os.environ["ZSVIRT_SANDBOX_TOKEN"])
        print(json.dumps(run(client, args)), flush=True)
    except SandboxError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
