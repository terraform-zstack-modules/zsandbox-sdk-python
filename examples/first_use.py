"""Run with an installed zsvirt_sandbox wheel and a unique operation prefix."""
import hashlib
import json
import os
import re

from zsvirt_sandbox import SandboxClient


def emit(**fields):
    print(json.dumps(fields), flush=True)


def main():
    key = os.environ["ZSANDBOX_REQUEST_KEY"]
    if not re.fullmatch("[0-9a-f]{32}", key):
        raise ValueError("expected a 32-character lowercase hexadecimal run key")
    client = SandboxClient(os.environ["ZSANDBOX_ENDPOINT"], lambda: os.environ["ZSANDBOX_TOKEN"])
    receipt = client.create(os.environ["ZSANDBOX_TEMPLATE"], key=key + "-create",
                            ttl_seconds=600, reference=key)
    box = receipt["sandboxId"]
    try:
        emit(sandboxId=box, operationId=receipt["operationId"])
        client.wait_ready(box, timeout=180)
        script = "printf zsandbox > result.txt"
        if os.getenv("ZSANDBOX_CHECK_FILE") == "1":
            client.network(box)
            generation = client.get(box)["generation"]
            client.create_file(box, "input.txt", b"zsandbox", generation=generation, key=key + "-input")
            script = "cat input.txt > result.txt"
        result = client.execute(box, ["/bin/sh", "-c", script], key=key + "-exec")
        if result["state"] != "Exited" or result["exitCode"] != 0:
            raise RuntimeError("execution failed")
        digest = hashlib.sha256(b"zsandbox").hexdigest()
        artifact = client.publish_artifact(box, result["executionId"], "result.txt", length=8,
                                           content_type="text/plain", sha256=digest,
                                           retention_seconds=60, key=key + "-publish")
        data = client.download_artifact(box, artifact["artifactId"])
        if hashlib.sha256(data).hexdigest() != digest:
            raise RuntimeError("unexpected artifact")
        emit(executionId=result["executionId"], exitCode=0, artifactId=artifact["artifactId"], sha256=digest)
    finally:
        client.destroy(box, key=key + "-destroy")
        final = client.wait_reclaimed(box, timeout=180)
        emit(sandboxId=box, reclaimedAt=final["reclaimedAt"])


if __name__ == "__main__":
    main()
