# ZSandbox Python SDK

Server-side Python 3.9+ SDK for the Sandbox tenant API. The runtime uses the
Python standard library. The wire operation table is generated from the pinned
ZSandbox tenant contract export, including the Python 0.4.0 compatibility operations. The client requests an
application bearer token or tenant OIDC token from the caller for each request.
Use an HTTPS service origin. Loopback HTTP is available for local tests.

When checking a preview opening with its original key, a `SandboxError` with
`status == 404` and `code == "PREVIEW_NOT_CREATED"` confirms that the job ended
without creating that preview. Only this result settles a missing opening.
Other 404 responses leave the outcome uncertain.

## Build and verify

```sh
python3 tools/generate.py src/zsvirt_sandbox/_operations.py
python3 -m pip wheel --no-deps --wheel-dir dist .
python3 -m pip install --no-index --no-deps dist/zsvirt_sdk_python-0.4.1rc19-py3-none-any.whl
python3 -m unittest discover -s tests
```

For an offline build, supply the pinned setuptools wheel in a wheelhouse and
set `PIP_NO_INDEX=1 PIP_FIND_LINKS=/path/to/wheelhouse` for the wheel command.

Both versions use the distribution name `zsvirt-sdk-python` and the import
`zsvirt_sandbox`. This gives pip a single owner for the installed files. Use
`pip install --no-index --no-deps --force-reinstall PATH_TO_WHEEL` to switch
between the 0.4.0 release and the 0.4.1rc19 migration candidate. Use separate
virtual environments when comparing them side by side.

## Recover a failed analysis

Provide `ZSVIRT_SANDBOX_ENDPOINT` and `ZSVIRT_SANDBOX_TOKEN` through the
server-side environment. The first process persists input to the workspace and
runs a script with an incorrect CSV column. Its standard output contains the sandbox ID, failed execution ID and input digest. Use a unique run
name per experiment.

```sh
python3 examples/repair.py example-run fail
python3 examples/repair.py example-run repair "$SANDBOX_ID" "$FAILED_EXECUTION_ID" "$INPUT_DIGEST"
```

The second process checks the original input digest, prints total 42, requests
destruction and polls until reclamation is recorded. The failed execution is
returned as `Exited` with a nonzero exit code, and a server-enforced execution
deadline is reported as `TimedOut` in the execution result.

- Keep an explicit request key and the original arguments for each mutation. On
  `UnknownOutcome`, query by `execution_id` when present or retry the exact
  original request using the same key. `timed_out` identifies a local or
  upstream deadline with an uncertain outcome.
- `RequestConflict` identifies a reused key with different arguments.
  `PermissionDenied` identifies authentication or authorization failure. A
  resource outside the caller's tenant can appear as `NOT_FOUND`.
- `RequestTimeout` ends a local read or wait. Call `cancel_execution` with a
  request key to ask the service to stop a command.
- Pass the last successfully processed cursor as `after` when reopening
  `events`. Closing a subscription leaves the execution running.

## Reuse a Python interpreter

Use a ready Sandbox whose `connect` response advertises
`pythonSessionProtocol: 1`. Each cell takes up to 8192 UTF-8 bytes.

```python
session = client.open_python_session(sandbox_id, key="analysis-open")
try:
    client.evaluate_python_cell(sandbox_id, session, "total = 41", key="analysis-init")
    client.evaluate_python_cell(sandbox_id, session, "raise ValueError('sample')", key="analysis-error")
    result = client.evaluate_python_cell(sandbox_id, session, "print(total + 1)", key="analysis-total")
    print(result["stdout"])
finally:
    client.close_python_session(sandbox_id, session, key="analysis-close")
```

A Python exception records a nonzero exit code and keeps the session available.
Use `start_python_cell` to obtain the execution ID before completion and the
existing `events` and `cancel_execution` methods to resume output or cancel.
Cancellation of a running cell, a guest deadline, or interpreter loss ends the
session. A fresh session starts with empty variables.

## Transfer a file batch

Use `connect` to check `fileTransfer.version` and the guest's limits. Record a
caller-generated UUID before starting a transfer so another process can
resume it. Upload manifests list each relative path, byte length, and SHA-256.
A batch receipt has one result per manifest entry, in the original order.

```python
upload = client.begin_upload(sandbox_id, manifest, transfer_id=upload_id)
with open(local_input, "rb") as source:
    client.upload_file_from(sandbox_id, upload["transferId"], 0, source)

download = client.begin_download(sandbox_id, ["reports/result.csv"], transfer_id=download_id)
with open(local_staging_file, "r+b") as staging:
    client.download_file_into(sandbox_id, download["transferId"], 0, staging)
```

Create the download staging file empty on the first attempt and reopen it
after an interruption. Rename it to the final destination after digest
verification succeeds. Uploads resume from the guest's confirmed offset.
Downloads resume from the last complete local chunk. The transfer ID is scoped
to the Sandbox, authorized principal, guest generation, and transfer direction.
Abort abandoned transfers with `abort_file_transfer`.

## Retain an execution artifact

Publish an explicit workspace path for a completed execution created by your
identity in the current Sandbox generation. Pass the expected length and
SHA-256. Keep the returned Sandbox and artifact IDs for later access.

```python
artifact = client.publish_artifact(
    sandbox_id, execution_id, "reports/result.csv",
    length=len(report), sha256=hashlib.sha256(report).hexdigest(),
    content_type="text/csv", key="retain-report", retention_seconds=3600,
)
artifact_id = artifact["artifactId"]
client.grant_artifact(sandbox_id, artifact_id, application_id, permission="content")
content = client.download_artifact(sandbox_id, artifact_id)
client.revoke_artifact(sandbox_id, artifact_id, application_id)
```

The artifact is separately retained after Sandbox reclamation. Metadata grants
show the descriptor and cleanup state. Content downloads use the caller's
current authorization and verify the received SHA-256.

## Workspace operations

Use `client.submit_workspace(intent, key=key)` and keep that key for `client.workspace_operation(key)`. The state is a WorkspaceState enum. Only APPLIED confirms a change. A local timeout never renews or creates a replacement. Use `client.workspace(workspace_id)` for the current sandboxId, lease, deadlineVersion and versions. A restore preserves the workspace ID and starts a new Sandbox.

## Inventory and diagnostics

Check the `inventoryQuery` feature before sending extended inventory filters. Use `client.inventory(sandbox_id=sid)` for an exact match and `client.inventory(sort="expiresAt", order="asc")` to order by expiry. The default is newest creation first. Keep the same order and filters on subsequent cursor pages. Per-row action hints and the page creation hint reflect a past observation. Missing or unknown hints never grant permissions.

Check `diagnosticTail` before requesting the extended diagnostic filters. Use the optional `generation`, `execution_id` and `after` arguments to logs, executions or lifecycle. Keep a fixed half-open UTC interval to reproduce a historical failure. Omit the end when following new entries. For older pages use nextCursor as cursor. To read newer entries, send the first page's watermark as after without a cursor and keep all filters unchanged. Continue with the returned watermark while hasMore is true. Sequence is a decimal string scoped to a sandbox and feed. Treat expired or truncated results as incomplete.

Use `client.capabilities()` before enabling optional tools. `create` and `list` keep their original paths. A labelled create requires a stable key and nonsecret labels. On uncertain outcomes, keep the original operation, key and arguments together.

```python
receipt = client.create_labeled("agent-linux-v3", {"team": "qa"}, key="qa-run-01")
sid = receipt["sandboxId"]
page = client.inventory(label_key="team", label_value="qa", limit=12)
history = client.metrics(sid, step=60)
latest = client.latest_metrics([sid])
```

Each call fetches one page. Reuse the same filters with `cursor=page["nextCursor"]` when present, without an offset. Use RFC3339 strings for `created_from`, `created_to`, `start` and `end`. Intervals exclude the end. `executions(sid)`, `lifecycle(sid)`, `logs(sid)` and `network(sid)` provide read-only diagnostics. `concurrency()` returns project observations and quota holds. Check `partial` and sample `quality`. Measurements may be None or absent. Zero is a measured value. Unknown states never imply successful execution. Feature denial and unavailable routes raise SDK exceptions.

## Discovery

Call `client.directory(sandbox_id, path="src", limit=20)` for one directory page. Preserve the filters when passing `cursor=page["nextCursor"]`. On directory conflict restart at the first page. A truncated scan cannot establish absence.

Use `artifacts`, `artifact_recipients` and `artifact_inbox` to inspect publications and grants. Metadata permission cannot authorize a download. Use `workspaces(sandbox_id=sandbox_id)` for bindings. Only create accepts `displayName`. Listing workspaces never renews a lease.

Check `available` in `templates` or `template` before selection. Admission can still fail. Use `template_builds`, `template_build_logs` and `template_tags` to inspect authorized evidence. A removed tag has an empty version and a previous target. Template administration is outside the tenant client.

### Explicit workspace renewal and disk wake

```python
w = client.workspace(workspace_id)
if confirm_renew and w.get("renewable") is True and w.get("serverTime"):
    op = client.submit_workspace(dict(action="renew", workspaceId=workspace_id,
        sandboxId=w["sandboxId"], lease=w["lease"], deadlineVersion=w["deadlineVersion"],
        ttlSeconds=300), key=renewal_key)
```

`serverTime`, `instanceExpiresAt`, `leaseExpiresAt` and `renewalLimitAt` are
UTC timestamps. Missing fields are unknown. An explicit refusal includes
`renewalReason`. Never use the historical `lastSandboxId` or `lastLease` for writes.
After a rejected memory wake, re-read the workspace and verify the selected
version and its `sourceSandboxId`. Only after confirming process loss submit
`client.submit_workspace(dict(action="wake", mode="disk", workspaceId=workspace_id, versionId=chosen, lease=w["lease"], ttlSeconds=300), key=disk_key)`.
Use a new key for this distinct action. Never retry on permission denial.

## Inventory suggestions

Check `inventoryAssist` first. Combine up to five distinct exact keys with AND. Keep their order when continuing a cursor. Request prefix suggestions separately. The response contains at most ten visible hints. Never put secrets in metadata. On older services use one legacy label filter.

```
page = client.inventory(labels=[("team", "qa"), ("stage", "demo")])
hints = client.inventory(suggest="team=")
```

## Read-only preview lookup

Use the same sandbox, execution, request key and original lifetime in seconds (120 here). This sends one lookup without reopening the preview on port 8080.

```
receipt = client.lookup_preview(sandbox_id, execution_id, 120, key=original_key)
```

A closed receipt retains its preview ID. Only HTTP 404 with `PREVIEW_NOT_CREATED` confirms absence. Keep the key for `PREVIEW_UNCONFIRMED` (409), other 404 responses, denied access, cancellation and transport failures. Check access before looking up again. Never fall back to opening automatically.

## License

[Apache License 2.0](LICENSE)

To compare a directory version, use `client.directory(sandbox_id, check_version=digest, generation=7)` with the same path and generation as the original page. Omit paging. A result of `unknown` or an unsupported check requires manual refresh. Directory equality does not authorize writes.

For logs, lifecycle or execution history, reuse the server time and a visible sequence from the same feed and filters, e.g. `client.logs(sandbox_id, as_of=page["asOf"], anchor=row["sequence"], direction="older")`. Keep sequence as a decimal string. The first page includes the anchor. Keep all parameters on cursor pages, choose older or newer and omit after. Refresh from the first page if the server time expires after ten minutes.
