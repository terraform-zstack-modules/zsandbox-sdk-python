"""Validate one tenant discovery page before returning it to callers."""
from datetime import datetime
import re

_BUILD_STATES = ("Queued", "Building", "Unconfirmed", "Failed", "Succeeded", "Approved", "Published", "Withdrawn")
_PHASES = ("Idle", "Binding", "Active", "Freezing", "Frozen", "Stopped", "Closing")


def _time(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)", value):
        return False
    try:
        datetime.fromisoformat(re.sub(r"\.\d+", "", value).replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def _number(value, minimum=0):
    return type(value) is int and value >= minimum


def _text(row, *keys):
    return all(isinstance(row.get(k), str) and row[k] for k in keys)


def _digest(value):
    return isinstance(value, str) and bool(re.fullmatch("[0-9a-f]{64}", value))


def template(row):
    return (_text(row, "version", "artifactDigest") and row.get("state") in _BUILD_STATES
            and type(row.get("available")) is bool and (not row["available"] or row["state"] == "Published")
            and _digest(row["artifactDigest"].removeprefix("sha256:"))
            and all(_number(row.get(k), 1) for k in ("protocol", "vcpus", "memoryMiB", "diskBytes")))


def continuity(row):
    return (all(row.get(field) is None or _time(row[field])
                for field in ("serverTime", "instanceExpiresAt", "leaseExpiresAt", "renewalLimitAt"))
            and (row.get("renewable") is None or isinstance(row["renewable"], bool))
            and (row.get("lastLease") is None or _number(row["lastLease"]))
            and all(row.get(field) is None or isinstance(row[field], str)
                    for field in ("renewalReason", "sourceVersionId", "lastSandboxId")))


def _row(operation, row):
    if operation == "listAgentSandboxDirectory":
        return (_text(row, "name") and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", row["name"])
                and row.get("kind") in ("file", "directory") and _number(row.get("length")))
    if operation in ("listAgentSandboxArtifacts", "listArtifactInbox"):
        return (_text(row, "artifactId", "executionId", "sandboxId", "contentType")
                and row.get("state") == "Ready" and row.get("deletedAt") is None
                and row.get("permission") in ("metadata", "content", "owner")
                and _number(row.get("length")) and _number(row.get("cleanupAttempts"))
                and _number(row.get("guestGeneration"), 1) and _time(row.get("expiresAt"))
                and _digest(row.get("sha256")))
    if operation == "listArtifactRecipients":
        return _text(row, "applicationId") and _time(row.get("expiresAt"))
    if operation == "listWorkspaces":
        return (continuity(row) and _text(row, "workspaceId", "templateVersion") and row.get("phase") in _PHASES
                and _number(row.get("lease")) and _number(row.get("versionCount")))
    if operation == "listTemplates":
        return template(row)
    if operation == "listTemplateBuilds":
        return _text(row, "buildId") and row.get("state") in _BUILD_STATES and _time(row.get("createdAt"))
    if operation == "listTemplateBuildLogs":
        return _text(row, "stage", "reason") and _time(row.get("at"))
    if operation == "listTemplateTags":
        return (_text(row, "tag", "reason") and _number(row.get("revision"), 1)
                and (_text(row, "version") or (row.get("version") == "" and row["reason"] == "remove"
                                              and _text(row, "previous")))
                and _time(row.get("at")))
    return False


def page(operation, doc, limit):
    return (_time(doc["asOf"]) and isinstance(doc["items"], list) and len(doc["items"]) <= limit
            and type(doc["hasMore"]) is bool and isinstance(doc.get("nextCursor", ""), str)
            and doc["hasMore"] == bool(doc.get("nextCursor"))
            and (operation != "listTemplateBuildLogs" or
                 (type(doc.get("evidenceMissing")) is bool and type(doc.get("redacted")) is bool))
            and (operation != "listAgentSandboxDirectory" or
                 (_text(doc, "version") and type(doc.get("truncated")) is bool))
            and all(isinstance(row, dict) and _row(operation, row) for row in doc["items"]))


def network_facts(facts):
    if not isinstance(facts, dict) or not isinstance(facts.get("unavailable"), list):
        return False
    if not all(isinstance(item, str) for item in facts["unavailable"]):
        return False
    for key in ("inbound", "outbound"):
        leg = facts.get(key)
        if not isinstance(leg, dict) or leg.get("direction") != key:
            return False
        if "observedAt" in leg and not _time(leg["observedAt"]):
            return False
        if any(k in leg and not _text(leg, k) for k in ("source", "target", "status")):
            return False
    if not isinstance(facts.get("operations", []), list):
        return False
    for op in facts.get("operations", []):
        if (not isinstance(op, dict) or op.get("source") != "application-grant"
                or not _number(op.get("version"), 1) or not _time(op.get("expiresAt"))
                or not all(_text(op, k) for k in ("operation", "target", "status"))
                or ("reason" in op and not _text(op, "reason"))
                or not _number(op.get("rateLimitedCount", 0))
                or not _number(op.get("rateWindowSeconds", 1), 1)
                or not isinstance(op.get("unresolved", False), bool)
                or ("observedAt" in op and not _time(op["observedAt"]))):
            return False
    if "lastDenial" in facts:
        item = facts["lastDenial"]
        return (isinstance(item, dict) and _number(item.get("generation")) and _text(item, "reason")
                and ("source" not in item or _text(item, "source"))
                and ("at" not in item or _time(item["at"])))
    return True
