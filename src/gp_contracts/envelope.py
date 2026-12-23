"""Closed stdlib validators for the shared wire objects."""
import math
import re
from typing import Any

from .security import relative_path, scan_export

ENVELOPE_VERSION = "gp-bundle/v1"
CLASSIFICATIONS = ("public_released", "synthetic", "authorized_experimental")
EVIDENCE_CLASSES = ("exploratory_in_silico", "experimental_unreviewed", "experimental_qualified")
GATE_OUTCOMES = ("pass", "fail_veto", "unresolved_abstain")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def fields(value: Any, required: str, optional: str = "") -> None:
    keys = set(required.split())
    require(type(value) is dict and keys <= value.keys() <= keys | set(optional.split()),
            "missing or unknown object fields")


def identifier(value: Any) -> None:
    require(type(value) is str and bool(value) and value == value.strip()
            and not any(ord(char) < 32 or ord(char) == 127 for char in value),
            "expected a nonempty identifier")


def digest(value: Any) -> None:
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
            "expected a lowercase SHA-256 digest")


def versioned_schema(value: Any) -> None:
    require(type(value) is str and re.fullmatch(
        r"[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*/v[1-9][0-9]*", value) is not None,
            "expected an explicit versioned schema")


def array(value: Any) -> None:
    require(type(value) is list, "expected an array")


def unique_ids(values: Any) -> None:
    array(values)
    for value in values:
        identifier(value)
    require(len(values) == len(set(values)), "duplicate identifier")


def validate_payload_ref(ref: Any) -> None:
    fields(ref, "schema id sha256")
    versioned_schema(ref["schema"])
    identifier(ref["id"])
    digest(ref["sha256"])
    scan_export(ref)


def payload_ref(schema: str, id: str, sha256: str) -> dict:
    ref = {"schema": schema, "id": id, "sha256": sha256}
    validate_payload_ref(ref)
    return ref


def validate_bundle_ref(ref: Any) -> None:
    fields(ref, "artifact_id schema manifest_sha256")
    identifier(ref["artifact_id"])
    versioned_schema(ref["schema"])
    digest(ref["manifest_sha256"])
    scan_export(ref)


def bundle_ref(artifact_id: str, schema: str, manifest_sha256: str) -> dict:
    ref = {"artifact_id": artifact_id, "schema": schema, "manifest_sha256": manifest_sha256}
    validate_bundle_ref(ref)
    return ref


def validate_interval(value: Any) -> None:
    fields(value, "value lower upper unit kind level method_id n_independent", "reason_code")
    for key in ("value", "lower", "upper", "level"):
        number = value[key]
        require(number is None or type(number) is int
                or (type(number) is float and math.isfinite(number)), "invalid interval number")
    for key in ("unit", "kind", "method_id"):
        identifier(value[key])
    count = value["n_independent"]
    level = value["level"]
    require(count is None or type(count) is int and count >= 0, "invalid independent count")
    require(level is None or 0 < level <= 1, "invalid interval level")
    ordered = [value[key] for key in ("lower", "value", "upper") if value[key] is not None]
    require(ordered == sorted(ordered), "interval endpoints are out of order")
    if "reason_code" in value:
        identifier(value["reason_code"])
    scan_export(value)


def interval(value: int | float | None, lower: int | float | None,
             upper: int | float | None, unit: str, kind: str, level: float | None,
             method_id: str, n_independent: int | None, *, reason_code: str | None = None) -> dict:
    record = {"value": value, "lower": lower, "upper": upper, "unit": unit, "kind": kind,
              "level": level, "method_id": method_id, "n_independent": n_independent}
    if reason_code is not None:
        record["reason_code"] = reason_code
    validate_interval(record)
    return record


def validate_gate_outcome(value: Any) -> None:
    require(value in GATE_OUTCOMES, "invalid gate outcome")


def rollup_gate_outcome(outcomes: list[str]) -> str:
    array(outcomes)
    for outcome in outcomes:
        validate_gate_outcome(outcome)
    if "fail_veto" in outcomes:
        return "fail_veto"
    return "pass" if outcomes and all(outcome == "pass" for outcome in outcomes) else "unresolved_abstain"


def validate_member(member: Any) -> None:
    fields(member, "role path bytes sha256 media_type rights_id")
    for key in ("role", "media_type", "rights_id"):
        identifier(member[key])
    require("/" in member["media_type"], "expected a media type")
    relative_path(member["path"])
    require(member["path"].split("/")[0] != "manifest.json", "reserved manifest path")
    require(type(member["bytes"]) is int and member["bytes"] >= 0, "invalid byte count")
    digest(member["sha256"])


def validate_manifest(value: Any) -> None:
    fields(value, "envelope_version schema artifact_id producer source_commit scientific_acceptance "
           "classification_scope evidence_class condition_scope condition_ids inputs files")
    require(value["envelope_version"] == ENVELOPE_VERSION, "unsupported envelope version")
    versioned_schema(value["schema"])
    for key in ("artifact_id", "producer"):
        identifier(value[key])
    commit = value["source_commit"]
    require(type(commit) is str and re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit) is not None,
            "expected a full lowercase source commit")
    require(type(value["scientific_acceptance"]) is bool, "invalid scientific acceptance")
    require(value["classification_scope"] in CLASSIFICATIONS, "invalid classification scope")
    require(value["evidence_class"] in EVIDENCE_CLASSES, "invalid evidence class")
    require(not value["scientific_acceptance"] or value["evidence_class"] == "experimental_qualified",
            "scientific acceptance requires qualified experimental evidence")
    unique_ids(value["condition_ids"])
    count = len(value["condition_ids"])
    require(value["condition_scope"] == ("none" if count == 0 else "single" if count == 1 else "multi"),
            "condition scope does not match condition IDs")
    array(value["inputs"])
    for ref in value["inputs"]:
        validate_bundle_ref(ref)
    unique_ids([ref["artifact_id"] for ref in value["inputs"]])
    array(value["files"])
    for member in value["files"]:
        validate_member(member)
    paths = {member["path"] for member in value["files"]}
    require(len(paths) == len(value["files"]), "duplicate member path")
    for path in paths:
        parts = path.split("/")
        require(all("/".join(parts[:n]) not in paths for n in range(1, len(parts))),
                "member path is also a parent directory")
    scan_export(value)


def manifest(**meta: Any) -> dict:
    value = {"envelope_version": ENVELOPE_VERSION, **meta}
    validate_manifest(value)
    return {**value, "condition_ids": sorted(value["condition_ids"]),
            "inputs": sorted(value["inputs"], key=lambda ref: ref["artifact_id"]),
            "files": sorted(value["files"], key=lambda member: member["path"])}
