"""Publish immutable bundles and verify the complete on-disk inventory."""
from dataclasses import dataclass
import fcntl
import os
from pathlib import Path, PurePosixPath
import re
import stat
from tempfile import TemporaryDirectory
from typing import Any, Mapping

from .canonical import canonical_bytes, loads_strict, sha256_bytes
from .envelope import digest, manifest, require, validate_manifest
from .io_safe import MAX_BYTES, atomic_write_bytes, directory_fd, read_bounded_regular_file
from .security import UnsafeInput, relative_path, scan_export

MAX_BUNDLE_BYTES = 128 * 1024 * 1024
_COORD_EXTENSIONS = frozenset({".xyz", ".pdb", ".ent", ".cif", ".mmcif", ".mol", ".sdf",
                               ".mol2", ".gro", ".inpcrd", ".rst7", ".crd", ".dcd",
                               ".xtc", ".trr", ".nc", ".h5", ".hdf5", ".npy", ".npz"})
_COORD_ROLE = re.compile(r"(?:^|[-_./])(?:coord(?:inate)?s?|geometry|xyz|frames?|trajectory|positions|inpcrd|restart)(?:$|[-_./])", re.I)
_COORD_KEYS = frozenset({"xyz", "coordinates", "positions", "cartesian_coordinates",
                         "atomic_positions", "frames", "_atom_site.cartn_x", "cartn_x"})
_COORD_ARRAY_KEYS = frozenset({"geom", "geometry", "coords", "atoms"})


@dataclass(frozen=True)
class BundleFile:
    data: bytes
    role: str
    media_type: str
    rights_id: str


def _has_numeric_triple(value: Any) -> bool:
    return isinstance(value, list) and (
        (len(value) == 3 and all(type(item) in (int, float) for item in value))
        or any(_has_numeric_triple(item) for item in value)
    )


def _has_coordinates(value: Any) -> bool:
    if isinstance(value, dict):
        keys = {key.lower() for key in value}
        return (bool((keys & _COORD_KEYS) or {"x", "y", "z"} <= keys)
                or any(key.lower() in _COORD_ARRAY_KEYS and _has_numeric_triple(member)
                       for key, member in value.items())
                or any(_has_coordinates(member) for member in value.values()))
    if isinstance(value, list):
        return any(_has_coordinates(member) for member in value)
    return False


def _check_content(member: dict, data: bytes) -> None:
    suffix = PurePosixPath(member["path"]).suffix.lower()
    media = member["media_type"].lower().split(";", 1)[0]
    if suffix == ".json" or media.endswith(("/json", "+json")):
        value = loads_strict(data)
        scan_export(value)
        require(data == canonical_bytes(value), "bundle JSON must be canonical")
        requires_clearance = (suffix in _COORD_EXTENSIONS or _COORD_ROLE.search(member["role"])
                              or _COORD_ROLE.search(media) or _has_coordinates(value))
    else:
        scan_export(data)
        # Opaque formats cannot establish coordinate absence by inspection.
        requires_clearance = True
    if requires_clearance:
        rights = member["rights_id"]
        require(rights.startswith("coordinate-clearance:") and bool(rights.split(":", 1)[1].strip()),
                "coordinate-bearing or non-JSON members require file-level coordinate clearance")


def _inventory(fd: int, expected: set[str], prefixes: set[str], prefix: str = "") -> set[str]:
    found = set()
    for name in os.listdir(fd):
        path = prefix + name
        relative_path(path)
        mode = os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode
        if stat.S_ISDIR(mode) and path in prefixes:
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            try:
                found.update(_inventory(child, expected, prefixes, path + "/"))
            finally:
                os.close(child)
        elif stat.S_ISREG(mode) and path in expected:
            found.add(path)
        else:
            raise UnsafeInput("unexpected, non-regular or symlink bundle member")
    return found


def verify_bundle(bundle_dir: str | Path, expected_manifest_sha256: str | None = None) -> dict:
    root = Path(bundle_dir)
    try:
        raw = read_bounded_regular_file("manifest.json", root=root)
    except FileNotFoundError as error:
        with directory_fd(root):
            raise UnsafeInput("bundle manifest is absent") from error
    if expected_manifest_sha256 is not None:
        digest(expected_manifest_sha256)
        require(sha256_bytes(raw) == expected_manifest_sha256, "manifest digest mismatch")
    value = loads_strict(raw)
    validate_manifest(value)
    require(raw == canonical_bytes(manifest(**value)), "manifest bytes are not canonical")
    require(all(member["bytes"] <= MAX_BYTES for member in value["files"]),
            "member exceeds per-file byte limit")
    require(sum(member["bytes"] for member in value["files"]) <= MAX_BUNDLE_BYTES,
            "bundle exceeds aggregate byte limit")
    expected = {"manifest.json", *(member["path"] for member in value["files"])}
    prefixes = {parent.as_posix() for name in expected for parent in PurePosixPath(name).parents
                if parent != PurePosixPath(".")}
    with directory_fd(root) as fd:
        require(_inventory(fd, expected, prefixes) == expected, "bundle is missing members")
    for member in value["files"]:
        data = read_bounded_regular_file(member["path"], member["bytes"], root=root)
        require(len(data) == member["bytes"] and sha256_bytes(data) == member["sha256"],
                "bundle member byte count or digest mismatch")
        _check_content(member, data)
    return value


def write_bundle(out_dir: str | Path, manifest_meta: dict,
                 files_dict: Mapping[str, BundleFile | Mapping | bytes]) -> dict:
    out = Path(out_dir)
    if not out.name or ".." in out.parts:
        raise UnsafeInput("invalid output directory")
    require("files" not in manifest_meta, "file inventory is generated by the writer")
    records, content = [], {}
    for path, supplied in files_dict.items():
        relative_path(path)
        if isinstance(supplied, bytes):
            require(manifest_meta.get("classification_scope") == "synthetic",
                    "non-synthetic members require explicit role, media type and rights")
            supplied = BundleFile(supplied, "payload",
                                  "application/json" if path.endswith(".json") else "application/octet-stream",
                                  "synthetic-fixture")
        elif isinstance(supplied, Mapping):
            supplied = BundleFile(**supplied)
        require(isinstance(supplied, BundleFile) and type(supplied.data) is bytes,
                "expected a BundleFile with exact bytes")
        data = supplied.data
        require(len(data) <= MAX_BYTES, "member exceeds per-file byte limit")
        content[path] = data
        records.append({"path": path, "role": supplied.role, "bytes": len(data),
                        "sha256": sha256_bytes(data), "media_type": supplied.media_type,
                        "rights_id": supplied.rights_id})
    result = manifest(**manifest_meta, files=records)
    require(sum(map(len, content.values())) <= MAX_BUNDLE_BYTES, "bundle exceeds aggregate byte limit")
    for member in result["files"]:
        _check_content(member, content[member["path"]])
    raw = canonical_bytes(result)
    pin = sha256_bytes(raw)
    with directory_fd(out.parent) as parent:
        fcntl.flock(parent, fcntl.LOCK_EX)
        try:
            existing = os.stat(out.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            require(stat.S_ISDIR(existing.st_mode), "output must be a directory")
            with directory_fd(out) as dest:
                if os.listdir(dest):
                    return verify_bundle(out, pin)
        with TemporaryDirectory(prefix=".gp-bundle-", dir=out.parent) as work:
            stage = Path(work) / "bundle"
            stage.mkdir()
            for path, data in sorted(content.items()):
                target = stage / path
                target.parent.mkdir(parents=True, exist_ok=True)
                atomic_write_bytes(target, data)
            atomic_write_bytes(stage / "manifest.json", raw)
            verify_bundle(stage, pin)
            for folder, _, _ in os.walk(stage, topdown=False):
                with directory_fd(folder) as fd:
                    os.fsync(fd)
            os.fsync(parent)
            try:
                os.rename(stage, out.name, dst_dir_fd=parent)
            except OSError:
                if out.is_dir() and not out.is_symlink():
                    return verify_bundle(out, pin)
                raise
            try:
                os.fsync(parent)
            except OSError:
                os.rename(out.name, stage, src_dir_fd=parent)
                if existing is not None:
                    os.mkdir(out.name, stat.S_IMODE(existing.st_mode), dir_fd=parent)
                raise
    return result
