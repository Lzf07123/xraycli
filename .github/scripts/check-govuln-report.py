#!/usr/bin/env python3
"""Strict govulncheck -json report validator for embedded Xray-core binaries (SEC-11).

Rejects missing/unreadable files, empty reports, malformed or truncated JSON
streams, non-govulncheck JSON (missing config header), malformed finding/osv
records, and any detected advisory not explicitly listed in the allowlist.
"""

import json
import sys


def load_allowlist(path: str) -> set[str]:
    with open(path, encoding="utf-8") as fh:
        return {
            line.strip()
            for line in fh
            if line.strip() and not line.strip().startswith("#")
        }


def parse_govuln_stream(raw: str, label: str) -> set[str]:
    if not raw or not raw.strip():
        raise ValueError(f"empty govulncheck report for {label}")

    dec = json.JSONDecoder()
    idx = 0
    n = len(raw)
    obj_count = 0
    has_valid_config = False
    found: set[str] = set()

    while idx < n:
        while idx < n and raw[idx].isspace():
            idx += 1
        if idx >= n:
            break
        try:
            obj, next_idx = dec.raw_decode(raw, idx)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"malformed JSON in govulncheck report for {label} at offset {idx}: {exc}"
            ) from exc
        if not isinstance(obj, dict):
            raise ValueError(
                f"unexpected non-object JSON entry ({type(obj).__name__}) in {label} at offset {idx}"
            )
        obj_count += 1
        idx = next_idx

        if "config" in obj:
            cfg = obj["config"]
            if not isinstance(cfg, dict):
                raise ValueError(f"invalid config entry in govulncheck report for {label}")
            proto = cfg.get("protocol_version")
            scanner = cfg.get("scanner_name")
            if (isinstance(proto, str) and proto.strip()) or (
                isinstance(scanner, str) and scanner.strip()
            ):
                has_valid_config = True

        if "osv" in obj:
            osv_obj = obj["osv"]
            if not isinstance(osv_obj, dict) or not isinstance(osv_obj.get("id"), str) or not osv_obj["id"].strip():
                raise ValueError(f"invalid osv entry in govulncheck report for {label}")

        if "finding" in obj:
            finding = obj["finding"]
            if not isinstance(finding, dict):
                raise ValueError(f"invalid finding entry in govulncheck report for {label}")
            osv_id = finding.get("osv")
            if not isinstance(osv_id, str) or not osv_id.strip():
                raise ValueError(f"finding missing valid osv id in govulncheck report for {label}")
            found.add(osv_id.strip())

    if obj_count == 0 or not has_valid_config:
        raise ValueError(
            f"invalid govulncheck report for {label}: missing valid config header (objects={obj_count})"
        )

    return found


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(
            "usage: check-govuln-report.py <report.json> <allowlist.txt> <label>",
            file=sys.stderr,
        )
        return 2

    report_path, allow_path, label = argv[1], argv[2], argv[3]
    try:
        allowed = load_allowlist(allow_path)
    except OSError as exc:
        print(f"ERROR: failed to read allowlist {allow_path}: {exc}", file=sys.stderr)
        return 1

    try:
        with open(report_path, encoding="utf-8") as fh:
            raw = fh.read()
    except OSError as exc:
        print(f"ERROR: failed to read report {report_path}: {exc}", file=sys.stderr)
        return 1

    try:
        found = parse_govuln_stream(raw, label)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    unexpected = sorted(found - allowed)
    stale = sorted(allowed - found)
    print(f"{label}: detected {len(found)} unique advisories: {sorted(found)}")
    if stale:
        print(f"{label}: allowlisted advisories no longer detected (consider pruning): {stale}")
    if unexpected:
        print(f"ERROR: untracked advisories in {label}: {unexpected}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
