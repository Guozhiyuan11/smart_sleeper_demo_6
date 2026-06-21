"""Minimal bridge from EMS adapter output to filter-ready JSONL."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Iterable


BRIDGED_FAMILIES = {
    "environment",
    "gas",
    "gps_status",
    "network_context",
    "device_telemetry",
}

Record = dict[str, Any]


def load_jsonl(path: str | Path) -> list[Record]:
    """Load newline-delimited JSON records from disk."""

    records: list[Record] = []
    with Path(path).open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue

            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {line_number}: {exc.msg}") from exc

            if not isinstance(record, dict):
                raise ValueError(f"JSONL line {line_number} must contain an object record")

            records.append(record)

    return records


def bridge_records(records: Iterable[Record]) -> list[Record]:
    """Bridge normalized EMS records into filter-ready records."""

    bridged: list[Record] = []

    for record in records:
        family = record.get("family")
        if family not in BRIDGED_FAMILIES:
            continue

        bridged.append(
            {
                "record_id": record.get("record_id"),
                "family": family,
                "timestamp": record.get("timestamp"),
                "payload": _apply_payload_aliases(family, record.get("payload")),
                "platform_meta": _copy_dict_field(record.get("platform_meta")),
                "raw_unmapped": _copy_dict_field(record.get("raw_unmapped")),
                "quality_state": record.get("quality_state") or "decoded",
                "quality_flags": _copy_list_field(record.get("quality_flags")),
            }
        )

    return bridged


def _apply_payload_aliases(family: Any, payload: Any) -> dict[str, Any]:
    normalized_payload = dict(payload or {})

    if family == "environment":
        if "temp" in normalized_payload and "temperature_c" not in normalized_payload:
            normalized_payload["temperature_c"] = normalized_payload["temp"]
        if "humidity" in normalized_payload and "humidity_pct" not in normalized_payload:
            normalized_payload["humidity_pct"] = normalized_payload["humidity"]

    return normalized_payload


def _copy_dict_field(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return dict(value)
    return {}


def _copy_list_field(value: Any) -> list[Any]:
    if isinstance(value, list):
        return list(value)
    return []


def write_jsonl(records: Iterable[Record], output_path: str | Path) -> None:
    """Write newline-delimited JSON records to disk."""

    output_path = Path(output_path)
    with output_path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False))
            handle.write("\n")


def main(argv: list[str] | None = None) -> int:
    """Run the EMS filter-record bridge from the command line."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input_path", help="Path to the EMS adapter JSONL")
    parser.add_argument(
        "-o",
        "--output",
        help="Output JSONL path (defaults to <input_stem>_filter_records.jsonl)",
    )
    args = parser.parse_args(argv)

    input_path = Path(args.input_path)
    output_path = (
        Path(args.output)
        if args.output
        else input_path.with_name(f"{input_path.stem}_filter_records.jsonl")
    )

    records = load_jsonl(input_path)
    bridged_records = bridge_records(records)
    write_jsonl(bridged_records, output_path)

    print(f"Wrote {len(bridged_records)} records to {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
