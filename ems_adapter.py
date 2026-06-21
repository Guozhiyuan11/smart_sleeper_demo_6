"""Conservative first-pass EMS adapter for SMART Sleeper.

ARCS EMS exports are mixed-schema time-series tables. One physical row can
carry fields for several logical record families, so this adapter may emit
multiple normalized records per row.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Iterable

from ems_mapping_constants import (
    EMS_ACOUSTIC_AUX_FIELDS,
    EMS_DEVICE_TELEMETRY_FIELDS,
    EMS_ENVIRONMENT_PAYLOAD_FIELDS,
    EMS_GAS_ENGINEERING_FIELDS,
    EMS_GPS_QUALITY_FIELDS,
    EMS_NETWORK_CONTEXT_FIELDS,
    EMS_PLATFORM_META_FIELDS,
)


SOURCE_TYPE = "meshnet_ems"
ENVIRONMENT_FAMILY_FIELDS = EMS_ENVIRONMENT_PAYLOAD_FIELDS + EMS_ACOUSTIC_AUX_FIELDS
FAMILY_PAYLOAD_FIELDS: dict[str, tuple[str, ...]] = {
    "environment": ENVIRONMENT_FAMILY_FIELDS,
    "gas": EMS_GAS_ENGINEERING_FIELDS,
    "gps_status": EMS_GPS_QUALITY_FIELDS,
    "network_context": EMS_NETWORK_CONTEXT_FIELDS,
    "device_telemetry": EMS_DEVICE_TELEMETRY_FIELDS,
}
FAMILY_ORDER: tuple[str, ...] = tuple(FAMILY_PAYLOAD_FIELDS)

Row = dict[str, Any]
Record = dict[str, Any]


def load_ems_json(path: str | Path) -> list[Row]:
    """Load EMS rows from the export JSON."""

    with Path(path).open("r", encoding="utf-8") as handle:
        data = json.load(handle)

    if not isinstance(data, dict):
        raise ValueError("EMS export must be a JSON object")

    results = data.get("results")
    if not isinstance(results, list):
        raise ValueError("EMS export must contain a top-level 'results' list")

    rows: list[Row] = []
    for result in results:
        if not isinstance(result, dict):
            continue

        series_list = result.get("series")
        if not isinstance(series_list, list):
            continue

        for series in series_list:
            rows.extend(_load_series_rows(series))

    return rows


def adapt_ems_rows(rows: Iterable[Row]) -> list[Record]:
    """Adapt EMS rows into sparse SMART Sleeper records."""

    records: list[Record] = []

    for row_index, row in enumerate(rows):
        timestamp = row.get("time")
        if not _has_value(timestamp):
            raise ValueError(f"EMS row {row_index} is missing required 'time'")

        platform_meta = _pick_present_fields(row, EMS_PLATFORM_META_FIELDS)
        # EMS exports flatten multiple logical shapes into one row, so one row
        # may legitimately produce several family-specific normalized records.
        for family in _matching_families(row):
            payload = _pick_present_fields(row, FAMILY_PAYLOAD_FIELDS[family])
            used_fields = set(payload) | set(platform_meta) | {"time"}
            records.append(
                {
                    "record_id": f"{SOURCE_TYPE}:{timestamp}:{row_index}:{family}",
                    "family": family,
                    "timestamp": timestamp,
                    "source_type": SOURCE_TYPE,
                    "payload": payload,
                    "platform_meta": platform_meta,
                    "raw_unmapped": _pick_raw_unmapped(row, used_fields),
                }
            )

    return records


def write_jsonl(records: Iterable[Record], output_path: str | Path) -> None:
    """Write normalized records to JSONL."""

    output_path = Path(output_path)
    with output_path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False))
            handle.write("\n")


def main(argv: list[str] | None = None) -> int:
    """Run the EMS adapter from the command line."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input_path", help="Path to the EMS JSON export")
    parser.add_argument(
        "-o",
        "--output",
        help="Output JSONL path (defaults to the input path with a .jsonl suffix)",
    )
    args = parser.parse_args(argv)

    input_path = Path(args.input_path)
    output_path = Path(args.output) if args.output else input_path.with_suffix(".jsonl")

    rows = load_ems_json(input_path)
    records = adapt_ems_rows(rows)
    write_jsonl(records, output_path)

    print(f"Wrote {len(records)} records to {output_path}")
    return 0


def _load_series_rows(series: Any) -> list[Row]:
    if not isinstance(series, dict):
        return []

    if series.get("name") != "EMS":
        return []

    columns = series.get("columns")
    values = series.get("values")
    if not isinstance(columns, list) or not isinstance(values, list):
        return []

    rows: list[Row] = []
    for value_row in values:
        if not isinstance(value_row, list):
            continue
        rows.append(dict(zip(columns, value_row)))
    return rows


def _has_value(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    return True


def _matching_families(row: Row) -> list[str]:
    return [
        family
        for family in FAMILY_ORDER
        if any(_has_value(row.get(field)) for field in FAMILY_PAYLOAD_FIELDS[family])
    ]


def _pick_present_fields(row: Row, fields: tuple[str, ...]) -> dict[str, Any]:
    return {field: row[field] for field in fields if _has_value(row.get(field))}


def _pick_raw_unmapped(row: Row, used_fields: set[str]) -> dict[str, Any]:
    return {
        field: value
        for field, value in row.items()
        if _has_value(value) and field not in used_fields
    }


if __name__ == "__main__":
    raise SystemExit(main())
