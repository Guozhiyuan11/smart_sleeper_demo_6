"""Minimal first-pass loader for filtered EMS records into Postgres."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

import psycopg
from psycopg.types.json import Jsonb


SOURCE_NAME = "meshnet_ems"
SOURCE_TYPE = "meshnet_ems"

Record = dict[str, Any]
JsonObject = dict[str, Any]
ProcessedRow = tuple[Any, ...]


def load_jsonl_records(path: str | Path) -> list[Record]:
    """Load one JSON object per non-blank line from a JSONL file."""

    records: list[Record] = []
    jsonl_path = Path(path)

    with jsonl_path.open("r", encoding="utf-8-sig") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                continue

            try:
                parsed = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Invalid JSON in {jsonl_path} on line {line_number}: {exc.msg}"
                ) from exc

            if not isinstance(parsed, dict):
                raise ValueError(
                    f"JSONL line {line_number} in {jsonl_path} must contain an object"
                )

            records.append(parsed)

    return records


def load_json_object(path: str | Path) -> JsonObject:
    """Load a JSON file and require a top-level object."""

    json_path = Path(path)
    try:
        with json_path.open("r", encoding="utf-8-sig") as handle:
            parsed = json.load(handle)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {json_path}: {exc.msg}") from exc

    if not isinstance(parsed, dict):
        raise ValueError(f"{json_path} must contain a top-level JSON object")

    return parsed


def parse_float_or_none(value: Any) -> float | None:
    """Convert a numeric-looking value to float, else return None."""

    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str) and not value.strip():
        return None

    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _text_or_none(value: Any) -> str | None:
    if value is None:
        return None

    text = str(value).strip()
    return text or None


def _dict_or_empty(value: Any) -> JsonObject:
    if isinstance(value, dict):
        return dict(value)
    return {}


def _text_list_or_empty(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []

    values: list[str] = []
    for item in value:
        text = _text_or_none(item)
        if text is not None:
            values.append(text)
    return values


def _require_text(record: Record, field_name: str) -> str:
    value = _text_or_none(record.get(field_name))
    if value is None:
        raise ValueError(f"Cleaned record is missing required field '{field_name}'")
    return value


def _packet_layer_skipped(quality_report: JsonObject) -> bool:
    value = quality_report.get("packet_layer_skipped")
    if isinstance(value, bool):
        return value
    return True if value is None else bool(value)


def insert_ingest_run(
    conn: psycopg.Connection[Any],
    *,
    cleaned_record_count: int,
    quality_report: JsonObject,
    source_file_name: str | None,
) -> str:
    """Insert the ingest_runs row and return its UUID."""

    sql = """
        INSERT INTO ingest_runs (
            source_name,
            source_file_name,
            status,
            raw_row_count,
            adapted_record_count,
            cleaned_record_count,
            packet_layer_skipped,
            quality_report
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id
    """

    with conn.cursor() as cur:
        cur.execute(
            sql,
            (
                SOURCE_NAME,
                source_file_name,
                "running",
                0,
                0,
                cleaned_record_count,
                _packet_layer_skipped(quality_report),
                Jsonb(quality_report),
            ),
        )
        row = cur.fetchone()

    if row is None:
        raise RuntimeError("Failed to insert ingest_runs row")

    return str(row[0])


def build_processed_row(ingest_run_id: str, record: Record) -> ProcessedRow:
    """Map one cleaned record into a processed_records insert row."""

    platform_meta = _dict_or_empty(record.get("platform_meta"))
    payload = _dict_or_empty(record.get("payload"))
    raw_unmapped = _dict_or_empty(record.get("raw_unmapped"))

    return (
        ingest_run_id,
        _require_text(record, "record_id"),
        _require_text(record, "family"),
        _require_text(record, "timestamp"),
        SOURCE_TYPE,
        _text_or_none(platform_meta.get("ControllerName")),
        _text_or_none(platform_meta.get("Site")),
        _text_or_none(platform_meta.get("Area")),
        _text_or_none(platform_meta.get("Location")),
        parse_float_or_none(platform_meta.get("Latitude")),
        parse_float_or_none(platform_meta.get("Longitude")),
        _text_or_none(record.get("quality_state")) or "decoded",
        _text_list_or_empty(record.get("quality_flags")),
        _text_list_or_empty(record.get("analysis_tags")),
        Jsonb(payload),
        Jsonb(payload),
        Jsonb(raw_unmapped),
    )


def insert_processed_rows(
    conn: psycopg.Connection[Any],
    rows: list[ProcessedRow],
) -> None:
    """Insert cleaned records into processed_records."""

    if not rows:
        return

    sql = """
        INSERT INTO processed_records (
            ingest_run_id,
            source_record_id,
            family,
            observed_at,
            source_type,
            controller_name,
            site,
            area,
            location,
            latitude,
            longitude,
            quality_state,
            quality_flags,
            analysis_tags,
            payload_raw,
            payload_clean,
            raw_unmapped
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (source_record_id) DO NOTHING
    """

    with conn.cursor() as cur:
        cur.executemany(sql, rows)


def update_ingest_run_status(
    conn: psycopg.Connection[Any],
    ingest_run_id: str,
    *,
    status: str,
    error_message: str | None = None,
) -> None:
    """Mark the ingest run as finished with its final status."""

    sql = """
        UPDATE ingest_runs
        SET status = %s,
            finished_at = now(),
            error_message = %s
        WHERE id = %s
    """

    with conn.cursor() as cur:
        cur.execute(sql, (status, error_message, ingest_run_id))


def parse_args() -> argparse.Namespace:
    """Parse CLI arguments."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cleaned-records",
        required=True,
        help="Path to cleaned_records.jsonl",
    )
    parser.add_argument(
        "--quality-report",
        required=True,
        help="Path to quality_report.json",
    )
    parser.add_argument(
        "--source-file-name",
        help="Optional original source filename",
    )
    return parser.parse_args()


def main() -> int:
    """Load filtered EMS output into ingest_runs and processed_records."""

    args = parse_args()
    cleaned_records = load_jsonl_records(args.cleaned_records)
    quality_report = load_json_object(args.quality_report)

    database_url = os.environ.get("DATABASE_URL")
    if not database_url:
        raise EnvironmentError("DATABASE_URL is not set")

    with psycopg.connect(database_url) as conn:
        ingest_run_id = insert_ingest_run(
            conn,
            cleaned_record_count=len(cleaned_records),
            quality_report=quality_report,
            source_file_name=args.source_file_name,
        )

        # Commit the run row first so it can still be marked failed later.
        conn.commit()

        try:
            processed_rows = [
                build_processed_row(ingest_run_id, record)
                for record in cleaned_records
            ]
            insert_processed_rows(conn, processed_rows)
            update_ingest_run_status(conn, ingest_run_id, status="success")
            conn.commit()
        except Exception as exc:
            conn.rollback()
            try:
                update_ingest_run_status(
                    conn,
                    ingest_run_id,
                    status="failed",
                    error_message=str(exc),
                )
                conn.commit()
            except Exception:
                conn.rollback()
            raise

    print(f"ingest_run_id={ingest_run_id} inserted_records={len(cleaned_records)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
