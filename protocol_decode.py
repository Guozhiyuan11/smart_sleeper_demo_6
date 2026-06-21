"""Packet reassembly and schema-driven frame decoding for SMART Sleeper."""

from __future__ import annotations

import json
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pandas as pd


SUPPORTED_FIELD_TYPES = {
    "u8",
    "i8",
    "u16",
    "i16",
    "u32",
    "i32",
    "f32",
    "bytes_hex",
}
NUMERIC_STRUCT_FORMATS = {
    "u8": "B",
    "i8": "b",
    "u16": "H",
    "i16": "h",
    "u32": "I",
    "i32": "i",
    "f32": "f",
}
DECODED_RECORD_SCHEMA_VERSION = "decoded_record/v1"


@dataclass(frozen=True)
class ProtocolField:
    """One decoded field within a function frame layout."""

    name: str
    offset: int
    field_type: str
    length: int | None = None
    scale: float | None = None
    null_sentinels: tuple[Any, ...] = ()
    enum_map: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class FunctionLayout:
    """Decoded layout for one function ID frame."""

    family: str
    endianness: str
    fields: tuple[ProtocolField, ...]


ProtocolLayout = dict[str, FunctionLayout]


@dataclass(frozen=True)
class PacketFrame:
    """One validated 48-byte packet payload frame."""

    batch_id: Any
    sleeper_id: str
    payload_version: Any
    packet_number: int
    function_id: str
    ingest_time_utc: str | None
    source: str | None
    notes: str | None
    payload_hex: str
    payload_bytes: bytes


@dataclass(frozen=True)
class ReassembledBatch:
    """One packet batch with ordered frame bytes and decode metadata."""

    batch_id: Any
    sleeper_id: str
    payload_version: Any
    ordered_packet_numbers: list[int]
    function_ids: list[str]
    raw_frame_hex: str | None
    raw_frame_bytes: bytes | None
    frames: list[PacketFrame]
    quality_state: str
    quality_flags: list[str]
    decode_status: str
    decode_flags: list[str]


@dataclass(frozen=True)
class DecodedFrameResult:
    """Decoded payload or explicit undecoded placeholder metadata."""

    family: str | None
    payload: dict[str, Any]
    decode_flags: list[str] = field(default_factory=list)


def _load_json_object(path: Path) -> dict[str, Any]:
    """Load a JSON object from disk."""

    try:
        with path.open("r", encoding="utf-8") as handle:
            loaded = json.load(handle)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc.msg}") from exc

    if not isinstance(loaded, dict):
        raise ValueError(f"Layout file {path} must contain a JSON object at the top level")
    return loaded


def _normalize_function_id(value: Any) -> str:
    """Normalize function IDs like 0x41 or 41 into uppercase hex."""

    text = str(value or "").strip()
    if not text:
        raise ValueError("Function ID cannot be empty")
    try:
        if text.lower().startswith("0x"):
            parsed = int(text, 16)
        else:
            parsed = int(float(text))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid function ID: {value!r}") from exc
    return f"0x{parsed:02X}"


def _require_int(value: Any, *, name: str) -> int:
    """Validate one integer layout attribute."""

    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Layout field '{name}' must be an integer")
    return value


def _require_number(value: Any, *, name: str) -> float:
    """Validate one numeric layout attribute."""

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"Layout field '{name}' must be numeric")
    return float(value)


def _validate_protocol_field(raw_field: Any, *, function_id: str, index: int) -> ProtocolField:
    """Validate one field definition from the external protocol layout."""

    if not isinstance(raw_field, dict):
        raise ValueError(f"Field #{index} for {function_id} must be an object")

    name = raw_field.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError(f"Field #{index} for {function_id} is missing a valid name")

    offset = _require_int(raw_field.get("offset"), name=f"{function_id}.{name}.offset")
    if offset < 0:
        raise ValueError(f"Field '{function_id}.{name}' offset must be >= 0")

    field_type = raw_field.get("type")
    if not isinstance(field_type, str) or field_type not in SUPPORTED_FIELD_TYPES:
        raise ValueError(
            f"Field '{function_id}.{name}' type must be one of {sorted(SUPPORTED_FIELD_TYPES)}"
        )

    length: int | None = None
    if field_type == "bytes_hex":
        length = _require_int(raw_field.get("length"), name=f"{function_id}.{name}.length")
        if length <= 0:
            raise ValueError(f"Field '{function_id}.{name}' length must be > 0")

    scale = raw_field.get("scale")
    scale_value = None if scale is None else _require_number(scale, name=f"{function_id}.{name}.scale")

    null_sentinels = raw_field.get("null_sentinels", [])
    if not isinstance(null_sentinels, list):
        raise ValueError(f"Field '{function_id}.{name}.null_sentinels' must be a list")

    enum_map = raw_field.get("enum_map", {})
    if not isinstance(enum_map, dict):
        raise ValueError(f"Field '{function_id}.{name}.enum_map' must be an object")

    return ProtocolField(
        name=name.strip(),
        offset=offset,
        field_type=field_type,
        length=length,
        scale=scale_value,
        null_sentinels=tuple(null_sentinels),
        enum_map={str(key): value for key, value in enum_map.items()},
    )


def load_protocol_layout(path: str | Path) -> ProtocolLayout:
    """Load and validate a protocol layout from JSON."""

    raw_layout = _load_json_object(Path(path))
    layout: ProtocolLayout = {}
    for raw_function_id, raw_entry in raw_layout.items():
        function_id = _normalize_function_id(raw_function_id)
        if not isinstance(raw_entry, dict):
            raise ValueError(f"Layout entry for {function_id} must be an object")

        family = raw_entry.get("family")
        if not isinstance(family, str) or not family.strip():
            raise ValueError(f"Layout entry for {function_id} must define a non-empty family")

        endianness = raw_entry.get("endianness", "little")
        if endianness not in {"little", "big"}:
            raise ValueError(f"Layout entry for {function_id} has unsupported endianness '{endianness}'")

        raw_fields = raw_entry.get("fields")
        if not isinstance(raw_fields, list):
            raise ValueError(f"Layout entry for {function_id} must define a fields list")

        fields = tuple(
            _validate_protocol_field(raw_field, function_id=function_id, index=index)
            for index, raw_field in enumerate(raw_fields, start=1)
        )
        layout[function_id] = FunctionLayout(
            family=family.strip(),
            endianness=endianness,
            fields=fields,
        )
    return layout


def _optional_text(value: Any) -> str | None:
    """Normalize optional dataframe scalar values into strings."""

    if value is None or pd.isna(value):
        return None
    text = str(value).strip()
    return text or None


def _first_non_null(values: list[Any]) -> Any:
    """Return the first non-null value in order."""

    for value in values:
        if value is not None and not pd.isna(value):
            return value
    return None


def _decode_payload_hex(payload_hex: Any) -> bytes:
    """Decode one packet payload hex string into bytes."""

    if not isinstance(payload_hex, str) or not payload_hex.strip():
        raise ValueError("payload_hex must be a non-empty string")
    try:
        return bytes.fromhex(payload_hex)
    except ValueError as exc:
        raise ValueError("invalid_hex") from exc


def _build_reassembled_batch(
    *,
    batch_id: Any,
    sleeper_id: str,
    payload_version: Any,
    ordered_packet_numbers: list[int],
    function_ids: list[str],
    raw_frame_bytes: bytes | None,
    frames: list[PacketFrame],
    quality_state: str,
    quality_flags: list[str],
    decode_status: str,
    decode_flags: list[str],
) -> ReassembledBatch:
    """Construct a reassembled batch with normalized hex fields."""

    raw_frame_hex = None if raw_frame_bytes is None else raw_frame_bytes.hex().upper()
    return ReassembledBatch(
        batch_id=batch_id,
        sleeper_id=sleeper_id,
        payload_version=payload_version,
        ordered_packet_numbers=ordered_packet_numbers,
        function_ids=function_ids,
        raw_frame_hex=raw_frame_hex,
        raw_frame_bytes=raw_frame_bytes,
        frames=frames,
        quality_state=quality_state,
        quality_flags=sorted({flag for flag in quality_flags if flag}),
        decode_status=decode_status,
        decode_flags=sorted({flag for flag in decode_flags if flag}),
    )


def reassemble_packet_batches(
    packets_df: pd.DataFrame,
    batch_summary_df: pd.DataFrame,
    *,
    expected_packet_count: int,
    expected_packet_length_bytes: int,
) -> tuple[list[ReassembledBatch], dict[str, Any]]:
    """Validate ordered packet hex payloads and build one reassembled batch per group."""

    report = {
        "reassembly_candidate_batches": 0,
        "reassembled_batches": 0,
        "reassembly_skipped_invalid_batches": 0,
        "reassembly_skipped_nondeterministic_batches": 0,
        "reassembly_invalid_hex_batches": 0,
        "reassembly_payload_hex_length_mismatch_batches": 0,
    }
    if packets_df.empty:
        return [], report

    summary_lookup = {
        (row["batch_id"], str(row["sleeper_id"])): row
        for _, row in batch_summary_df.iterrows()
    }
    batches: list[ReassembledBatch] = []
    for (batch_id, sleeper_id), group in packets_df.groupby(["batch_id", "sleeper_id"], dropna=False, sort=True):
        sleeper_text = str(sleeper_id)
        summary_row = summary_lookup.get((batch_id, sleeper_text))
        summary_state = "decoded" if summary_row is None else str(summary_row["quality_state"])
        summary_flags = [] if summary_row is None else list(summary_row["quality_flags"])
        payload_version = _first_non_null(group["payload_version"].tolist())

        ordered_group = group.sort_values("packet_number", kind="stable")
        ordered_packet_numbers = [
            int(value)
            for value in ordered_group["packet_number"].tolist()
            if pd.notna(value)
        ]
        function_ids = [
            _optional_text(value) or "unknown"
            for value in ordered_group["function_id"].tolist()
        ]

        if summary_state == "invalid":
            report["reassembly_skipped_invalid_batches"] += 1
            batches.append(
                _build_reassembled_batch(
                    batch_id=batch_id,
                    sleeper_id=sleeper_text,
                    payload_version=payload_version,
                    ordered_packet_numbers=ordered_packet_numbers,
                    function_ids=function_ids,
                    raw_frame_bytes=None,
                    frames=[],
                    quality_state=summary_state,
                    quality_flags=summary_flags,
                    decode_status="skipped",
                    decode_flags=["batch_invalid"],
                )
            )
            continue

        report["reassembly_candidate_batches"] += 1
        expected_numbers = list(range(1, expected_packet_count + 1))
        if ordered_packet_numbers != expected_numbers:
            report["reassembly_skipped_nondeterministic_batches"] += 1
            batches.append(
                _build_reassembled_batch(
                    batch_id=batch_id,
                    sleeper_id=sleeper_text,
                    payload_version=payload_version,
                    ordered_packet_numbers=ordered_packet_numbers,
                    function_ids=function_ids,
                    raw_frame_bytes=None,
                    frames=[],
                    quality_state=summary_state,
                    quality_flags=summary_flags,
                    decode_status="skipped",
                    decode_flags=summary_flags or ["nondeterministic_packet_set"],
                )
            )
            continue

        try:
            frames: list[PacketFrame] = []
            for row in ordered_group.to_dict("records"):
                payload_bytes = _decode_payload_hex(row.get("payload_hex"))
                if len(payload_bytes) != expected_packet_length_bytes:
                    raise ValueError("payload_hex_length_mismatch")
                frames.append(
                    PacketFrame(
                        batch_id=batch_id,
                        sleeper_id=sleeper_text,
                        payload_version=payload_version,
                        packet_number=int(row["packet_number"]),
                        function_id=_optional_text(row.get("function_id")) or "unknown",
                        ingest_time_utc=_optional_text(row.get("ingest_time_utc")),
                        source=_optional_text(row.get("source")),
                        notes=_optional_text(row.get("notes")),
                        payload_hex=payload_bytes.hex().upper(),
                        payload_bytes=payload_bytes,
                    )
                )
        except ValueError as exc:
            flag = str(exc)
            if flag == "invalid_hex":
                report["reassembly_invalid_hex_batches"] += 1
            else:
                report["reassembly_payload_hex_length_mismatch_batches"] += 1
            batches.append(
                _build_reassembled_batch(
                    batch_id=batch_id,
                    sleeper_id=sleeper_text,
                    payload_version=payload_version,
                    ordered_packet_numbers=ordered_packet_numbers,
                    function_ids=function_ids,
                    raw_frame_bytes=None,
                    frames=[],
                    quality_state=summary_state,
                    quality_flags=summary_flags,
                    decode_status="invalid",
                    decode_flags=[flag],
                )
            )
            continue

        raw_frame_bytes = b"".join(frame.payload_bytes for frame in frames)
        report["reassembled_batches"] += 1
        batches.append(
            _build_reassembled_batch(
                batch_id=batch_id,
                sleeper_id=sleeper_text,
                payload_version=payload_version,
                ordered_packet_numbers=ordered_packet_numbers,
                function_ids=[frame.function_id for frame in frames],
                raw_frame_bytes=raw_frame_bytes,
                frames=frames,
                quality_state=summary_state,
                quality_flags=summary_flags,
                decode_status="ready",
                decode_flags=[],
            )
        )

    return batches, report


def _field_size_bytes(field: ProtocolField) -> int:
    """Return the encoded byte length for one field."""

    if field.field_type == "bytes_hex":
        assert field.length is not None
        return field.length
    return struct.calcsize(NUMERIC_STRUCT_FORMATS[field.field_type])


def _decode_field_value(field: ProtocolField, frame_bytes: bytes, *, endianness: str) -> Any:
    """Decode one field from raw frame bytes."""

    end = field.offset + _field_size_bytes(field)
    if end > len(frame_bytes):
        raise ValueError(f"Field '{field.name}' extends beyond the {len(frame_bytes)}-byte frame")

    if field.field_type == "bytes_hex":
        return frame_bytes[field.offset:end].hex().upper()

    struct_prefix = "<" if endianness == "little" else ">"
    struct_format = struct_prefix + NUMERIC_STRUCT_FORMATS[field.field_type]
    raw_value = struct.unpack(struct_format, frame_bytes[field.offset:end])[0]
    if raw_value in field.null_sentinels:
        return None
    if field.enum_map and str(raw_value) in field.enum_map:
        return field.enum_map[str(raw_value)]
    if field.scale is not None:
        return raw_value * field.scale
    return raw_value


def decode_frame(function_id: str, frame_bytes: bytes, layout: ProtocolLayout) -> DecodedFrameResult:
    """Decode one 48-byte function frame using the external layout."""

    normalized_function_id = _normalize_function_id(function_id)
    function_layout = layout.get(normalized_function_id)
    if function_layout is None:
        return DecodedFrameResult(
            family=None,
            payload={"payload_raw_hex": frame_bytes.hex().upper()},
            decode_flags=["schema_missing"],
        )

    payload: dict[str, Any] = {}
    for field in function_layout.fields:
        payload[field.name] = _decode_field_value(field, frame_bytes, endianness=function_layout.endianness)
    return DecodedFrameResult(family=function_layout.family, payload=payload, decode_flags=[])


def _record_template(frame: PacketFrame, batch: ReassembledBatch) -> dict[str, Any]:
    """Build the common decoded-record envelope for one frame."""

    source_time_utc = frame.ingest_time_utc
    return {
        "record_id": f"{batch.batch_id}:{batch.sleeper_id}:{frame.packet_number}:{frame.function_id}",
        "schema_version": DECODED_RECORD_SCHEMA_VERSION,
        "sleeper_id": batch.sleeper_id,
        "batch_id": batch.batch_id,
        "function_id": frame.function_id,
        "family": "undecoded",
        "source_time_utc": source_time_utc,
        "ingest_time_utc": frame.ingest_time_utc,
        "quality_state": "decoded",
        "quality_flags": [],
        "analysis_tags": [],
        "payload": {},
    }


def decode_batch_to_records(batch: ReassembledBatch, layout: ProtocolLayout) -> list[dict[str, Any]]:
    """Decode all ready frames in one reassembled batch into record dictionaries."""

    if batch.decode_status != "ready":
        return []

    records: list[dict[str, Any]] = []
    for frame in batch.frames:
        base_record = _record_template(frame, batch)
        try:
            decoded_frame = decode_frame(frame.function_id, frame.payload_bytes, layout)
        except ValueError as exc:
            base_record["quality_state"] = "suspect"
            base_record["quality_flags"] = ["decode_error"]
            base_record["payload"] = {
                "payload_raw_hex": frame.payload_hex,
                "decode_error": str(exc),
            }
            records.append(base_record)
            continue

        if "schema_missing" in decoded_frame.decode_flags:
            base_record["quality_state"] = "suspect"
            base_record["quality_flags"] = ["schema_missing"]
            base_record["payload"] = decoded_frame.payload
            records.append(base_record)
            continue

        base_record["family"] = decoded_frame.family
        base_record["payload"] = decoded_frame.payload
        records.append(base_record)

    return records


def decode_batches_to_records(
    batches: list[ReassembledBatch],
    layout: ProtocolLayout,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Decode all ready batches and summarize schema/decode outcomes."""

    records: list[dict[str, Any]] = []
    report = {
        "decode_skipped_batches": 0,
        "decoded_frame_records": 0,
        "schema_missing_records": 0,
        "decode_error_records": 0,
    }
    for batch in batches:
        if batch.decode_status != "ready":
            report["decode_skipped_batches"] += 1
            continue

        batch_records = decode_batch_to_records(batch, layout)
        records.extend(batch_records)
        report["decoded_frame_records"] += sum(
            record.get("quality_flags") == [] for record in batch_records
        )
        report["schema_missing_records"] += sum(
            "schema_missing" in record.get("quality_flags", [])
            for record in batch_records
        )
        report["decode_error_records"] += sum(
            "decode_error" in record.get("quality_flags", [])
            for record in batch_records
        )
    return records, report
