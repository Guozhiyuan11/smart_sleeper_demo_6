"""
SMART Sleeper offline packet evaluation, optional schema-driven decode, and filtering.

This module supports packet integrity checks, optional packet reassembly with an
external protocol layout, and record-level filtering for the
`environment`, `microphone_fft`, `ae`, `gas`, `gps_status`,
`network_context`, and `device_telemetry` decoded families.
It does not ship guessed SMART Sleeper byte offsets.
It does not perform ML-based fault classification.
"""

from __future__ import annotations

import argparse
import json
import logging
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, TypedDict

import pandas as pd
from protocol_decode import (
    decode_batches_to_records,
    load_protocol_layout,
    reassemble_packet_batches,
)


LOGGER = logging.getLogger(__name__)

EXPECTED_PACKET_COUNT = 15
EXPECTED_PACKET_LENGTH_BYTES = 48
ALLOWED_FUNCTION_IDS = {f"0x{value:02X}" for value in range(0x41, 0x50)}
PACKET_REQUIRED_COLUMNS = [
    "ingest_time_utc",
    "batch_id",
    "sleeper_id",
    "gateway_id",
    "payload_version",
    "packet_count",
    "packet_number",
    "function_id",
    "payload_len_bytes",
    "payload_hex",
    "rssi_dbm",
    "snr_db",
    "source",
    "notes",
]

DECODED_BASE_FIELDS = [
    "record_id",
    "schema_version",
    "sleeper_id",
    "batch_id",
    "function_id",
    "family",
    "source_time_utc",
    "ingest_time_utc",
    "quality_state",
    "quality_flags",
    "analysis_tags",
    "payload",
]
DECODED_LIST_FIELDS = {"quality_flags", "analysis_tags"}
PRESERVED_RECORD_DICT_FIELDS = ("platform_meta", "raw_unmapped")
EMS_RECORD_ID_PREFIX = "meshnet_ems:"

INVALID_VALUE_FLAG = "invalid_value"
RECORD_ANALYSIS_TAGS = {
    "noise_like",
    "flatwheel_candidate",
    "squeal_candidate",
    "event_candidate",
}
FAMILY_FUNCTION_IDS = {
    "environment": {"0x41"},
    "microphone_fft": {"0x47", "0x48", "0x49", "0x4A", "0x4B"},
    "ae": {"0x4C", "0x4D", "0x4E", "0x4F"},
}
DEFAULT_FILTER_CONFIG_PATH = Path(__file__).resolve().parent / "config" / "filter_thresholds.json"
FILTER_THRESHOLD_SCHEMA: dict[str, tuple[str, ...]] = {
    "environment": ("temp_abs_limit_x100",),
    "microphone_fft": (
        "low_power_threshold",
        "low_band_power_threshold",
        "flatwheel_band_threshold",
        "squeal_peak_freq_threshold",
        "squeal_centroid_threshold",
        "high_band_threshold",
    ),
    "ae": (
        "low_energy_threshold",
        "event_energy_threshold",
        "event_amplitude_margin",
    ),
}


@dataclass
class BatchSummary:
    """Summary row for one packet batch."""

    batch_id: Any
    sleeper_id: str
    expected_packet_count: int
    observed_packet_rows: int
    unique_packet_numbers: list[int] = field(default_factory=list)
    missing_packet_numbers: list[int] = field(default_factory=list)
    duplicate_packet_numbers: list[int] = field(default_factory=list)
    out_of_order: bool = False
    bad_length_count: int = 0
    bad_function_id_count: int = 0
    quality_state: str = "decoded"
    quality_flags: list[str] = field(default_factory=list)


class EnvironmentThresholdConfig(TypedDict):
    """Thresholds for environment record filtering."""

    temp_abs_limit_x100: float


class MicrophoneThresholdConfig(TypedDict):
    """Thresholds for microphone FFT record filtering."""

    low_power_threshold: float
    low_band_power_threshold: float
    flatwheel_band_threshold: float
    squeal_peak_freq_threshold: float
    squeal_centroid_threshold: float
    high_band_threshold: float


class AeThresholdConfig(TypedDict):
    """Thresholds for AE record filtering."""

    low_energy_threshold: float
    event_energy_threshold: float
    event_amplitude_margin: float


class FilterThresholdConfig(TypedDict):
    """Top-level filter threshold configuration."""

    environment: EnvironmentThresholdConfig
    microphone_fft: MicrophoneThresholdConfig
    ae: AeThresholdConfig


def _dedupe_sorted_labels(labels: list[Any]) -> list[str]:
    """Return sorted unique non-empty labels."""

    normalized: set[str] = set()
    for value in labels:
        if value is None:
            continue
        text = str(value).strip()
        if text:
            normalized.add(text)
    return sorted(normalized)


def _dedupe_sorted_flags(flags: list[str]) -> list[str]:
    """Return sorted unique quality flags."""

    return _dedupe_sorted_labels(flags)


def _dedupe_sorted_tags(tags: list[str]) -> list[str]:
    """Return sorted unique analysis tags."""

    return _dedupe_sorted_labels(tags)


def _normalize_quality_state(value: Any) -> str:
    """Normalize incoming quality state labels into baseline states."""

    text = str(value or "").strip().lower()
    if text in {"invalid", "reject"}:
        return "invalid"
    if text == "suspect":
        return "suspect"
    return "decoded"


def _merge_states(existing: Any, derived: str) -> str:
    """Keep the highest-severity state between existing and derived."""

    severity = {"decoded": 0, "suspect": 1, "invalid": 2}
    existing_state = _normalize_quality_state(existing)
    derived_state = _normalize_quality_state(derived)
    if severity[existing_state] >= severity[derived_state]:
        return existing_state
    return derived_state


def _normalize_label_list(value: Any, *, label_type: str) -> list[str]:
    """Normalize list-like quality or analysis labels into sorted unique strings."""

    if value is None:
        return []
    if not isinstance(value, list):
        LOGGER.warning("Replacing non-list %s with an empty list", label_type)
        return []
    if label_type == "analysis_tags":
        return _dedupe_sorted_tags(value)
    return _dedupe_sorted_flags(value)


def _normalize_object_field(value: Any, *, field_name: str) -> dict[str, Any]:
    """Normalize preserved object fields into mutable dicts."""

    if value is None:
        return {}
    if not isinstance(value, dict):
        LOGGER.warning("Replacing non-object %s with an empty object", field_name)
        return {}
    return dict(value)


def _normalize_record_semantics(record: dict[str, Any]) -> dict[str, Any]:
    """Ensure record-layer quality fields and analysis tags follow the current schema."""

    quality_flags = _normalize_label_list(record.get("quality_flags"), label_type="quality_flags")
    analysis_tags = _normalize_label_list(record.get("analysis_tags"), label_type="analysis_tags")

    migrated_tags = [flag for flag in quality_flags if flag in RECORD_ANALYSIS_TAGS]
    if migrated_tags:
        quality_flags = [flag for flag in quality_flags if flag not in RECORD_ANALYSIS_TAGS]
        analysis_tags = _dedupe_sorted_tags(analysis_tags + migrated_tags)
        if not quality_flags and _normalize_quality_state(record.get("quality_state")) == "suspect":
            record["quality_state"] = "decoded"

    record["quality_flags"] = quality_flags
    record["analysis_tags"] = analysis_tags
    record_id = record.get("record_id")
    if (
        (isinstance(record_id, str) and record_id.startswith(EMS_RECORD_ID_PREFIX))
        or any(field_name in record for field_name in PRESERVED_RECORD_DICT_FIELDS)
    ):
        for field_name in PRESERVED_RECORD_DICT_FIELDS:
            record[field_name] = _normalize_object_field(
                record.get(field_name),
                field_name=field_name,
            )
    return record


def _load_json_object(path: Path) -> dict[str, Any]:
    """Load a JSON file and ensure its top level is an object."""

    try:
        with path.open("r", encoding="utf-8") as handle:
            loaded = json.load(handle)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON config in {path}: {exc.msg}") from exc

    if not isinstance(loaded, dict):
        raise ValueError(f"Config file {path} must contain a JSON object at the top level")
    return loaded


def _validate_config_number(section: str, key: str, value: Any, source: str) -> float:
    """Validate one numeric config value."""

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(
            f"Config field '{section}.{key}' in {source} must be numeric, "
            f"got {type(value).__name__}"
        )
    return float(value)


def _validate_filter_threshold_config(config: dict[str, Any], *, source: str) -> FilterThresholdConfig:
    """Validate and normalize the full threshold config."""

    unknown_sections = sorted(set(config) - set(FILTER_THRESHOLD_SCHEMA))
    if unknown_sections:
        raise ValueError(
            f"Unsupported config section(s) in {source}: {', '.join(unknown_sections)}"
        )

    validated: dict[str, dict[str, float]] = {}
    for section_name, keys in FILTER_THRESHOLD_SCHEMA.items():
        section_value = config.get(section_name)
        if not isinstance(section_value, dict):
            raise ValueError(f"Config section '{section_name}' in {source} must be an object")

        unknown_keys = sorted(set(section_value) - set(keys))
        if unknown_keys:
            raise ValueError(
                f"Unsupported config key(s) in {source} for section '{section_name}': "
                f"{', '.join(unknown_keys)}"
            )

        validated_section: dict[str, float] = {}
        for key in keys:
            if key not in section_value:
                raise ValueError(f"Missing config field '{section_name}.{key}' in {source}")
            validated_section[key] = _validate_config_number(
                section_name,
                key,
                section_value[key],
                source,
            )
        validated[section_name] = validated_section

    return {
        "environment": EnvironmentThresholdConfig(**validated["environment"]),
        "microphone_fft": MicrophoneThresholdConfig(**validated["microphone_fft"]),
        "ae": AeThresholdConfig(**validated["ae"]),
    }


def _merge_filter_threshold_overrides(
    defaults: FilterThresholdConfig,
    overrides: dict[str, Any],
    *,
    source: str,
) -> FilterThresholdConfig:
    """Merge a partial override config onto validated defaults."""

    unknown_sections = sorted(set(overrides) - set(FILTER_THRESHOLD_SCHEMA))
    if unknown_sections:
        raise ValueError(
            f"Unsupported config section(s) in {source}: {', '.join(unknown_sections)}"
        )

    merged: dict[str, dict[str, Any]] = {
        section_name: dict(defaults[section_name])
        for section_name in FILTER_THRESHOLD_SCHEMA
    }
    for section_name, section_override in overrides.items():
        if not isinstance(section_override, dict):
            raise ValueError(f"Config section '{section_name}' in {source} must be an object")

        allowed_keys = FILTER_THRESHOLD_SCHEMA[section_name]
        unknown_keys = sorted(set(section_override) - set(allowed_keys))
        if unknown_keys:
            raise ValueError(
                f"Unsupported config key(s) in {source} for section '{section_name}': "
                f"{', '.join(unknown_keys)}"
            )

        merged[section_name].update(section_override)

    return _validate_filter_threshold_config(merged, source=source)


def load_filter_threshold_config(path: str | Path | None = None) -> FilterThresholdConfig:
    """Load filter thresholds from JSON, filling omitted overrides from defaults."""

    default_source = str(DEFAULT_FILTER_CONFIG_PATH)
    default_config = _validate_filter_threshold_config(
        _load_json_object(DEFAULT_FILTER_CONFIG_PATH),
        source=default_source,
    )
    if path is None:
        return default_config

    config_path = Path(path)
    overrides = _load_json_object(config_path)
    return _merge_filter_threshold_overrides(default_config, overrides, source=str(config_path))


def _safe_numeric(series: pd.Series) -> pd.Series:
    """Convert a series to numeric, coercing invalid values to NaN."""

    return pd.to_numeric(series, errors="coerce")


def _normalize_function_id(value: Any) -> str | None:
    """Normalize function IDs like 0x41 or 41 into uppercase hex form."""

    if value is None or (isinstance(value, float) and pd.isna(value)):
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        if text.lower().startswith("0x"):
            parsed = int(text, 16)
        else:
            parsed = int(float(text))
    except (TypeError, ValueError):
        return text.upper()
    return f"0x{parsed:02X}"


def _coerce_payload(value: Any) -> dict[str, Any] | None:
    """Return payload as a mutable dict if possible."""

    if isinstance(value, dict):
        return dict(value)
    return None


def _get_number(payload: dict[str, Any], key: str) -> float | None:
    """Read a numeric field from payload."""

    value = payload.get(key)
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _get_bool(payload: dict[str, Any], key: str) -> bool | None:
    """Read a boolean field from payload."""

    value = payload.get(key)
    if isinstance(value, bool):
        return value
    return None


def _has_present_value(value: Any) -> bool:
    """Return True when a payload value is meaningfully present."""

    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    return True


def _has_payload_field(payload: dict[str, Any], key: str) -> bool:
    """Return True when a payload field is present and non-empty."""

    return _has_present_value(payload.get(key))


def _has_non_empty_string(value: Any) -> bool:
    """Return True when a value is a non-empty string."""

    return isinstance(value, str) and bool(value.strip())


def _gps_fix_is_unreliable(value: Any) -> bool:
    """Return True when a GPS fix field indicates no fix or an unreliable fix."""

    if value is None:
        return False
    if isinstance(value, bool):
        return not value
    if isinstance(value, (int, float)):
        return float(value) <= 0

    normalized = str(value).strip().lower().replace("-", " ").replace("_", " ")
    if not normalized:
        return False

    if normalized in {"0", "false", "invalid", "no fix", "none", "not fixed", "unfixed"}:
        return True
    return "no fix" in normalized or "invalid" in normalized


def load_network_packets(path: str | Path) -> pd.DataFrame:
    """Load packet rows from CSV and fill any missing baseline columns."""

    csv_path = Path(path)
    df = pd.read_csv(csv_path)

    for column in PACKET_REQUIRED_COLUMNS:
        if column not in df.columns:
            default = "unknown" if column in {"sleeper_id", "gateway_id", "source", "notes"} else pd.NA
            df[column] = default

    df["sleeper_id"] = df["sleeper_id"].fillna("unknown").astype(str)
    df["packet_count"] = _safe_numeric(df["packet_count"])
    df["packet_number"] = _safe_numeric(df["packet_number"])
    df["payload_len_bytes"] = _safe_numeric(df["payload_len_bytes"])
    df["function_id"] = df["function_id"].map(_normalize_function_id)
    return df


def _evaluate_single_packet_batch(group: pd.DataFrame) -> BatchSummary:
    """Evaluate packet integrity for one batch."""

    batch_id = group["batch_id"].iloc[0]
    sleeper_id = str(group["sleeper_id"].iloc[0])
    flags: list[str] = []

    packet_count_values = sorted(
        {
            int(value)
            for value in group["packet_count"].dropna().tolist()
            if float(value).is_integer()
        }
    )
    expected_packet_count = (
        packet_count_values[0] if len(packet_count_values) == 1 else EXPECTED_PACKET_COUNT
    )
    if len(packet_count_values) != 1 or expected_packet_count != EXPECTED_PACKET_COUNT:
        flags.append("inconsistent_packet_count")

    packet_numbers_raw = group["packet_number"].tolist()
    packet_numbers_valid = [
        int(value)
        for value in packet_numbers_raw
        if pd.notna(value) and float(value).is_integer() and 1 <= int(value) <= EXPECTED_PACKET_COUNT
    ]
    invalid_packet_number_count = sum(
        1
        for value in packet_numbers_raw
        if pd.isna(value) or not float(value).is_integer() or not (1 <= int(value) <= EXPECTED_PACKET_COUNT)
    )
    if invalid_packet_number_count:
        flags.append("invalid_packet_number")

    ordered_packet_numbers = [
        int(value)
        for value in packet_numbers_raw
        if pd.notna(value) and float(value).is_integer()
    ]
    out_of_order = ordered_packet_numbers != sorted(ordered_packet_numbers)
    if out_of_order:
        flags.append("out_of_order")

    counts = pd.Series(packet_numbers_valid).value_counts().sort_index()
    duplicate_packet_numbers = [int(index) for index, count in counts.items() if count > 1]
    if duplicate_packet_numbers:
        flags.append("duplicate_packet")

    observed_unique = sorted({int(value) for value in packet_numbers_valid})
    missing_packet_numbers = [
        packet_number
        for packet_number in range(1, EXPECTED_PACKET_COUNT + 1)
        if packet_number not in observed_unique
    ]
    if missing_packet_numbers:
        flags.append("missing_packet")

    bad_length_count = int((group["payload_len_bytes"] != EXPECTED_PACKET_LENGTH_BYTES).fillna(True).sum())
    if bad_length_count:
        flags.append("bad_length")

    bad_function_id_count = int((~group["function_id"].isin(ALLOWED_FUNCTION_IDS)).fillna(True).sum())
    if bad_function_id_count:
        flags.append("bad_function_id")

    state = "decoded"
    fatal_flags = {"bad_length", "bad_function_id", "invalid_packet_number", "inconsistent_packet_count"}
    if fatal_flags.intersection(flags):
        state = "invalid"
    elif {"missing_packet", "duplicate_packet"}.intersection(flags):
        state = "suspect"

    return BatchSummary(
        batch_id=batch_id,
        sleeper_id=sleeper_id,
        expected_packet_count=expected_packet_count,
        observed_packet_rows=int(len(group)),
        unique_packet_numbers=observed_unique,
        missing_packet_numbers=missing_packet_numbers,
        duplicate_packet_numbers=duplicate_packet_numbers,
        out_of_order=out_of_order,
        bad_length_count=bad_length_count,
        bad_function_id_count=bad_function_id_count,
        quality_state=state,
        quality_flags=_dedupe_sorted_flags(flags),
    )


def evaluate_packet_batches(df: pd.DataFrame) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Evaluate packet quality for each `(batch_id, sleeper_id)` group."""

    if df.empty:
        empty_report = {
            "total_packet_rows": 0,
            "total_batches": 0,
            "decoded_batches": 0,
            "suspect_batches": 0,
            "invalid_batches": 0,
            "missing_packet_batches": 0,
            "duplicate_packet_batches": 0,
            "bad_length_batches": 0,
            "bad_function_id_batches": 0,
        }
        return pd.DataFrame(columns=list(BatchSummary.__dataclass_fields__.keys())), empty_report

    summaries = [
        _evaluate_single_packet_batch(group)
        for _, group in df.groupby(["batch_id", "sleeper_id"], dropna=False, sort=True)
    ]
    summary_df = pd.DataFrame(asdict(summary) for summary in summaries)

    report = {
        "total_packet_rows": int(len(df)),
        "total_batches": int(len(summary_df)),
        "decoded_batches": int((summary_df["quality_state"] == "decoded").sum()),
        "suspect_batches": int((summary_df["quality_state"] == "suspect").sum()),
        "invalid_batches": int((summary_df["quality_state"] == "invalid").sum()),
        "missing_packet_batches": int(summary_df["quality_flags"].map(lambda flags: "missing_packet" in flags).sum()),
        "duplicate_packet_batches": int(summary_df["quality_flags"].map(lambda flags: "duplicate_packet" in flags).sum()),
        "bad_length_batches": int(summary_df["quality_flags"].map(lambda flags: "bad_length" in flags).sum()),
        "bad_function_id_batches": int(summary_df["quality_flags"].map(lambda flags: "bad_function_id" in flags).sum()),
    }
    return summary_df, report


def load_decoded_records(path: str | Path) -> list[dict[str, Any]]:
    """Load JSONL records defensively, preserving one dict per line."""

    records: list[dict[str, Any]] = []
    jsonl_path = Path(path)

    with jsonl_path.open("r", encoding="utf-8-sig") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                LOGGER.warning("Skipping invalid JSONL line %s in %s", line_number, jsonl_path)
                continue

            if not isinstance(parsed, dict):
                LOGGER.warning("Skipping non-object JSONL line %s in %s", line_number, jsonl_path)
                continue

            for field_name in DECODED_BASE_FIELDS:
                if field_name not in parsed:
                    parsed[field_name] = [] if field_name in DECODED_LIST_FIELDS else None
            records.append(_normalize_record_semantics(parsed))

    return records


def _merge_quality(record: dict[str, Any], flags: list[str], state: str) -> dict[str, Any]:
    """Apply merged quality state and flags to a record."""

    existing_flags = _normalize_label_list(record.get("quality_flags"), label_type="quality_flags")
    record["quality_flags"] = _dedupe_sorted_flags(existing_flags + flags)
    record["quality_state"] = _merge_states(record.get("quality_state"), state)
    return record


def _merge_analysis_tags(record: dict[str, Any], tags: list[str]) -> dict[str, Any]:
    """Apply merged analysis tags to a record without changing quality state."""

    existing_tags = _normalize_label_list(record.get("analysis_tags"), label_type="analysis_tags")
    record["analysis_tags"] = _dedupe_sorted_tags(existing_tags + tags)
    return record


def _apply_function_family_mismatch(record: dict[str, Any]) -> dict[str, Any]:
    """Flag records whose function ID does not match the expected family range."""

    family = str(record.get("family") or "")
    function_id = _normalize_function_id(record.get("function_id"))
    if function_id is not None:
        record["function_id"] = function_id
    allowed = FAMILY_FUNCTION_IDS.get(family)
    if allowed and function_id is not None and function_id not in allowed:
        return _merge_quality(record, ["function_family_mismatch"], "suspect")
    return record


def _filter_environment_record(
    record: dict[str, Any],
    config: EnvironmentThresholdConfig,
) -> dict[str, Any]:
    """Apply value cleanup rules to environment payloads."""

    payload = _coerce_payload(record.get("payload"))
    if payload is None:
        return _merge_quality(record, ["invalid_payload"], "invalid")

    flags: list[str] = []
    invalid_field_count = 0

    for field_name in ("moist_pc", "sleeper_rh", "humidity_pct"):
        value = _get_number(payload, field_name)
        if value is not None and not (0 <= value <= 100):
            flags.append(INVALID_VALUE_FLAG)
            invalid_field_count += 1

    # Conservative first-pass EMS compatibility checks for ARCS EMS exports.
    # These extend the older environment schema without redesigning the baseline.
    humidity_pct = _get_number(payload, "humidity_pct")
    humidity = _get_number(payload, "humidity")
    if humidity is not None and not (0 <= humidity <= 100):
        flags.append(INVALID_VALUE_FLAG)
        if humidity_pct != humidity:
            invalid_field_count += 1

    flood_flag = _get_number(payload, "flood_flag")
    if flood_flag is not None and flood_flag not in {0, 1}:
        flags.append(INVALID_VALUE_FLAG)
        invalid_field_count += 1

    rain_mm = _get_number(payload, "rain_mm")
    if rain_mm is None:
        rain_mm = _get_number(payload, "rainfall_mm")
    if rain_mm is not None and rain_mm < 0:
        flags.append(INVALID_VALUE_FLAG)
        invalid_field_count += 1

    if payload.get("year") == 0xFFFF:
        payload["year"] = None
        flags.append("invalid_gps_time")

    for part_name in ("month", "day", "hour", "minute", "second"):
        if payload.get(part_name) == 0xFF:
            payload[part_name] = None
            flags.append("invalid_gps_time")

    for field_name in ("rtd1_t_x100", "rtd2_t_x100", "rtd3_t_x100", "rtd4_t_x100", "tmp102_t_x100"):
        value = _get_number(payload, field_name)
        if value is None:
            continue
        if abs(value) > config["temp_abs_limit_x100"]:
            payload[field_name] = None
            flags.append(INVALID_VALUE_FLAG)
            invalid_field_count += 1

    temp_abs_limit_c = config["temp_abs_limit_x100"] / 100
    temperature_c = _get_number(payload, "temperature_c")
    if temperature_c is not None and abs(temperature_c) > temp_abs_limit_c:
        payload["temperature_c"] = None
        flags.append(INVALID_VALUE_FLAG)
        invalid_field_count += 1

    ems_temp = _get_number(payload, "temp")
    if ems_temp is not None and abs(ems_temp) > temp_abs_limit_c:
        payload["temp"] = None
        flags.append(INVALID_VALUE_FLAG)
        if temperature_c != ems_temp:
            invalid_field_count += 1

    for field_name in ("pm1", "pm2_5", "pm10"):
        value = _get_number(payload, field_name)
        if value is not None and value < 0:
            flags.append(INVALID_VALUE_FLAG)
            invalid_field_count += 1

    for field_name in ("batteryVoltage", "inputVoltage"):
        value = _get_number(payload, field_name)
        if value is not None and value <= 0:
            flags.append(INVALID_VALUE_FLAG)
            invalid_field_count += 1

    record["payload"] = payload
    record["_quality_meta"] = {"environment_invalid_field_count": invalid_field_count}
    state = "suspect" if flags else "decoded"
    return _merge_quality(record, flags, state)


def _filter_gas_record(record: dict[str, Any]) -> dict[str, Any]:
    """Apply conservative structural checks to gas payloads."""

    payload = _coerce_payload(record.get("payload"))
    if payload is None:
        return _merge_quality(record, ["invalid_payload"], "invalid")

    flags: list[str] = []
    invalid_field_count = 0
    gas_conc = _get_number(payload, "gasConc")

    if _has_payload_field(payload, "gasConc") and gas_conc is None:
        flags.append(INVALID_VALUE_FLAG)
        invalid_field_count += 1

    gas_type = payload.get("gasType")
    if _has_payload_field(payload, "gasType") and not _has_non_empty_string(gas_type):
        flags.append(INVALID_VALUE_FLAG)
        invalid_field_count += 1

    if invalid_field_count == 0 and _has_non_empty_string(gas_type) and not _has_payload_field(payload, "gasConc"):
        flags.append("incomplete_gas_measurement")

    record["payload"] = payload
    record["_quality_meta"] = {"gas_invalid_field_count": invalid_field_count}
    if invalid_field_count:
        return _merge_quality(record, flags, "invalid")
    if "incomplete_gas_measurement" in flags:
        return _merge_quality(record, flags, "suspect")
    return _merge_quality(record, flags, "decoded")


def _filter_gps_status_record(record: dict[str, Any]) -> dict[str, Any]:
    """Apply conservative structural checks to GPS status payloads."""

    payload = _coerce_payload(record.get("payload"))
    if payload is None:
        return _merge_quality(record, ["invalid_payload"], "invalid")

    flags: list[str] = []
    invalid_field_count = 0
    horizontal_dilution = _get_number(payload, "horizontalDilution")
    num_satellites = _get_number(payload, "numSatellites")

    if _has_payload_field(payload, "horizontalDilution") and (
        horizontal_dilution is None or horizontal_dilution < 0
    ):
        flags.append(INVALID_VALUE_FLAG)
        invalid_field_count += 1

    if _has_payload_field(payload, "numSatellites") and (
        num_satellites is None or num_satellites < 0
    ):
        flags.append(INVALID_VALUE_FLAG)
        invalid_field_count += 1

    if invalid_field_count == 0 and _gps_fix_is_unreliable(payload.get("gpsFixStatus")):
        flags.append("gps_fix_unreliable")

    record["payload"] = payload
    record["_quality_meta"] = {"gps_status_invalid_field_count": invalid_field_count}
    if invalid_field_count:
        return _merge_quality(record, flags, "invalid")
    if "gps_fix_unreliable" in flags:
        return _merge_quality(record, flags, "suspect")
    return _merge_quality(record, flags, "decoded")


def _filter_network_context_record(record: dict[str, Any]) -> dict[str, Any]:
    """Apply conservative structural checks to network context payloads."""

    payload = _coerce_payload(record.get("payload"))
    if payload is None:
        return _merge_quality(record, ["invalid_payload"], "invalid")

    flags: list[str] = []
    invalid_field_count = 0
    bandwidth = _get_number(payload, "Bandwidth")
    spread_factor = _get_number(payload, "SpreadFactor")

    if _has_payload_field(payload, "Bandwidth") and (bandwidth is None or bandwidth <= 0):
        flags.append(INVALID_VALUE_FLAG)
        invalid_field_count += 1

    if _has_payload_field(payload, "SpreadFactor") and (
        spread_factor is None or not (6 <= spread_factor <= 12)
    ):
        flags.append(INVALID_VALUE_FLAG)
        invalid_field_count += 1

    record["payload"] = payload
    record["_quality_meta"] = {"network_context_invalid_field_count": invalid_field_count}
    state = "invalid" if invalid_field_count else "decoded"
    return _merge_quality(record, flags, state)


def _filter_device_telemetry_record(record: dict[str, Any]) -> dict[str, Any]:
    """Apply conservative structural checks to device telemetry payloads."""

    payload = _coerce_payload(record.get("payload"))
    if payload is None:
        return _merge_quality(record, ["invalid_payload"], "invalid")

    flags: list[str] = []
    invalid_field_count = 0

    for field_name in ("batteryVoltage", "inputVoltage"):
        value = _get_number(payload, field_name)
        if _has_payload_field(payload, field_name) and (value is None or value <= 0):
            flags.append(INVALID_VALUE_FLAG)
            invalid_field_count += 1

    battery_charge = _get_number(payload, "batteryCharge")
    if _has_payload_field(payload, "batteryCharge") and battery_charge is None:
        flags.append(INVALID_VALUE_FLAG)
        invalid_field_count += 1

    has_battery_voltage = _has_payload_field(payload, "batteryVoltage")
    has_input_voltage = _has_payload_field(payload, "inputVoltage")
    has_battery_charge = _has_payload_field(payload, "batteryCharge")
    has_map_status = _has_payload_field(payload, "MapStatus")
    if invalid_field_count == 0 and (has_battery_charge or has_map_status) and not (
        has_battery_voltage or has_input_voltage
    ):
        flags.append("incomplete_device_telemetry")

    record["payload"] = payload
    record["_quality_meta"] = {"device_telemetry_invalid_field_count": invalid_field_count}
    if invalid_field_count:
        return _merge_quality(record, flags, "invalid")
    if "incomplete_device_telemetry" in flags:
        return _merge_quality(record, flags, "suspect")
    return _merge_quality(record, flags, "decoded")


def _microphone_band_values(payload: dict[str, Any]) -> tuple[dict[str, float], str]:
    """Return available microphone band powers under canonical keys plus scale."""

    expected_bands = [
        "band_0_100",
        "band_100_1000",
        "band_1000_5000",
        "band_5000_10000",
        "band_10000_15000",
        "band_15000_20000",
    ]
    values = {name: _get_number(payload, name) for name in expected_bands}
    if any(value is not None for value in values.values()):
        return {name: value for name, value in values.items() if value is not None}, "linear"

    nested = payload.get("band_powers_db")
    if not isinstance(nested, dict):
        return {}, "unknown"

    normalized: dict[str, float] = {}
    for alias, value in nested.items():
        try:
            if value is not None:
                normalized[str(alias)] = float(value)
        except (TypeError, ValueError):
            continue
    return normalized, "db"


def _filter_microphone_record(
    record: dict[str, Any],
    config: MicrophoneThresholdConfig,
) -> dict[str, Any]:
    """Apply numeric validity checks and analysis tagging for microphone FFT records."""

    payload = _coerce_payload(record.get("payload"))
    if payload is None:
        return _merge_quality(record, ["invalid_payload"], "invalid")

    analysis_tags: list[str] = []
    total_power = _get_number(payload, "total_power")
    total_power_db = _get_number(payload, "total_power_db")
    spectral_flatness = _get_number(payload, "spectral_flatness")
    peak_freq_hz = _get_number(payload, "peak_freq_hz")
    spectral_centroid_hz = _get_number(payload, "spectral_centroid_hz")
    band_values, band_scale = _microphone_band_values(payload)

    invalid = False
    if total_power is not None and total_power <= 0:
        invalid = True
    if spectral_flatness is not None and not (0 <= spectral_flatness <= 1):
        invalid = True
    if band_scale == "linear" and any(value < 0 for value in band_values.values()):
        invalid = True
    if invalid:
        return _merge_quality(record, [INVALID_VALUE_FLAG], "invalid")

    if total_power is not None and band_values and band_scale == "linear":
        if total_power <= config["low_power_threshold"] and all(
            value <= config["low_band_power_threshold"] for value in band_values.values()
        ):
            analysis_tags.append("noise_like")

        band_100_1000 = band_values.get("band_100_1000")
        max_band_value = max(band_values.values()) if band_values else None
        if (
            band_100_1000 is not None
            and max_band_value is not None
            and band_100_1000 >= config["flatwheel_band_threshold"]
            and band_100_1000 == max_band_value
        ):
            analysis_tags.append("flatwheel_candidate")
    elif total_power_db is not None and band_values and band_scale == "db":
        # Minimal-version limitation:
        # for dB-only band payloads we keep compatibility for basic validity/noise-like
        # checks, but we do not infer flatwheel_candidate or squeal_candidate.
        if total_power_db <= -100 and all(value <= -90 for value in band_values.values()):
            analysis_tags.append("noise_like")

    high_band_1 = band_values.get("band_10000_15000")
    high_band_2 = band_values.get("band_15000_20000")
    if (
        band_scale == "linear"
        and
        peak_freq_hz is not None
        and spectral_centroid_hz is not None
        and high_band_1 is not None
        and high_band_2 is not None
        and peak_freq_hz >= config["squeal_peak_freq_threshold"]
        and spectral_centroid_hz >= config["squeal_centroid_threshold"]
        and high_band_1 >= config["high_band_threshold"]
        and high_band_2 >= config["high_band_threshold"]
    ):
        analysis_tags.append("squeal_candidate")

    record = _merge_analysis_tags(record, analysis_tags)
    return _merge_quality(record, [], "decoded")


def _filter_ae_record(
    record: dict[str, Any],
    config: AeThresholdConfig,
) -> dict[str, Any]:
    """Apply baseline validity rules and analysis tagging to AE records."""

    payload = _coerce_payload(record.get("payload"))
    if payload is None:
        return _merge_quality(record, ["invalid_payload"], "invalid")

    quality_flags: list[str] = []
    analysis_tags: list[str] = []
    amplitude_v = _get_number(payload, "amplitude_v")
    duration_s = _get_number(payload, "duration_s")
    if duration_s is None:
        duration_us = _get_number(payload, "duration_us")
        if duration_us is not None:
            duration_s = duration_us / 1_000_000.0
    counts = _get_number(payload, "counts")
    energy_marse = _get_number(payload, "energy_marse")
    if energy_marse is None:
        energy_marse = _get_number(payload, "energy")
    threshold_v = _get_number(payload, "threshold_v")
    if _get_bool(payload, "source_node_clock_ok") is False:
        quality_flags.append("time_unreliable")

    invalid = False
    if duration_s is not None and duration_s <= 0:
        invalid = True
    if counts is not None and counts < 0:
        invalid = True
    if energy_marse is not None and energy_marse < 0:
        invalid = True
    if threshold_v is not None and threshold_v <= 0:
        invalid = True
    if invalid:
        return _merge_quality(record, quality_flags + [INVALID_VALUE_FLAG], "invalid")

    if (
        amplitude_v is not None
        and threshold_v is not None
        and energy_marse is not None
        and amplitude_v <= threshold_v
        and energy_marse <= config["low_energy_threshold"]
    ):
        analysis_tags.append("noise_like")

    if (
        amplitude_v is not None
        and threshold_v is not None
        and energy_marse is not None
        and amplitude_v >= threshold_v + config["event_amplitude_margin"]
        and energy_marse >= config["event_energy_threshold"]
    ):
        analysis_tags.append("event_candidate")

    record = _merge_analysis_tags(record, analysis_tags)
    state = "suspect" if "time_unreliable" in quality_flags else "decoded"
    return _merge_quality(record, quality_flags, state)


def filter_decoded_records(
    records: list[dict[str, Any]],
    config: FilterThresholdConfig | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Filter decoded records by family and return cleaned records plus summary."""

    active_config = load_filter_threshold_config() if config is None else config
    cleaned_records: list[dict[str, Any]] = []
    quality_meta_counts = {
        "environment_invalid_field_count": 0,
        "gas_invalid_field_count": 0,
        "gps_status_invalid_field_count": 0,
        "network_context_invalid_field_count": 0,
        "device_telemetry_invalid_field_count": 0,
    }

    for raw_record in records:
        record = _normalize_record_semantics(dict(raw_record))
        family = record.get("family")
        if family == "environment":
            filtered_record = _filter_environment_record(record, active_config["environment"])
        elif family == "gas":
            filtered_record = _filter_gas_record(record)
        elif family == "gps_status":
            filtered_record = _filter_gps_status_record(record)
        elif family == "network_context":
            filtered_record = _filter_network_context_record(record)
        elif family == "device_telemetry":
            filtered_record = _filter_device_telemetry_record(record)
        elif family == "microphone_fft":
            filtered_record = _filter_microphone_record(record, active_config["microphone_fft"])
        elif family == "ae":
            filtered_record = _filter_ae_record(record, active_config["ae"])
        else:
            filtered_record = _merge_quality(record, [], record.get("quality_state") or "decoded")

        filtered_record = _apply_function_family_mismatch(filtered_record)
        quality_meta = filtered_record.pop("_quality_meta", {})
        if isinstance(quality_meta, dict):
            for key in quality_meta_counts:
                quality_meta_counts[key] += int(quality_meta.get(key, 0))
        cleaned_records.append(filtered_record)

    report = {
        "total_decoded_records": len(cleaned_records),
        "environment_records": sum(record.get("family") == "environment" for record in cleaned_records),
        "microphone_fft_records": sum(record.get("family") == "microphone_fft" for record in cleaned_records),
        "ae_records": sum(record.get("family") == "ae" for record in cleaned_records),
        "gas_records": sum(record.get("family") == "gas" for record in cleaned_records),
        "gps_status_records": sum(record.get("family") == "gps_status" for record in cleaned_records),
        "network_context_records": sum(
            record.get("family") == "network_context" for record in cleaned_records
        ),
        "device_telemetry_records": sum(
            record.get("family") == "device_telemetry" for record in cleaned_records
        ),
        "invalid_records": sum(record.get("quality_state") == "invalid" for record in cleaned_records),
        "suspect_records": sum(record.get("quality_state") == "suspect" for record in cleaned_records),
        "environment_invalid_field_count": quality_meta_counts["environment_invalid_field_count"],
        "gas_invalid_field_count": quality_meta_counts["gas_invalid_field_count"],
        "gps_status_invalid_field_count": quality_meta_counts["gps_status_invalid_field_count"],
        "network_context_invalid_field_count": quality_meta_counts["network_context_invalid_field_count"],
        "device_telemetry_invalid_field_count": quality_meta_counts[
            "device_telemetry_invalid_field_count"
        ],
        "microphone_noise_like_count": sum(
            "noise_like" in record.get("analysis_tags", [])
            for record in cleaned_records
            if record.get("family") == "microphone_fft"
        ),
        "microphone_flatwheel_candidate_count": sum(
            "flatwheel_candidate" in record.get("analysis_tags", [])
            for record in cleaned_records
            if record.get("family") == "microphone_fft"
        ),
        "microphone_squeal_candidate_count": sum(
            "squeal_candidate" in record.get("analysis_tags", [])
            for record in cleaned_records
            if record.get("family") == "microphone_fft"
        ),
        "ae_noise_like_count": sum(
            "noise_like" in record.get("analysis_tags", [])
            for record in cleaned_records
            if record.get("family") == "ae"
        ),
        "ae_event_candidate_count": sum(
            "event_candidate" in record.get("analysis_tags", [])
            for record in cleaned_records
            if record.get("family") == "ae"
        ),
        "ae_time_unreliable_count": sum(
            "time_unreliable" in record.get("quality_flags", [])
            for record in cleaned_records
            if record.get("family") == "ae"
        ),
    }
    return cleaned_records, report


def save_cleaned_records(records: list[dict[str, Any]], path: str | Path) -> None:
    """Write cleaned records to JSONL."""

    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False))
            handle.write("\n")


def save_quality_report(report: dict[str, Any], path: str | Path) -> None:
    """Write quality report JSON."""

    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False)


def _packet_report_for_csv(summary_df: pd.DataFrame) -> pd.DataFrame:
    """Prepare packet summary for CSV output."""

    if summary_df.empty:
        return summary_df.copy()

    csv_df = summary_df.copy()
    for column in ("unique_packet_numbers", "missing_packet_numbers", "duplicate_packet_numbers", "quality_flags"):
        csv_df[column] = csv_df[column].map(lambda value: json.dumps(value))
    return csv_df


def _build_quality_report(*reports: dict[str, Any]) -> dict[str, Any]:
    """Merge packet, decode, and record summary dictionaries."""

    combined: dict[str, Any] = {}
    for report in reports:
        combined.update(report)
    return combined


def _validate_run_mode(args: argparse.Namespace) -> None:
    """Validate the allowed CLI combinations for record input modes."""

    if args.decode_from_packets:
        if args.records:
            raise SystemExit("--records cannot be combined with --decode-from-packets")
        if not args.packets:
            raise SystemExit("--packets is required with --decode-from-packets")
        if not args.protocol_layout:
            raise SystemExit("--protocol-layout is required with --decode-from-packets")
        return

    if not args.records:
        raise SystemExit("--records is required unless --decode-from-packets is set")
    if args.protocol_layout:
        raise SystemExit("--protocol-layout requires --decode-from-packets")


def _load_or_decode_records(
    args: argparse.Namespace,
    packets_df: pd.DataFrame,
    packet_summary_df: pd.DataFrame,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Load decoded records directly or decode them from packet batches."""

    if not args.decode_from_packets:
        return load_decoded_records(args.records), {}

    layout = load_protocol_layout(args.protocol_layout)
    reassembled_batches, reassembly_report = reassemble_packet_batches(
        packets_df,
        packet_summary_df,
        expected_packet_count=EXPECTED_PACKET_COUNT,
        expected_packet_length_bytes=EXPECTED_PACKET_LENGTH_BYTES,
    )
    decoded_records, decode_report = decode_batches_to_records(reassembled_batches, layout)
    combined_decode_report = dict(reassembly_report)
    combined_decode_report.update(decode_report)
    return decoded_records, combined_decode_report


def parse_args() -> argparse.Namespace:
    """Parse CLI arguments."""

    parser = argparse.ArgumentParser(description="SMART Sleeper filtering baseline")
    parser.add_argument("--packets", help="Path to network_packets.csv")
    parser.add_argument("--records", help="Path to decoded_records.jsonl")
    parser.add_argument(
        "--decode-from-packets",
        action="store_true",
        help="Decode records from packet CSV using an external protocol layout",
    )
    parser.add_argument("--protocol-layout", help="Path to protocol layout JSON for packet decoding")
    parser.add_argument("--outdir", required=True, help="Output directory")
    parser.add_argument("--config", help="Optional path to filter threshold JSON config")
    return parser.parse_args()


def main() -> None:
    """Run packet evaluation and decoded-record filtering end to end."""

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    args = parse_args()
    _validate_run_mode(args)
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    threshold_config = load_filter_threshold_config(args.config)

    if args.packets:
        packets_df = load_network_packets(args.packets)
        packet_summary_df, packet_report = evaluate_packet_batches(packets_df)
        packet_report_path = outdir / "packet_batch_report.csv"
        _packet_report_for_csv(packet_summary_df).to_csv(packet_report_path, index=False)
    else:
        packets_df = pd.DataFrame(columns=PACKET_REQUIRED_COLUMNS)
        packet_summary_df = pd.DataFrame(columns=list(BatchSummary.__dataclass_fields__.keys()))
        packet_report = {"packet_layer_skipped": True}
        packet_report_path = None

    decoded_records, decode_report = _load_or_decode_records(args, packets_df, packet_summary_df)
    cleaned_records, record_report = filter_decoded_records(decoded_records, config=threshold_config)
    cleaned_records_path = outdir / "cleaned_records.jsonl"
    save_cleaned_records(cleaned_records, cleaned_records_path)

    quality_report = _build_quality_report(packet_report, decode_report, record_report)
    quality_report_path = outdir / "quality_report.json"
    save_quality_report(quality_report, quality_report_path)

    if args.packets:
        print(
            "Packets: "
            f"rows={packet_report['total_packet_rows']} "
            f"batches={packet_report['total_batches']} "
            f"decoded={packet_report['decoded_batches']} "
            f"suspect={packet_report['suspect_batches']} "
            f"invalid={packet_report['invalid_batches']}"
        )
    else:
        print("Packet layer skipped (no packet CSV provided).")
    print(
        "Records: "
        f"total={record_report['total_decoded_records']} "
        f"suspect={record_report['suspect_records']} "
        f"invalid={record_report['invalid_records']}"
    )
    if packet_report_path is not None:
        print(f"Wrote {packet_report_path}")
    print(f"Wrote {cleaned_records_path}")
    print(f"Wrote {quality_report_path}")


if __name__ == "__main__":
    main()
