import json
import struct

import pandas as pd

from protocol_decode import (
    decode_batch_to_records,
    decode_batches_to_records,
    load_protocol_layout,
    reassemble_packet_batches,
)
from filter_rules import (
    EXPECTED_PACKET_COUNT,
    EXPECTED_PACKET_LENGTH_BYTES,
    evaluate_packet_batches,
    filter_decoded_records,
    load_filter_threshold_config,
    load_decoded_records,
    load_network_packets,
)


def _write_threshold_config(tmp_path, payload):
    config_path = tmp_path / "filter_thresholds.json"
    config_path.write_text(json.dumps(payload), encoding="utf-8")
    return config_path


def _write_protocol_layout(tmp_path, payload):
    layout_path = tmp_path / "protocol_layout.json"
    layout_path.write_text(json.dumps(payload), encoding="utf-8")
    return layout_path


def _default_function_id(packet_number):
    return f"0x{0x40 + packet_number:02X}"


def _make_packet_dataframe(*, batch_id=1, sleeper_id="SS-1", payloads=None, function_ids=None):
    payloads = payloads or {}
    function_ids = function_ids or {}
    rows = []
    for packet_number in range(1, EXPECTED_PACKET_COUNT + 1):
        payload = payloads.get(packet_number, bytes([packet_number]) * EXPECTED_PACKET_LENGTH_BYTES)
        payload_hex = payload if isinstance(payload, str) else payload.hex().upper()
        rows.append(
            {
                "ingest_time_utc": f"2026-03-01T00:00:{packet_number:02d}Z",
                "batch_id": batch_id,
                "sleeper_id": sleeper_id,
                "gateway_id": "GW-1",
                "payload_version": "0x01",
                "packet_count": EXPECTED_PACKET_COUNT,
                "packet_number": packet_number,
                "function_id": function_ids.get(packet_number, _default_function_id(packet_number)),
                "payload_len_bytes": EXPECTED_PACKET_LENGTH_BYTES,
                "payload_hex": payload_hex,
                "rssi_dbm": -90,
                "snr_db": 5.0,
                "source": "test",
                "notes": "",
            }
        )
    return pd.DataFrame(rows)


def _base_protocol_layout():
    return {
        _default_function_id(packet_number): {
            "family": "raw",
            "endianness": "little",
            "fields": [
                {
                    "name": "payload_raw_hex",
                    "offset": 0,
                    "type": "bytes_hex",
                    "length": EXPECTED_PACKET_LENGTH_BYTES,
                }
            ],
        }
        for packet_number in range(1, EXPECTED_PACKET_COUNT + 1)
    }


def test_evaluate_packet_batches_flags_missing_duplicate_and_order(tmp_path):
    csv_path = tmp_path / "packets.csv"
    csv_path.write_text(
        "\n".join(
            [
                "ingest_time_utc,batch_id,sleeper_id,gateway_id,payload_version,packet_count,packet_number,function_id,payload_len_bytes,payload_hex,rssi_dbm,snr_db,source,notes",
                "2026-03-01T00:00:00Z,1,SS-1,GW-1,0x01,15,1,0x41,48,AA,-90,5.0,test,",
                "2026-03-01T00:00:01Z,1,SS-1,GW-1,0x01,15,3,0x43,48,BB,-90,5.0,test,",
                "2026-03-01T00:00:02Z,1,SS-1,GW-1,0x01,15,3,0x43,48,CC,-90,5.0,test,",
            ]
        ),
        encoding="utf-8",
    )

    df = load_network_packets(csv_path)
    summary_df, report = evaluate_packet_batches(df)

    assert len(summary_df) == 1
    row = summary_df.iloc[0]
    assert row["quality_state"] == "suspect"
    assert "missing_packet" in row["quality_flags"]
    assert "duplicate_packet" in row["quality_flags"]
    assert "out_of_order" not in row["quality_flags"]
    assert report["missing_packet_batches"] == 1
    assert report["duplicate_packet_batches"] == 1


def test_reassemble_packet_batches_orders_full_720_byte_frame():
    packets_df = _make_packet_dataframe(batch_id=101)
    summary_df, _ = evaluate_packet_batches(packets_df)

    batches, report = reassemble_packet_batches(
        packets_df,
        summary_df,
        expected_packet_count=EXPECTED_PACKET_COUNT,
        expected_packet_length_bytes=EXPECTED_PACKET_LENGTH_BYTES,
    )

    expected_frame = b"".join(
        bytes([packet_number]) * EXPECTED_PACKET_LENGTH_BYTES
        for packet_number in range(1, EXPECTED_PACKET_COUNT + 1)
    )

    assert len(batches) == 1
    assert batches[0].decode_status == "ready"
    assert batches[0].ordered_packet_numbers == list(range(1, EXPECTED_PACKET_COUNT + 1))
    assert batches[0].raw_frame_bytes == expected_frame
    assert batches[0].raw_frame_hex == expected_frame.hex().upper()
    assert len(batches[0].frames) == EXPECTED_PACKET_COUNT
    assert report["reassembled_batches"] == 1


def test_reassemble_packet_batches_flags_invalid_hex_payload():
    packets_df = _make_packet_dataframe(batch_id=102, payloads={4: "GG" * EXPECTED_PACKET_LENGTH_BYTES})
    summary_df, _ = evaluate_packet_batches(packets_df)

    batches, report = reassemble_packet_batches(
        packets_df,
        summary_df,
        expected_packet_count=EXPECTED_PACKET_COUNT,
        expected_packet_length_bytes=EXPECTED_PACKET_LENGTH_BYTES,
    )

    assert len(batches) == 1
    assert batches[0].decode_status == "invalid"
    assert "invalid_hex" in batches[0].decode_flags
    assert batches[0].raw_frame_bytes is None
    assert report["reassembly_invalid_hex_batches"] == 1


def test_decode_batch_to_records_uses_protocol_layout(tmp_path):
    layout_payload = _base_protocol_layout()
    layout_payload["0x41"] = {
        "family": "environment",
        "endianness": "little",
        "fields": [
            {"name": "year", "offset": 0, "type": "u16"},
            {"name": "month", "offset": 2, "type": "u8"},
            {"name": "rtd1_t_x100", "offset": 3, "type": "i16"},
            {"name": "status", "offset": 5, "type": "u8", "enum_map": {"1": "ok"}},
            {"name": "reserved", "offset": 6, "type": "bytes_hex", "length": 2},
        ],
    }
    layout = load_protocol_layout(_write_protocol_layout(tmp_path, layout_payload))

    environment_payload = bytearray(EXPECTED_PACKET_LENGTH_BYTES)
    struct.pack_into("<H", environment_payload, 0, 2026)
    struct.pack_into("<B", environment_payload, 2, 3)
    struct.pack_into("<h", environment_payload, 3, -1234)
    struct.pack_into("<B", environment_payload, 5, 1)
    environment_payload[6:8] = bytes.fromhex("AABB")
    packets_df = _make_packet_dataframe(batch_id=103, payloads={1: bytes(environment_payload)})
    summary_df, _ = evaluate_packet_batches(packets_df)
    batches, _ = reassemble_packet_batches(
        packets_df,
        summary_df,
        expected_packet_count=EXPECTED_PACKET_COUNT,
        expected_packet_length_bytes=EXPECTED_PACKET_LENGTH_BYTES,
    )

    records = decode_batch_to_records(batches[0], layout)
    record = next(item for item in records if item["function_id"] == "0x41")

    assert record["family"] == "environment"
    assert record["quality_state"] == "decoded"
    assert record["quality_flags"] == []
    assert record["analysis_tags"] == []
    assert record["payload"]["year"] == 2026
    assert record["payload"]["month"] == 3
    assert record["payload"]["rtd1_t_x100"] == -1234
    assert record["payload"]["status"] == "ok"
    assert record["payload"]["reserved"] == "AABB"
    assert record["source_time_utc"] == "2026-03-01T00:00:01Z"


def test_packets_to_reassembly_decode_and_filter_integration(tmp_path):
    layout_payload = _base_protocol_layout()
    layout_payload["0x47"] = {
        "family": "microphone_fft",
        "endianness": "little",
        "fields": [
            {"name": "total_power", "offset": 0, "type": "f32"},
            {"name": "peak_freq_hz", "offset": 4, "type": "f32"},
            {"name": "spectral_centroid_hz", "offset": 8, "type": "f32"},
            {"name": "spectral_flatness", "offset": 12, "type": "f32"},
            {"name": "band_0_100", "offset": 16, "type": "f32"},
            {"name": "band_100_1000", "offset": 20, "type": "f32"},
            {"name": "band_1000_5000", "offset": 24, "type": "f32"},
            {"name": "band_5000_10000", "offset": 28, "type": "f32"},
            {"name": "band_10000_15000", "offset": 32, "type": "f32"},
            {"name": "band_15000_20000", "offset": 36, "type": "f32"},
        ],
    }
    layout = load_protocol_layout(_write_protocol_layout(tmp_path, layout_payload))

    microphone_payload = bytearray(EXPECTED_PACKET_LENGTH_BYTES)
    microphone_values = [30.0, 9000.0, 8200.0, 0.2, 3.0, 25.0, 4.0, 5.0, 18.0, 17.0]
    for index, value in enumerate(microphone_values):
        struct.pack_into("<f", microphone_payload, index * 4, value)

    packets_df = _make_packet_dataframe(batch_id=104, payloads={7: bytes(microphone_payload)})
    summary_df, _ = evaluate_packet_batches(packets_df)
    batches, reassembly_report = reassemble_packet_batches(
        packets_df,
        summary_df,
        expected_packet_count=EXPECTED_PACKET_COUNT,
        expected_packet_length_bytes=EXPECTED_PACKET_LENGTH_BYTES,
    )
    decoded_records, decode_report = decode_batches_to_records(batches, layout)
    cleaned_records, record_report = filter_decoded_records(decoded_records)
    microphone_record = next(record for record in cleaned_records if record["function_id"] == "0x47")

    assert reassembly_report["reassembled_batches"] == 1
    assert decode_report["decoded_frame_records"] == EXPECTED_PACKET_COUNT
    assert microphone_record["quality_state"] == "decoded"
    assert microphone_record["quality_flags"] == []
    assert "flatwheel_candidate" in microphone_record["analysis_tags"]
    assert "squeal_candidate" in microphone_record["analysis_tags"]
    assert record_report["microphone_flatwheel_candidate_count"] == 1
    assert record_report["microphone_squeal_candidate_count"] == 1


def test_decode_batch_to_records_marks_missing_schema_placeholder(tmp_path):
    layout_payload = _base_protocol_layout()
    del layout_payload["0x41"]
    layout = load_protocol_layout(_write_protocol_layout(tmp_path, layout_payload))

    packets_df = _make_packet_dataframe(batch_id=105)
    summary_df, _ = evaluate_packet_batches(packets_df)
    batches, _ = reassemble_packet_batches(
        packets_df,
        summary_df,
        expected_packet_count=EXPECTED_PACKET_COUNT,
        expected_packet_length_bytes=EXPECTED_PACKET_LENGTH_BYTES,
    )

    records = decode_batch_to_records(batches[0], layout)
    schema_missing_record = next(item for item in records if item["function_id"] == "0x41")

    assert schema_missing_record["family"] == "undecoded"
    assert schema_missing_record["quality_state"] == "suspect"
    assert schema_missing_record["quality_flags"] == ["schema_missing"]
    assert schema_missing_record["analysis_tags"] == []
    assert schema_missing_record["payload"]["payload_raw_hex"] == (
        bytes([1]) * EXPECTED_PACKET_LENGTH_BYTES
    ).hex().upper()


def test_filter_environment_record_repairs_gps_time_and_temperature():
    records = [
        {
            "record_id": "r1",
            "schema_version": "decoded_record/v1",
            "sleeper_id": "SS-1",
            "batch_id": 1,
            "function_id": "0x41",
            "family": "environment",
            "source_time_utc": "2026-03-01T00:00:00Z",
            "ingest_time_utc": "2026-03-01T00:00:01Z",
            "quality_state": "decoded",
            "quality_flags": [],
            "payload": {
                "year": 0xFFFF,
                "month": 0xFF,
                "rtd1_t_x100": 25001,
                "moist_pc": 30,
            },
        }
    ]

    cleaned, report = filter_decoded_records(records)

    assert cleaned[0]["quality_state"] == "suspect"
    assert cleaned[0]["payload"]["year"] is None
    assert cleaned[0]["payload"]["month"] is None
    assert cleaned[0]["payload"]["rtd1_t_x100"] is None
    assert "invalid_gps_time" in cleaned[0]["quality_flags"]
    assert "invalid_value" in cleaned[0]["quality_flags"]
    assert cleaned[0]["analysis_tags"] == []
    assert report["environment_invalid_field_count"] == 1


def test_filter_microphone_record_candidate_tags_without_invalidating():
    records = [
        {
            "record_id": "r2",
            "schema_version": "decoded_record/v1",
            "sleeper_id": "SS-1",
            "batch_id": 2,
            "function_id": "0x47",
            "family": "microphone_fft",
            "source_time_utc": "2026-03-01T00:00:00Z",
            "ingest_time_utc": "2026-03-01T00:00:01Z",
            "quality_state": "decoded",
            "quality_flags": [],
            "payload": {
                "total_power": 30,
                "peak_freq_hz": 9000,
                "spectral_centroid_hz": 8200,
                "spectral_flatness": 0.2,
                "band_0_100": 3,
                "band_100_1000": 25,
                "band_1000_5000": 4,
                "band_5000_10000": 5,
                "band_10000_15000": 18,
                "band_15000_20000": 17,
            },
        }
    ]

    cleaned, report = filter_decoded_records(records)

    assert cleaned[0]["quality_state"] == "decoded"
    assert cleaned[0]["quality_flags"] == []
    assert "flatwheel_candidate" in cleaned[0]["analysis_tags"]
    assert "squeal_candidate" in cleaned[0]["analysis_tags"]
    assert report["microphone_flatwheel_candidate_count"] == 1
    assert report["microphone_squeal_candidate_count"] == 1
    assert report["suspect_records"] == 0


def test_filter_microphone_record_migrates_legacy_analysis_flags():
    records = [
        {
            "record_id": "r2-legacy",
            "schema_version": "decoded_record/v1",
            "sleeper_id": "SS-1",
            "batch_id": 21,
            "function_id": "0x47",
            "family": "microphone_fft",
            "source_time_utc": "2026-03-01T00:00:00Z",
            "ingest_time_utc": "2026-03-01T00:00:01Z",
            "quality_state": "suspect",
            "quality_flags": ["flatwheel_candidate"],
            "payload": {
                "total_power": 30,
                "peak_freq_hz": 9000,
                "spectral_centroid_hz": 8200,
                "spectral_flatness": 0.2,
                "band_0_100": 3,
                "band_100_1000": 25,
                "band_1000_5000": 4,
                "band_5000_10000": 5,
                "band_10000_15000": 18,
                "band_15000_20000": 17,
            },
        }
    ]

    cleaned, report = filter_decoded_records(records)

    assert cleaned[0]["quality_state"] == "decoded"
    assert cleaned[0]["quality_flags"] == []
    assert "flatwheel_candidate" in cleaned[0]["analysis_tags"]
    assert "squeal_candidate" in cleaned[0]["analysis_tags"]
    assert report["suspect_records"] == 0


def test_filter_microphone_record_respects_flatwheel_threshold_override(tmp_path):
    config = load_filter_threshold_config(
        _write_threshold_config(
            tmp_path,
            {
                "microphone_fft": {
                    "flatwheel_band_threshold": 30.0,
                }
            },
        )
    )
    records = [
        {
            "record_id": "r2-config",
            "schema_version": "decoded_record/v1",
            "sleeper_id": "SS-1",
            "batch_id": 22,
            "function_id": "0x47",
            "family": "microphone_fft",
            "source_time_utc": "2026-03-01T00:00:00Z",
            "ingest_time_utc": "2026-03-01T00:00:01Z",
            "quality_state": "decoded",
            "quality_flags": [],
            "payload": {
                "total_power": 30,
                "peak_freq_hz": 9000,
                "spectral_centroid_hz": 8200,
                "spectral_flatness": 0.2,
                "band_0_100": 3,
                "band_100_1000": 25,
                "band_1000_5000": 4,
                "band_5000_10000": 5,
                "band_10000_15000": 18,
                "band_15000_20000": 17,
            },
        }
    ]

    cleaned, report = filter_decoded_records(records, config=config)

    assert cleaned[0]["quality_state"] == "decoded"
    assert "flatwheel_candidate" not in cleaned[0]["analysis_tags"]
    assert "squeal_candidate" in cleaned[0]["analysis_tags"]
    assert report["microphone_flatwheel_candidate_count"] == 0
    assert report["microphone_squeal_candidate_count"] == 1


def test_filter_ae_record_marks_invalid_and_time_unreliable():
    records = [
        {
            "record_id": "r3",
            "schema_version": "decoded_record/v1",
            "sleeper_id": "SS-1",
            "batch_id": 3,
            "function_id": "0x4C",
            "family": "ae",
            "source_time_utc": "2026-03-01T00:00:00Z",
            "ingest_time_utc": "2026-03-01T00:00:01Z",
            "quality_state": "decoded",
            "quality_flags": [],
            "payload": {
                "amplitude_v": 0.2,
                "duration_s": 0.0,
                "counts": 10,
                "energy_marse": 2.0,
                "threshold_v": 0.1,
                "source_node_clock_ok": False,
            },
        },
        {
            "record_id": "r4",
            "schema_version": "decoded_record/v1",
            "sleeper_id": "SS-1",
            "batch_id": 4,
            "function_id": "0x4C",
            "family": "ae",
            "source_time_utc": "2026-03-01T00:00:00Z",
            "ingest_time_utc": "2026-03-01T00:00:01Z",
            "quality_state": "decoded",
            "quality_flags": [],
            "payload": {
                "amplitude_v": 0.15,
                "duration_s": 0.01,
                "counts": 5,
                "energy_marse": 3.0,
                "threshold_v": 0.15,
                "source_node_clock_ok": False,
            },
        },
    ]

    cleaned, report = filter_decoded_records(records)

    assert cleaned[0]["quality_state"] == "invalid"
    assert "invalid_value" in cleaned[0]["quality_flags"]
    assert cleaned[0]["analysis_tags"] == []
    assert cleaned[1]["quality_state"] == "suspect"
    assert "noise_like" in cleaned[1]["analysis_tags"]
    assert "time_unreliable" in cleaned[1]["quality_flags"]
    assert "noise_like" not in cleaned[1]["quality_flags"]
    assert report["ae_noise_like_count"] == 1
    assert report["ae_time_unreliable_count"] == 2


def test_filter_ae_record_respects_event_threshold_override(tmp_path):
    config = load_filter_threshold_config(
        _write_threshold_config(
            tmp_path,
            {
                "ae": {
                    "event_energy_threshold": 40.0,
                }
            },
        )
    )
    records = [
        {
            "record_id": "r4-config",
            "schema_version": "decoded_record/v1",
            "sleeper_id": "SS-1",
            "batch_id": 23,
            "function_id": "0x4C",
            "family": "ae",
            "source_time_utc": "2026-03-01T00:00:00Z",
            "ingest_time_utc": "2026-03-01T00:00:01Z",
            "quality_state": "decoded",
            "quality_flags": [],
            "payload": {
                "amplitude_v": 0.25,
                "duration_s": 0.01,
                "counts": 5,
                "energy_marse": 50.0,
                "threshold_v": 0.15,
                "source_node_clock_ok": True,
            },
        }
    ]

    cleaned, report = filter_decoded_records(records, config=config)

    assert cleaned[0]["quality_state"] == "decoded"
    assert cleaned[0]["quality_flags"] == []
    assert "event_candidate" in cleaned[0]["analysis_tags"]
    assert report["ae_event_candidate_count"] == 1


def test_load_decoded_records_skips_bad_lines(tmp_path):
    jsonl_path = tmp_path / "records.jsonl"
    jsonl_path.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "record_id": "r1",
                        "schema_version": "decoded_record/v1",
                        "sleeper_id": "SS-1",
                        "batch_id": 1,
                        "function_id": "0x41",
                        "family": "environment",
                        "source_time_utc": "2026-03-01T00:00:00Z",
                        "ingest_time_utc": "2026-03-01T00:00:01Z",
                        "quality_state": "decoded",
                        "quality_flags": [],
                        "payload": {},
                    }
                ),
                "not-json",
            ]
        ),
        encoding="utf-8",
    )

    records = load_decoded_records(jsonl_path)

    assert len(records) == 1
    assert records[0]["record_id"] == "r1"
    assert records[0]["analysis_tags"] == []


def test_load_decoded_records_handles_utf8_bom_on_first_line(tmp_path):
    jsonl_path = tmp_path / "records_bom.jsonl"
    jsonl_path.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "record_id": "bom-1",
                        "schema_version": "decoded_record/v1",
                        "sleeper_id": "SS-1",
                        "batch_id": 1,
                        "function_id": "0x41",
                        "family": "environment",
                        "source_time_utc": "2026-03-01T00:00:00Z",
                        "ingest_time_utc": "2026-03-01T00:00:01Z",
                        "quality_state": "decoded",
                        "quality_flags": [],
                        "payload": {},
                    }
                ),
                json.dumps(
                    {
                        "record_id": "bom-2",
                        "schema_version": "decoded_record/v1",
                        "sleeper_id": "SS-1",
                        "batch_id": 2,
                        "function_id": "0x47",
                        "family": "microphone_fft",
                        "source_time_utc": "2026-03-01T00:00:00Z",
                        "ingest_time_utc": "2026-03-01T00:00:01Z",
                        "quality_state": "decoded",
                        "quality_flags": [],
                        "payload": {},
                    }
                ),
            ]
        ),
        encoding="utf-8-sig",
    )

    records = load_decoded_records(jsonl_path)

    assert [record["record_id"] for record in records] == ["bom-1", "bom-2"]
    assert all(record["analysis_tags"] == [] for record in records)


def test_clean_record_quality_state_uses_decoded_not_accepted():
    records = [
        {
            "record_id": "r-clean",
            "schema_version": "decoded_record/v1",
            "sleeper_id": "SS-1",
            "batch_id": 5,
            "function_id": "0x41",
            "family": "environment",
            "source_time_utc": "2026-03-01T00:00:00Z",
            "ingest_time_utc": "2026-03-01T00:00:01Z",
            "quality_state": "decoded",
            "quality_flags": [],
            "payload": {
                "moist_pc": 40,
                "sleeper_rh": 55,
                "rain_mm": 1,
                "flood_flag": 0,
            },
        }
    ]

    cleaned, report = filter_decoded_records(records)

    assert cleaned[0]["quality_state"] == "decoded"
    assert report["suspect_records"] == 0
    assert report["invalid_records"] == 0


def test_function_family_mismatch_marks_record_suspect():
    records = [
        {
            "record_id": "r-mismatch",
            "schema_version": "decoded_record/v1",
            "sleeper_id": "SS-1",
            "batch_id": 6,
            "function_id": "0x41",
            "family": "microphone_fft",
            "source_time_utc": "2026-03-01T00:00:00Z",
            "ingest_time_utc": "2026-03-01T00:00:01Z",
            "quality_state": "decoded",
            "quality_flags": [],
            "payload": {
                "total_power": 10,
                "spectral_flatness": 0.3,
                "band_0_100": 1,
                "band_100_1000": 2,
                "band_1000_5000": 1,
                "band_5000_10000": 1,
                "band_10000_15000": 1,
                "band_15000_20000": 1,
            },
        }
    ]

    cleaned, report = filter_decoded_records(records)

    assert cleaned[0]["quality_state"] == "suspect"
    assert "function_family_mismatch" in cleaned[0]["quality_flags"]
    assert cleaned[0]["analysis_tags"] == []
    assert report["suspect_records"] == 1
