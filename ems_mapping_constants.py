"""First-pass ARCS EMS field grouping and target mapping constants.

The EMS export is a mixed-schema time-series table: one flattened column list
contains fields that belong to multiple logical record shapes.

The current SMART Sleeper prototype only directly aligns with the
``environment`` family, so these constants separate fields that can be carried
into that payload from fields that should be preserved as metadata, context, or
unmapped engineering details.

PM fields are intentionally kept in the environment payload bucket for this
first pass.

``averageSound`` and ``peakSound`` are auxiliary acoustic summary fields and
must NOT be treated as ``microphone_fft`` features.

Gas engineering fields are preserved for later use, but they are not yet mapped
into a current SMART Sleeper prototype payload family.
"""

EMS_RECORD_ENVELOPE_FIELDS = (
    "time",
)

EMS_PLATFORM_META_FIELDS = (
    "ControllerName",
    "Area",
    "Site",
    "Location",
    "Latitude",
    "Longitude",
)

EMS_NETWORK_CONTEXT_FIELDS = (
    "Bandwidth",
    "SpreadFactor",
)

EMS_ENVIRONMENT_PAYLOAD_FIELDS = (
    "temp",
    "humidity",
    "pm1",
    "pm2_5",
    "pm10",
)

EMS_DEVICE_TELEMETRY_FIELDS = (
    "batteryVoltage",
    "batteryCharge",
    "inputVoltage",
    "MapStatus",
)

EMS_GPS_QUALITY_FIELDS = (
    "gpsFixStatus",
    "horizontalDilution",
    "numSatellites",
)

EMS_ACOUSTIC_AUX_FIELDS = (
    "averageSound",
    "peakSound",
)

EMS_GAS_ENGINEERING_FIELDS = (
    "gasConc",
    "gasType",
    "bias",
    "biasSign",
    "fetShort",
    "internalZero",
    "offset",
    "opMode",
    "rLoad",
    "sensitivity",
    "tiaGain",
    "voltageRef",
)

EMS_UNKNOWN_OR_REVIEW_FIELDS = ()

EMS_FIELD_TO_BUCKET = {
    "time": "record_envelope",
    "ControllerName": "platform_meta",
    "Area": "platform_meta",
    "Site": "platform_meta",
    "Location": "platform_meta",
    "Latitude": "platform_meta",
    "Longitude": "platform_meta",
    "Bandwidth": "network_context",
    "SpreadFactor": "network_context",
    "temp": "environment_payload",
    "humidity": "environment_payload",
    "pm1": "environment_payload",
    "pm2_5": "environment_payload",
    "pm10": "environment_payload",
    "batteryVoltage": "device_telemetry",
    "batteryCharge": "device_telemetry",
    "inputVoltage": "device_telemetry",
    "MapStatus": "device_telemetry",
    "gpsFixStatus": "gps_quality",
    "horizontalDilution": "gps_quality",
    "numSatellites": "gps_quality",
    "averageSound": "acoustic_aux",
    "peakSound": "acoustic_aux",
    "gasConc": "gas_engineering",
    "gasType": "gas_engineering",
    "bias": "gas_engineering",
    "biasSign": "gas_engineering",
    "fetShort": "gas_engineering",
    "internalZero": "gas_engineering",
    "offset": "gas_engineering",
    "opMode": "gas_engineering",
    "rLoad": "gas_engineering",
    "sensitivity": "gas_engineering",
    "tiaGain": "gas_engineering",
    "voltageRef": "gas_engineering",
}
