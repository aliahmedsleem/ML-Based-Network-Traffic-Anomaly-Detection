"""Explicit feature contracts: equal column names do not imply equal semantics."""
from math import isfinite

DIRECTIONAL_SCHEMA = "directional-ip-v1"
CIC_SCHEMA = "cic-forward-v1"
FEATURES = ("destination_port", "packets", "bytes_total", "duration_seconds")

def feature_vector(record, source_schema, model_schema):
    if source_schema not in (DIRECTIONAL_SCHEMA, CIC_SCHEMA) or source_schema != model_schema:
        raise ValueError("Incompatible feature schema")
    values = []
    for field in FEATURES:
        value = record[field]
        if isinstance(value, bool):
            raise ValueError("Boolean is not a numeric feature")
        value = float(value)
        if not isfinite(value) or value < 0:
            raise ValueError("Invalid feature value")
        if field != "duration_seconds" and not value.is_integer():
            raise ValueError("Expected integer feature")
        if field == "destination_port" and value > 65535:
            raise ValueError("Invalid destination port")
        values.append(value)
    return values
