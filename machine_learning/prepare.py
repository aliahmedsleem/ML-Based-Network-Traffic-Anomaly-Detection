"""Prepare a baseline using CICFlowMeter forward-direction statistics.
Not compatible with live inference until equivalent flow segmentation is implemented.
"""
import argparse
from pathlib import Path
import pandas as pd
import numpy as np

SCHEMA_VERSION = "cic-forward-v1"
FEATURES = ["destination_port", "packets", "bytes_total", "duration_seconds"]
MAPPING = {"Destination Port": "destination_port", "Total Fwd Packets": "packets",
           "Total Length of Fwd Packets": "bytes_total", "Flow Duration": "duration_seconds"}

def prepare(source, output):
    files = sorted(Path(source).rglob("*.csv"))
    if not files:
        raise ValueError("No CSV files found")
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(".tmp")
    count = 0
    try:
        for path in files:
            for frame in pd.read_csv(path, chunksize=100000, encoding="utf-8-sig"):
                frame.columns = frame.columns.str.strip()
                missing = set(MAPPING).union({"Label"}) - set(frame.columns)
                if missing:
                    raise ValueError(f"{path.name}: missing {sorted(missing)}")
                data = frame[list(MAPPING)].rename(columns=MAPPING).apply(pd.to_numeric, errors="coerce")
                data["duration_seconds"] /= 1e6
                labels = frame["Label"].astype("string").str.strip()
                valid = np.isfinite(data).all(axis=1) & (data >= 0).all(axis=1) & (data.destination_port <= 65535) & labels.notna() & labels.ne("")
                data = data.loc[valid].copy()
                data["label"] = (labels.loc[valid].str.upper() != "BENIGN").astype(int)
                data["source_group"] = str(path.relative_to(source))
                data["feature_schema"] = SCHEMA_VERSION
                data.to_csv(temporary, mode="a" if count else "w", header=not count, index=False)
                count += len(data)
        if not count:
            raise ValueError("No valid rows")
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)
    print(f"Prepared {count:,} rows from {len(files)} files")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    prepare(args.source, args.output)
