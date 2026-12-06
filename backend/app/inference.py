"""Offline inference adapter. Only trusted locally trained artifacts may be loaded."""
import json
from pathlib import Path
from .flow_contract import FEATURES, CIC_SCHEMA, feature_vector

NAMES = ("random_forest", "xgboost", "isolation_forest")
ARTIFACTS = Path(__file__).resolve().parents[2] / "artifacts" / "baseline"

def predict_offline(name, records, schema):
    if name not in NAMES or schema != CIC_SCHEMA:
        raise ValueError("Unsupported model or incompatible schema")
    if not 1 <= len(records) <= 1000:
        raise ValueError("Expected 1 to 1000 records")
    report = json.loads((ARTIFACTS / "metrics.json").read_text(encoding="utf-8"))
    if report.get("feature_schema") != schema or report.get("features") != list(FEATURES):
        raise ValueError("Artifact feature contract mismatch")
    vectors = [feature_vector(row, schema, report["feature_schema"]) for row in records]
    import joblib
    import pandas as pd
    model = joblib.load(ARTIFACTS / (name + ".joblib"))
    frame = pd.DataFrame(vectors, columns=list(FEATURES))
    if name == "isolation_forest":
        scores = -model.decision_function(frame)
        labels = model.predict(frame) == -1
    else:
        scores = model.predict_proba(frame)[:, list(model.classes_).index(1)]
        labels = scores >= .5
    return [{"label": "anomaly" if label else "normal", "score": float(score)} for label, score in zip(labels, scores)]
