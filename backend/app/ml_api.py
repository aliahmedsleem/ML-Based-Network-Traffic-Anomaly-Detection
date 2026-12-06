import json
from pathlib import Path
from flask import Blueprint, jsonify

ml_api = Blueprint("ml", __name__, url_prefix="/api/ml")
ARTIFACTS = Path(__file__).resolve().parents[2] / "artifacts" / "baseline"

@ml_api.get("/models")
def models():
    names = ("random_forest", "xgboost", "isolation_forest")
    report = None
    try:
        candidate = json.loads((ARTIFACTS / "metrics.json").read_text(encoding="utf-8"))
        if isinstance(candidate, dict) and isinstance(candidate.get("models"), dict):
            report = candidate
    except (OSError, ValueError):
        pass
    return jsonify(live_ready=False, evaluation=report.get("evaluation") if report else None,
                   items=[{"name": name, "artifact_present": (ARTIFACTS / (name + ".joblib")).is_file(),
                           "metrics": report["models"].get(name) if report else None} for name in names])
