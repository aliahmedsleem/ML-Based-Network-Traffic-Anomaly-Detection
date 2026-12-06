from flask import Blueprint, jsonify, request
from scapy.all import get_if_list
from .capture import capture

capture_api = Blueprint("capture", __name__, url_prefix="/api/capture")

@capture_api.get("/interfaces")
def interfaces():
    return jsonify(items=get_if_list())

@capture_api.get("/status")
def status():
    return jsonify(capture.status())

@capture_api.post("/start")
def start():
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict) or not isinstance(body.get("interface"), str) or body.get("authorized") is not True:
        return jsonify(error="Select an interface and confirm authorization"), 400
    try:
        capture.start(body["interface"])
        return jsonify(capture.status()), 202
    except ValueError as exc:
        return jsonify(error=str(exc)), 409
    except Exception:
        return jsonify(error="Capture could not start; check driver and permissions"), 503

@capture_api.post("/stop")
def stop():
    try:
        return jsonify(saved_flows=capture.stop(), **capture.status())
    except Exception:
        return jsonify(error="Capture stop or storage failed"), 503

@capture_api.post("/flush")
def flush():
    try:
        with capture.lifecycle:
            return jsonify(saved_flows=capture.flush())
    except Exception:
        return jsonify(error="Storage failed"), 503
