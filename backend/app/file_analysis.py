import csv
import io
import math
from collections import Counter
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory
from flask import Blueprint, request, jsonify
from scapy.all import PcapReader, IP, IPv6, TCP, UDP, ICMP

analysis_api = Blueprint("file_analysis", __name__, url_prefix="/api/files")
MAX_BYTES = 32 * 1024 * 1024
MAX_ROWS = 200000
MAX_FLOWS = 50000
FIELDS = ("source_ip", "destination_ip", "protocol", "source_port", "destination_port", "packets", "bytes_total", "duration_seconds")

def summarize(rows):
    protocols = Counter()
    packets = total_bytes = count = 0
    preview = []
    for row in rows:
        count += 1
        protocols[row["protocol"]] += 1
        packets += row["packets"]
        total_bytes += row["bytes_total"]
        if len(preview) < 100:
            preview.append(row)
    return {"flow_records": count, "packets": packets, "bytes_total": total_bytes,
            "protocols": dict(protocols), "preview": preview, "inference_performed": False}

def csv_rows(raw):
    reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
    if not reader.fieldnames or not set(FIELDS).issubset(reader.fieldnames):
        raise ValueError("CSV must contain: " + ", ".join(FIELDS))
    for index, row in enumerate(reader):
        if index >= MAX_ROWS:
            raise ValueError("CSV row limit exceeded")
        item = {k: row[k] for k in FIELDS}
        for k in ("source_ip", "destination_ip"):
            item[k] = str(ip_address(item[k]))
        item["protocol"] = item["protocol"].strip().upper()
        if item["protocol"] not in {"TCP", "UDP", "ICMP", "ICMPV6", "OTHER"}:
            raise ValueError("Unsupported protocol")
        for k in ("source_port", "destination_port", "packets", "bytes_total"):
            item[k] = int(item[k])
            if not 0 <= item[k] <= (65535 if k.endswith("port") else 2**63-1):
                raise ValueError("Numeric field out of range")
        item["duration_seconds"] = float(item["duration_seconds"])
        if not math.isfinite(item["duration_seconds"]) or item["duration_seconds"] < 0:
            raise ValueError("Invalid duration")
        yield item

def pcap_rows(path):
    flows = {}
    with PcapReader(str(path)) as reader:
        for index, packet in enumerate(reader):
            if index >= MAX_ROWS:
                raise ValueError("Packet limit exceeded")
            ip = packet.getlayer(IP) or packet.getlayer(IPv6)
            if ip is None:
                continue
            transport = packet.getlayer(TCP) or packet.getlayer(UDP)
            protocol = "TCP" if TCP in packet else "UDP" if UDP in packet else "ICMP" if ICMP in packet else "OTHER"
            key = (str(ip.src), str(ip.dst), protocol, int(transport.sport) if transport else 0, int(transport.dport) if transport else 0)
            ts = float(packet.time)
            if not math.isfinite(ts):
                raise ValueError("Invalid packet timestamp")
            if key not in flows and len(flows) >= MAX_FLOWS:
                raise ValueError("Distinct flow limit exceeded")
            v = flows.setdefault(key, [0, 0, ts, ts])
            v[0] += 1
            v[1] += len(bytes(ip))
            v[2] = min(v[2], ts)
            v[3] = max(v[3], ts)
    for key, v in flows.items():
        yield dict(zip(FIELDS, (*key, v[0], v[1], v[3]-v[2])))

@analysis_api.post("/analyze")
def analyze():
    if request.form.get("authorized") != "true":
        return jsonify(error="Confirm authorization to analyze this file"), 400
    upload = request.files.get("file")
    if not upload or not upload.filename:
        return jsonify(error="Select a file"), 400
    suffix = Path(upload.filename).suffix.lower()
    if suffix not in {".csv", ".pcap", ".pcapng"}:
        return jsonify(error="Unsupported file type"), 400
    raw = upload.stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        return jsonify(error="File exceeds 32 MiB"), 413
    if not raw:
        return jsonify(error="Empty file"), 400
    try:
        if suffix == ".csv":
            result = summarize(csv_rows(raw))
        else:
            with TemporaryDirectory() as directory:
                path = Path(directory) / ("capture" + suffix)
                path.write_bytes(raw)
                result = summarize(pcap_rows(path))
        return jsonify(result)
    except (ValueError, UnicodeError, TypeError, KeyError, csv.Error) as exc:
        return jsonify(error=str(exc)), 400
    except Exception:
        return jsonify(error="Unable to parse capture file"), 400
