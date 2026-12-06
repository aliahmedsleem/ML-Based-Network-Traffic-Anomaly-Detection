import argparse
import os
import time
import sys
from pathlib import Path
from threading import Lock
from urllib.parse import urlparse
import requests
from scapy.all import AsyncSniffer, get_if_list

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.features import packet_features

def run():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--sensor-id", required=True, type=int)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--authorized", action="store_true")
    args = parser.parse_args()
    url = urlparse(args.server)
    if not args.authorized or url.scheme != "https" or not url.hostname or url.username or url.password:
        parser.error("Authorized monitoring and an HTTPS server are required")
    token = os.environ.get("NETGUARD_SENSOR_TOKEN")
    if not token or args.interface not in get_if_list():
        parser.error("Set NETGUARD_SENSOR_TOKEN and select a valid interface")
    lock = Lock()
    flows = {}
    def packet(p):
        result = packet_features(p)
        if result is None:
            return
        key, size = result
        now = time.monotonic()
        with lock:
            if key not in flows and len(flows) >= 10000:
                return
            v = flows.setdefault(key, [0, 0, now, now])
            v[0] += 1
            v[1] += size
            v[3] = now
    sniffer = AsyncSniffer(iface=args.interface, store=False, prn=packet)
    endpoint = args.server.rstrip("/") + f"/api/sensors/{args.sensor_id}/ingest"
    fields = ("source_ip","destination_ip","protocol","source_port","destination_port","packets","bytes_total","duration_seconds")
    sniffer.start()
    try:
        with requests.Session() as session:
            while True:
                time.sleep(5)
                if not sniffer.running:
                    raise RuntimeError("Capture stopped; check interface and permissions")
                with lock:
                    batch = [dict(zip(fields, (*k,v[0],v[1],v[3]-v[2]))) for k,v in flows.items()]
                    flows.clear()
                for offset in range(0, max(1,len(batch)), 500):
                    try:
                        response = session.post(endpoint, headers={"Authorization":"Bearer "+token}, json={"schema":"directional-ip-v1","flows":batch[offset:offset+500]}, timeout=15, allow_redirects=False)
                        if response.status_code in (401,403):
                            raise RuntimeError("Sensor credentials rejected")
                        if response.status_code != 200:
                            print("Batch not confirmed:", response.status_code, flush=True)
                    except requests.RequestException:
                        print("Delivery failed; batch discarded to avoid duplicate retry", flush=True)
    except KeyboardInterrupt:
        pass
    finally:
        if sniffer.running:
            sniffer.stop()

if __name__ == "__main__":
    run()
