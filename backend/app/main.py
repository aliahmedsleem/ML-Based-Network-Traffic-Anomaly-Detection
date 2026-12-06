from flask import Flask, jsonify

def create_app():
    app = Flask(__name__)

    @app.get("/api/health")
    def health():
        return jsonify(status="ok", service="network-anomaly-detection")

    @app.get("/api/capabilities")
    def capabilities():
        return jsonify(
            planned_sources=["local", "lan_sensor", "pcap", "csv"],
            capture_ready=False,
            models_ready=False,
        )

    return app

app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000)
