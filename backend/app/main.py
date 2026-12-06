from flask import Flask, jsonify
from .database import initialize
from .records import records
from .capture_api import capture_api
from .file_analysis import analysis_api
from .ml_api import ml_api
from .sensor_api import sensor_api
from .analytics import analytics_api
from .auth import auth_api, configure_auth
from .security import security_api
from .alert_review import alert_api
from .report_api import report_api
from .settings_api import settings_api

def create_app():
    app = Flask(__name__)
    configure_auth(app)
    app.register_blueprint(auth_api)
    app.register_blueprint(security_api)
    app.register_blueprint(alert_api)
    app.register_blueprint(report_api)
    app.register_blueprint(settings_api)
    initialize()
    app.register_blueprint(records)
    app.register_blueprint(capture_api)
    app.register_blueprint(analysis_api)
    app.register_blueprint(ml_api)
    app.register_blueprint(sensor_api)
    app.register_blueprint(analytics_api)
    app.config['MAX_CONTENT_LENGTH'] = 34 * 1024 * 1024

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
