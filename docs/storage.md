# Storage foundation
SQLite is the local development default. Set DATABASE_URL to a PostgreSQL SQLAlchemy URL for deployment. Tables are initialized on application startup. Current endpoints are read-only and intended for localhost development; authentication is required before exposing them remotely. Sensor ingestion, migrations, retention and model inference remain pending.
