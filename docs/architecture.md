# Architecture
Local capture and authorized LAN sensors, PCAP imports and CSV imports feed a shared flow schema. Training and inference must use identical feature definitions. Flask exposes analysis results to a React dashboard. PostgreSQL persistence and authenticated sensor ingestion are planned. Capture and inference are not implemented in this initial scaffold.
