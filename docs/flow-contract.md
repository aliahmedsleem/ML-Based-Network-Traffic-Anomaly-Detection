# Flow contracts
directional-ip-v1: unidirectional five-tuple aggregation, IP-layer byte lengths, seconds between first and last packet. Local capture and sensor use periodic windows; offline PCAP currently aggregates over the entire file, so window semantics still differ.
cic-forward-v1: CICFlowMeter forward packet counts and forward lengths, bidirectional flow duration converted from microseconds to seconds. Baseline model is offline-only.
Never infer compatibility from column names alone. The contract helper rejects mismatched schema identifiers; it is not yet an inference engine. Existing database records are not retroactively assigned provenance.
Database startup creates indexes on existing tables using checkfirst; this is not a full migration system. SQLite WAL is enabled for local concurrency. Large production index builds should be scheduled separately.
