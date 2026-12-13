-- One inert handoff receipt per installation. The original intent, pause flags,
-- retry windows and successful record identities are part of the exact source.
CREATE TABLE app.ddns_import (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    source_sha256 bytea NOT NULL CHECK (octet_length(source_sha256) = 32),
    revision bigint NOT NULL CHECK (revision BETWEEN 1 AND 4294967295),
    document bytea NOT NULL CHECK (octet_length(document) BETWEEN 1 AND 1048576),
    zone_bindings bytea NOT NULL CHECK (octet_length(zone_bindings) BETWEEN 2 AND 1048576),
    CHECK (sha256(document) = source_sha256)
);
