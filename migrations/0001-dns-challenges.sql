CREATE TABLE app.dns_challenges (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
    zone_id text COLLATE "C" NOT NULL CHECK (zone_id ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
    zone_name text COLLATE "C" NOT NULL CHECK (char_length(zone_name) BETWEEN 1 AND 253),
    owner_name text COLLATE "C" NOT NULL CHECK (char_length(owner_name) BETWEEN 1 AND 253),
    txt_value text COLLATE "C" NOT NULL CHECK (txt_value ~ '^[ -~]{1,255}$'),
    state text COLLATE "C" NOT NULL CHECK (state IN ('attached', 'cleaning', 'cleaned')),
    UNIQUE (id, zone_id, zone_name, owner_name, txt_value)
);

CREATE INDEX dns_challenge_live_records ON app.dns_challenges
    (zone_id, zone_name, owner_name, txt_value)
    WHERE state IN ('attached', 'cleaning');

CREATE TABLE app.dns_challenge_records (
    zone_id text COLLATE "C" NOT NULL,
    zone_name text COLLATE "C" NOT NULL,
    owner_name text COLLATE "C" NOT NULL,
    txt_value text COLLATE "C" NOT NULL,
    operation_id text COLLATE "C" NOT NULL,
    ref_count bigint NOT NULL CHECK (ref_count >= 0),
    state text COLLATE "C" NOT NULL CHECK (state IN ('pending', 'owned', 'existing')),
    CHECK (ref_count > 0 OR state <> 'existing'),
    PRIMARY KEY (zone_id, zone_name, owner_name, txt_value),
    FOREIGN KEY (operation_id, zone_id, zone_name, owner_name, txt_value)
        REFERENCES app.dns_challenges (id, zone_id, zone_name, owner_name, txt_value)
);
