-- Registry schema for TLSBeacon D1.
-- Scope: the format marker, trust profiles and immutable trust versions, immutable policy revisions, the
-- current-policy pointer and
-- endpoint configuration records. No history, status, event, outbox, scheduler, lease, webhook or migration
-- objects are defined here.
-- Run once, by Init, under the setup role. Runtime grants are applied by Init, not by this file.

CREATE SCHEMA tlsbeacon;

-- Exactly one row. Unsupported or missing values are refused by Open; nothing upgrades them.
CREATE TABLE tlsbeacon.registry_format (
    id             smallint PRIMARY KEY CHECK (id = 1),
    format_version integer  NOT NULL
);

CREATE TABLE tlsbeacon.trust_profiles (
    profile_id text PRIMARY KEY CHECK (char_length(profile_id) BETWEEN 1 AND 128)
);

-- Immutable: the runtime role may insert these rows, never update or delete them (see Init).
CREATE TABLE tlsbeacon.trust_versions (
    profile_id      text   NOT NULL REFERENCES tlsbeacon.trust_profiles (profile_id),
    version         text   NOT NULL CHECK (char_length(version) BETWEEN 1 AND 64),
    source_mode     text   NOT NULL CHECK (source_mode IN ('system', 'custom')),
    root_set_sha256 text   NOT NULL CHECK (root_set_sha256 ~ '^[0-9a-f]{64}$'),
    root_set_der    bytea  NOT NULL,
    source_digests  text[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (profile_id, version)
);

-- Immutable: the runtime role may insert these rows, never update or delete them (see Init).
CREATE TABLE tlsbeacon.policy_revisions (
    digest_sha256  text PRIMARY KEY CHECK (digest_sha256 ~ '^[0-9a-f]{64}$'),
    canonical_text text NOT NULL
);

-- Current-policy pointer. An absent row means that no policy is active. It is never read as allow-all or as an
-- empty valid policy. The runtime role may update only digest_sha256 (see Init).
CREATE TABLE tlsbeacon.policy_active (
    id            smallint PRIMARY KEY CHECK (id = 1),
    digest_sha256 text     NOT NULL REFERENCES tlsbeacon.policy_revisions (digest_sha256)
);

-- Immutable revisions: the runtime role may insert these rows, never update, delete or truncate them (see Init).
-- The current revision of a registration is its highest configuration_revision. recorded_at is evaluated inside the
-- writing transaction, after the registration lock is granted (see endpoints.go).
-- Column names follow the validated values of internal/endpoint (display and canonical spellings, kinds, zone, and
-- exact integer nanoseconds). Registration and monitoring IDs are opaque text. Kinds are dns or ip; the IPv4 or IPv6
-- family is derived from the canonical text.
CREATE TABLE tlsbeacon.endpoint_configurations (
    registration_id        text    NOT NULL CHECK (char_length(registration_id) BETWEEN 1 AND 128),
    configuration_revision integer NOT NULL CHECK (configuration_revision >= 1),
    monitoring_id          text    NOT NULL CHECK (char_length(monitoring_id) BETWEEN 1 AND 128),
    label                  text    NOT NULL,
    host_display           text    NOT NULL,
    host_canonical         text    NOT NULL,
    host_kind              text    NOT NULL CHECK (host_kind IN ('dns', 'ip')),
    host_zone              text    NOT NULL DEFAULT '',
    port                   integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
    identity_display       text    NOT NULL,
    identity_canonical     text    NOT NULL,
    identity_kind          text    NOT NULL CHECK (identity_kind IN ('dns', 'ip')),
    trust_profile_id       text    NOT NULL,
    trust_version          text    NOT NULL,
    interval_ns            bigint  NOT NULL CHECK (interval_ns > 0),
    warning_ns             bigint  NOT NULL CHECK (warning_ns > 0),
    critical_ns            bigint  NOT NULL CHECK (critical_ns > 0 AND critical_ns < warning_ns),
    enabled                boolean NOT NULL,
    recorded_at            timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (registration_id, configuration_revision),
    FOREIGN KEY (trust_profile_id, trust_version) REFERENCES tlsbeacon.trust_versions (profile_id, version)
);
