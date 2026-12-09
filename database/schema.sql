-- AMS schema, protocol v2 (end-to-end encrypted).
-- Every statement is idempotent; `php bin/ams migrate` applies it on boot.
-- The server stores only public keys, sealed (encrypted) keys and ciphertext.

CREATE TABLE IF NOT EXISTS users (
    id                  INT UNSIGNED    NOT NULL AUTO_INCREMENT,
    username            VARCHAR(24)     NOT NULL,
    display_name        VARCHAR(48)     NOT NULL,
    auth_hash           VARCHAR(255)    NOT NULL COMMENT 'Argon2id hash of the client-derived auth key; the password never reaches the server',
    kdf_salt            BINARY(16)      NOT NULL,
    kdf_ops             INT UNSIGNED    NOT NULL,
    kdf_mem             INT UNSIGNED    NOT NULL,
    box_public          BINARY(32)      NOT NULL COMMENT 'X25519 public key',
    sign_public         BINARY(32)      NOT NULL COMMENT 'Ed25519 public key',
    identity_ciphertext VARBINARY(255)  NOT NULL COMMENT 'Private keys, encrypted in the browser with a password-derived key',
    created_at          DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uq_users_username (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Private contact discovery: a client looking someone up sends the first byte of
-- SHA-256("ams:discover:v1:" || username) and gets everyone in that bucket back, then
-- matches locally. The server learns one of 256 buckets, not the name.
ALTER TABLE users ADD COLUMN IF NOT EXISTS discovery_bucket TINYINT UNSIGNED
    GENERATED ALWAYS AS (CONV(LEFT(SHA2(CONCAT('ams:discover:v1:', username), 256), 2), 16, 10)) STORED;
ALTER TABLE users ADD KEY IF NOT EXISTS idx_users_discovery (discovery_bucket);

-- Signed random.org batches. Public: this table is the entropy ledger.
CREATE TABLE IF NOT EXISTS entropy_batches (
    serial          BIGINT UNSIGNED NOT NULL,
    random_json     MEDIUMTEXT      NOT NULL COMMENT 'The signed "random" object, byte-for-byte as random.org serialised it',
    signature       TEXT            NOT NULL,
    completion_time VARCHAR(32)     NOT NULL,
    bytes           INT UNSIGNED    NOT NULL,
    chunks          INT UNSIGNED    NOT NULL,
    fetched_at      DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (serial)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS conversations (
    id                INT UNSIGNED NOT NULL AUTO_INCREMENT,
    kind              VARCHAR(8)   NOT NULL,
    title             VARCHAR(64)  NULL,
    direct_key        VARCHAR(32)  NULL,
    created_by        INT UNSIGNED NOT NULL,
    current_epoch     INT UNSIGNED NOT NULL DEFAULT 1,
    rotation_required TINYINT(1)   NOT NULL DEFAULT 0,
    created_at        DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uq_conversations_direct (direct_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- A conversation key lives for one epoch. Membership changes start a new epoch
-- with a brand-new key, so people who leave cannot read what comes next and
-- people who join cannot read what came before.
CREATE TABLE IF NOT EXISTS conversation_epochs (
    conversation_id INT UNSIGNED      NOT NULL,
    epoch           INT UNSIGNED      NOT NULL,
    key_source      VARCHAR(40)       NOT NULL,
    entropy_serial  BIGINT UNSIGNED   NULL,
    entropy_index   SMALLINT UNSIGNED NULL,
    created_by      INT UNSIGNED      NOT NULL,
    created_at      DATETIME(3)       NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (conversation_id, epoch),
    UNIQUE KEY uq_epochs_entropy (entropy_serial, entropy_index),
    CONSTRAINT fk_epochs_conversation FOREIGN KEY (conversation_id) REFERENCES conversations (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS conversation_members (
    conversation_id      INT UNSIGNED    NOT NULL,
    user_id              INT UNSIGNED    NOT NULL,
    role                 VARCHAR(8)      NOT NULL DEFAULT 'member',
    joined_epoch         INT UNSIGNED    NOT NULL DEFAULT 1,
    last_read_message_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
    joined_at            DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (conversation_id, user_id),
    KEY idx_members_user (user_id),
    CONSTRAINT fk_members_conversation FOREIGN KEY (conversation_id) REFERENCES conversations (id) ON DELETE CASCADE,
    CONSTRAINT fk_members_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Each epoch key, sealed (crypto_box_seal) separately to each member's X25519 key.
CREATE TABLE IF NOT EXISTS conversation_keys (
    conversation_id INT UNSIGNED  NOT NULL,
    epoch           INT UNSIGNED  NOT NULL,
    user_id         INT UNSIGNED  NOT NULL,
    sealed_key      VARBINARY(96) NOT NULL,
    PRIMARY KEY (conversation_id, epoch, user_id),
    KEY idx_keys_user (user_id),
    CONSTRAINT fk_keys_conversation FOREIGN KEY (conversation_id) REFERENCES conversations (id) ON DELETE CASCADE,
    CONSTRAINT fk_keys_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Messages: client-side ciphertext plus an Ed25519 signature the server verifies.
-- `counter` is the sender's position within the epoch (1, 2, 3...). It is part of the
-- authenticated data, so a replayed or reordered message does not decrypt.
CREATE TABLE IF NOT EXISTS messages (
    id              BIGINT UNSIGNED  NOT NULL AUTO_INCREMENT,
    conversation_id INT UNSIGNED     NOT NULL,
    epoch           INT UNSIGNED     NOT NULL,
    sender_id       INT UNSIGNED     NOT NULL,
    version         TINYINT UNSIGNED NOT NULL DEFAULT 2 COMMENT 'Envelope format; 2 predates counters',
    counter         INT UNSIGNED     NOT NULL DEFAULT 0,
    nonce           BINARY(24)       NOT NULL,
    ciphertext      MEDIUMBLOB       NOT NULL,
    signature       BINARY(64)       NOT NULL,
    created_at      DATETIME(3)      NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    KEY idx_messages_conversation (conversation_id, id),
    UNIQUE KEY uq_messages_counter (conversation_id, epoch, sender_id, counter),
    CONSTRAINT fk_messages_conversation FOREIGN KEY (conversation_id) REFERENCES conversations (id) ON DELETE CASCADE,
    CONSTRAINT fk_messages_sender FOREIGN KEY (sender_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Upgrade a database created before counters existed. Old rows keep version 2 and get
-- counters by insertion order so the unique key holds; clients still decrypt them with
-- the old associated data.
ALTER TABLE messages ADD COLUMN IF NOT EXISTS version TINYINT UNSIGNED NOT NULL DEFAULT 2 AFTER sender_id;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS counter INT UNSIGNED NOT NULL DEFAULT 0 AFTER version;
UPDATE messages m
  JOIN (SELECT id, ROW_NUMBER() OVER (PARTITION BY conversation_id, epoch, sender_id ORDER BY id) AS n FROM messages) t ON t.id = m.id
  SET m.counter = t.n
  WHERE m.counter = 0;
ALTER TABLE messages ADD UNIQUE KEY IF NOT EXISTS uq_messages_counter (conversation_id, epoch, sender_id, counter);

-- Encrypted file blobs live on disk (storage/attachments); this is their index.
CREATE TABLE IF NOT EXISTS attachments (
    id              CHAR(32)     NOT NULL,
    conversation_id INT UNSIGNED NOT NULL,
    uploader_id     INT UNSIGNED NOT NULL,
    bytes           INT UNSIGNED NOT NULL,
    created_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    KEY idx_attachments_conversation (conversation_id),
    CONSTRAINT fk_attachments_conversation FOREIGN KEY (conversation_id) REFERENCES conversations (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS passkeys (
    id               INT UNSIGNED   NOT NULL AUTO_INCREMENT,
    user_id          INT UNSIGNED   NOT NULL,
    credential_id    VARBINARY(255) NOT NULL,
    public_key       TEXT           NOT NULL,
    sign_count       INT UNSIGNED   NOT NULL DEFAULT 0,
    label            VARCHAR(64)    NOT NULL,
    wrapped_identity VARBINARY(255) NULL COMMENT 'Private keys encrypted with a key from the WebAuthn PRF extension',
    created_at       DATETIME(3)    NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    last_used_at     DATETIME(3)    NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_passkeys_credential (credential_id),
    KEY idx_passkeys_user (user_id),
    CONSTRAINT fk_passkeys_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- MLS (protocol 'mls'): the server is a delivery service. It stores devices, their
-- unused key packages, pending welcomes, and opaque commits and messages. It orders
-- commits per conversation (current_epoch) and never sees group secrets.
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS protocol VARCHAR(8) NOT NULL DEFAULT 'v3' AFTER kind;
-- A v3 conversation migrated to MLS keeps its v3 epochs: 1..v3_epochs are v3, later ones are MLS.
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS v3_epochs INT UNSIGNED NOT NULL DEFAULT 0 AFTER protocol;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS kind VARCHAR(8) NOT NULL DEFAULT 'message' AFTER counter;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS device_id INT UNSIGNED NULL AFTER sender_id;
-- 'mls:<32 hex group id>' for the first epoch of an MLS conversation.
ALTER TABLE conversation_epochs MODIFY key_source VARCHAR(40) NOT NULL;
-- MLS rows are one opaque MlsMessage blob in `ciphertext`; nonce and signature live inside it.
ALTER TABLE messages MODIFY nonce BINARY(24) NULL;
ALTER TABLE messages MODIFY signature BINARY(64) NULL;
-- Sealed sender: an MLS message posted without a session. The server knows the group it
-- belongs to but not which member sent it, so sender_id and device_id stay NULL. The tag is
-- an HMAC under the epoch's delivery key; it proves membership and blocks replays.
ALTER TABLE messages MODIFY sender_id INT UNSIGNED NULL;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS sealed_tag BINARY(32) NULL AFTER signature;
ALTER TABLE messages ADD UNIQUE KEY IF NOT EXISTS uq_messages_sealed (conversation_id, sealed_tag);
-- Derived by members from the MLS exporter for that epoch and registered by the first one
-- to reach it. Verifies sealed tags; says nothing about message keys. Superseded by
-- conversation_delivery_keys below; kept so older rows can be copied there.
ALTER TABLE conversation_epochs ADD COLUMN IF NOT EXISTS delivery_key BINARY(32) NULL AFTER key_source;

-- Candidate delivery keys for an epoch. Honest members all derive the same bytes, so
-- normally there is one; a member who registers something else adds a candidate instead
-- of blocking everyone's sealed posts. Who registered which key is not stored.
CREATE TABLE IF NOT EXISTS conversation_delivery_keys (
    conversation_id INT UNSIGNED NOT NULL,
    epoch           INT UNSIGNED NOT NULL,
    delivery_key    BINARY(32)   NOT NULL,
    PRIMARY KEY (conversation_id, epoch, delivery_key),
    CONSTRAINT fk_delivery_keys_epoch FOREIGN KEY (conversation_id, epoch) REFERENCES conversation_epochs (conversation_id, epoch) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
INSERT IGNORE INTO conversation_delivery_keys (conversation_id, epoch, delivery_key)
    SELECT conversation_id, epoch, delivery_key FROM conversation_epochs WHERE delivery_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS devices (
    id                     INT UNSIGNED NOT NULL AUTO_INCREMENT,
    user_id                INT UNSIGNED NOT NULL,
    device_id              CHAR(32)     NOT NULL COMMENT 'Chosen by the client; random',
    label                  VARCHAR(64)  NOT NULL,
    mls_signature_public   BINARY(32)   NOT NULL COMMENT 'Ed25519 key of the MLS credential, generated inside ams-core',
    registration_signature BINARY(64)   NOT NULL COMMENT 'Identity Ed25519 signature over the device binding',
    created_at             DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    last_seen_at           DATETIME(3)  NULL,
    revoked_at             DATETIME(3)  NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_devices_user_device (user_id, device_id),
    CONSTRAINT fk_devices_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS key_packages (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    device_id   INT UNSIGNED    NOT NULL,
    key_package MEDIUMBLOB      NOT NULL,
    claimed_by  INT UNSIGNED    NULL,
    claimed_at  DATETIME(3)     NULL,
    created_at  DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    KEY idx_key_packages_device (device_id, claimed_at),
    CONSTRAINT fk_key_packages_device FOREIGN KEY (device_id) REFERENCES devices (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS mls_welcomes (
    conversation_id INT UNSIGNED NOT NULL,
    device_id       INT UNSIGNED NOT NULL,
    epoch           INT UNSIGNED NOT NULL,
    welcome         MEDIUMBLOB   NOT NULL,
    created_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (conversation_id, device_id),
    CONSTRAINT fk_welcomes_conversation FOREIGN KEY (conversation_id) REFERENCES conversations (id) ON DELETE CASCADE,
    CONSTRAINT fk_welcomes_device FOREIGN KEY (device_id) REFERENCES devices (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Which devices sit in which MLS group tree. The server cannot read the tree, so it
-- keeps its own ledger from the welcomes it delivered and the removals clients report.
-- A device that is revoked, or whose owner left, is "stale" until a member commits
-- its removal; messages are refused until then, like rotation_required for v3.
CREATE TABLE IF NOT EXISTS conversation_devices (
    conversation_id INT UNSIGNED NOT NULL,
    device_id       INT UNSIGNED NOT NULL,
    joined_epoch    INT UNSIGNED NOT NULL,
    removed_epoch   INT UNSIGNED NULL,
    PRIMARY KEY (conversation_id, device_id),
    KEY idx_conversation_devices_device (device_id),
    CONSTRAINT fk_conversation_devices_conversation FOREIGN KEY (conversation_id) REFERENCES conversations (id) ON DELETE CASCADE,
    CONSTRAINT fk_conversation_devices_device FOREIGN KEY (device_id) REFERENCES devices (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Encrypted history handed from one of a person's devices to another. The blob is
-- sealed to the account's X25519 key in the browser; the server only routes it.
CREATE TABLE IF NOT EXISTS device_sync (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    to_device       INT UNSIGNED    NOT NULL,
    from_device     INT UNSIGNED    NOT NULL,
    conversation_id INT UNSIGNED    NOT NULL,
    payload         MEDIUMBLOB      NOT NULL,
    created_at      DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    KEY idx_device_sync_to (to_device),
    CONSTRAINT fk_device_sync_to FOREIGN KEY (to_device) REFERENCES devices (id) ON DELETE CASCADE,
    CONSTRAINT fk_device_sync_from FOREIGN KEY (from_device) REFERENCES devices (id) ON DELETE CASCADE,
    CONSTRAINT fk_device_sync_conversation FOREIGN KEY (conversation_id) REFERENCES conversations (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Key transparency: an append-only Merkle log (RFC 9162) of every public-key binding.
CREATE TABLE IF NOT EXISTS transparency_log (
    idx        BIGINT UNSIGNED NOT NULL,
    leaf_hash  BINARY(32)      NOT NULL,
    payload    TEXT            NOT NULL,
    user_id    INT UNSIGNED    NOT NULL,
    created_at DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (idx),
    KEY idx_log_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Cosignatures from independent witnesses (see src/Transparency/Witness.php).
CREATE TABLE IF NOT EXISTS transparency_cosignatures (
    witness_public BINARY(32)      NOT NULL,
    tree_size      BIGINT UNSIGNED NOT NULL,
    root_hash      BINARY(32)      NOT NULL,
    signature      BINARY(64)      NOT NULL,
    created_at     DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (witness_public, tree_size)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Other AMS servers this one has talked to. The log key is pinned on first contact and
-- the latest verified head kept, so a remote log can only ever extend what it showed.
CREATE TABLE IF NOT EXISTS federation_peers (
    host            VARCHAR(253) NOT NULL PRIMARY KEY,
    log_public_key  VARBINARY(32) NOT NULL,
    tree_size       BIGINT UNSIGNED NOT NULL DEFAULT 0,
    root_hash       CHAR(64) NULL,
    first_seen_at   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    last_seen_at    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- How far this server has read each peer's log, leaf by leaf (log_frontier holds the
-- 32-byte roots of the compact range), so a lookup can tell whether the peer served
-- every entry about a user rather than a chosen few.
ALTER TABLE federation_peers ADD COLUMN IF NOT EXISTS log_scanned BIGINT UNSIGNED NOT NULL DEFAULT 0;
ALTER TABLE federation_peers ADD COLUMN IF NOT EXISTS log_frontier VARBINARY(2048) NOT NULL DEFAULT '';

-- The peer's log witnesses (concatenated 32-byte Ed25519 keys), pinned from its server
-- document. The set may only grow: a document that drops a pinned witness is refused.
ALTER TABLE federation_peers ADD COLUMN IF NOT EXISTS witness_keys VARBINARY(2048) NOT NULL DEFAULT '';

-- Per peer and username: how many of the leaves read so far name that user, and the last.
CREATE TABLE IF NOT EXISTS federation_remote_users (
    host        VARCHAR(253)    NOT NULL,
    username    VARBINARY(64)   NOT NULL,
    entries     INT UNSIGNED    NOT NULL,
    last_index  BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (host, username),
    CONSTRAINT fk_remote_users_peer FOREIGN KEY (host) REFERENCES federation_peers (host) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Account recovery. The browser derives two keys from a random recovery code it shows the
-- user once: one proves possession to the server, the other wraps the identity. The server
-- holds a hash of the first and the ciphertext under the second, and can open neither.
CREATE TABLE IF NOT EXISTS recovery_keys (
    user_id          INT UNSIGNED   NOT NULL PRIMARY KEY,
    auth_hash        BINARY(32)     NOT NULL COMMENT 'SHA-256 of the client-derived recovery auth key',
    wrapped_identity VARBINARY(255) NOT NULL COMMENT 'Private keys, encrypted in the browser under the recovery wrap key',
    created_at       DATETIME(3)    NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    CONSTRAINT fk_recovery_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Cross-server conversations. A conversation lives on the server of whoever created it
-- (the origin); every other server with a member keeps a mirror row that points back at
-- it. Members who live elsewhere are listed here with the keys their home log vouched for.
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS origin_host VARCHAR(253) NULL AFTER created_by;
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS origin_id INT UNSIGNED NULL AFTER origin_host;
ALTER TABLE conversations ADD UNIQUE KEY IF NOT EXISTS uq_conversations_origin (origin_host, origin_id);
ALTER TABLE messages ADD COLUMN IF NOT EXISTS sender_address VARCHAR(253) NULL AFTER device_id;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS origin_message_id INT UNSIGNED NULL AFTER sender_address;
ALTER TABLE messages ADD UNIQUE KEY IF NOT EXISTS uq_messages_origin (conversation_id, origin_message_id);

CREATE TABLE IF NOT EXISTS conversation_remote_members (
    conversation_id INT UNSIGNED NOT NULL,
    address         VARCHAR(253) NOT NULL COMMENT 'username@host',
    host            VARCHAR(253) NOT NULL,
    username        VARCHAR(24)  NOT NULL,
    display_name    VARCHAR(48)  NOT NULL,
    box_public      BINARY(32)   NOT NULL,
    sign_public     BINARY(32)   NOT NULL,
    joined_epoch    INT UNSIGNED NOT NULL,
    verified_at     DATETIME(3)  NULL COMMENT 'when this server last proved the keys against the member''s home log',
    created_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (conversation_id, address),
    KEY idx_remote_members_host (host),
    CONSTRAINT fk_remote_members_conversation FOREIGN KEY (conversation_id) REFERENCES conversations (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Devices of remote members that are in an MLS tree hosted here. The origin needs them
-- to know which leaves a commit may drop once their home server reports one revoked.
CREATE TABLE IF NOT EXISTS conversation_remote_devices (
    conversation_id INT UNSIGNED NOT NULL,
    address         VARCHAR(253) NOT NULL,
    device_id       CHAR(32)     NOT NULL,
    joined_epoch    INT UNSIGNED NOT NULL,
    removed_epoch   INT UNSIGNED NULL,
    revoked_at      DATETIME(3)  NULL,
    PRIMARY KEY (conversation_id, address, device_id),
    CONSTRAINT fk_remote_devices_conversation FOREIGN KEY (conversation_id) REFERENCES conversations (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Signed server-to-server deliveries that did not get through yet. Delivered in order per
-- host, so a message never overtakes the welcome or commit it depends on.
CREATE TABLE IF NOT EXISTS federation_outbox (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    from_host       VARCHAR(253)    NOT NULL COMMENT 'the server identity that signs the delivery',
    host            VARCHAR(253)    NOT NULL,
    path            VARCHAR(255)    NOT NULL,
    body            MEDIUMTEXT      NOT NULL,
    attempts        INT UNSIGNED    NOT NULL DEFAULT 0,
    last_error      TEXT            NULL,
    next_attempt_at DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    created_at      DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    KEY idx_outbox_host (from_host, host, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Outbox rows are ordered per stream (one per destination and conversation), so a
-- conversation stuck on one peer does not hold back the others.
ALTER TABLE federation_outbox ADD COLUMN IF NOT EXISTS stream VARCHAR(300) NOT NULL DEFAULT '' AFTER host;
ALTER TABLE federation_outbox ADD KEY IF NOT EXISTS idx_outbox_stream (from_host, stream, id);
-- Why a remote member's keys could not be proven against their own log, if they could not.
ALTER TABLE conversation_remote_members ADD COLUMN IF NOT EXISTS verify_error VARCHAR(255) NULL AFTER verified_at;
ALTER TABLE conversation_remote_members ADD COLUMN IF NOT EXISTS verify_attempted_at DATETIME(3) NULL AFTER verify_error;

-- Communities: a named set of people with roles, holding MLS groups and broadcast
-- channels. Membership is metadata the server already sees for each conversation; the
-- conversations themselves stay end-to-end encrypted.
CREATE TABLE IF NOT EXISTS communities (
    id         INT UNSIGNED NOT NULL AUTO_INCREMENT,
    title      VARCHAR(64)  NOT NULL,
    created_by INT UNSIGNED NOT NULL,
    created_at DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT fk_communities_creator FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS community_members (
    community_id INT UNSIGNED NOT NULL,
    user_id      INT UNSIGNED NOT NULL,
    role         VARCHAR(8)   NOT NULL DEFAULT 'member',
    joined_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (community_id, user_id),
    KEY idx_community_members_user (user_id),
    CONSTRAINT fk_community_members_community FOREIGN KEY (community_id) REFERENCES communities (id) ON DELETE CASCADE,
    CONSTRAINT fk_community_members_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- A conversation can belong to a community; a broadcast one is a channel where only the
-- community's owner and admins post (enforced by every member's client, see PROTOCOL §12).
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS community_id INT UNSIGNED NULL AFTER origin_id;
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS broadcast TINYINT(1) NOT NULL DEFAULT 0 AFTER community_id;
ALTER TABLE conversations ADD KEY IF NOT EXISTS idx_conversations_community (community_id);

-- Per-account settings sealed in the browser (folders so far). The server keeps an
-- opaque, padded blob and a version for compare-and-set; it never sees the contents.
CREATE TABLE IF NOT EXISTS account_blobs (
    user_id    INT UNSIGNED NOT NULL,
    name       VARCHAR(32)  NOT NULL,
    version    INT UNSIGNED NOT NULL,
    sealed     MEDIUMBLOB   NOT NULL,
    updated_at DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (user_id, name),
    CONSTRAINT fk_account_blobs_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Large files are uploaded in sealed chunks, so a transfer can resume. `chunks` is NULL
-- for single-blob attachments; a chunked one is readable only once `complete` is set.
ALTER TABLE attachments ADD COLUMN IF NOT EXISTS chunks INT UNSIGNED NULL AFTER bytes;
ALTER TABLE attachments ADD COLUMN IF NOT EXISTS complete TINYINT(1) NOT NULL DEFAULT 1 AFTER chunks;
CREATE TABLE IF NOT EXISTS attachment_chunks (
    attachment_id CHAR(32)     NOT NULL,
    idx           INT UNSIGNED NOT NULL,
    bytes         INT UNSIGNED NOT NULL,
    PRIMARY KEY (attachment_id, idx),
    CONSTRAINT fk_attachment_chunks_attachment FOREIGN KEY (attachment_id) REFERENCES attachments (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- The random id a client picks for a new MLS conversation and binds its group to (see
-- core/src/mls.rs, BINDING_EXTENSION). Not secret. NULL for conversations created before
-- it. A mirror keeps the origin's uid; uniqueness is enforced among local conversations.
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS conversation_uid CHAR(32) NULL AFTER origin_id;
ALTER TABLE conversations ADD KEY IF NOT EXISTS idx_conversations_uid (conversation_uid);
