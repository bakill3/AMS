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
    key_source      VARCHAR(16)       NOT NULL,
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
