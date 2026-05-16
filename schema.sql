-- schema.sql
-- Run once to initialize the database.
-- InnoDB gives us ACID transactions and foreign key support.
-- utf8mb4 is the correct full-Unicode charset (utf8 in MySQL is a misnomer — it only goes to 3 bytes).

CREATE DATABASE IF NOT EXISTS secureauth
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE secureauth;

CREATE TABLE IF NOT EXISTS users (
    -- UNSIGNED INT is 4 bytes, supports ~4 billion rows — plenty for this system.
    -- AUTO_INCREMENT means MySQL manages the PK; we never insert an id manually.
    id            INT UNSIGNED    NOT NULL AUTO_INCREMENT,

    -- 50-char limit on username is a UX/storage choice.
    -- UNIQUE enforces the business rule at the database level — not just the app layer.
    username      VARCHAR(50)     NOT NULL,

    -- BCrypt output is always exactly 60 chars. VARCHAR(255) gives headroom
    -- if you ever switch to Argon2 (which produces longer hashes).
    password_hash VARCHAR(255)    NOT NULL,

    -- Audit trail. DEFAULT CURRENT_TIMESTAMP = the DB sets this, not PHP.
    -- This prevents clock-skew bugs between app server and DB server.
    created_at    TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (id),
    UNIQUE KEY uq_username (username)

) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;