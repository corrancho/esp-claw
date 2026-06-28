/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cap_secure_mesh.h"
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* MQTT topics. The personal mailbox is "claw/node/<node_id>". */
#define CAP_SECURE_MESH_TOPIC_ANNOUNCE     "claw/announce"
#define CAP_SECURE_MESH_TOPIC_NODE_PREFIX  "claw/node/"

#define CAP_SECURE_MESH_MAX_PEERS_DEFAULT      32
/* Address-book hash-table bucket count. node_id is hex of a SHA-256 digest, so
 * its leading byte is already uniform: the first hex byte (0..255) indexes the
 * bucket directly, no secondary hashing. */
#define CAP_SECURE_MESH_HASH_BUCKETS           256
#define CAP_SECURE_MESH_ANNOUNCE_INTERVAL_MS   60000
#define CAP_SECURE_MESH_TASK_STACK_DEFAULT     4096
#define CAP_SECURE_MESH_TASK_PRIORITY_DEFAULT  4

/* ── Address book (cap_secure_mesh_store.c) ──────────────────────────── */

esp_err_t cap_secure_mesh_store_init(uint16_t max_peers);
void      cap_secure_mesh_store_deinit(void);

/**
 * Insert or refresh a peer. node_id/public_key must be NUL-terminated hex of
 * the documented lengths; both are copied. last_seen is recorded.
 */
esp_err_t cap_secure_mesh_store_upsert(const char *node_id, const char *public_key, int64_t now_ms);

size_t cap_secure_mesh_store_count(void);
size_t cap_secure_mesh_store_list(cap_secure_mesh_peer_t *out, size_t max);

/**
 * Look up a peer's public key by node_id. Copies the 130-hex key (+NUL) into
 * @p out. Returns ESP_OK when found, ESP_ERR_NOT_FOUND otherwise.
 */
esp_err_t cap_secure_mesh_store_get_pubkey(const char *node_id, char *out, size_t out_cap);

/**
 * Read a peer's cached AES-256 session key. Returns ESP_OK and copies 32 bytes
 * into @p out (out_cap >= 32) when the key has been derived for this peer,
 * ESP_ERR_NOT_FOUND when the peer is unknown or its key is not yet cached.
 */
esp_err_t cap_secure_mesh_store_get_aeskey(const char *node_id, uint8_t *out, size_t out_cap);

/**
 * Store a peer's derived AES-256 session key (32 bytes) and mark it ready.
 * Returns ESP_ERR_NOT_FOUND when the peer is not in the address book.
 */
esp_err_t cap_secure_mesh_store_set_aeskey(const char *node_id, const uint8_t *key, size_t key_len);

/* ── Announce verification (cap_secure_mesh.c) ───────────────────────── */

/**
 * Validate an announce: confirm the public key is a 65-byte uncompressed
 * P-256 point (0x04 prefix) and that SHA-256(public_key) == node_id.
 *
 * @return true when the announce binds the claimed node_id to its key.
 */
bool cap_secure_mesh_verify_announce(const char *id_hex, const char *pk_hex);

/* ── Signed messaging (cap_secure_mesh.c) ────────────────────────────── */

/* Message envelope. The canonical signed string is, with '|' separators:
 *     v|from|to|ts|nonce|body
 * Both sender and receiver build this identical string from the typed fields;
 * the body is last so it may contain any character without shifting field
 * boundaries (v is numeric, from/to are 64-hex, ts numeric, nonce hex). */
#define CAP_SECURE_MESH_MSG_VERSION   1   /* v1: clear-text body (legacy) */
#define CAP_SECURE_MESH_MSG_VERSION_ENC 2 /* v2: AES-256-GCM encrypted body */
#define CAP_SECURE_MESH_NONCE_BYTES   16
#define CAP_SECURE_MESH_NONCE_HEX_LEN (CAP_SECURE_MESH_NONCE_BYTES * 2)

/* ── Layer 3 confidentiality (v2) ────────────────────────────────────────
 * Per-peer AES-256 key = HKDF-SHA256(ECDH(our_priv, peer_pub)). The body is
 * sealed with AES-256-GCM under a fresh 12-byte IV per message; the 16-byte GCM
 * tag is appended to the ciphertext inside the signed "body_cifrado" field so
 * the signature covers it. Canonical v2 string: v|from|to|ts|nonce|iv|enc_body */
#define CAP_SECURE_MESH_AES_KEY_LEN   32
#define CAP_SECURE_MESH_GCM_IV_LEN    12
#define CAP_SECURE_MESH_GCM_IV_HEX_LEN (CAP_SECURE_MESH_GCM_IV_LEN * 2)
#define CAP_SECURE_MESH_GCM_TAG_LEN   16
#define CAP_SECURE_MESH_HKDF_INFO     "claw-mesh/v2/aes-256-gcm"
/* Acceptable clock skew for ts (seconds): a message whose sender timestamp is
 * more than this away from local NTP time is rejected. Same value bounds how
 * long a nonce is remembered for anti-replay. */
#define CAP_SECURE_MESH_TS_WINDOW_S   60
/* Distinct in-window nonces tracked in RAM for anti-replay. A small mesh never
 * approaches this in one window; a full cache is treated as a flood and the
 * message is rejected (fail-safe). */
#define CAP_SECURE_MESH_NONCE_CACHE_MAX 32
/* Number of recent conversation entries kept in RAM. */
#define CAP_SECURE_MESH_RECENT_MAX    16

/**
 * Record a conversation entry into the recent ring (newest overwrites oldest).
 * @p preview is copied and truncated to CAP_SECURE_MESH_PREVIEW_LEN.
 */
void cap_secure_mesh_recent_add(const char *peer_node_id, uint8_t dir,
                                int64_t ts, const char *preview);

#ifdef __cplusplus
}
#endif
