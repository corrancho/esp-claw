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

/* ── Announce verification (cap_secure_mesh.c) ───────────────────────── */

/**
 * Validate an announce: confirm the public key is a 65-byte uncompressed
 * P-256 point (0x04 prefix) and that SHA-256(public_key) == node_id.
 *
 * @return true when the announce binds the claimed node_id to its key.
 */
bool cap_secure_mesh_verify_announce(const char *id_hex, const char *pk_hex);

#ifdef __cplusplus
}
#endif
