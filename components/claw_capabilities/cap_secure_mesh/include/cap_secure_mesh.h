/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "freertos/FreeRTOS.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 32-byte node_id rendered as hex (SHA-256 of the public key). */
#define CAP_SECURE_MESH_NODE_ID_HEX_LEN 64
/* 65-byte uncompressed P-256 public key rendered as hex. */
#define CAP_SECURE_MESH_PUBKEY_HEX_LEN 130

/**
 * @brief Configuration for the secure-mesh background service.
 *
 * All string fields are copied internally; callers may free their buffers
 * after cap_secure_mesh_init() returns.
 */
typedef struct {
    const char *broker_uri;          /*!< e.g. "mqtt://192.168.1.10:1883". When NULL/empty the
                                          service initialises but stays idle (no MQTT). */
    const char *username;            /*!< Optional broker username. */
    const char *password;            /*!< Optional broker password. */
    const char *client_id;           /*!< Optional MQTT client id. Defaults to "claw-<node_id[:16]>". */
    uint32_t announce_interval_ms;   /*!< Re-announce period. Default 60000. */
    uint16_t max_peers;              /*!< Address-book capacity. Default 32. */
    uint32_t task_stack_size;        /*!< Announce task stack. Default 4096. */
    int task_priority;               /*!< Announce task priority. Default 4. */
    int task_core;                   /*!< Core affinity. Default tskNO_AFFINITY. */
} cap_secure_mesh_config_t;

/**
 * @brief A known mesh node held in the address book.
 */
typedef struct {
    char node_id[CAP_SECURE_MESH_NODE_ID_HEX_LEN + 1];
    char public_key[CAP_SECURE_MESH_PUBKEY_HEX_LEN + 1];
    int64_t last_seen_ms;            /*!< esp_timer ms when the last valid announce arrived. */
    /* Cached AES-256 key = HKDF(ECDH(our_priv, this peer's pubkey)). Derived
     * lazily on first v2 message and reused (pubkey is fixed for a node_id).
     * Lives in the PSRAM address book; never persisted. */
    uint8_t aes_key[32];
    bool    aes_ready;
} cap_secure_mesh_peer_t;

/* Direction of a recorded conversation entry. */
#define CAP_SECURE_MESH_DIR_IN   0   /*!< message received from a peer */
#define CAP_SECURE_MESH_DIR_OUT  1   /*!< message sent to a peer */

#define CAP_SECURE_MESH_PREVIEW_LEN 48

/**
 * @brief A recent signed-message conversation entry (RAM ring buffer).
 */
typedef struct {
    char peer_node_id[CAP_SECURE_MESH_NODE_ID_HEX_LEN + 1];
    uint8_t dir;                     /*!< CAP_SECURE_MESH_DIR_IN / _OUT */
    int64_t ts;                      /*!< message timestamp (Unix seconds) */
    char preview[CAP_SECURE_MESH_PREVIEW_LEN + 1];
} cap_secure_mesh_recent_t;

/**
 * @brief Initialise the service: ensure the local ECC identity, allocate the
 *        address book and cache config. Does not touch the network.
 *
 * Idempotent guard: returns ESP_ERR_INVALID_STATE if already initialised.
 */
esp_err_t cap_secure_mesh_init(const cap_secure_mesh_config_t *config);

/**
 * @brief Start the service: connect to the broker, subscribe to claw/announce
 *        and the personal mailbox, and spawn the announce task.
 *
 * When no broker_uri was configured this logs a warning and returns ESP_OK
 * (the service is inert until a broker is set and the device reboots).
 */
esp_err_t cap_secure_mesh_start(void);

/**
 * @brief Stop the announce task and tear down the MQTT client.
 */
esp_err_t cap_secure_mesh_stop(void);

/* ── Inspection ──────────────────────────────────────────────────────── */

/** Copy this node's id (64 hex + NUL) into buf (buf_len >= 65). */
esp_err_t cap_secure_mesh_self_node_id(char *buf, size_t buf_len);

/** @return true when the MQTT client is currently connected. */
bool cap_secure_mesh_is_connected(void);

/** @return number of known peers in the address book. */
size_t cap_secure_mesh_peer_count(void);

/**
 * Copy up to @p max peers into @p out.
 * @return number of peers written.
 */
size_t cap_secure_mesh_peer_list(cap_secure_mesh_peer_t *out, size_t max);

/* ── Signed messaging (Layer 2B-core) ────────────────────────────────── */

/**
 * @brief Send a signed message to a peer node over MQTT.
 *
 * Builds the versioned message {v,from,to,ts,nonce,body}, signs the canonical
 * string with the device key and publishes it to claw/node/<to_node_id>. The
 * peer need not be known yet (the sender does not look it up); the receiver
 * verifies. The body is sent in clear text — encryption is Layer 3.
 *
 * @return ESP_OK on publish, ESP_ERR_INVALID_ARG on bad input,
 *         ESP_ERR_INVALID_STATE when not started, or a crypto/MQTT error.
 */
esp_err_t cap_secure_mesh_send(const char *to_node_id, const char *body);

/**
 * Copy up to @p max recent conversation entries (newest first) into @p out.
 * @return number of entries written.
 */
size_t cap_secure_mesh_recent_list(cap_secure_mesh_recent_t *out, size_t max);

#ifdef __cplusplus
}
#endif
