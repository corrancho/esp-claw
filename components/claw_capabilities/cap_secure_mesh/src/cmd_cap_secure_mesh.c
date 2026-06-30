/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Console command for inspecting the secure-mesh service.
 */

#include "cmd_cap_secure_mesh.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "argtable3/argtable3.h"
#include "cap_secure_mesh.h"
#include "esp_console.h"
#include "esp_err.h"
#include "esp_log.h"
#include "esp_timer.h"

static const char *TAG = "cmd_secure_mesh";

#define CMD_SECURE_MESH_LIST_MAX 32

static struct {
    struct arg_lit *list;
    struct arg_lit *self;
    struct arg_end *end;
} mesh_args;

static int mesh_print_self(void)
{
    char node_id[CAP_SECURE_MESH_NODE_ID_HEX_LEN + 1];
    if (cap_secure_mesh_self_node_id(node_id, sizeof(node_id)) != ESP_OK) {
        printf("secure-mesh not initialised\n");
        return 1;
    }
    printf("node_id   : %s\n", node_id);
    printf("connected : %s\n", cap_secure_mesh_is_connected() ? "yes" : "no");
    printf("peers     : %u\n", (unsigned)cap_secure_mesh_peer_count());
    return 0;
}

static int mesh_print_list(void)
{
    cap_secure_mesh_peer_t *peers = calloc(CMD_SECURE_MESH_LIST_MAX, sizeof(*peers));
    if (!peers) {
        ESP_LOGE(TAG, "OOM");
        return 1;
    }
    size_t n = cap_secure_mesh_peer_list(peers, CMD_SECURE_MESH_LIST_MAX);
    int64_t now = esp_timer_get_time() / 1000;
    printf("known peers: %u\n", (unsigned)n);
    for (size_t i = 0; i < n; ++i) {
        printf("  %2u  %s  (last seen %lld ms ago)\n",
               (unsigned)i, peers[i].node_id, (long long)(now - peers[i].last_seen_ms));
    }
    free(peers);
    return 0;
}

/* "mesh send <to_node_id> <body...>" — body may contain spaces. */
static int mesh_do_send(int argc, char **argv)
{
    if (argc < 4) {
        printf("usage: mesh send <to_node_id> <body>\n");
        return 1;
    }
    const char *to = argv[2];

    size_t len = 0;
    for (int i = 3; i < argc; ++i) {
        len += strlen(argv[i]) + 1;
    }
    char *body = malloc(len + 1);
    if (!body) {
        ESP_LOGE(TAG, "OOM");
        return 1;
    }
    body[0] = '\0';
    for (int i = 3; i < argc; ++i) {
        if (i > 3) {
            strcat(body, " ");
        }
        strcat(body, argv[i]);
    }

    esp_err_t err = cap_secure_mesh_send(to, body);
    free(body);
    if (err != ESP_OK) {
        printf("send failed: %s\n", esp_err_to_name(err));
        return 1;
    }
    printf("sent signed message to %s\n", to);
    return 0;
}

static int mesh_func(int argc, char **argv)
{
    /* Subcommand with positional args, handled before argtable flag parsing. */
    if (argc >= 2 && strcmp(argv[1], "send") == 0) {
        return mesh_do_send(argc, argv);
    }

    int nerrors = arg_parse(argc, argv, (void **)&mesh_args);
    if (nerrors != 0) {
        arg_print_errors(stderr, mesh_args.end, argv[0]);
        return 1;
    }
    if (mesh_args.list->count > 0) {
        return mesh_print_list();
    }
    /* Default (and --self) shows local status. */
    return mesh_print_self();
}

void register_cap_secure_mesh(void)
{
    mesh_args.list = arg_lit0("l", "list", "List known mesh peers");
    mesh_args.self = arg_lit0("s", "self", "Show this node's id and link status");
    mesh_args.end = arg_end(2);

    const esp_console_cmd_t mesh_cmd = {
        .command = "mesh",
        .help = "Secure-mesh inspection and messaging.\n"
                "Examples:\n"
                " mesh --self\n"
                " mesh --list\n"
                " mesh send <to_node_id> <body>\n",
        .func = mesh_func,
        .argtable = &mesh_args,
    };

    ESP_ERROR_CHECK(esp_console_cmd_register(&mesh_cmd));
}
