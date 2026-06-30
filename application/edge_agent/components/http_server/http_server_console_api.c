/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Web console endpoint: runs a firmware command line through the existing
 * esp_console command registry and returns its stdout.
 *
 * SECURITY: this lets anyone who can reach the device's web UI execute arbitrary
 * registered console commands. It is a debugging tool, gated behind
 * CONFIG_APP_CLAW_WEB_CONSOLE (disabled by default). Do not enable on untrusted
 * networks.
 */
#include "http_server_priv.h"

#if CONFIG_APP_CLAW_WEB_CONSOLE

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_console.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_memory_utils.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#define CONSOLE_MAX_CMD_LEN 256
#define CONSOLE_MAX_OUTPUT  4096

/* Live log stream tuning. */
#define CONSOLE_LOG_LINE_MAX    256  /* fixed stack buffer in the vprintf hook */
#define CONSOLE_LOG_QUEUE_DEPTH 64
#define CONSOLE_LOG_WS_MAX      4
#define CONSOLE_LOG_TASK_STACK  4096
#define CONSOLE_LOG_TASK_PRIO   4
#define CONSOLE_LOG_RING_LINES  500  /* scrollback replayed to a new viewer (PSRAM) */
#define CONSOLE_LOG_REPLAY_CHUNK 64  /* lines per replay frame; bounds heap spike */

static const char *TAG = "http_console";

/* Command argtables are static per command, so two concurrent runs of the same
 * command would race. Serialise every execution. */
static SemaphoreHandle_t s_console_lock;

/* Runtime enable toggle (layer 2). Always starts OFF on boot — the console must
 * be explicitly enabled each session. Not persisted: a reboot is a safe reset.
 * RAM-only read, so the exec gate costs nothing. The same toggle gates exec,
 * the log enqueue hook, and the log WebSocket handshake. */
static bool s_console_enabled;

/* ---- Live log streaming state ----
 * A vprintf hook copies each formatted log line into a fixed stack buffer and
 * enqueues it (no malloc, no WS, no heavy lock in the hook). A drain task pulls
 * lines off the queue and broadcasts them over the log WebSocket, well outside
 * the hook to avoid reentrancy/deadlock. */
static vprintf_like_t   s_prev_vprintf;        /* original sink: UART/monitor */
static QueueHandle_t    s_log_q;               /* lines: char[CONSOLE_LOG_LINE_MAX] */
static TaskHandle_t     s_log_task;            /* drain task; identity for anti-loop guard */
static volatile uint32_t s_dropped;            /* lines dropped on full queue */

static httpd_handle_t    s_log_httpd;
static SemaphoreHandle_t s_log_ws_mx;
static int               s_log_ws_fds[CONSOLE_LOG_WS_MAX];
static volatile size_t   s_log_ws_count;       /* read lock-free in the hook gate */

/* Scrollback ring: the drain task appends every line here so a freshly connected
 * viewer can be replayed recent history, like opening a serial monitor. Owned by
 * the drain task (sole writer); the replay job reads it under s_ring_mx.
 *
 * The storage lives in PSRAM (large, sequential, latency-insensitive). It is NOT
 * touched by the vprintf hook nor any ISR — the hook only copies to a stack
 * buffer and posts to the FreeRTOS queue, which stays in internal RAM. Only the
 * drain task (push) and the httpd replay worker (read) access this buffer, so
 * PSRAM is always reachable when it is used. */
typedef char             console_log_line_t[CONSOLE_LOG_LINE_MAX];
static SemaphoreHandle_t s_ring_mx;
static console_log_line_t *s_ring;             /* CONSOLE_LOG_RING_LINES entries in PSRAM */
static size_t            s_ring_head;           /* index of next write slot */
static size_t            s_ring_count;          /* valid lines, <= RING_LINES */

static void console_log_ws_fd_remove(int fd);

/* ===================== Live log WebSocket (molded on webim) ===================== */

typedef struct {
    char  *json;
    size_t len;
    int    fds[CONSOLE_LOG_WS_MAX];
    size_t fd_count;
} console_log_ws_job_t;

static esp_err_t console_log_ws_mx_ensure(void)
{
    if (s_log_ws_mx) {
        return ESP_OK;
    }
    s_log_ws_mx = xSemaphoreCreateMutex();
    return s_log_ws_mx ? ESP_OK : ESP_ERR_NO_MEM;
}

/* Prune fds the httpd no longer tracks as websockets. Caller holds s_log_ws_mx. */
static void console_log_ws_gc_locked(void)
{
    size_t write = 0;

    if (!s_log_httpd) {
        return;
    }
    for (size_t i = 0; i < s_log_ws_count; i++) {
        httpd_ws_client_info_t info = httpd_ws_get_fd_info(s_log_httpd, s_log_ws_fds[i]);

        if (info == HTTPD_WS_CLIENT_WEBSOCKET) {
            s_log_ws_fds[write++] = s_log_ws_fds[i];
        }
    }
    s_log_ws_count = write;
}

static void console_log_ws_fd_add(int fd)
{
    if (fd < 0 || console_log_ws_mx_ensure() != ESP_OK) {
        return;
    }
    xSemaphoreTake(s_log_ws_mx, portMAX_DELAY);
    for (size_t i = 0; i < s_log_ws_count; i++) {
        if (s_log_ws_fds[i] == fd) {
            xSemaphoreGive(s_log_ws_mx);
            return;
        }
    }
    if (s_log_ws_count >= CONSOLE_LOG_WS_MAX) {
        console_log_ws_gc_locked();
    }
    if (s_log_ws_count < CONSOLE_LOG_WS_MAX) {
        s_log_ws_fds[s_log_ws_count++] = fd;
    }
    xSemaphoreGive(s_log_ws_mx);
}

static void console_log_ws_fd_remove(int fd)
{
    if (fd < 0 || !s_log_ws_mx) {
        return;
    }
    xSemaphoreTake(s_log_ws_mx, portMAX_DELAY);
    for (size_t i = 0; i < s_log_ws_count; i++) {
        if (s_log_ws_fds[i] == fd) {
            s_log_ws_fds[i] = s_log_ws_fds[s_log_ws_count - 1];
            s_log_ws_count--;
            break;
        }
    }
    xSemaphoreGive(s_log_ws_mx);
}

/* Force-close every live log socket. Called when the console is toggled OFF so
 * a disabled console leaks nothing to already-connected viewers. */
static void console_log_ws_close_all(void)
{
    int fds[CONSOLE_LOG_WS_MAX];
    size_t count = 0;

    if (!s_log_ws_mx) {
        return;
    }
    xSemaphoreTake(s_log_ws_mx, portMAX_DELAY);
    count = s_log_ws_count;
    memcpy(fds, s_log_ws_fds, count * sizeof(int));
    s_log_ws_count = 0;
    xSemaphoreGive(s_log_ws_mx);

    for (size_t i = 0; i < count; i++) {
        if (s_log_httpd) {
            httpd_sess_trigger_close(s_log_httpd, fds[i]);
        }
    }
}

/* Runs on an httpd worker task (via httpd_queue_work), never inside the hook.
 * Emits no ESP_LOGx so it cannot feed the log queue. */
static void console_log_ws_job_run(void *arg)
{
    console_log_ws_job_t *job = arg;
    httpd_ws_frame_t pkt;

    if (!job) {
        return;
    }
    memset(&pkt, 0, sizeof(pkt));
    pkt.type = HTTPD_WS_TYPE_TEXT;
    pkt.payload = (uint8_t *)job->json;
    pkt.len = job->len;

    for (size_t i = 0; i < job->fd_count; i++) {
        if (httpd_ws_send_frame_async(s_log_httpd, job->fds[i], &pkt) != ESP_OK) {
            console_log_ws_fd_remove(job->fds[i]);
        }
    }
    free(job->json);
    free(job);
}

static void console_log_ws_broadcast(const char *json)
{
    int local_fds[CONSOLE_LOG_WS_MAX];
    size_t local_count = 0;
    console_log_ws_job_t *job = NULL;

    if (!json || !json[0] || !s_log_httpd || !s_log_ws_mx) {
        return;
    }

    xSemaphoreTake(s_log_ws_mx, portMAX_DELAY);
    console_log_ws_gc_locked();
    local_count = s_log_ws_count;
    memcpy(local_fds, s_log_ws_fds, local_count * sizeof(int));
    xSemaphoreGive(s_log_ws_mx);

    if (local_count == 0) {
        return;
    }

    job = calloc(1, sizeof(*job));
    if (!job) {
        return;
    }
    job->json = strdup(json);
    if (!job->json) {
        free(job);
        return;
    }
    job->len = strlen(job->json);
    job->fd_count = local_count;
    memcpy(job->fds, local_fds, local_count * sizeof(int));

    if (httpd_queue_work(s_log_httpd, console_log_ws_job_run, job) != ESP_OK) {
        free(job->json);
        free(job);
    }
}

/* Append one raw line to the scrollback ring (drain task is the sole writer). */
static void console_ring_push(const char *line)
{
    if (!s_ring_mx || !s_ring || !line) {
        return;
    }
    xSemaphoreTake(s_ring_mx, portMAX_DELAY);
    strlcpy(s_ring[s_ring_head], line, CONSOLE_LOG_LINE_MAX);
    s_ring_head = (s_ring_head + 1) % CONSOLE_LOG_RING_LINES;
    if (s_ring_count < CONSOLE_LOG_RING_LINES) {
        s_ring_count++;
    }
    xSemaphoreGive(s_ring_mx);
}

/* Runs on an httpd worker. Sends the scrollback to one freshly connected fd as a
 * sequence of {"type":"history","lines":[...]} frames so a new viewer immediately
 * sees recent logs, like attaching a serial monitor.
 *
 * The whole ring is snapshotted once into a PSRAM copy under the lock (so the
 * drain task is never blocked while we send), then streamed out in small chunks.
 * Chunking bounds the peak internal-heap cost of each JSON frame regardless of
 * how large the ring grows. */
static void console_log_replay_job_run(void *arg)
{
    int fd = (int)(intptr_t)arg;
    console_log_line_t *copy = NULL;
    size_t n = 0;

    if (!s_log_httpd || !s_ring_mx || !s_ring) {
        return;
    }

    xSemaphoreTake(s_ring_mx, portMAX_DELAY);
    n = s_ring_count;
    if (n) {
        size_t bytes = n * CONSOLE_LOG_LINE_MAX;
        copy = heap_caps_malloc(bytes, MALLOC_CAP_SPIRAM);
        if (!copy) {
            copy = heap_caps_malloc(bytes, MALLOC_CAP_8BIT);
        }
        if (copy) {
            size_t start = (s_ring_head + CONSOLE_LOG_RING_LINES - n) % CONSOLE_LOG_RING_LINES;
            for (size_t i = 0; i < n; i++) {
                memcpy(copy[i], s_ring[(start + i) % CONSOLE_LOG_RING_LINES], CONSOLE_LOG_LINE_MAX);
            }
        }
    }
    xSemaphoreGive(s_ring_mx);

    if (!copy) {
        return;  /* empty ring, or no memory: the live tail still works */
    }

    for (size_t off = 0; off < n; off += CONSOLE_LOG_REPLAY_CHUNK) {
        size_t cnt = (n - off < CONSOLE_LOG_REPLAY_CHUNK) ? (n - off) : CONSOLE_LOG_REPLAY_CHUNK;
        cJSON *root = cJSON_CreateObject();
        cJSON *arr;
        char *json;
        httpd_ws_frame_t pkt;

        if (!root) {
            break;
        }
        http_server_json_add_string(root, "type", "history");
        arr = cJSON_AddArrayToObject(root, "lines");
        if (!arr) {
            cJSON_Delete(root);
            break;
        }
        for (size_t i = 0; i < cnt; i++) {
            cJSON_AddItemToArray(arr, cJSON_CreateString(copy[off + i]));
        }
        json = cJSON_PrintUnformatted(root);
        cJSON_Delete(root);
        if (!json) {
            break;
        }
        memset(&pkt, 0, sizeof(pkt));
        pkt.type = HTTPD_WS_TYPE_TEXT;
        pkt.payload = (uint8_t *)json;
        pkt.len = strlen(json);
        esp_err_t send_err = httpd_ws_send_frame_async(s_log_httpd, fd, &pkt);
        free(json);
        if (send_err != ESP_OK) {
            console_log_ws_fd_remove(fd);
            break;
        }
    }
    free(copy);
}

/* Wrap a raw log line in {"type":"log","line":...} with proper JSON escaping. */
static char *console_log_line_to_json(const char *line)
{
    cJSON *root = cJSON_CreateObject();
    char *out = NULL;

    if (!root) {
        return NULL;
    }
    http_server_json_add_string(root, "type", "log");
    http_server_json_add_string(root, "line", line ? line : "");
    out = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return out;
}

/* Drain task: blocks on the queue, broadcasts each line over the log WS. Runs
 * entirely outside the vprintf hook. Its task handle is the anti-loop guard:
 * any ESP_LOGx emitted from this task (or the broadcast path it drives) is
 * skipped by the hook instead of being re-enqueued forever. */
static void console_log_task(void *arg)
{
    char line[CONSOLE_LOG_LINE_MAX];
    (void)arg;

    for (;;) {
        if (xQueueReceive(s_log_q, line, portMAX_DELAY) != pdTRUE) {
            continue;
        }

        uint32_t dropped = s_dropped;
        if (dropped) {
            char note[64];
            char *djson;
            s_dropped = 0;
            snprintf(note, sizeof(note), "[%u logs dropped]\n", (unsigned)dropped);
            console_ring_push(note);
            djson = console_log_line_to_json(note);
            if (djson) {
                console_log_ws_broadcast(djson);
                free(djson);
            }
        }

        console_ring_push(line);
        char *json = console_log_line_to_json(line);
        if (json) {
            console_log_ws_broadcast(json);
            free(json);
        }
    }
}

/* esp_log vprintf hook. Keeps the UART/monitor sink intact and enqueues a copy
 * for the live stream. No malloc, no WS, no heavy lock here. */
static int console_log_vprintf(const char *fmt, va_list ap)
{
    va_list ap_uart;
    va_list ap_copy;
    char line[CONSOLE_LOG_LINE_MAX];
    int written;

    /* (a) Always feed the original sink first so serial logging is untouched. */
    va_copy(ap_uart, ap);
    written = s_prev_vprintf ? s_prev_vprintf(fmt, ap_uart) : 0;
    va_end(ap_uart);

    /* Anti-loop: never enqueue lines produced by the drain task itself (or the
     * broadcast path it drives), or we would re-enqueue forever. */
    if (s_log_task && xTaskGetCurrentTaskHandle() == s_log_task) {
        return written;
    }

    /* Capture continuously into the scrollback ring regardless of viewers/toggle
     * so a connecting client sees recent history, like attaching a serial cable.
     * The ring lives in RAM and is only ever sent to an authorised client (the
     * WS handshake is gated on s_console_enabled). */
    if (!s_log_q) {
        return written;
    }

    va_copy(ap_copy, ap);
    vsnprintf(line, sizeof(line), fmt, ap_copy);
    va_end(ap_copy);

    if (xQueueSend(s_log_q, line, 0) != pdTRUE) {
        s_dropped++;
    }
    return written;
}

static esp_err_t console_log_ws_handler(httpd_req_t *req)
{
    httpd_ws_frame_t ws_pkt;
    int fd = httpd_req_to_sockfd(req);

    /* HTTP GET upgrade handshake. Reject when the console is OFF: a disabled
     * console must not open a log stream. */
    if (req->method == HTTP_GET) {
        if (!s_console_enabled) {
            return ESP_FAIL;
        }
        console_log_ws_fd_add(fd);
        /* Replay recent scrollback to this viewer (async, off the handshake). */
        if (s_log_httpd) {
            httpd_queue_work(s_log_httpd, console_log_replay_job_run, (void *)(intptr_t)fd);
        }
        return ESP_OK;
    }

    memset(&ws_pkt, 0, sizeof(ws_pkt));
    if (httpd_ws_recv_frame(req, &ws_pkt, 0) != ESP_OK) {
        console_log_ws_fd_remove(fd);
        return ESP_OK;
    }
    if (ws_pkt.type == HTTPD_WS_TYPE_CLOSE) {
        console_log_ws_fd_remove(fd);
    } else if (ws_pkt.type == HTTPD_WS_TYPE_PING) {
        httpd_ws_frame_t pong = { .type = HTTPD_WS_TYPE_PONG };
        return httpd_ws_send_frame(req, &pong);
    }
    /* This stream is server->client only; ignore any text payload. */
    return ESP_OK;
}

/* Bring up the capture pipeline (ring, queue, drain task, vprintf hook). Safe to
 * call before the httpd exists — broadcasting is skipped until a server and
 * clients are present, but the ring fills from the moment this runs. Idempotent
 * so both the early-boot caller and route registration can invoke it. */
esp_err_t http_server_console_log_early_init(void)
{
    if (console_log_ws_mx_ensure() != ESP_OK) {
        return ESP_ERR_NO_MEM;
    }
    if (!s_ring_mx) {
        s_ring_mx = xSemaphoreCreateMutex();
        if (!s_ring_mx) {
            return ESP_ERR_NO_MEM;
        }
    }
    if (!s_ring) {
        /* Prefer PSRAM; fall back to internal RAM if the board has none. The ring
         * is only ever read/written by the drain task and the httpd replay
         * worker, never by the hook or an ISR, so PSRAM is safe here. */
        size_t bytes = (size_t)CONSOLE_LOG_RING_LINES * CONSOLE_LOG_LINE_MAX;
        s_ring = heap_caps_malloc(bytes, MALLOC_CAP_SPIRAM);
        if (!s_ring) {
            s_ring = heap_caps_malloc(bytes, MALLOC_CAP_8BIT);
        }
        if (!s_ring) {
            ESP_LOGW(TAG, "scrollback ring alloc failed (%u B); live tail only", (unsigned)bytes);
        } else {
            memset(s_ring, 0, bytes);
            ESP_LOGI(TAG, "scrollback ring: %d lines in %s", CONSOLE_LOG_RING_LINES,
                     esp_ptr_external_ram(s_ring) ? "PSRAM" : "internal RAM");
        }
    }
    if (!s_log_q) {
        s_log_q = xQueueCreate(CONSOLE_LOG_QUEUE_DEPTH, CONSOLE_LOG_LINE_MAX);
        if (!s_log_q) {
            return ESP_ERR_NO_MEM;
        }
    }
    if (!s_log_task) {
        if (xTaskCreate(console_log_task, "console_log", CONSOLE_LOG_TASK_STACK,
                        NULL, CONSOLE_LOG_TASK_PRIO, &s_log_task) != pdPASS) {
            return ESP_ERR_NO_MEM;
        }
    }
    if (!s_prev_vprintf) {
        s_prev_vprintf = esp_log_set_vprintf(console_log_vprintf);
    }
    return ESP_OK;
}

/* ===================== HTTP handlers ===================== */

static esp_err_t console_state_handler(httpd_req_t *req)
{
    cJSON *root = cJSON_CreateObject();
    if (!root) {
        httpd_resp_send_500(req);
        return ESP_ERR_NO_MEM;
    }
    cJSON_AddBoolToObject(root, "enabled", s_console_enabled);
    return http_server_send_json_response(req, root);
}

static esp_err_t console_enable_handler(httpd_req_t *req)
{
    cJSON *root = NULL;
    if (http_server_parse_json_body(req, &root) != ESP_OK) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON body");
    }
    const cJSON *jen = cJSON_GetObjectItemCaseSensitive(root, "enabled");
    if (!cJSON_IsBool(jen)) {
        cJSON_Delete(root);
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Missing boolean 'enabled'");
    }
    s_console_enabled = cJSON_IsTrue(jen);
    cJSON_Delete(root);

    /* OFF must leak nothing: drop every live log socket so already-connected
     * viewers stop receiving immediately, not just new handshakes. */
    if (!s_console_enabled) {
        console_log_ws_close_all();
    }

    cJSON *resp = cJSON_CreateObject();
    if (!resp) {
        httpd_resp_send_500(req);
        return ESP_ERR_NO_MEM;
    }
    cJSON_AddBoolToObject(resp, "enabled", s_console_enabled);
    return http_server_send_json_response(req, resp);
}

static esp_err_t console_exec_handler(httpd_req_t *req)
{
    if (!s_console_enabled) {
        httpd_resp_set_status(req, "403 Forbidden");
        httpd_resp_set_type(req, "application/json");
        return httpd_resp_sendstr(req, "{\"error\":\"console disabled\"}");
    }

    cJSON *root = NULL;
    if (http_server_parse_json_body(req, &root) != ESP_OK) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON body");
    }

    const cJSON *jcmd = cJSON_GetObjectItemCaseSensitive(root, "cmd");
    if (!cJSON_IsString(jcmd) || jcmd->valuestring[0] == '\0') {
        cJSON_Delete(root);
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Missing 'cmd'");
    }
    if (strlen(jcmd->valuestring) >= CONSOLE_MAX_CMD_LEN) {
        cJSON_Delete(root);
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Command too long");
    }

    char cmdline[CONSOLE_MAX_CMD_LEN];
    strlcpy(cmdline, jcmd->valuestring, sizeof(cmdline));
    cJSON_Delete(root);

    /* Capture this task's stdout into a memory stream while the command runs.
     * stdout is per-task in ESP-IDF, so only this handler's output is captured;
     * other tasks and ESP_LOG (its own vprintf) are unaffected. */
    char  *buf  = NULL;
    size_t size = 0;
    int    cmd_ret = 0;
    esp_err_t run_err = ESP_FAIL;

    if (s_console_lock) {
        xSemaphoreTake(s_console_lock, portMAX_DELAY);
    }
    FILE *mem = open_memstream(&buf, &size);
    if (mem) {
        FILE *saved = stdout;
        stdout = mem;
        run_err = esp_console_run(cmdline, &cmd_ret);
        fflush(mem);
        stdout = saved;
        fclose(mem);  /* buf/size are valid after close */
    }
    if (s_console_lock) {
        xSemaphoreGive(s_console_lock);
    }

    cJSON *resp = cJSON_CreateObject();
    if (!resp) {
        free(buf);
        httpd_resp_send_500(req);
        return ESP_ERR_NO_MEM;
    }

    bool truncated = false;
    size_t out_len = size;
    if (out_len > CONSOLE_MAX_OUTPUT) {
        out_len = CONSOLE_MAX_OUTPUT;
        truncated = true;
    }

    /* Build a NUL-terminated, bounded copy for the JSON string. */
    char *outz = malloc(out_len + 1);
    if (outz) {
        if (buf && out_len > 0) {
            memcpy(outz, buf, out_len);
        }
        outz[out_len] = '\0';
    }

    int ret_value = cmd_ret;
    if (run_err != ESP_OK) {
        ret_value = -1;
    }

    if (run_err == ESP_ERR_NOT_FOUND && out_len == 0) {
        /* esp_console_run prints nothing for an unknown command — add a hint. */
        http_server_json_add_string(resp, "output", "Command not found\n");
    } else {
        http_server_json_add_string(resp, "output", outz ? outz : "");
    }
    cJSON_AddNumberToObject(resp, "ret", ret_value);
    cJSON_AddBoolToObject(resp, "truncated", truncated);

    free(outz);
    free(buf);
    return http_server_send_json_response(req, resp);
}

esp_err_t http_server_register_console_routes(httpd_handle_t server)
{
    if (!s_console_lock) {
        s_console_lock = xSemaphoreCreateMutex();
    }
    s_console_enabled = false; /* safe default: disabled on every boot */
    s_log_httpd = server;

    const httpd_uri_t handlers[] = {
        { .uri = "/api/console/exec",   .method = HTTP_POST, .handler = console_exec_handler },
        { .uri = "/api/console/state",  .method = HTTP_GET,  .handler = console_state_handler },
        { .uri = "/api/console/enable", .method = HTTP_POST, .handler = console_enable_handler },
        {
            .uri = "/ws/console/logs",
            .method = HTTP_GET,
            .handler = console_log_ws_handler,
            .user_ctx = NULL,
            .is_websocket = true,
        },
    };
    for (size_t i = 0; i < sizeof(handlers) / sizeof(handlers[0]); i++) {
        esp_err_t err = httpd_register_uri_handler(server, &handlers[i]);
        if (err != ESP_OK) {
            return err;
        }
    }

    /* Idempotent: a no-op if app_main already started early capture. */
    esp_err_t err = http_server_console_log_early_init();
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "log stream init failed: %s", esp_err_to_name(err));
        return err;
    }
    return ESP_OK;
}

#endif /* CONFIG_APP_CLAW_WEB_CONSOLE */
