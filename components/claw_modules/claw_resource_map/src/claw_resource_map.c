/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "claw_resource_map.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <sys/stat.h>

#include "driver/gpio.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#include "claw_paths.h"

/* Build-time generated list of pins reserved by the active board (from YAML). */
#include "factory_reserved_pins.gen.h"

#define TAG "claw_resource_map"

#define RESOURCE_MAP_SUBPATH "resource_map/resource_map.json"
#define RESOURCE_MAP_DIR     "resource_map"
#define RESOURCE_MAP_VERSION 1

/* Largest map file we will read/write. 32 resources + reserved list fit easily. */
#define RESOURCE_MAP_MAX_FILE_BYTES 8192

/* --- Type table: one row per supported type. Order matches claw_resource_type_t. --- */
typedef struct {
    const char *key;    /* stable machine key persisted in JSON */
    const char *label;  /* human label for the web UI */
} resource_type_desc_t;

static const resource_type_desc_t s_type_table[CLAW_RES_TYPE_COUNT] = {
    [CLAW_RES_TYPE_GPIO_IN]   = { "gpio_in",   "GPIO in"   },
    [CLAW_RES_TYPE_GPIO_OUT]  = { "gpio_out",  "GPIO out"  },
    [CLAW_RES_TYPE_RELAY]     = { "relay",     "Relay"     },
    [CLAW_RES_TYPE_LED]       = { "led",       "LED"       },
    [CLAW_RES_TYPE_LED_STRIP] = { "led_strip", "LED strip" },
    [CLAW_RES_TYPE_PWM]       = { "pwm",       "PWM"       },
    [CLAW_RES_TYPE_BUTTON]    = { "button",    "Button"    },
    [CLAW_RES_TYPE_DHT11]     = { "dht11",     "DHT11"     },
    [CLAW_RES_TYPE_DHT21]     = { "dht21",     "DHT21"     },
    [CLAW_RES_TYPE_DHT22]     = { "dht22",     "DHT22"     },
    [CLAW_RES_TYPE_BME690]    = { "bme690",    "BME690"    },
};

/* --- In-memory model, guarded by s_lock. --- */
static claw_resource_t s_resources[CLAW_RESOURCE_MAP_MAX];
static int s_count;
static int s_manual_reserved[CLAW_RESOURCE_RESERVED_MAX];
static int s_manual_count;
static SemaphoreHandle_t s_lock;
static bool s_loaded;

/* ------------------------------------------------------------------ */
/* Type table helpers                                                  */
/* ------------------------------------------------------------------ */

int claw_resource_type_count(void)
{
    return CLAW_RES_TYPE_COUNT;
}

const char *claw_resource_type_key(claw_resource_type_t type)
{
    if (type < 0 || type >= CLAW_RES_TYPE_COUNT) {
        return NULL;
    }
    return s_type_table[type].key;
}

const char *claw_resource_type_label(claw_resource_type_t type)
{
    if (type < 0 || type >= CLAW_RES_TYPE_COUNT) {
        return NULL;
    }
    return s_type_table[type].label;
}

bool claw_resource_type_from_key(const char *key, claw_resource_type_t *out)
{
    if (!key) {
        return false;
    }
    for (int i = 0; i < CLAW_RES_TYPE_COUNT; ++i) {
        if (strcmp(s_type_table[i].key, key) == 0) {
            if (out) {
                *out = (claw_resource_type_t)i;
            }
            return true;
        }
    }
    return false;
}

/* ------------------------------------------------------------------ */
/* Factory reserved pins (generated)                                   */
/* ------------------------------------------------------------------ */

const int *claw_resource_map_factory_reserved(int *count)
{
    if (count) {
        *count = G_FACTORY_RESERVED_PIN_COUNT;
    }
    return g_factory_reserved_pins;
}

const char *claw_resource_map_factory_reserved_owner(int pin)
{
    for (int i = 0; i < G_FACTORY_RESERVED_PIN_COUNT; ++i) {
        if (g_factory_reserved_pins[i] == pin) {
            return g_factory_reserved_pin_owner[i];
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Locking helpers                                                     */
/* ------------------------------------------------------------------ */

static esp_err_t ensure_lock(void)
{
    if (!s_lock) {
        s_lock = xSemaphoreCreateMutex();
        if (!s_lock) {
            return ESP_ERR_NO_MEM;
        }
    }
    return ESP_OK;
}

static void lock(void)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
}

static void unlock(void)
{
    xSemaphoreGive(s_lock);
}

/* ------------------------------------------------------------------ */
/* Manual reserved helpers                                             */
/* ------------------------------------------------------------------ */

static bool manual_list_contains(const int *list, int count, int pin)
{
    for (int i = 0; i < count; ++i) {
        if (list[i] == pin) {
            return true;
        }
    }
    return false;
}

const int *claw_resource_map_manual_reserved(int *count)
{
    if (count) {
        *count = s_manual_count;
    }
    return s_manual_reserved;
}

bool claw_resource_map_pin_is_blocked(int pin, const char **reason)
{
    const char *owner = claw_resource_map_factory_reserved_owner(pin);
    if (owner) {
        if (reason) {
            *reason = owner;
        }
        return true;
    }

    bool blocked = false;
    if (s_lock) {
        lock();
        blocked = manual_list_contains(s_manual_reserved, s_manual_count, pin);
        unlock();
    }
    if (blocked && reason) {
        *reason = "user reserved";
    }
    return blocked;
}

/* ------------------------------------------------------------------ */
/* Validation                                                          */
/* ------------------------------------------------------------------ */

static bool name_charset_ok(const char *name)
{
    if (!name || !name[0]) {
        return false;
    }
    for (const char *p = name; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (!(islower(c) || isdigit(c) || c == '_')) {
            return false;
        }
    }
    return true;
}

/*
 * Validate a candidate map. Fills err_msg on the first problem found and returns
 * ESP_ERR_INVALID_ARG. Does not mutate any state.
 */
static esp_err_t validate_candidate(const claw_resource_t *res, int res_count,
                                    const int *manual, int manual_count,
                                    char *err_msg, size_t err_size)
{
    if (res_count > CLAW_RESOURCE_MAP_MAX) {
        snprintf(err_msg, err_size, "too many resources (%d > %d)",
                 res_count, CLAW_RESOURCE_MAP_MAX);
        return ESP_ERR_INVALID_ARG;
    }
    if (manual_count > CLAW_RESOURCE_RESERVED_MAX) {
        snprintf(err_msg, err_size, "too many reserved pins (%d > %d)",
                 manual_count, CLAW_RESOURCE_RESERVED_MAX);
        return ESP_ERR_INVALID_ARG;
    }

    /* Manual reserved pins: must be valid GPIOs. */
    for (int i = 0; i < manual_count; ++i) {
        if (!GPIO_IS_VALID_GPIO(manual[i])) {
            snprintf(err_msg, err_size, "reserved pin %d is not a valid GPIO", manual[i]);
            return ESP_ERR_INVALID_ARG;
        }
    }

    for (int i = 0; i < res_count; ++i) {
        const claw_resource_t *r = &res[i];

        if (!name_charset_ok(r->name)) {
            snprintf(err_msg, err_size,
                     "invalid name '%s' (use lowercase letters, digits, underscore)",
                     r->name[0] ? r->name : "(empty)");
            return ESP_ERR_INVALID_ARG;
        }
        if (r->type < 0 || r->type >= CLAW_RES_TYPE_COUNT) {
            snprintf(err_msg, err_size, "resource '%s' has an unknown type", r->name);
            return ESP_ERR_INVALID_ARG;
        }
        if (!GPIO_IS_VALID_GPIO(r->pin)) {
            snprintf(err_msg, err_size, "resource '%s' pin %d is not a valid GPIO",
                     r->name, r->pin);
            return ESP_ERR_INVALID_ARG;
        }

        /* Factory reserved pin. */
        const char *owner = claw_resource_map_factory_reserved_owner(r->pin);
        if (owner) {
            snprintf(err_msg, err_size,
                     "pin %d is reserved by the board (%s)", r->pin, owner);
            return ESP_ERR_INVALID_ARG;
        }
        /* User manual reserved pin. */
        if (manual_list_contains(manual, manual_count, r->pin)) {
            snprintf(err_msg, err_size,
                     "pin %d is in the reserved list", r->pin);
            return ESP_ERR_INVALID_ARG;
        }

        /* Duplicate name or pin against earlier entries. */
        for (int j = 0; j < i; ++j) {
            if (strcmp(res[j].name, r->name) == 0) {
                snprintf(err_msg, err_size, "duplicate name '%s'", r->name);
                return ESP_ERR_INVALID_ARG;
            }
            if (res[j].pin == r->pin) {
                snprintf(err_msg, err_size,
                         "pin %d used by both '%s' and '%s'",
                         r->pin, res[j].name, r->name);
                return ESP_ERR_INVALID_ARG;
            }
        }
    }

    return ESP_OK;
}

/* ------------------------------------------------------------------ */
/* Persistence                                                         */
/* ------------------------------------------------------------------ */

static esp_err_t map_file_path(char *out, size_t out_size)
{
    return claw_paths_join(CLAW_PATH_DATA, RESOURCE_MAP_SUBPATH, out, out_size);
}

static esp_err_t map_dir_path(char *out, size_t out_size)
{
    return claw_paths_join(CLAW_PATH_DATA, RESOURCE_MAP_DIR, out, out_size);
}

/* Serialize a candidate to a cJSON object suitable for writing to disk. */
static cJSON *serialize_map(const claw_resource_t *res, int res_count,
                            const int *manual, int manual_count)
{
    cJSON *root = cJSON_CreateObject();
    if (!root) {
        return NULL;
    }
    cJSON_AddNumberToObject(root, "version", RESOURCE_MAP_VERSION);

    cJSON *reserved = cJSON_AddArrayToObject(root, "reserved_pins");
    cJSON *resources = cJSON_AddArrayToObject(root, "resources");
    if (!reserved || !resources) {
        cJSON_Delete(root);
        return NULL;
    }
    for (int i = 0; i < manual_count; ++i) {
        cJSON_AddItemToArray(reserved, cJSON_CreateNumber(manual[i]));
    }
    for (int i = 0; i < res_count; ++i) {
        cJSON *entry = cJSON_CreateObject();
        if (!entry) {
            cJSON_Delete(root);
            return NULL;
        }
        cJSON_AddStringToObject(entry, "name", res[i].name);
        cJSON_AddStringToObject(entry, "type", claw_resource_type_key(res[i].type));
        cJSON_AddNumberToObject(entry, "pin", res[i].pin);
        cJSON_AddItemToArray(resources, entry);
    }
    return root;
}

static esp_err_t write_map_file(const claw_resource_t *res, int res_count,
                                const int *manual, int manual_count)
{
    char dir[256];
    char path[256];
    esp_err_t err = map_dir_path(dir, sizeof(dir));
    if (err != ESP_OK) {
        return err;
    }
    err = map_file_path(path, sizeof(path));
    if (err != ESP_OK) {
        return err;
    }

    /* Best-effort create of the parent directory. */
    mkdir(dir, 0775);

    cJSON *root = serialize_map(res, res_count, manual, manual_count);
    if (!root) {
        return ESP_ERR_NO_MEM;
    }
    char *payload = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!payload) {
        return ESP_ERR_NO_MEM;
    }

    FILE *f = fopen(path, "wb");
    if (!f) {
        ESP_LOGE(TAG, "cannot open %s for write", path);
        free(payload);
        return ESP_FAIL;
    }
    size_t len = strlen(payload);
    size_t written = fwrite(payload, 1, len, f);
    fclose(f);
    free(payload);
    if (written != len) {
        ESP_LOGE(TAG, "short write to %s (%u/%u)", path, (unsigned)written, (unsigned)len);
        return ESP_FAIL;
    }
    return ESP_OK;
}

/*
 * Parse a cJSON map object into candidate arrays. Used by both the file loader
 * and the web apply path so both share the exact same shape rules.
 */
static esp_err_t parse_map_json(const cJSON *root,
                                claw_resource_t *res, int *res_count,
                                int *manual, int *manual_count,
                                char *err_msg, size_t err_size)
{
    *res_count = 0;
    *manual_count = 0;

    const cJSON *reserved = cJSON_GetObjectItemCaseSensitive(root, "reserved_pins");
    if (cJSON_IsArray(reserved)) {
        const cJSON *it = NULL;
        cJSON_ArrayForEach(it, reserved) {
            if (!cJSON_IsNumber(it)) {
                snprintf(err_msg, err_size, "reserved_pins must contain numbers");
                return ESP_ERR_INVALID_ARG;
            }
            if (*manual_count >= CLAW_RESOURCE_RESERVED_MAX) {
                snprintf(err_msg, err_size, "too many reserved pins");
                return ESP_ERR_INVALID_ARG;
            }
            manual[(*manual_count)++] = it->valueint;
        }
    }

    const cJSON *resources = cJSON_GetObjectItemCaseSensitive(root, "resources");
    if (cJSON_IsArray(resources)) {
        const cJSON *it = NULL;
        cJSON_ArrayForEach(it, resources) {
            if (*res_count >= CLAW_RESOURCE_MAP_MAX) {
                snprintf(err_msg, err_size, "too many resources");
                return ESP_ERR_INVALID_ARG;
            }
            const cJSON *name = cJSON_GetObjectItemCaseSensitive(it, "name");
            const cJSON *type = cJSON_GetObjectItemCaseSensitive(it, "type");
            const cJSON *pin = cJSON_GetObjectItemCaseSensitive(it, "pin");
            if (!cJSON_IsString(name) || !cJSON_IsString(type) || !cJSON_IsNumber(pin)) {
                snprintf(err_msg, err_size,
                         "each resource needs string name, string type, number pin");
                return ESP_ERR_INVALID_ARG;
            }
            claw_resource_type_t t;
            if (!claw_resource_type_from_key(type->valuestring, &t)) {
                snprintf(err_msg, err_size, "unknown type '%s'", type->valuestring);
                return ESP_ERR_INVALID_ARG;
            }
            claw_resource_t *r = &res[*res_count];
            strlcpy(r->name, name->valuestring, sizeof(r->name));
            r->type = t;
            r->pin = pin->valueint;
            (*res_count)++;
        }
    }

    return ESP_OK;
}

/* ------------------------------------------------------------------ */
/* Public load/apply                                                   */
/* ------------------------------------------------------------------ */

static esp_err_t load_locked(void)
{
    char path[256];
    esp_err_t err = map_file_path(path, sizeof(path));
    if (err != ESP_OK) {
        return err;
    }

    FILE *f = fopen(path, "rb");
    if (!f) {
        /* No file yet: empty map is the valid default. */
        s_count = 0;
        s_manual_count = 0;
        ESP_LOGI(TAG, "no map file at %s, starting empty", path);
        return ESP_OK;
    }

    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (size <= 0 || size > RESOURCE_MAP_MAX_FILE_BYTES) {
        fclose(f);
        ESP_LOGW(TAG, "map file size %ld out of range, starting empty", size);
        s_count = 0;
        s_manual_count = 0;
        return ESP_OK;
    }

    char *buf = malloc(size + 1);
    if (!buf) {
        fclose(f);
        return ESP_ERR_NO_MEM;
    }
    size_t read = fread(buf, 1, size, f);
    fclose(f);
    buf[read] = '\0';

    cJSON *root = cJSON_Parse(buf);
    free(buf);
    if (!root) {
        ESP_LOGW(TAG, "map file is not valid JSON, starting empty");
        s_count = 0;
        s_manual_count = 0;
        return ESP_OK;
    }

    claw_resource_t res[CLAW_RESOURCE_MAP_MAX];
    int res_count = 0;
    int manual[CLAW_RESOURCE_RESERVED_MAX];
    int manual_count = 0;
    char err_msg[128] = {0};

    err = parse_map_json(root, res, &res_count, manual, &manual_count, err_msg, sizeof(err_msg));
    cJSON_Delete(root);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "map file rejected (%s), starting empty", err_msg);
        s_count = 0;
        s_manual_count = 0;
        return ESP_OK;
    }

    err = validate_candidate(res, res_count, manual, manual_count, err_msg, sizeof(err_msg));
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "map file failed validation (%s), starting empty", err_msg);
        s_count = 0;
        s_manual_count = 0;
        return ESP_OK;
    }

    memcpy(s_resources, res, sizeof(claw_resource_t) * res_count);
    s_count = res_count;
    memcpy(s_manual_reserved, manual, sizeof(int) * manual_count);
    s_manual_count = manual_count;
    ESP_LOGI(TAG, "loaded %d resource(s), %d manual reserved pin(s)", s_count, s_manual_count);
    return ESP_OK;
}

esp_err_t claw_resource_map_init(void)
{
    esp_err_t err = ensure_lock();
    if (err != ESP_OK) {
        return err;
    }
    lock();
    err = load_locked();
    s_loaded = true;
    unlock();
    return err;
}

esp_err_t claw_resource_map_reload(void)
{
    if (!s_lock) {
        return claw_resource_map_init();
    }
    lock();
    esp_err_t err = load_locked();
    unlock();
    return err;
}

esp_err_t claw_resource_map_apply_json(const cJSON *root, char *err_msg, size_t err_size)
{
    if (!root || !err_msg || err_size == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    err_msg[0] = '\0';

    esp_err_t err = ensure_lock();
    if (err != ESP_OK) {
        return err;
    }

    claw_resource_t res[CLAW_RESOURCE_MAP_MAX];
    int res_count = 0;
    int manual[CLAW_RESOURCE_RESERVED_MAX];
    int manual_count = 0;

    err = parse_map_json(root, res, &res_count, manual, &manual_count, err_msg, err_size);
    if (err != ESP_OK) {
        return err;
    }
    err = validate_candidate(res, res_count, manual, manual_count, err_msg, err_size);
    if (err != ESP_OK) {
        return err;
    }

    /* Persist first; only swap RAM if the write succeeds. */
    err = write_map_file(res, res_count, manual, manual_count);
    if (err != ESP_OK) {
        snprintf(err_msg, err_size, "failed to write map file");
        return err;
    }

    lock();
    memcpy(s_resources, res, sizeof(claw_resource_t) * res_count);
    s_count = res_count;
    memcpy(s_manual_reserved, manual, sizeof(int) * manual_count);
    s_manual_count = manual_count;
    unlock();

    ESP_LOGI(TAG, "applied map: %d resource(s), %d reserved pin(s)", res_count, manual_count);
    return ESP_OK;
}

/* ------------------------------------------------------------------ */
/* Queries                                                             */
/* ------------------------------------------------------------------ */

int claw_resource_map_count(void)
{
    if (!s_lock) {
        return 0;
    }
    lock();
    int n = s_count;
    unlock();
    return n;
}

esp_err_t claw_resource_map_get_by_index(int index, claw_resource_t *out)
{
    if (!out || !s_lock) {
        return ESP_ERR_INVALID_ARG;
    }
    lock();
    esp_err_t err = ESP_ERR_NOT_FOUND;
    if (index >= 0 && index < s_count) {
        *out = s_resources[index];
        err = ESP_OK;
    }
    unlock();
    return err;
}

esp_err_t claw_resource_map_get_by_name(const char *name, claw_resource_t *out)
{
    if (!name || !out || !s_lock) {
        return ESP_ERR_INVALID_ARG;
    }
    lock();
    esp_err_t err = ESP_ERR_NOT_FOUND;
    for (int i = 0; i < s_count; ++i) {
        if (strcmp(s_resources[i].name, name) == 0) {
            *out = s_resources[i];
            err = ESP_OK;
            break;
        }
    }
    unlock();
    return err;
}

/* ------------------------------------------------------------------ */
/* JSON for the web layer                                              */
/* ------------------------------------------------------------------ */

esp_err_t claw_resource_map_build_json(cJSON **out_root)
{
    if (!out_root) {
        return ESP_ERR_INVALID_ARG;
    }
    cJSON *root = cJSON_CreateObject();
    if (!root) {
        return ESP_ERR_NO_MEM;
    }

    cJSON *resources = cJSON_AddArrayToObject(root, "resources");
    cJSON *reserved = cJSON_AddArrayToObject(root, "reserved_pins");
    cJSON *factory = cJSON_AddArrayToObject(root, "factory_reserved");
    cJSON *types = cJSON_AddArrayToObject(root, "types");
    if (!resources || !reserved || !factory || !types) {
        cJSON_Delete(root);
        return ESP_ERR_NO_MEM;
    }

    if (s_lock) {
        lock();
        for (int i = 0; i < s_count; ++i) {
            cJSON *entry = cJSON_CreateObject();
            if (entry) {
                cJSON_AddStringToObject(entry, "name", s_resources[i].name);
                cJSON_AddStringToObject(entry, "type", claw_resource_type_key(s_resources[i].type));
                cJSON_AddNumberToObject(entry, "pin", s_resources[i].pin);
                cJSON_AddItemToArray(resources, entry);
            }
        }
        for (int i = 0; i < s_manual_count; ++i) {
            cJSON_AddItemToArray(reserved, cJSON_CreateNumber(s_manual_reserved[i]));
        }
        unlock();
    }

    for (int i = 0; i < G_FACTORY_RESERVED_PIN_COUNT; ++i) {
        cJSON *entry = cJSON_CreateObject();
        if (entry) {
            cJSON_AddNumberToObject(entry, "pin", g_factory_reserved_pins[i]);
            cJSON_AddStringToObject(entry, "owner", g_factory_reserved_pin_owner[i]);
            cJSON_AddItemToArray(factory, entry);
        }
    }

    for (int i = 0; i < CLAW_RES_TYPE_COUNT; ++i) {
        cJSON *entry = cJSON_CreateObject();
        if (entry) {
            cJSON_AddStringToObject(entry, "key", s_type_table[i].key);
            cJSON_AddStringToObject(entry, "label", s_type_table[i].label);
            cJSON_AddItemToArray(types, entry);
        }
    }

    *out_root = root;
    return ESP_OK;
}
