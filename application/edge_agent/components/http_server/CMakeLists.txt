set(FRONTEND_SOURCE_DIR        "${CMAKE_CURRENT_LIST_DIR}/frontend_source")
set(FRONTEND_DIST_HTML_GZ      "${FRONTEND_SOURCE_DIR}/dist/index.html.gz")
set(FRONTEND_PUBLIC_FAVICON_ICO  "${FRONTEND_SOURCE_DIR}/public/favicon.ico")

if(NOT EXISTS "${FRONTEND_DIST_HTML_GZ}")
    message(FATAL_ERROR
        "\n"
        "Frontend bundle not found: ${FRONTEND_DIST_HTML_GZ}\n"
        "Build the SolidJS UI before running idf.py build, e.g.:\n"
        "    cd ${FRONTEND_SOURCE_DIR}\n"
        "    pnpm install --frozen-lockfile\n"
        "    pnpm run build\n")
endif()

set(http_server_srcs
    "http_server_core.c"
    "http_server_assets.c"
    "http_server_capabilities_api.c"
    "http_server_config_api.c"
    "http_server_lua_modules_api.c"
    "http_server_status_api.c"
    "http_server_files_api.c"
    "http_server_console_api.c"
    "http_server_mesh_api.c"
    "http_server_resource_map_api.c"
    "http_server_wechat_api.c"
    "http_server_webim_api.c"
    "http_server_json.c"
    "http_server_utils.c"
)

set(http_server_requires
    app_config
    app_claw
    cap_im_local
    claw_cap
    console
    claw_resource_map
    esp_http_server
    heap
    mqtt
)

if(CONFIG_APP_CLAW_LUA_MODULE_HTTP_SERVER)
    list(APPEND http_server_srcs "http_server_lua_app_api.c")
    list(APPEND http_server_requires lua_module_http_server)
endif()

set(http_server_priv_requires "")

idf_component_register(
    SRCS
        ${http_server_srcs}
    INCLUDE_DIRS
        "include"
    EMBED_FILES
        "${FRONTEND_DIST_HTML_GZ}"
        "${FRONTEND_PUBLIC_FAVICON_ICO}"
    REQUIRES
        ${http_server_requires}
    PRIV_REQUIRES
        ${http_server_priv_requires}
)

# lua_module_ecc is an optional dependency: app_claw's manifest only pulls it
# into the build when APP_CLAW_CAP_LUA && APP_CLAW_LUA_MODULE_ECC. A CONFIG-guarded
# PRIV_REQUIRES cannot express this — CONFIG_* is not available during ESP-IDF's
# requirement-expansion phase, so the guard is silently dropped and the C compile
# of http_server_status_api.c (which includes lua_module_ecc.h under the same
# #if) fails to find the header. idf_component_optional_requires runs after
# registration, where CONFIG_* is available, and links the component only when it
# is actually part of the build (no hard error when it is absent).
if(CONFIG_APP_CLAW_LUA_MODULE_ECC)
    idf_component_optional_requires(PRIVATE lua_module_ecc)
endif()

# cap_secure_mesh is optional the same way: http_server_mesh_api.c reads the
# mesh address book through its public API under #if CONFIG_APP_CLAW_CAP_SECURE_MESH.
if(CONFIG_APP_CLAW_CAP_SECURE_MESH)
    idf_component_optional_requires(PRIVATE cap_secure_mesh esp_timer)
endif()

# Rebuild the component whenever the bundled UI asset changes on disk.
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${FRONTEND_DIST_HTML_GZ}")

target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-missing-field-initializers)
