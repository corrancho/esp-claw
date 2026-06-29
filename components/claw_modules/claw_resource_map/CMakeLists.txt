# Generated factory-reserved-pins header lives in the build tree.
set(RESMAP_GEN_DIR "${CMAKE_CURRENT_BINARY_DIR}/gen")
set(RESMAP_GEN_HDR "${RESMAP_GEN_DIR}/factory_reserved_pins.gen.h")

# The include dir must exist at configure time; the header is produced by the
# custom command below before claw_resource_map.c is compiled.
file(MAKE_DIRECTORY "${RESMAP_GEN_DIR}")

idf_component_register(
    SRCS "src/claw_resource_map.c"
    INCLUDE_DIRS "include"
    PRIV_INCLUDE_DIRS "${RESMAP_GEN_DIR}"
    REQUIRES json
    PRIV_REQUIRES claw_core driver
)

# CONFIG_* values are only available after idf_component_register.
set(RESMAP_GENERATOR "${COMPONENT_DIR}/tools/gen_reserved_pins.py")
set(RESMAP_BOARDS_DIR "${CMAKE_SOURCE_DIR}/boards")
set(RESMAP_BOARD_NAME "${CONFIG_ESP_BOARD_NAME}")

# Active board YAML files drive regeneration.
file(GLOB RESMAP_BOARD_YAML
    "${RESMAP_BOARDS_DIR}/*/${RESMAP_BOARD_NAME}/board_peripherals.yaml"
    "${RESMAP_BOARDS_DIR}/*/${RESMAP_BOARD_NAME}/board_devices.yaml"
)

idf_build_get_property(python PYTHON)

add_custom_command(
    OUTPUT "${RESMAP_GEN_HDR}"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${RESMAP_GEN_DIR}"
    COMMAND ${python} "${RESMAP_GENERATOR}"
            --board-name "${RESMAP_BOARD_NAME}"
            --boards-dir "${RESMAP_BOARDS_DIR}"
            --output "${RESMAP_GEN_HDR}"
    DEPENDS
        "${RESMAP_GENERATOR}"
        ${RESMAP_BOARD_YAML}
    COMMENT "CLAW Generating factory reserved pins for board ${RESMAP_BOARD_NAME}"
    VERBATIM
)

add_custom_target(claw_resource_map_gen DEPENDS "${RESMAP_GEN_HDR}")
add_dependencies(${COMPONENT_LIB} claw_resource_map_gen)
