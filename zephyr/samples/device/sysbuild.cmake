# SPDX-License-Identifier: Apache-2.0
#
# The field variant changes both images. One switch selects it, so that no build locks the debug
# port in one image only.
if(SB_CONFIG_SAMPLE_PRODUCTION)
  if(NOT TARGET mcuboot)
    message(FATAL_ERROR "SB_CONFIG_SAMPLE_PRODUCTION needs SB_CONFIG_BOOTLOADER_MCUBOOT")
  endif()
  file(READ ${CMAKE_CURRENT_LIST_DIR}/production.conf courier_app_production)
  file(READ ${CMAKE_CURRENT_LIST_DIR}/sysbuild/mcuboot_production.conf courier_boot_production)
  set_property(TARGET ${DEFAULT_IMAGE} APPEND_STRING PROPERTY CONFIG
    "${courier_app_production}\nCONFIG_SAMPLE_BOOTLOADER_LOCKS_DEBUG_PORT=y\n")
  set_property(TARGET mcuboot APPEND_STRING PROPERTY CONFIG "${courier_boot_production}\n")
endif()
