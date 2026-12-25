# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.20.0)

# The Courier repository is a Zephyr module. A product adds it to its west manifest instead.
list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../../..)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(courier_device)

target_sources(app PRIVATE src/main.c src/sensor.c)
target_sources_ifdef(CONFIG_COURIER_FW_UPDATE app PRIVATE src/update.c)
