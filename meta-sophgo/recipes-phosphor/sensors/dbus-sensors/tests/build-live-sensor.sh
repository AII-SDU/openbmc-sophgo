#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Build only the test fixture and production sources natively. No system install.
set -eu
if [ "$#" -ne 5 ]; then
    echo "Usage: sh build-live-sensor.sh DBUS_SENSORS_SOURCE SDBUSPLUS_SOURCE SYSTEMD_INCLUDE CXX_BINARY OUTPUT_BINARY" >&2
    exit 2
fi
power_test_sensor=$1
power_test_sdbus=$2
power_test_systemd=$3
power_test_cxx=$4
power_test_output=$5
power_test_script_dir=$(dirname "$(realpath "$0")")
"$power_test_cxx" -std=c++20 -O1 -ffunction-sections -fdata-sections \
    -Wl,--gc-sections -D_FILE_OFFSET_BITS=64 -DBOOST_ASIO_HAS_IO_URING \
    -DBOOST_ASIO_DISABLE_EPOLL -DBOOST_ASIO_USE_TS_EXECUTOR_AS_DEFAULT \
    -DBOOST_ASIO_DISABLE_THREADS -DBOOST_ERROR_CODE_HEADER_ONLY \
    -DBOOST_ALLOW_DEPRECATED_HEADERS \
    -I "$power_test_script_dir/.." -I "$power_test_sensor/src" \
    -I "$power_test_sensor/../build/src" -I "$power_test_systemd" \
    -idirafter "$power_test_sensor/../recipe-sysroot/usr/include" \
    "$power_test_script_dir/test-live-sensor.cpp" \
    "$power_test_sensor/src/PSUSensor.cpp" \
    "$power_test_sensor/src/Thresholds.cpp" \
    "$power_test_sensor/src/Utils.cpp" \
    "$power_test_sensor/src/SensorPaths.cpp" \
    "$power_test_sdbus/src/bus.cpp" \
    "$power_test_sdbus/src/exception.cpp" \
    "$power_test_sdbus/src/message/native_types.cpp" \
    "$power_test_sdbus/src/sdbus.cpp" \
    "$power_test_sdbus/src/server/interface.cpp" \
    "$power_test_sdbus/src/server/transaction.cpp" \
    -l:libsystemd.so.0 -l:liburing.so.2 -pthread -o "$power_test_output"
