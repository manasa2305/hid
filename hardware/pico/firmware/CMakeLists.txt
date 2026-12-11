cmake_minimum_required(VERSION 3.13)

# Set PICO_SDK_PATH before including pico_sdk_import.cmake
# set(PICO_SDK_PATH /path/to/pico-sdk)

include(pico_sdk_import.cmake)

project(hid_test_firmware C CXX ASM)
set(CMAKE_C_STANDARD 11)

pico_sdk_init()

add_executable(hid_test
    tinyusb_hid_test.c
)

target_include_directories(hid_test PRIVATE ${CMAKE_CURRENT_LIST_DIR})

target_link_libraries(hid_test
    pico_stdlib
    tinyusb_device
    tinyusb_board
)

# USB device descriptors
target_compile_definitions(hid_test PRIVATE
    CFG_TUD_HID=1
    USB_VID=0x1234
    USB_PID=0x5678
)

pico_add_extra_outputs(hid_test)
