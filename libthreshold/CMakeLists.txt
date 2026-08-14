cmake_minimum_required(VERSION 3.10)
project(libthreshold C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# 找 OpenSSL
find_package(OpenSSL REQUIRED)

# ── 共享库：LD_PRELOAD 注入 ──
add_library(threshold SHARED
        src/libthreshold.c
        src/config.c
        src/device_uuid.c
        src/conn_table.c
        src/tls_ctx.c
        src/framing.c
        src/dynkey.c
        src/handshake.c
        src/hook.c
)
target_include_directories(threshold PRIVATE include)
target_link_libraries(threshold
        OpenSSL::SSL
        OpenSSL::Crypto
        dl          # dlsym
        pthread     # mutex
)
# 去掉 lib 前缀，输出 libthreshold.so
set_target_properties(threshold PROPERTIES PREFIX "")

# ── 测试客户端 ──
add_executable(test_client test/test_main.c)