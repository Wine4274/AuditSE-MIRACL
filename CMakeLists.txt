cmake_minimum_required(VERSION 3.1)
project(MIRACL C CXX)

if(NOT ${CMAKE_VERSION} VERSION_LESS "3.1")
    cmake_policy(SET CMP0054 NEW)
endif()

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE "Release")
endif()

set(LIBRARY_OUTPUT_PATH ${CMAKE_CURRENT_BINARY_DIR}/lib)
set(EXECUTABLE_OUTPUT_PATH ${CMAKE_CURRENT_BINARY_DIR}/bin)

set(PROJECT_DIR ${CMAKE_CURRENT_SOURCE_DIR}/project)
set(MIRACL_DIR ${CMAKE_CURRENT_SOURCE_DIR}/miracl)
set(MIRACL_INC ${MIRACL_DIR}/include)
set(MIRACL_SRC ${MIRACL_DIR}/source)
set(MIRACL_LIB "miracl")

set(INCLUDE ${MIRACL_INC} ${MIRACL_SRC} ${MIRACL_SRC}/curve ${MIRACL_SRC}/curve/pairing)

option(BUILD_MIRACL_CORE "Build MIRACL from source with the selected platform configuration" ON)
option(BUILD_CURVE_DEMO "Build the small project/curve ECC demo" ON)
option(BUILD_SE_DEMO "Build the project/se searchable-encryption support test" ON)
option(BUILD_RECON_SE_DEMO "Build the project/recon_se Recon PEKS demo" ON)

message(STATUS "CMAKE_C_COMPILER_ID: ${CMAKE_C_COMPILER_ID}")
message(STATUS "CMAKE_C_FLAGS: ${CMAKE_C_FLAGS}")

# MIRACL relies on platform-specific mirdef.h and mrmuldv.c files. Keep the
# existing source-tree convention used by this project, but select files that
# match the compiler ABI:
#   - MSVC x64:      mirdef.w64 + mrmuldv.w64
#   - MinGW x64:     mirdef.mgw + mrmuldv.g64
#   - Linux GNU x64: mirdef.h64 + mrmuldv.g64
#
# The MinGW distinction matters because Windows uses LLP64: long is 32-bit even
# on 64-bit builds, while Linux uses LP64: long is 64-bit.
file(REMOVE ${MIRACL_INC}/mirdef.h)
file(REMOVE ${MIRACL_SRC}/mrmuldv.c)

if("${CMAKE_C_COMPILER_ID}" STREQUAL "MSVC")
    configure_file(${MIRACL_INC}/mirdef.w64 ${MIRACL_INC}/mirdef.h COPYONLY)
    configure_file(${MIRACL_SRC}/mrmuldv.w64 ${MIRACL_SRC}/mrmuldv.c COPYONLY)
    message(STATUS "Using MIRACL MSVC Win64 configuration")
elseif("${CMAKE_C_COMPILER_ID}" STREQUAL "GNU")
    if(WIN32)
        configure_file(${MIRACL_INC}/mirdef.mgw ${MIRACL_INC}/mirdef.h COPYONLY)
        configure_file(${MIRACL_SRC}/mrmuldv.g64 ${MIRACL_SRC}/mrmuldv.c COPYONLY)
        message(STATUS "Using MIRACL MinGW x64 configuration")
    else()
        configure_file(${MIRACL_INC}/mirdef.h64 ${MIRACL_INC}/mirdef.h COPYONLY)
        configure_file(${MIRACL_SRC}/mrmuldv.g64 ${MIRACL_SRC}/mrmuldv.c COPYONLY)
        message(STATUS "Using MIRACL GNU/Linux x64 configuration")
    endif()
else()
    message(FATAL_ERROR "Unsupported compiler for automatic MIRACL configuration: ${CMAKE_C_COMPILER_ID}")
endif()

if(NOT EXISTS ${MIRACL_INC}/mirdef.h)
    message(FATAL_ERROR "Could not create mirdef.h for ${CMAKE_C_COMPILER_ID}")
endif()
if(NOT EXISTS ${MIRACL_SRC}/mrmuldv.c)
    message(FATAL_ERROR "Could not create mrmuldv.c for ${CMAKE_C_COMPILER_ID}")
endif()

if(BUILD_MIRACL_CORE)
    include(cmake/miracl.cmake)
endif()

if(BUILD_CURVE_DEMO)
    include(cmake/curve.cmake)
endif()

if(BUILD_SE_DEMO)
    include(cmake/se.cmake)
endif()

if(BUILD_RECON_SE_DEMO)
    include(cmake/recon_se.cmake)
endif()

# Optional legacy experiment targets. Enable them locally when needed.
# include(cmake/pairing.cmake)
# include(cmake/pairing-sym.cmake)
# include(cmake/pairing-me.cmake)
# include(cmake/me_freepairing.cmake)
# include(cmake/newproject.cmake)
# include(cmake/broadcast.cmake)
# include(cmake/operationtext.cmake)
# include(cmake/db_se.cmake)
# include(cmake/abs.cmake)
# include(cmake/clse.cmake)
# include(cmake/clpaemks.cmake)
# include(cmake/audit_se.cmake)
