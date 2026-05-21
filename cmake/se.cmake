##################################################
#project name
PROJECT(se)
#head file path
INCLUDE_DIRECTORIES(${INCLUDE} ${PROJECT_DIR}/se/)
#add executable file
SET(SE_COMMON_SRC_LISTS
        ${PROJECT_DIR}/se/curve_para.cpp
        ${PROJECT_DIR}/se/curve.cpp
        ${PROJECT_DIR}/se/auditse.cpp
        ${PROJECT_DIR}/se/util.cpp
        ${PROJECT_DIR}/se/aes.cpp
        ${PROJECT_DIR}/se/test.cpp
        ${MIRACL_SRC}/big.cpp
        ${MIRACL_SRC}/zzn.cpp
        ${MIRACL_SRC}/ecn.cpp
        ${MIRACL_SRC}/curve/pairing/zzn2.cpp
        ${MIRACL_SRC}/curve/pairing/ssp_pair.cpp)

ADD_EXECUTABLE(se ${PROJECT_DIR}/se/main.cpp ${SE_COMMON_SRC_LISTS})
ADD_EXECUTABLE(auditse_bench ${PROJECT_DIR}/se/auditse_benchmark.cpp ${SE_COMMON_SRC_LISTS})

#add link library
TARGET_LINK_LIBRARIES(se ${MIRACL_LIB})
TARGET_LINK_LIBRARIES(auditse_bench ${MIRACL_LIB})
