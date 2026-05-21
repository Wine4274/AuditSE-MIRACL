##################################################
#project name
PROJECT(abssv)
#head file path
INCLUDE_DIRECTORIES(${INCLUDE} ${PROJECT_DIR}/abs/)
#add executable file 
SET(SRC_LISTS ${PROJECT_DIR}/abs/main.cpp)


list(APPEND SRC_LISTS ${PROJECT_DIR}/abs/me.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/abs/sa2.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/abs/trams.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/abs/avs.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/abs/dabs.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/abs/aes.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/big.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/zzn.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/ecn.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/curve/pairing/zzn2.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/abs/ssp_pair.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/abs/common.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/abs/test.cpp)

ADD_EXECUTABLE (abs ${SRC_LISTS})
#add link library  
TARGET_LINK_LIBRARIES(abs ${MIRACL_LIB})


