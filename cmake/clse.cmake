##################################################
#project name
PROJECT(clse)
#head file path
INCLUDE_DIRECTORIES(${INCLUDE} ${PROJECT_DIR}/clse/)
#add executable file 
SET(SRC_LISTS ${PROJECT_DIR}/clse/main.cpp)



list(APPEND SRC_LISTS ${PROJECT_DIR}/clse/clse.cpp)

list(APPEND SRC_LISTS ${PROJECT_DIR}/clse/aes.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/big.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/zzn.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/ecn.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/curve/pairing/zzn2.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/clse/ssp_pair.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/clse/common.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/clse/test.cpp)

ADD_EXECUTABLE (clse ${SRC_LISTS})
#add link library  
TARGET_LINK_LIBRARIES(clse ${MIRACL_LIB})


