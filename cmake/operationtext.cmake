##################################################
#project name
PROJECT(operation_test)
#head file path
INCLUDE_DIRECTORIES(${INCLUDE} ${PROJECT_DIR}/operation_test/)
#add executable file 
SET(SRC_LISTS ${PROJECT_DIR}/operation_test/main.cpp)

list(APPEND SRC_LISTS ${PROJECT_DIR}/operation_test/aes.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/big.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/zzn.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/ecn.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/curve/pairing/zzn2.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/operation_test/ssp_pair.cpp)

ADD_EXECUTABLE (operation_test ${SRC_LISTS})
#add link library  
TARGET_LINK_LIBRARIES(operation_test ${MIRACL_LIB})


