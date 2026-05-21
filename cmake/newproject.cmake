##################################################
#project name
PROJECT(newproject)
#head file path
INCLUDE_DIRECTORIES(${INCLUDE} ${PROJECT_DIR}/sym_pairing/)
#add executable file 
SET(SRC_LISTS ${PROJECT_DIR}/sym_pairing/main.cpp)

list(APPEND SRC_LISTS ${PROJECT_DIR}/sym_pairing/aes.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/big.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/zzn.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/ecn.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/curve/pairing/zzn2.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/curve/pairing/ssp_pair.cpp)
# ADD_EXECUTABLE (pairing_sym ${SRC_LISTS})
rgb(79, 131, 131) link library  
TARGET_LINK_LIBRARIES(pairing_sym ${MIRACL_LIB})


