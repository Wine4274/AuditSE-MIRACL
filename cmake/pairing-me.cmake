##################################################
#project name
PROJECT(pairing_me)
#head file path
INCLUDE_DIRECTORIES(${INCLUDE} ${PROJECT_DIR}/me_pairing/)
#add executable file 
SET(SRC_LISTS ${PROJECT_DIR}/me_pairing/main.cpp)

list(APPEND SRC_LISTS ${PROJECT_DIR}/me_pairing/me.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/me_pairing/aes.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/big.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/zzn.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/ecn.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/curve/pairing/zzn2.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/me_pairing/ssp_pair.cpp)
ADD_EXECUTABLE (pairing_me ${SRC_LISTS})
#add link library  
TARGET_LINK_LIBRARIES(pairing_me ${MIRACL_LIB})