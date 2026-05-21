##################################################
#project name
PROJECT(ake2sst)
#head file path
INCLUDE_DIRECTORIES(${INCLUDE})
#add executable file 
SET(SRC_LISTS ${MIRACL_SRC}/curve/pairing/ake2sst.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/big.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/zzn.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/ecn.cpp)
list(APPEND SRC_LISTS ${MIRACL_SRC}/curve/pairing/zzn2.cpp)
ADD_EXECUTABLE (ake2sst ${SRC_LISTS})
#add link library  
TARGET_LINK_LIBRARIES(ake2sst ${MIRACL_LIB})