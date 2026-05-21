##################################################
#project name
PROJECT(db_se)
#head file path
INCLUDE_DIRECTORIES(${INCLUDE} ${PROJECT_DIR}/db_sse/)
#add executable file 
SET(SRC_LISTS ${PROJECT_DIR}/db_se/main.cpp)

list(APPEND SRC_LISTS ${PROJECT_DIR}/db_se/curve_para.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/db_se/curve.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/db_se/util.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/db_se/aes.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/db_se/Zhang.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/db_se/song.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/db_se/he.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/db_se/chen.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/db_se/test.cpp)


ADD_EXECUTABLE (db_se ${SRC_LISTS})
#add link library  
TARGET_LINK_LIBRARIES(db_se ${MIRACL_LIB})