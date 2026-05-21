##################################################
#project name
PROJECT(me_freepairing)
#head file path
INCLUDE_DIRECTORIES(${INCLUDE} ${PROJECT_DIR}/broadcast/)
#add executable file 
SET(SRC_LISTS ${PROJECT_DIR}/broadcast/main.c)

list(APPEND SRC_LISTS ${PROJECT_DIR}/broadcast/curve.c)
list(APPEND SRC_LISTS ${PROJECT_DIR}/broadcast/curve_para.c)
list(APPEND SRC_LISTS ${PROJECT_DIR}/broadcast/sm2broadcast.c)
list(APPEND SRC_LISTS ${PROJECT_DIR}/broadcast/sm2.c)
list(APPEND SRC_LISTS ${PROJECT_DIR}/broadcast/sm3.c)

ADD_EXECUTABLE (broadcast ${SRC_LISTS})
#add link library  
TARGET_LINK_LIBRARIES(broadcast ${MIRACL_LIB})

