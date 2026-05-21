##################################################
#project name
PROJECT(me_freepairing)
#head file path
INCLUDE_DIRECTORIES(${INCLUDE} ${PROJECT_DIR}/me_freepairing/)
#add executable file 
SET(SRC_LISTS ${PROJECT_DIR}/me_freepairing/main.c)

list(APPEND SRC_LISTS ${PROJECT_DIR}/me_freepairing/curve.c)
list(APPEND SRC_LISTS ${PROJECT_DIR}/me_freepairing/curve_para.c)
ADD_EXECUTABLE (me_freepairing ${SRC_LISTS})
#add link library  
TARGET_LINK_LIBRARIES(me_freepairing ${MIRACL_LIB})