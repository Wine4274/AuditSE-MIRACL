##################################################
#project name
PROJECT(me_freepairing)
#head file path
INCLUDE_DIRECTORIES(${INCLUDE} ${PROJECT_DIR}/clpaemks/)
#add executable file 
SET(SRC_LISTS ${PROJECT_DIR}/clpaemks/main.c)

list(APPEND SRC_LISTS ${PROJECT_DIR}/clpaemks/curve.c)
list(APPEND SRC_LISTS ${PROJECT_DIR}/clpaemks/curve_para.c)
list(APPEND SRC_LISTS ${PROJECT_DIR}/clpaemks/sm2broadcast.c)
list(APPEND SRC_LISTS ${PROJECT_DIR}/clpaemks/sm2.c)
list(APPEND SRC_LISTS ${PROJECT_DIR}/clpaemks/sm3.c)

ADD_EXECUTABLE (clpaemks ${SRC_LISTS})
#add link library  
TARGET_LINK_LIBRARIES(clpaemks ${MIRACL_LIB})

