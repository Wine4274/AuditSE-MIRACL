# ##################################################
# #project name
# PROJECT(curve)
# #head file path
# INCLUDE_DIRECTORIES(${INCLUDE} ${PROJECT_DIR}/curve/)
# #add executable file 
# SET(SRC_LISTS ${PROJECT_DIR}/curve/main.c)

# list(APPEND SRC_LISTS ${PROJECT_DIR}/curve/ecc_curve.c)
# list(APPEND SRC_LISTS ${PROJECT_DIR}/curve/ecc_test.c)


# ADD_EXECUTABLE (curve ${SRC_LISTS})
# #add link library  
# TARGET_LINK_LIBRARIES(curve ${MIRACL_LIB})

add_executable(ecc_demo
    ${PROJECT_SOURCE_DIR}/project/curve/main.c
    ${PROJECT_SOURCE_DIR}/project/curve/ecc_curve.c
    ${PROJECT_SOURCE_DIR}/project/curve/ecc_test.c
)

target_include_directories(ecc_demo PRIVATE
    ${PROJECT_SOURCE_DIR}/miracl/include
    ${PROJECT_SOURCE_DIR}/project/curve
)

if(TARGET ${MIRACL_LIB})
    target_link_libraries(ecc_demo ${MIRACL_LIB})
else()
    target_link_libraries(ecc_demo ${PROJECT_SOURCE_DIR}/miracl/lib/miracl.a)
endif()
