# cmake/audit_se.cmake
##################################################
# project name
PROJECT(audit_se)

# head file path
INCLUDE_DIRECTORIES(${INCLUDE} ${PROJECT_DIR}/audit_se/)

# add executable file
SET(SRC_LISTS ${PROJECT_DIR}/audit_se/main.cpp)

# 根据你的实际文件添加，现在假设有 cuckoo_hash.cpp
list(APPEND SRC_LISTS ${PROJECT_DIR}/audit_se/cuckoo_hash.cpp)
# 如果还有其他文件，继续添加：
list(APPEND SRC_LISTS ${PROJECT_DIR}/audit_se/RobEnc.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/audit_se/crypto/group.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/audit_se/setup.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/audit_se/keygen.cpp)
list(APPEND SRC_LISTS ${PROJECT_DIR}/audit_se/preprocess.cpp)
# list(APPEND SRC_LISTS ${PROJECT_DIR}/audit_se/hash.cpp)

ADD_EXECUTABLE (audit_se ${SRC_LISTS})

# add link library
TARGET_LINK_LIBRARIES(audit_se ${MIRACL_LIB})