##################################################
# Recon PEKS searchable-encryption demo
INCLUDE_DIRECTORIES(${INCLUDE} ${PROJECT_DIR}/recon_se/)

SET(RECON_SE_SRC_LISTS
        ${PROJECT_DIR}/recon_se/recon.cpp
        ${MIRACL_SRC}/big.cpp
        ${MIRACL_SRC}/zzn.cpp
        ${MIRACL_SRC}/ecn.cpp
        ${MIRACL_SRC}/curve/pairing/zzn2.cpp
        ${MIRACL_SRC}/curve/pairing/ssp_pair.cpp)

ADD_EXECUTABLE(recon_se ${PROJECT_DIR}/recon_se/main.cpp ${RECON_SE_SRC_LISTS})
TARGET_LINK_LIBRARIES(recon_se ${MIRACL_LIB})
