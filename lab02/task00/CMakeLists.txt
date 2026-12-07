find_package(OpenMP REQUIRED)

add_executable(lab02_task00 pi_openmp.cpp)
target_link_libraries(lab02_task00 PRIVATE OpenMP::OpenMP_CXX)
