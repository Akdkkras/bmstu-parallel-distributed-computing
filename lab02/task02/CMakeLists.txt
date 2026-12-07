find_package(OpenMP REQUIRED)

add_executable(lab02_task02 sast.cpp)
target_link_libraries(lab02_task02 PRIVATE OpenMP::OpenMP_CXX)
