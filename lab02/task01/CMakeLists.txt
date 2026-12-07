find_package(OpenMP REQUIRED)

add_executable(lab02_task01 main.cpp spam_filter.cpp)
target_link_libraries(lab02_task01 PRIVATE OpenMP::OpenMP_CXX)
