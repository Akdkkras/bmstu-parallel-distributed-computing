find_package(MPI REQUIRED COMPONENTS CXX)

add_executable(lab03_task03 ioc.cpp)
target_link_libraries(lab03_task03 PRIVATE MPI::MPI_CXX)
