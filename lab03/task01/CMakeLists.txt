find_package(MPI REQUIRED COMPONENTS CXX)

add_executable(lab03_task01 nmap.cpp)
target_link_libraries(lab03_task01 PRIVATE MPI::MPI_CXX)
