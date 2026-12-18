find_package(MPI REQUIRED COMPONENTS CXX)

add_executable(lab03_task02 sqli.cpp xml_parser.cpp)
target_link_libraries(lab03_task02 PRIVATE MPI::MPI_CXX)
