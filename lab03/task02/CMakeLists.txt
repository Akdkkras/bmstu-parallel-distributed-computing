find_package(MPI REQUIRED COMPONENTS CXX)
find_package(LibXml2 REQUIRED)

add_executable(lab03_task02 sqli.cpp xml_parser.cpp)
target_link_libraries(lab03_task02 PRIVATE MPI::MPI_CXX LibXml2::LibXml2)
