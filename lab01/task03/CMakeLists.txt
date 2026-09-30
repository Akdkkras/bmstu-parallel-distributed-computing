add_executable(task03
    main.cpp
    http_client.cpp
    http_client.h
)

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)
find_package(LibXml2 REQUIRED)

target_link_libraries(task03 PRIVATE
    OpenSSL::SSL
    Threads::Threads
    LibXml2::LibXml2
)
