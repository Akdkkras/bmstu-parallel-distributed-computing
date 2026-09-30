add_executable(task01
    main.cpp
    floyd_warshall.cpp
    floyd_warshall.h
)

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

target_link_libraries(task01 PRIVATE OpenSSL::SSL Threads::Threads)
