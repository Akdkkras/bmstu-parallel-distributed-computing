add_executable(task02
    word_count.cpp
)

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

target_link_libraries(task02 PRIVATE OpenSSL::SSL Threads::Threads)
