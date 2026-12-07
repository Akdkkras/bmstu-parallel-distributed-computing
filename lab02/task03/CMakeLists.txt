find_package(OpenMP REQUIRED)

add_executable(lab02_task03 main.cpp sha1_bruteforce.cpp)
target_link_libraries(lab02_task03 PRIVATE OpenMP::OpenMP_CXX)

# GCC с пакетом gcc-offload-nvptx: OpenMP offload на NVIDIA GPU (в том числе T4).
# Из корня проекта:
# cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=g++
# cmake --build build --target lab02_task03
# OMP_TARGET_OFFLOAD=MANDATORY ./build/lab02/task03/lab02_task03 [словарь.txt]
target_compile_options(lab02_task03 PRIVATE
    -foffload=nvptx-none -fcf-protection=none -fno-stack-protector)
target_link_options(lab02_task03 PRIVATE
    -fopenmp -foffload=nvptx-none -fcf-protection=none -fno-stack-protector -no-pie)
