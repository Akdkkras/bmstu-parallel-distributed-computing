#include "sha1_bruteforce.h"
#include <iostream>
#include <iomanip>
#include <omp.h>

void progressCallback(int currentLength, long long attempts, double progress) {
    std::cout << "\rТекущая длина: " << currentLength 
              << " | Попыток: " << attempts 
              << " | Прогресс: " << std::fixed << std::setprecision(2) << progress << "%";
    std::cout.flush();
}

int main(int argc, char* argv[]) {
    int onGPU = 0;
    #pragma omp target map(from:onGPU)
    {
        onGPU = !omp_is_initial_device();
    }
    if (!onGPU) {
        std::cerr << "GPU недоступен для OpenMP offload. Проверьте компилятор и среду запуска." << std::endl;
        return 1;
    }
    std::cout << "Вычисления выполняются на GPU через OpenMP." << std::endl;

    SHA1BruteForce bruteForce;
    
    bruteForce.setCharset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
    bruteForce.setLengthRange(1, 6);
    bruteForce.setProgressCallback(progressCallback);
    if (argc > 1) bruteForce.setDictionaryFile(argv[1]);
    
    const char* hashes[] = {
        "19149bb28c2ab0ea58719b68c647f7541443cdf6",
        "95b28b679cfd57b33ec0d5507984806c5a6f7a89",
        "4dc9c4dbef01f4fd4197f52d695127916ea01a40"
    };
    for (const char* hash : hashes) {
        bruteForce.setTargetHash(hash);
        std::cout << "\nНачинаем поиск SHA-1: " << hash << std::endl;
    
        std::string result;
        bool found = argc > 1 ? bruteForce.dictionaryAttack(result) : bruteForce.bruteForce(result);
        if (found) {
            std::cout << "\n\nНайдено соответствие: " << result << std::endl;
            std::cout << "Всего попыток: " << bruteForce.getTotalAttempts() << std::endl;
            std::cout << "Затраченное время: " << bruteForce.getElapsedTime() << " секунд" << std::endl;
            std::cout << "Скорость: " << bruteForce.getSpeed() << " попыток/секунду" << std::endl;
        } else {
            std::cout << "\nСоответствие не найдено" << std::endl;
        }
    }
    
    return 0;
}