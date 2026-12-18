#include <iostream>
#include <vector>
#include <string>
#include <cstdlib>
#include <sstream>
#include <fstream>
#include <thread>
#include <chrono>

struct ScanResult {
    std::string ip;
    std::string result;
    bool success;
};

// Функция для выполнения сканирования одного IP
ScanResult scan_ip(const std::string& ip) {
    ScanResult result;
    result.ip = ip;
    result.success = false;
    
    std::cout << "Сканирование " << ip << "..." << std::endl;
    std::stringstream command;
    command << "nmap -sV -sC -T4 " << ip << " 2>/dev/null";
    
    // Выполняем команду и читаем вывод
    FILE* pipe = popen(command.str().c_str(), "r");
    if (pipe) {
        char buffer[128];
        std::string output;
        while (fgets(buffer, sizeof(buffer), pipe) != NULL) {
            output += buffer;
        }
        int status = pclose(pipe);
        
        result.result = output;
        result.success = (status == 0);
    }
    
    return result;
}

// Функция для генерации диапазона IP-адресов
std::vector<std::string> generate_ip_range(const std::string& base_ip, int start, int end) {
    std::vector<std::string> ips;
    for (int i = start; i <= end; i++) {
        std::string ip = base_ip + "." + std::to_string(i);
        ips.push_back(ip);
    }
    return ips;
}

int main() {
    std::cout << "=== Nmap Scanner ===" << std::endl;
    
    std::string base_ip = "192.168.1";
    int start_range = 1;
    int end_range = 10;
    
    std::vector<std::string> ip_range = generate_ip_range(base_ip, start_range, end_range);
    std::vector<ScanResult> all_results;
    
    std::cout << "Будет просканировано " << ip_range.size() << " IP-адресов" << std::endl;
    std::cout << "Диапазон: " << base_ip << "." << start_range << " - " << base_ip << "." << end_range << std::endl;
    std::cout << "========================================\n" << std::endl;
    
    // Последовательное сканирование каждого IP
    for (const auto& ip : ip_range) {
        ScanResult result = scan_ip(ip);
        all_results.push_back(result);
        
    }
    std::cout << "\n=== РЕЗУЛЬТАТЫ СКАНИРОВАНИЯ ===" << std::endl;
    
    int successful_scans = 0;
    for (const auto& result : all_results) {
        std::cout << "\nРезультаты для " << result.ip << ":" << std::endl;
        if (result.success) {
            successful_scans++;
            std::cout << result.result << std::endl;
        } else {
            std::cout << "Сканирование не удалось или хост недоступен" << std::endl;
        }
        std::cout << "----------------------------------------" << std::endl;
    }
    
    std::cout << "\nСТАТИСТИКА:" << std::endl;
    std::cout << "Успешных сканирований: " << successful_scans << " из " << ip_range.size() << std::endl;
    
    return 0;
}