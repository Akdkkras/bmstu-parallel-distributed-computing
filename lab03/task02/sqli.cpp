#include <iostream>
#include <cstdlib>
#include <vector>
#include <string>
#include <fstream>
#include <chrono>
#include <thread>
#include <sstream>
#include <regex>
#include <functional>
#include "xml_parser.h"

class SQLMapRunner {
private:
    std::vector<std::string> urls;
    std::string sqlmapPath;
    std::string cookies;

public:
    SQLMapRunner(const std::vector<std::string>& urlList,const std::string& cookies, const std::string& sqlmapPath = "sqlmap")
        : urls(urlList), sqlmapPath(sqlmapPath), cookies(cookies) {}

    std::string executeCommand(const std::string& command) {
        std::string result;
        char buffer[128];
        
        FILE* pipe = popen(command.c_str(), "r");
        if (!pipe) {
            return "Ошибка: не удалось выполнить команду: " + command;
        }
        
        while (fgets(buffer, sizeof(buffer), pipe) != nullptr) {
            result += buffer;
        }
        
        int returnCode = pclose(pipe);
        if (returnCode != 0) {
            result += "\nПредупреждение: команда завершилась с кодом " + std::to_string(returnCode);
        }
        
        return result;
    }
    std::string unescapeXml(const std::string& input) {
        std::string output;
        size_t i = 0;
        size_t pos = 0;
        while (i < input.size()) {
            if (input[i] == '&') {
                output += input.substr(pos, i - pos);
                
                if (input.substr(i, 4) == "<") {
                    output += "<";
                    i += 4;
                } else if (input.substr(i, 4) == ">") {
                    output += ">";
                    i += 4;
                } else if (input.substr(i, 5) == "&") {
                    output += "&";
                    i += 5;
                } else if (input.substr(i, 6) == "\"") {
                    output += "\"";
                    i += 6;
                } else if (input.substr(i, 6) == "'") {
                    output += "'";
                    i += 6;
                } else {
                    ++i;
                }
                pos = i;
            } else {
                ++i;
            }
        }
        output += input.substr(pos);
        return output;
    }
    void runScan(std::string filename){
        XMLParser parser;
        std::vector<TargetInfo> targets = parser.parseFile(filename);
        std::cout << "Запуск SQLMap сканирования..." << std::endl;
        std::cout << "Количество URL для проверки: " << targets.size() << std::endl;
        
        std::ofstream report("sqlmap_report.txt");
        report << "Отчет SQLMap Scanner\n";
        report << "Сгенерирован: " << __DATE__ << " " << __TIME__ << "\n";
        report << "Проверено URL: " << targets.size() << "\n";
        report << "========================================\n\n";


        int completed = 0;
        for (const auto& target : targets) {
            std::stringstream ss;
            ss << sqlmapPath << " -u \"" << unescapeXml(target.url) << "\" --batch --level=1 --risk=1 --cookie '" << cookies << "' --dbs";
            if (!target.data.empty()){
                ss << " --data=\"" << unescapeXml(target.data) << "\"";
            }
            std::string command = ss.str();
            
            std::cout << "\n [" << (completed + 1) << "/" << urls.size() << "] Проверка: " << target.url << std::endl;
            std::cout << "--- Начало вывода ---\n";
            
            auto start = std::chrono::steady_clock::now();
            std::string output = executeCommand(command);
            auto end = std::chrono::steady_clock::now();
            auto duration = std::chrono::duration_cast<std::chrono::seconds>(end - start);
            
            std::cout << output << std::endl;
            std::cout << "--- Конец вывода ---" << std::endl;
            std::cout << "Время выполнения: " << duration.count() << " сек.\n";
            
            // Запись в отчет
            report << "URL: " << target.url << "\n";
            report << "Время проверки: " << duration.count() << " сек.\n";
            report << "Результат:\n" << output << "\n";
            report << "----------------------------------------\n\n";
            
            completed++;
        } 

        report.close();
        std::cout << "\n Проверка завершена!" << std::endl;
        std::cout << " Отчет сохранен в: sqlmap_report.txt" << std::endl;
    }
    void runScan() {
        std::cout << "Запуск SQLMap сканирования..." << std::endl;
        std::cout << "Количество URL для проверки: " << urls.size() << std::endl;
        
        std::ofstream report("sqlmap_report.txt");
        report << "Отчет SQLMap Scanner\n";
        report << "Сгенерирован: " << __DATE__ << " " << __TIME__ << "\n";
        report << "Проверено URL: " << urls.size() << "\n";
        report << "========================================\n\n";

        int completed = 0;
        for (const std::string& url : urls) {
            std::stringstream ss;
            ss << sqlmapPath << " -u \"" << url << "\" --batch --level=1 --risk=1 --cookie '" << cookies << "' --dbs";
            std::string command = ss.str();
            
            std::cout << "\n [" << (completed + 1) << "/" << urls.size() << "] Проверка: " << url << std::endl;
            std::cout << "--- Начало вывода ---\n";
            
            auto start = std::chrono::steady_clock::now();
            std::string output = executeCommand(command);
            auto end = std::chrono::steady_clock::now();
            auto duration = std::chrono::duration_cast<std::chrono::seconds>(end - start);
            
            std::cout << output << std::endl;
            std::cout << "--- Конец вывода ---" << std::endl;
            std::cout << "Время выполнения: " << duration.count() << " сек.\n";
            
            // Запись в отчет
            report << "URL: " << url << "\n";
            report << "Время проверки: " << duration.count() << " сек.\n";
            report << "Результат:\n" << output << "\n";
            report << "----------------------------------------\n\n";
            
            completed++;
            
        }

        report.close();
        std::cout << "\n Проверка завершена!" << std::endl;
        std::cout << " Отчет сохранен в: sqlmap_report.txt" << std::endl;
    }
};

int main() {
    // Массив URL для проверки
    std::vector<std::string> urlArray = {
        "http://localhost:4280/vulnerabilities/sqli/?id=4&Submit=Submit",
        "http://localhost:4280/vulnerabilities/sqli_blind/?id=3&Submit=Submit"
    };

    std::cout << "========================================" << std::endl;
    std::cout << "      SQLMap Runner - C++ Version" << std::endl;
    std::cout << "========================================\n" << std::endl;

    // Проверяем доступность sqlmap
    std::string cookies = "security=low; PHPSESSID=d5dc67afd50ed8143c1b4810684e282c";
    SQLMapRunner runner(urlArray, cookies);
    
    std::cout << "🔧 Проверка доступности sqlmap..." << std::endl;
    std::string testOutput = runner.executeCommand("sqlmap --version");
    
    std::regex version_regex(R"(\d+.\d+.\d+)", std::regex::icase);
    if (!std::regex_search(testOutput,version_regex)) {
        std::cerr << "Ошибка: sqlmap не найден!" << std::endl;
        std::cerr << "Убедитесь, что sqlmap установлен и доступен в PATH" << std::endl;
        std::cerr << "Установка: pip install sqlmap" << std::endl;
        return 1;
    }
    
    std::cout << " SQLMap доступен\n" << std::endl;
    
    // Запускаем сканирование
    runner.runScan("scan_results.xml");
    
    return 0;
}