#include <iostream>
#include <vector>
#include <string>
#include <map>
#include <algorithm>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <chrono>

const std::string IOC_FEED_PATH = "ioc/dataset/iocs.txt";
const std::string DATA_SOURCES_PATH = "ioc/dataset/sources.txt";

struct IOCPattern {
    std::string type;
    std::string value;
    std::string description;
    std::string severity;
};

struct ScanResult {
    std::string data_source;
    IOCPattern matched_ioc;
    std::string context;
    long timestamp;
};

std::string trim(const std::string& text) {
    size_t start = text.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) {
        return "";
    }
    size_t end = text.find_last_not_of(" \t\r\n");
    return text.substr(start, end - start + 1);
}

std::vector<std::string> split_line(const std::string& line, char delimiter) {
    std::vector<std::string> parts;
    std::stringstream stream(line);
    std::string part;

    while (std::getline(stream, part, delimiter)) {
        parts.push_back(part);
    }

    return parts;
}

class IOCScanner {
private:
    std::vector<IOCPattern> known_iocs;
    
public:
    bool load_iocs(const std::string& feed_path) {
        std::ifstream feed(feed_path);
        if (!feed.is_open()) {
            return false;
        }
        
        known_iocs.clear();
        std::string line;
        
        while (std::getline(feed, line)) {
            std::string trimmed = trim(line);
            if (trimmed.empty() || trimmed[0] == '#') {
                continue;
            }
            
            std::vector<std::string> parts = split_line(trimmed, ';');
            if (parts.size() != 4) {
                continue;
            }
            
            IOCPattern ioc;
            ioc.type = trim(parts[0]);
            ioc.value = trim(parts[1]);
            ioc.description = trim(parts[2]);
            ioc.severity = trim(parts[3]);
            known_iocs.push_back(ioc);
        }
        
        return true;
    }
    
    std::vector<ScanResult> scan_data_chunk(const std::string& data_source, const std::string& data_chunk) {
        std::vector<ScanResult> findings;
        
        for (const auto& ioc : known_iocs) {
            if (ioc.type == "string" || ioc.type == "domain") {
                if (data_chunk.find(ioc.value) != std::string::npos) {
                    ScanResult result;
                    result.data_source = data_source;
                    result.matched_ioc = ioc;
                    result.context = "Found in data chunk";
                    result.timestamp = std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::system_clock::now().time_since_epoch()).count();
                    findings.push_back(result);
                }
            }
        }
        
        return findings;
    }
    
    std::vector<ScanResult> scan_file(const std::string& file_path) {
        std::vector<ScanResult> findings;
        std::ifstream file(file_path);
        
        if (!file.is_open()) {
            ScanResult error_result;
            error_result.data_source = file_path;
            error_result.matched_ioc = {"error", "", "Cannot open file", "LOW"};
            error_result.context = "File access error";
            findings.push_back(error_result);
            return findings;
        }
        
        std::string line;
        int line_number = 0;
        
        while (std::getline(file, line)) {
            line_number++;
            auto line_findings = scan_data_chunk(file_path + ":" + std::to_string(line_number), line);
            findings.insert(findings.end(), line_findings.begin(), line_findings.end());
        }
        
        file.close();
        return findings;
    }
};

bool load_data_sources(const std::string& sources_path, std::vector<std::string>& sources) {
    std::ifstream file(sources_path);
    if (!file.is_open()) {
        return false;
    }
    
    std::string line;
    
    while (std::getline(file, line)) {
        std::string trimmed = trim(line);
        if (!trimmed.empty() && trimmed[0] != '#') {
            sources.push_back(trimmed);
        }
    }
    
    return true;
}

void generate_ioc_report(const std::vector<ScanResult>& results) {
    std::map<std::string, int> severity_stats;
    std::map<std::string, std::vector<ScanResult>> findings_by_source;
    
    for (const auto& result : results) {
        severity_stats[result.matched_ioc.severity]++;
        findings_by_source[result.data_source].push_back(result);
    }
    
    std::cout << "\n ОТЧЕТ ПО ПОИСКУ IoC" << std::endl;
    std::cout << "==========================================" << std::endl;
    std::cout << "Всего найдено совпадений: " << results.size() << std::endl;
    
    std::cout << "\n СТАТИСТИКА ПО УРОВНЮ:" << std::endl;
    for (const auto& stat : severity_stats) {
        std::cout << "  " << stat.first << ": " << stat.second << std::endl;
    }
    
    std::cout << "\n ОБНАРУЖЕННЫЕ УГРОЗЫ:" << std::endl;
    for (const auto& source : findings_by_source) {
        if (!source.second.empty()) {
            std::cout << "\nИсточник: " << source.first << std::endl;
            for (const auto& finding : source.second) {
                std::cout << "  [" << finding.matched_ioc.severity << "] " 
                          << finding.matched_ioc.description << std::endl;
                std::cout << "     Тип: " << finding.matched_ioc.type 
                          << ", Значение: " << finding.matched_ioc.value << std::endl;
                std::cout << "     Контекст: " << finding.context << std::endl;
            }
        }
    }
}

int main() {
    std::cout << "🔍 Запуск поиска индикаторов компрометации..." << std::endl;
    
    IOCScanner scanner;
    if (!scanner.load_iocs(IOC_FEED_PATH)) {
        std::cerr << "Не удалось открыть базу IoC: " << IOC_FEED_PATH << std::endl;
        return 1;
    }
    
    std::vector<std::string> data_sources;
    if (!load_data_sources(DATA_SOURCES_PATH, data_sources)) {
        std::cerr << "Не удалось открыть список источников: " << DATA_SOURCES_PATH << std::endl;
        return 1;
    }
    
    std::vector<ScanResult> all_findings;
    
    auto start_time = std::chrono::high_resolution_clock::now();
    
    std::cout << "Источников данных для сканирования: " << data_sources.size() << std::endl;
    
    for (const auto& source : data_sources) {
        auto findings = scanner.scan_file(source);
        all_findings.insert(all_findings.end(), findings.begin(), findings.end());
    }
    
    auto end_time = std::chrono::high_resolution_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end_time - start_time);
    
    std::cout << "Время выполнения: " << duration.count() << " мс" << std::endl;
    
    generate_ioc_report(all_findings);
    
    return 0;
}
