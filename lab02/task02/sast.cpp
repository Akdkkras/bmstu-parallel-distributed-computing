#include <iostream>
#include <vector>
#include <string>
#include <unordered_map>
#include <algorithm>
#include <cctype>
#include <fstream>
#include <set>
#include <filesystem>

struct SecurityIssue {
    std::string type;
    std::string description;
    int line_number;
    std::string code_snippet;
    std::string filename;
};

struct CodeToken {
    std::string content;
    std::string type;  // "dangerous_function", "sensitive_data", "potential_credential", "identifier"
    int line_number;
};

class SASTAnalyzer {
private:
    std::vector<CodeToken> tokens;
    std::vector<SecurityIssue> issues;
    std::string current_filename;
    
    std::vector<std::string> dangerous_functions = {
        "strcpy", "strcat", "gets", "sprintf", "scanf",
        "system", "popen", "exec", "malloc", "free"
    };
    
    std::vector<std::string> sensitive_keywords = {
        "password", "secret", "key", "token", "auth"
    };

public:
    // Упрощенный токенизатор кода
    void tokenize(const std::vector<std::string>& source_lines) {
        tokens.clear();
        std::vector<std::vector<CodeToken>> line_tokens(source_lines.size());
        
        #pragma omp parallel for schedule(static)
        for (int i = 0; i < source_lines.size(); ++i) {
            std::string line = source_lines[i];
            std::string current_token;
            
            for (char c : line) {
                if (std::isspace(static_cast<unsigned char>(c)) || 
                    std::ispunct(static_cast<unsigned char>(c))) {
                    if (!current_token.empty()) {
                        CodeToken token;
                        token.content = current_token;
                        token.line_number = i + 1;
                        
                        if (std::find(dangerous_functions.begin(), 
                                    dangerous_functions.end(), 
                                    current_token) != dangerous_functions.end()) {
                            token.type = "dangerous_function";
                        } else if (std::find(sensitive_keywords.begin(), 
                                          sensitive_keywords.end(), 
                                          current_token) != sensitive_keywords.end()) {
                            token.type = "sensitive_data";
                        } else if (current_token.find("pass") != std::string::npos) {
                            token.type = "potential_credential";
                        } else {
                            token.type = "identifier";
                        }
                        
                        line_tokens[i].push_back(token);
                        current_token.clear();
                    }
                } else {
                    current_token += c;
                }
            }
            
            if (!current_token.empty()) {
                CodeToken token;
                token.content = current_token;
                token.line_number = i + 1;
                
                if (std::find(dangerous_functions.begin(), 
                            dangerous_functions.end(), 
                            current_token) != dangerous_functions.end()) {
                    token.type = "dangerous_function";
                } else if (std::find(sensitive_keywords.begin(), 
                                  sensitive_keywords.end(), 
                                  current_token) != sensitive_keywords.end()) {
                    token.type = "sensitive_data";
                } else if (current_token.find("pass") != std::string::npos) {
                    token.type = "potential_credential";
                } else {
                    token.type = "identifier";
                }
                
                line_tokens[i].push_back(token);
            }
        }

        for (const auto& row : line_tokens) {
            tokens.insert(tokens.end(), row.begin(), row.end());
        }
    }

    void analyze_buffer_overflows(std::vector<SecurityIssue>& local_issues) {
        #pragma omp for schedule(static) nowait
        for (int i = 0; i < tokens.size(); ++i) {
            if (tokens[i].content == "strcpy" || tokens[i].content == "strcat") {
                SecurityIssue issue;
                issue.type = "BUFFER_OVERFLOW";
                issue.description = "Использование небезопасной функции: " + tokens[i].content;
                issue.line_number = tokens[i].line_number;
                issue.code_snippet = "Обнаружена потенциально опасная операция копирования";
                issue.filename = current_filename;
                
                local_issues.push_back(issue);
            }
        }
    }

    void analyze_memory_leaks() {
        std::vector<int> malloc_lines;
        std::vector<int> free_lines;
        
        for (int i = 0; i < tokens.size(); ++i) {
            if (tokens[i].content == "malloc") {
                malloc_lines.push_back(tokens[i].line_number);
            } else if (tokens[i].content == "free") {
                free_lines.push_back(tokens[i].line_number);
            }
        }
        
        for (int i = 0; i < malloc_lines.size(); ++i) {
            bool has_corresponding_free = false;
            
            for (int free_line : free_lines) {
                if (free_line > malloc_lines[i]) {
                    has_corresponding_free = true;
                    break;
                }
            }
            
            if (!has_corresponding_free) {
                SecurityIssue issue;
                issue.type = "MEMORY_LEAK";
                issue.description = "Возможная утечка памяти: malloc без соответствующего free";
                issue.line_number = malloc_lines[i];
                issue.code_snippet = "Память выделена, но не освобождена";
                issue.filename = current_filename;
                
                issues.push_back(issue);
            }
        }
    }

    void analyze_sensitive_data(std::vector<SecurityIssue>& local_issues) {
        #pragma omp for schedule(static) nowait
        for (int i = 0; i < tokens.size(); ++i) {
            if (tokens[i].type == "sensitive_data" || 
                tokens[i].type == "potential_credential") {
                
                SecurityIssue issue;
                issue.type = "SENSITIVE_DATA_EXPOSURE";
                issue.description = "Обнаружены чувствительные данные: " + tokens[i].content;
                issue.line_number = tokens[i].line_number;
                issue.code_snippet = "Потенциальное раскрытие конфиденциальной информации";
                issue.filename = current_filename;
                
                local_issues.push_back(issue);
            }
        }
    }

    void analyze_command_injection(std::vector<SecurityIssue>& local_issues) {
        #pragma omp for schedule(static) nowait
        for (int i = 0; i < tokens.size(); ++i) {
            if (tokens[i].content == "system" || tokens[i].content == "popen") {
                SecurityIssue issue;
                issue.type = "COMMAND_INJECTION";
                issue.description = "Использование системных команд: " + tokens[i].content;
                issue.line_number = tokens[i].line_number;
                issue.code_snippet = "Возможность инъекции команд через пользовательский ввод";
                issue.filename = current_filename;
                
                local_issues.push_back(issue);
            }
        }
    }

    void analyze_format_strings(std::vector<SecurityIssue>& local_issues) {
        #pragma omp for schedule(static) nowait
        for (int i = 0; i < tokens.size(); ++i) {
            if (tokens[i].content == "printf" || tokens[i].content == "sprintf") {
                SecurityIssue issue;
                issue.type = "FORMAT_STRING";
                issue.description = "Использование форматных строк: " + tokens[i].content;
                issue.line_number = tokens[i].line_number;
                issue.code_snippet = "Потенциальная уязвимость форматной строки";
                issue.filename = current_filename;
                
                local_issues.push_back(issue);
            }
        }
    }

    void analyze(const std::vector<std::string>& source_code, 
                 const std::string& filename = "") {
        current_filename = filename;
        
        std::cout << "Начало SAST анализа";
        if (!filename.empty()) {
            std::cout << ": " << filename;
        }
        std::cout << "..." << std::endl;
        
        tokenize(source_code);
        std::cout << "Токенизация завершена. Найдено токенов: " << tokens.size() << std::endl;
        
        #pragma omp parallel
        {
            std::vector<SecurityIssue> local_issues;

            analyze_buffer_overflows(local_issues);
            analyze_sensitive_data(local_issues);
            analyze_command_injection(local_issues);
            analyze_format_strings(local_issues);

            // Каждый поток добавляет накопленные предупреждения один раз.
            #pragma omp critical
            issues.insert(issues.end(), local_issues.begin(), local_issues.end());
        }

        analyze_memory_leaks();
        
        std::cout << "Анализ завершен. Найдено проблем: " << issues.size() << std::endl;
    }

    void print_results() {
        std::cout << "\n=== РЕЗУЛЬТАТЫ SAST АНАЛИЗА ===" << std::endl;
        
        std::unordered_map<std::string, std::vector<SecurityIssue>> grouped_issues;
        
        for (const auto& issue : issues) {
            grouped_issues[issue.type].push_back(issue);
        }
        
        for (const auto& group : grouped_issues) {
            std::cout << "\n--- " << group.first << " (" << group.second.size() << " найденных) ---" << std::endl;
            
            for (const auto& issue : group.second) {
                if (!issue.filename.empty()) {
                    std::cout << issue.filename << ":" << issue.line_number 
                              << ": " << issue.description << std::endl;
                } else {
                    std::cout << "Строка " << issue.line_number << ": " 
                              << issue.description << std::endl;
                }
                std::cout << "   Контекст: " << issue.code_snippet << std::endl;
            }
        }
        
        std::cout << "\n=== СВОДНАЯ СТАТИСТИКА ===" << std::endl;
        std::cout << "Всего проблем безопасности: " << issues.size() << std::endl;
        
        for (const auto& group : grouped_issues) {
            std::cout << group.first << ": " << group.second.size() << std::endl;
        }
    }
    
    const std::vector<SecurityIssue>& get_issues() const {
        return issues;
    }
};

std::vector<std::string> read_source_file(const std::string& filename) {
    std::vector<std::string> lines;
    std::ifstream file(filename);
    std::string line;
    
    while (std::getline(file, line)) {
        lines.push_back(line);
    }
    
    return lines;
}

bool has_source_extension(const std::filesystem::path& path) {
    static const std::set<std::string> source_extensions = {
        ".c", ".cpp", ".cc", ".cxx", ".h", ".hpp"
    };
    return source_extensions.count(path.extension().string()) > 0;
}

std::vector<std::string> collect_files(int argc, char* argv[]) {
    std::vector<std::string> files;
    
    for (int i = 1; i < argc; i++) {
        std::filesystem::path path(argv[i]);
        
        if (std::filesystem::is_directory(path)) {
            for (const auto& entry : std::filesystem::recursive_directory_iterator(path)) {
                if (entry.is_regular_file() && has_source_extension(entry.path())) {
                    files.push_back(entry.path().string());
                }
            }
        } else if (std::filesystem::exists(path)) {
            files.push_back(path.string());
        } else {
            std::cerr << "Файл или каталог не найден: " << path.string() << std::endl;
        }
    }
    
    std::sort(files.begin(), files.end());
    return files;
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Использование: sast <файл или каталог> [ещё файлы/каталоги...]" << std::endl;
        std::cerr << "Анализирует исходники C/C++ на уязвимости" << std::endl;
        return 1;
    }
    
    SASTAnalyzer analyzer;
    
    std::vector<std::string> files = collect_files(argc, argv);
    
    if (files.empty()) {
        std::cerr << "Не найдено файлов для анализа" << std::endl;
        return 1;
    }
    
    for (const auto& file : files) {
        std::vector<std::string> source_code = read_source_file(file);
        
        if (!source_code.empty()) {
            analyzer.analyze(source_code, file);
        }
    }
    
    analyzer.print_results();
    
    return 0;
}