#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <cctype>
#include <functional>
#include <iomanip>
#include <sstream>
#include <thread>

std::string toLower(const std::string& str) {
    std::string result;
    for (char c : str) {
        result += std::tolower(c);
    }
    return result;
}

std::string cleanWord(std::string word) {
    // Удаляем знаки препинания в начале слова
    while (!word.empty() && std::ispunct(word.front())) {
        word.erase(0, 1);
    }

    // Удаляем знаки препинания в конце слова
    while (!word.empty() && std::ispunct(word.back())) {
        word.pop_back();
    }

    return word;
}

struct WordCount {
    std::string word;
    int count;
};

bool compareWordCount(const WordCount& a, const WordCount& b) {
    return a.count > b.count;
}

void countWordsInBlock(const std::string& block, std::map<std::string, int>& wordCountMap) {
    std::istringstream stream(block);
    std::string word;

    while (stream >> word) {
        word = cleanWord(word);
        word = toLower(word);

        if (!word.empty()) {
            wordCountMap[word]++;
        }
    }
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Использование: " << argv[0]
                  << " <файл> [количество слов] [количество потоков]" << std::endl;
        return 1;
    }
    std::string filename = argv[1];
    int topN = 10;
    if (argc > 2) {
        topN = std::stoi(argv[2]);
    }

    unsigned int threadCount = std::thread::hardware_concurrency();
    if (threadCount == 0) {
        threadCount = 1;
    }
    if (argc > 3) {
        threadCount = std::max(1, std::stoi(argv[3]));
    }

    // Открываем файл
    std::ifstream file(filename);
    if (!file.is_open()) {
        std::cerr << "Не удалось открыть файл: " << filename << std::endl;
        return 1;
    }

    // Распределяем строки файла по блокам
    std::vector<std::string> blocks(threadCount);
    std::string line;
    std::size_t lineNumber = 0;
    while (std::getline(file, line)) {
        blocks[lineNumber % threadCount] += line + '\n';
        lineNumber++;
    }
    file.close();

    // Каждый поток пишет только в свою карту, поэтому mutex не нужен
    std::vector<std::map<std::string, int>> localMaps(threadCount);
    std::vector<std::thread> threads;
    threads.reserve(threadCount);

    for (unsigned int i = 0; i < threadCount; i++) {
        threads.emplace_back(countWordsInBlock, std::cref(blocks[i]), std::ref(localMaps[i]));
    }

    for (std::thread& thread : threads) {
        thread.join();
    }

    // Объединяем частоты, полученные в разных потоках
    std::map<std::string, int> wordCountMap;
    for (const auto& localMap : localMaps) {
        for (const auto& [word, count] : localMap) {
            wordCountMap[word] += count;
        }
    }

    std::vector<WordCount> wordCounts;
    for (const auto& pair : wordCountMap) {
        wordCounts.push_back({pair.first, pair.second});
    }

    std::sort(wordCounts.begin(), wordCounts.end(), compareWordCount);

    // Выводим результаты
    std::cout << "Топ-" << topN << " самых частых слов в файле '" << filename << "':" << std::endl;
    std::cout << std::setw(20) << std::left << "Слово" << "Количество" << std::endl;
    std::cout << std::string(30, '-') << std::endl;

    int limit = std::min(topN, static_cast<int>(wordCounts.size()));
    for (int i = 0; i < limit; i++) {
        std::cout << std::setw(20) << std::left << wordCounts[i].word
                  << wordCounts[i].count << std::endl;
    }

    return 0;
}
