#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <exception>
#include <iomanip>
#include <memory_resource>
#include <sstream>
#include <string_view>
#include <thread>

// Выравниваем состояние потоков и блоки их пулов по типичной кэш-линии.
constexpr std::size_t cacheLineSize = 64;

class CacheAlignedResource : public std::pmr::memory_resource {
    void* do_allocate(std::size_t bytes, std::size_t alignment) override {
        return std::pmr::new_delete_resource()->allocate(bytes, std::max(alignment, cacheLineSize));
    }

    void do_deallocate(void* pointer, std::size_t bytes, std::size_t alignment) override {
        std::pmr::new_delete_resource()->deallocate(pointer, bytes, std::max(alignment, cacheLineSize));
    }

    bool do_is_equal(const std::pmr::memory_resource& other) const noexcept override {
        return this == &other;
    }
};

using WordCountMap = std::pmr::map<std::pmr::string, int>;

struct alignas(cacheLineSize) LocalCounts {
    CacheAlignedResource upstream;
    std::pmr::unsynchronized_pool_resource pool{&upstream};
    WordCountMap counts{&pool};
    std::exception_ptr error;
};

void toLower(std::pmr::string& word) {
    for (char& c : word) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
}

void cleanWord(std::pmr::string& word) {
    // Удаляем знаки препинания в начале слова
    while (!word.empty() && std::ispunct(static_cast<unsigned char>(word.front()))) {
        word.erase(0, 1);
    }

    // Удаляем знаки препинания в конце слова
    while (!word.empty() && std::ispunct(static_cast<unsigned char>(word.back()))) {
        word.pop_back();
    }
}

struct WordCount {
    std::string word;
    int count;
};

bool compareWordCount(const WordCount& a, const WordCount& b) {
    return a.count > b.count;
}

void countWordsInBlock(std::string_view block, WordCountMap& wordCountMap) {
    std::istringstream stream{std::string(block)};
    stream.exceptions(std::ios::badbit);
    std::pmr::string word{wordCountMap.get_allocator().resource()};

    while (stream >> word) {
        cleanWord(word);
        toLower(word);

        if (!word.empty()) {
            wordCountMap[word]++;
        }
    }
}

std::vector<std::string_view> splitIntoBlocks(const std::string& text) {
    constexpr std::size_t blockSize = 16 * 1024;
    std::vector<std::string_view> blocks;
    for (std::size_t begin = 0; begin < text.size();) {
        std::size_t end = begin + std::min(blockSize, text.size() - begin);
        // Продлеваем блок до пробельного символа, чтобы не разрезать слово.
        while (end < text.size() && !std::isspace(static_cast<unsigned char>(text[end]))) {
            end++;
        }
        blocks.emplace_back(text.data() + begin, end - begin);
        begin = end;
    }
    return blocks;
}

int runWordCount(int argc, char* argv[]) {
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

    // Читаем текст и считаем строки до выбора фактического числа потоков.
    std::string text;
    std::string line;
    std::size_t lineNumber = 0;
    while (std::getline(file, line)) {
        text += line;
        text += '\n';
        lineNumber++;
    }
    file.close();

    const auto blocks = splitIntoBlocks(text);
    threadCount = static_cast<unsigned int>(std::min({
        static_cast<std::size_t>(threadCount), lineNumber, blocks.size()
    }));

    // Каждый участник владеет своей картой и несинхронизированным пулом памяти.
    std::vector<LocalCounts> localCounts(threadCount);
    std::atomic<std::size_t> nextBlock{0};
    auto worker = [&](unsigned int threadId) {
        try {
            while (true) {
                const std::size_t index = nextBlock.fetch_add(1, std::memory_order_relaxed);
                if (index >= blocks.size()) {
                    break;
                }
                countWordsInBlock(blocks[index], localCounts[threadId].counts);
            }
        } catch (...) {
            localCounts[threadId].error = std::current_exception();
        }
    };

    // jthread также присоединит уже созданные потоки при ошибке запуска следующего.
    std::vector<std::jthread> threads;
    threads.reserve(threadCount > 0 ? threadCount - 1 : 0);
    for (unsigned int i = 1; i < threadCount; i++) {
        threads.emplace_back(worker, i);
    }
    if (threadCount > 0) {
        worker(0);
    }

    for (std::jthread& thread : threads) {
        thread.join();
    }
    for (const auto& local : localCounts) {
        if (local.error) {
            std::rethrow_exception(local.error);
        }
    }

    // Объединяем частоты, полученные в разных потоках
    std::map<std::string, int> wordCountMap;
    for (const auto& local : localCounts) {
        for (const auto& [word, count] : local.counts) {
            wordCountMap[std::string(word)] += count;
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

int main(int argc, char* argv[]) {
    try {
        return runWordCount(argc, argv);
    } catch (const std::exception& error) {
        std::cerr << "Ошибка обработки файла: " << error.what() << std::endl;
        return 1;
    }
}
