#include "sha1_bruteforce.h"
#include <iostream>
#include <iomanip>
#include <sstream>
#include <cmath>
#include <fstream>
#include <algorithm>
#include <cctype>

// Обработка одного 64-байтового блока SHA-1.
#pragma omp declare target
void sha1_block(const unsigned char* block, uint32_t h[5]) {
    uint32_t w[80];
    for (int j = 0; j < 16; ++j) {
        w[j] = (static_cast<uint32_t>(block[j*4]) << 24) |
               (static_cast<uint32_t>(block[j*4+1]) << 16) |
               (static_cast<uint32_t>(block[j*4+2]) << 8) |
               static_cast<uint32_t>(block[j*4+3]);
    }
    for (int j = 16; j < 80; ++j) {
        uint32_t x = w[j-3] ^ w[j-8] ^ w[j-14] ^ w[j-16];
        w[j] = (x << 1) | (x >> 31);
    }

    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int j = 0; j < 80; ++j) {
        uint32_t f, k;
        if (j < 20) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999;
        } else if (j < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1;
        } else if (j < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDC;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6;
        }
        uint32_t temp = (a << 5 | a >> 27) + f + e + k + w[j];
        e = d;
        d = c;
        c = (b << 30) | (b >> 2);
        b = a;
        a = temp;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
}
#pragma omp end declare target

SHA1BruteForce::SHA1BruteForce() 
    : minLength(1), maxLength(6), totalAttempts(0), elapsedTime(0.0) {
    charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
}

SHA1BruteForce::~SHA1BruteForce() {
}

void SHA1BruteForce::setTargetHash(const std::string& targetHash) {
    this->targetHash = targetHash;
}

void SHA1BruteForce::setCharset(const std::string& charset) {
    this->charset = charset;
}

void SHA1BruteForce::setLengthRange(int minLength, int maxLength) {
    this->minLength = minLength;
    this->maxLength = maxLength;
}

void SHA1BruteForce::setProgressCallback(std::function<void(int, long long, double)> callback) {
    this->progressCallback = callback;
}

void SHA1BruteForce::setDictionaryFile(const std::string& dictionaryPath) {
    this->dictionaryPath = dictionaryPath;
}

void SHA1BruteForce::setDictionaryRules(const std::vector<std::string>& rules) {
    this->dictionaryRules = rules;
}

std::string SHA1BruteForce::computeSHA1(const std::string& input) {
    std::string msg = input;
    uint64_t original_bit_len = static_cast<uint64_t>(input.size()) * 8;

    msg += static_cast<char>(0x80);
    while ((msg.size() * 8) % 512 != 448) {
        msg += static_cast<char>(0x00);
    }
    for (int i = 7; i >= 0; --i) {
        msg += static_cast<char>((original_bit_len >> (i * 8)) & 0xFF);
    }

    uint32_t h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};

    for (size_t i = 0; i < msg.size(); i += 64) {
        sha1_block(reinterpret_cast<const unsigned char*>(msg.data() + i), h);
    }

    return toHexString(h[0]) + toHexString(h[1]) + toHexString(h[2]) +
           toHexString(h[3]) + toHexString(h[4]);
}

std::string SHA1BruteForce::toHexString(uint32_t value)
{
    std::stringstream ss;
    ss << std::hex << std::setfill('0') << std::setw(8) << value;
    return ss.str();
}

long long SHA1BruteForce::calculateTotalCombinations() const {
    long long total = 0;
    for (int len = minLength; len <= maxLength; len++) {
        total += static_cast<long long>(std::pow(charset.size(), len));
    }
    return total;
}

std::vector<std::string> SHA1BruteForce::applyRules(const std::string& word) {
    std::vector<std::string> transformations;
    transformations.push_back(word);
    
    std::string upper = word;
    std::transform(upper.begin(), upper.end(), upper.begin(), ::toupper);
    transformations.push_back(upper);
    
    std::string lower = word;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
    transformations.push_back(lower);
    
    if (!word.empty()) {
        std::string capitalized = word;
        capitalized[0] = std::toupper(capitalized[0]);
        transformations.push_back(capitalized);
    }
    
    for (int i = 0; i <= 999; i++) {
        transformations.push_back(word + std::to_string(i));
        if (i <= 99) {
            transformations.push_back(word + (i < 10 ? "0" + std::to_string(i) : std::to_string(i)));
        }
    }
    
    std::string leet = word;
    std::replace(leet.begin(), leet.end(), 'a', '@');
    std::replace(leet.begin(), leet.end(), 'e', '3');
    std::replace(leet.begin(), leet.end(), 'i', '1');
    std::replace(leet.begin(), leet.end(), 'o', '0');
    std::replace(leet.begin(), leet.end(), 's', '$');
    transformations.push_back(leet);
    
    transformations.push_back(word + word);
    
    std::string reversed = word;
    std::reverse(reversed.begin(), reversed.end());
    transformations.push_back(reversed);
    
    std::sort(transformations.begin(), transformations.end());
    transformations.erase(std::unique(transformations.begin(), transformations.end()), transformations.end());
    
    return transformations;
}

bool SHA1BruteForce::dictionaryAttack(std::string& result) {
    if (targetHash.size() != 40) {
        std::cerr << "Некорректная длина SHA-1" << std::endl;
        return false;
    }
    if (dictionaryPath.empty()) {
        std::cerr << "Dictionary path not set!" << std::endl;
        return false;
    }
    
    std::ifstream file(dictionaryPath);
    if (!file.is_open()) {
        std::cerr << "Cannot open dictionary file: " << dictionaryPath << std::endl;
        return false;
    }
    
    bool found = false;
    totalAttempts = 0;
    startTime = clock();
    
    std::vector<std::string> dictionaryWords;
    std::string word;
    
    while (std::getline(file, word)) {
        if (!word.empty()) {
            dictionaryWords.push_back(word);
        }
    }
    file.close();
    
    std::cout << "Loaded " << dictionaryWords.size() << " words from dictionary" << std::endl;
    
    long long totalWords = dictionaryWords.size();
    long long processedWords = 0;
    char target[40];
    std::copy_n(targetHash.data(), 40, target);
    
    for (size_t i = 0; i < dictionaryWords.size() && !found; i++) {
        
        std::vector<std::string> candidates = applyRules(dictionaryWords[i]);
        // Подготовка данных на CPU: GPU получает обычные массивы вместо std::string.
        std::vector<unsigned char> blocks;
        std::vector<size_t> offsets(1, 0);
        for (const auto& candidate : candidates) {
            if (candidate.size() >= static_cast<size_t>(minLength) &&
                candidate.size() <= static_cast<size_t>(maxLength)) {
                // Дополнение SHA-1 такое же, как в computeSHA1().
                blocks.insert(blocks.end(), candidate.begin(), candidate.end());
                blocks.push_back(0x80);
                while (blocks.size() % 64 != 56) blocks.push_back(0);
                uint64_t bits = static_cast<uint64_t>(candidate.size()) * 8;
                for (int k = 7; k >= 0; --k) {
                    blocks.push_back(static_cast<unsigned char>(bits >> (k * 8)));
                }
            }
            offsets.push_back(blocks.size());
        }
        if (blocks.empty()) continue;

        unsigned char* data = blocks.data();
        size_t* starts = offsets.data();
        size_t dataSize = blocks.size(), offsetsSize = offsets.size();
        long long count = candidates.size(), foundIndex = -1, attempts = 0;

        #pragma omp target parallel for schedule(dynamic) \
            map(to: data[0:dataSize], starts[0:offsetsSize], target[0:40]) \
            map(tofrom: foundIndex) reduction(+:attempts)
        for (long long j = 0; j < count; ++j) {
            long long stop;
            #pragma omp atomic read
            stop = foundIndex;
            if (stop >= 0 || starts[j] == starts[j + 1]) continue;

            uint32_t h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
            for (size_t pos = starts[j]; pos < starts[j + 1]; pos += 64) {
                sha1_block(data + pos, h);
            }
            bool matches = true;
            const char hex[] = "0123456789abcdef";
            for (int k = 0; k < 40; ++k) {
                if (hex[(h[k / 8] >> (28 - 4 * (k % 8))) & 15] != target[k]) {
                    matches = false;
                }
            }
            if (matches) {
                #pragma omp critical
                {
                    if (foundIndex < 0) {
                        #pragma omp atomic write
                        foundIndex = j;
                    }
                }
            } else {
                attempts++;
            }
        }
        totalAttempts += attempts;
        if (foundIndex >= 0) {
            found = true;
            result = candidates[foundIndex];
            std::cout << "Found in dictionary attack: " << result << std::endl;
        }
        
        processedWords++;
        
        if (progressCallback && processedWords % 1000 == 0) {
            double progress = static_cast<double>(processedWords) / totalWords * 100.0;
            progressCallback(0, processedWords, progress);
        }
    }
    
    elapsedTime = (clock() - startTime) / (double)CLOCKS_PER_SEC;
    return found;
}

bool SHA1BruteForce::hybridAttack(std::string& result) {
    std::cout << "Starting hybrid attack (dictionary + brute force)..." << std::endl;
    
    if (!dictionaryPath.empty()) {
        std::cout << "Trying dictionary attack first..." << std::endl;
        if (dictionaryAttack(result)) {
            return true;
        }
        std::cout << "Dictionary attack failed, switching to brute force..." << std::endl;
    }
    
    return bruteForce(result);
}

bool SHA1BruteForce::bruteForce(std::string& result) {
    bool found = false;
    totalAttempts = 0;
    elapsedTime = 0.0;
    
    const int charsetSize = static_cast<int>(charset.size());
    if (charsetSize <= 0 || charsetSize > 128) {
        std::cerr << "Недопустимый набор символов" << std::endl;
        return false;
    }
    if (targetHash.size() != 40 || maxLength > 55) {
        std::cerr << "Некорректные параметры перебора" << std::endl;
        return false;
    }
    
    // Обычные массивы можно передать на GPU через map.
    char charsetBuf[128];
    for (int i = 0; i < charsetSize; i++) {
        charsetBuf[i] = charset[i];
    }
    
    // Целевой хеш в виде пяти 32-битных слов
    uint32_t targetH[5];
    for (int w = 0; w < 5; w++) {
        uint32_t value = 0;
        for (int c = 0; c < 8; c++) {
            char hc = targetHash[w * 8 + c];
            int digit = (hc <= '9') ? hc - '0'
                        : std::tolower(static_cast<unsigned char>(hc)) - 'a' + 10;
            value = (value << 4) | static_cast<uint32_t>(digit);
        }
        targetH[w] = value;
    }
    
    startTime = clock();
    long long totalCombinations = calculateTotalCombinations();
    
    for (int length = minLength; length <= maxLength && !found; length++) {
        long long combinationsForLength =
            static_cast<long long>(std::pow(charsetSize, length));
        
        // Порции ограничивают обход оставшихся итераций после нахождения ответа.
        const long long batchSize = 65536;
        for (long long begin = 0; begin < combinationsForLength && !found; begin += batchSize) {
            long long end = std::min(begin + batchSize, combinationsForLength);
            long long foundIndex = -1, attempts = 0;

            #pragma omp target parallel for schedule(dynamic, 64) \
                map(to: charsetBuf[0:charsetSize], targetH[0:5]) \
                map(tofrom: foundIndex) reduction(+:attempts)
            for (long long i = begin; i < end; i++) {
                long long stop;
                #pragma omp atomic read
                stop = foundIndex;
                if (stop >= 0) continue;

                char candidate[64];
                long long temp = i;
                for (int k = 0; k < length; k++) {
                    candidate[k] = charsetBuf[temp % charsetSize];
                    temp /= charsetSize;
                }
            
                unsigned char block[64];
                for (int k = 0; k < length; k++) {
                    block[k] = static_cast<unsigned char>(candidate[k]);
                }
                block[length] = 0x80;
                for (int k = length + 1; k < 64; k++) {
                    block[k] = 0;
                }
                uint64_t bits = static_cast<uint64_t>(length) * 8;
                for (int k = 0; k < 8; k++) {
                    block[63 - k] = static_cast<unsigned char>((bits >> (8 * k)) & 0xFF);
                }
            
                uint32_t h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
                sha1_block(block, h);
            
                if (h[0] == targetH[0] && h[1] == targetH[1] && h[2] == targetH[2] &&
                    h[3] == targetH[3] && h[4] == targetH[4]) {
                    #pragma omp critical
                    {
                        if (foundIndex < 0) {
                            #pragma omp atomic write
                            foundIndex = i;
                        }
                    }
                }
            
                attempts++;
            }
            totalAttempts += attempts;
            if (foundIndex >= 0) {
                result.resize(length);
                for (int k = 0; k < length; ++k) {
                    result[k] = charsetBuf[foundIndex % charsetSize];
                    foundIndex /= charsetSize;
                }
                found = true;
            }
            if (progressCallback) {
                double progress =
                    static_cast<double>(totalAttempts) / totalCombinations * 100.0;
                progressCallback(length, totalAttempts, progress);
            }
        }
        
        if (progressCallback) {
            double progress =
                static_cast<double>(totalAttempts) / totalCombinations * 100.0;
            progressCallback(length, totalAttempts, progress);
        }
    }
    
    elapsedTime = (clock() - startTime) / (double)CLOCKS_PER_SEC;
    return found;
}

bool SHA1BruteForce::bruteForceWithMask(std::string& result, const std::string& mask) {
    // Маска: "pass???", где ? заменяется любым символом из charset
    bool found = false;
    totalAttempts = 0;
    startTime = clock();
    
    int variableCount = 0;
    for (char c : mask) {
        if (c == '?') variableCount++;
    }
    
    if (variableCount == 0) {
        std::string candidateHash = computeSHA1(mask);
        if (candidateHash == targetHash) {
            result = mask;
            found = true;
        }
        totalAttempts = 1;
        elapsedTime = (clock() - startTime) / (double)CLOCKS_PER_SEC;
        return found;
    }
    
    long long combinationsForMask = static_cast<long long>(std::pow(charset.size(), variableCount));
    
    for (long long i = 0; i < combinationsForMask; i++) {
        if (found) continue;
        
        std::string candidate = mask;
        long long temp = i;
        
        for (char& c : candidate) {
            if (c == '?') {
                int charIndex = temp % charset.size();
                c = charset[charIndex];
                temp /= charset.size();
            }
        }
        
        std::string candidateHash = computeSHA1(candidate);
        
        if (candidateHash == targetHash) {
            found = true;
            result = candidate;
        }
        
        totalAttempts++;
        
        if (progressCallback && totalAttempts % 10000 == 0) {
            double progress = static_cast<double>(totalAttempts) / combinationsForMask * 100.0;
            progressCallback(variableCount, totalAttempts, progress);
        }
    }
    
    elapsedTime = (clock() - startTime) / (double)CLOCKS_PER_SEC;
    return found;
}

long long SHA1BruteForce::getTotalAttempts() {
    return totalAttempts;
}

double SHA1BruteForce::getElapsedTime() {
    return elapsedTime;
}

double SHA1BruteForce::getSpeed() {
    return elapsedTime > 0 ? totalAttempts / elapsedTime : 0;
}
