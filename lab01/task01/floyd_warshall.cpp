#include "floyd_warshall.h"
#include <iostream>
#include <vector>
#include <climits>
#include <algorithm>
#include <barrier>
#include <exception>
#include <thread>

using namespace std;

FloydWarshall::FloydWarshall(const vector<vector<int>>& graph) {
    n = graph.size();
    dist = graph;
    next.resize(n, vector<int>(n, -1));
    hasNegativeCycle = false;

    // Инициализация next матрицы для восстановления пути
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) {
            if (graph[i][j] != INT_MAX && i != j) {
                next[i][j] = j;
            }
        }
    }
}

void FloydWarshall::run() {
    if (n == 0) {
        return;
    }

    // Не менее 64 строк на поток; для малых графов работает только главный поток.
    constexpr unsigned int minRowsPerThread = 64;
    const unsigned int threadCount = min(
        max(1u, thread::hardware_concurrency()),
        max(1u, static_cast<unsigned int>(n) / minRowsPerThread)
    );

    barrier syncPoint(threadCount);
    vector<int> rowK(n), columnK(n), nextToK(n);
    vector<exception_ptr> errors(threadCount);
    vector<thread> threads;
    threads.reserve(threadCount - 1);
    bool stop = false;

    auto updateRows = [&](unsigned int threadId) {
        // Непрерывный блок строк вместо чередования строк разных потоков.
        const int begin = static_cast<size_t>(n) * threadId / threadCount;
        const int end = static_cast<size_t>(n) * (threadId + 1) / threadCount;
        for (int i = begin; i < end; i++) {
            if (columnK[i] == INT_MAX) {
                continue;
            }
            for (int j = 0; j < n; j++) {
                if (rowK[j] != INT_MAX) {
                    const int candidate = columnK[i] + rowK[j];
                    if (dist[i][j] > candidate) {
                        dist[i][j] = candidate;
                        next[i][j] = nextToK[i];
                    }
                }
            }
        }
    };

    try {
        // Блок с номером 0 обрабатывает главный поток.
        for (unsigned int threadId = 1; threadId < threadCount; threadId++) {
            threads.emplace_back([&, threadId]() {
                while (true) {
                    // Ожидаем готовые снимки либо команду завершения.
                    syncPoint.arrive_and_wait();
                    if (stop) {
                        return;
                    }
                    try {
                        updateRows(threadId);
                    } catch (...) {
                        errors[threadId] = current_exception();
                    }
                    // Даже при исключении участвуем в завершении текущего шага.
                    syncPoint.arrive_and_wait();
                }
            });
        }
    } catch (...) {
        // Если создание потока не удалось, исключаем незапущенных участников.
        stop = true;
        for (size_t missing = threads.size() + 1; missing < threadCount; missing++) {
            syncPoint.arrive_and_drop();
        }
        syncPoint.arrive_and_wait();
        for (thread& worker : threads) {
            worker.join();
        }
        throw;
    }

    for (int k = 0; k < n; k++) {
        // После предыдущего барьера матрицы не изменяются рабочими потоками.
        copy(dist[k].begin(), dist[k].end(), rowK.begin());
        for (int i = 0; i < n; i++) {
            columnK[i] = dist[i][k];
            nextToK[i] = next[i][k];
        }

        syncPoint.arrive_and_wait();
        try {
            updateRows(0);
        } catch (...) {
            errors[0] = current_exception();
        }
        syncPoint.arrive_and_wait();

        if (any_of(errors.begin(), errors.end(), [](const exception_ptr& error) {
                return error != nullptr;
            })) {
            break;
        }
    }

    // Освобождаем потоки, ожидающие начала следующего шага.
    stop = true;
    syncPoint.arrive_and_wait();

    for (thread& worker : threads) {
        worker.join();
    }
    for (const exception_ptr& error : errors) {
        if (error) {
            rethrow_exception(error);
        }
    }

    // Проверка на отрицательные циклы
    for (int i = 0; i < n; i++) {
        if (dist[i][i] < 0) {
            hasNegativeCycle = true;
            break;
        }
    }
}

int FloydWarshall::getDistance(int from, int to) const {
    if (from < 0 || from >= n || to < 0 || to >= n) {
        return INT_MAX;
    }
    return dist[from][to];
}

bool FloydWarshall::hasNegativeCycles() const {
    return hasNegativeCycle;
}

vector<int> FloydWarshall::getPath(int from, int to) const {
    vector<int> path;

    if (from < 0 || from >= n || to < 0 || to >= n || dist[from][to] == INT_MAX) {
        return path; // Пустой путь
    }

    int current = from;
    while (current != to) {
        path.push_back(current);
        current = next[current][to];
        if (current == -1) {
            return vector<int>(); // Путь не существует
        }
    }
    path.push_back(to);

    return path;
}

const vector<vector<int>>& FloydWarshall::getDistanceMatrix() const {
    return dist;
}

void FloydWarshall::printMatrix() const {
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) {
            if (dist[i][j] == INT_MAX) {
                cout << "INF\t";
            } else {
                cout << dist[i][j] << "\t";
            }
        }
        cout << endl;
    }
}
