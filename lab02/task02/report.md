# Отчёт по лабораторной работе

## Статический анализатор с OpenMP: объяснение изменений

### Цель работы

Распараллелить обработку исходного кода в `sast.cpp` с помощью OpenMP.

### 1. Параллельная токенизация

В `tokenize()` строки распределены между потоками:

```cpp
std::vector<std::vector<CodeToken>> line_tokens(source_lines.size());

#pragma omp parallel for schedule(static)
for (int i = 0; i < source_lines.size(); ++i) {
    // Выделение токенов строки.
}
```

`parallel for` создаёт команду потоков, а `schedule(static)` заранее распределяет итерации. В обоих местах добавления токена `tokens.push_back(token)` заменён на:

```cpp
line_tokens[i].push_back(token);
```

Каждый поток записывает токены своей строки в отдельный вектор, поэтому гонки данных нет. После завершения потоков результаты объединяются с сохранением порядка строк:

```cpp
for (const auto& row : line_tokens) {
    tokens.insert(tokens.end(), row.begin(), row.end());
}
```

### 2. Параллельные проверки и сбор предупреждений

В `analyze()` добавлена общая параллельная область:

```cpp
#pragma omp parallel
{
    std::vector<SecurityIssue> local_issues;

    analyze_buffer_overflows(local_issues);
    analyze_sensitive_data(local_issues);
    analyze_command_injection(local_issues);
    analyze_format_strings(local_issues);

    #pragma omp critical
    issues.insert(issues.end(), local_issues.begin(), local_issues.end());
}
```

У каждого потока свой `local_issues`. Все потоки вызывают четыре проверки, а работа распределяется внутри их циклов. Через `critical` каждый поток один раз добавляет накопленные предупреждения в общий вектор. Это исключает одновременную запись и уменьшает число блокировок.

### 3. Изменения внутри проверок

Все четыре функции получили параметр `std::vector<SecurityIssue>& local_issues`. Перед их циклами добавлено:

```cpp
#pragma omp for schedule(static) nowait
for (int i = 0; i < tokens.size(); ++i) {
    // Исходная проверка токена.
}
```

`omp for` распределяет токены между существующими потоками. `nowait` убирает ожидание между независимыми проверками. Вместо записи в общий `issues` используется:

```cpp
local_issues.push_back(issue);
```

Токены только читаются, предупреждения создаются локально. Проверка `malloc/free` выполняется после параллельной области последовательно. Обход файлов и вывод также остались последовательными; порядок предупреждений может различаться.

### Сборка и запуск

Команды выполняются из корня проекта:

```bash
cmake -S . -B build
cmake --build build --target lab02_task02
python3 lab02/task02/generate_vulnerable_code.py --seed 42 -o lab02/task02/vuln_samples
OMP_NUM_THREADS=4 ./build/lab02/task02/lab02_task02 lab02/task02/vuln_samples
```

CMake подключает OpenMP через `OpenMP::OpenMP_CXX`. Переменная `OMP_NUM_THREADS` задаёт число потоков. Вместо каталога программе можно передать пути к отдельным файлам.
