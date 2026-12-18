#include <mpi.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <sys/wait.h>
#include <vector>

#include "xml_parser.h"

namespace {

constexpr int TASK_TAG = 10, LENGTH_TAG = 11, TEXT_TAG = 12;
constexpr int RESULT_TAG = 13, TIME_TAG = 14;
constexpr char DEFAULT_COOKIE[] =
    "security=low; PHPSESSID=d5dc67afd50ed8143c1b4810684e282c";

struct Options {
    std::string input = "scan_results.xml";
    std::string profile = "quick";
    std::string sqlmap = "sqlmap";
    bool valid = true;
    bool help = false;
};

struct Scan {
    int exitCode = 1;
    bool vulnerable = false;
    double seconds = 0;
};

struct Result {
    bool successful = false;
    bool vulnerable = false;
    int attempts = 0;
    int worker = 0;
    double seconds = 0;
};

template <typename Call>
void mpi(Call call, const char* name) {
    int error = call();
    if (error != MPI_SUCCESS) error = call();
    if (error != MPI_SUCCESS) {
        std::cerr << "Ошибка MPI: " << name << '\n';
        MPI_Abort(MPI_COMM_WORLD, error);
        std::exit(1);
    }
}

void send(const void* data, int count, MPI_Datatype type, int to, int tag) {
    mpi([&] { return MPI_Send(data, count, type, to, tag, MPI_COMM_WORLD); }, "MPI_Send");
}

void receive(void* data, int count, MPI_Datatype type, int from, int tag,
             MPI_Status* status = MPI_STATUS_IGNORE) {
    mpi([&] { return MPI_Recv(data, count, type, from, tag, MPI_COMM_WORLD, status); },
        "MPI_Recv");
}

void broadcast(void* data, int count, MPI_Datatype type) {
    mpi([&] { return MPI_Bcast(data, count, type, 0, MPI_COMM_WORLD); }, "MPI_Bcast");
}

Options parseOptions(int argc, char** argv) {
    Options options;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") options.help = true;
        else if ((arg == "--input" || arg == "--profile" || arg == "--sqlmap") &&
                 i + 1 < argc) {
            const std::string value = argv[++i];
            if (arg == "--input") options.input = value;
            else if (arg == "--profile") options.profile = value;
            else options.sqlmap = value;
        } else {
            options.valid = false;
        }
    }
    if (options.profile != "quick" && options.profile != "deep" &&
        options.profile != "aggressive") options.valid = false;
    return options;
}

void usage() {
    std::cout << "Использование: lab03_task02 [--input FILE] "
                 "[--profile quick|deep|aggressive] [--sqlmap PATH]\n";
}

std::pair<int, int> profile(const std::string& name) {
    if (name == "deep") return {5, 1};
    if (name == "aggressive") return {5, 3};
    return {1, 1};
}

std::string quote(const std::string& value) {
    std::string result = "'";
    for (char c : value) result += c == '\'' ? "'\\''" : std::string(1, c);
    return result + "'";
}

Scan scanTarget(const TargetInfo& target, const Options& options) {
    const auto [level, risk] = profile(options.profile);
    std::ostringstream command;
    command << quote(options.sqlmap) << " -u " << quote(target.url)
            << " --batch --level=" << level << " --risk=" << risk
            << " --cookie " << quote(DEFAULT_COOKIE) << " --dbs";
    if (!target.data.empty()) command << " --data " << quote(target.data);
    command << " 2>&1";

    const auto start = std::chrono::steady_clock::now();
    std::string output;
    FILE* pipe = popen(command.str().c_str(), "r");
    int exitCode = 1;
    if (pipe) {
        char buffer[4096];
        while (fgets(buffer, sizeof(buffer), pipe)) output += buffer;
        int status = pclose(pipe);
        if (status >= 0 && WIFEXITED(status)) exitCode = WEXITSTATUS(status);
    }
    std::transform(output.begin(), output.end(), output.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    // sqlmap can return exit code 0 after logging a connection failure.
    if (output.find("unable to connect to the target url") != std::string::npos ||
        output.find("target url is not responding") != std::string::npos) {
        exitCode = 1;
    }
    const auto end = std::chrono::steady_clock::now();
    return {exitCode,
            output.find("is vulnerable") != std::string::npos ||
                output.find("is injectable") != std::string::npos,
            std::chrono::duration<double>(end - start).count()};
}

void sendString(const std::string& text, int to) {
    int length = static_cast<int>(text.size());
    send(&length, 1, MPI_INT, to, LENGTH_TAG);
    if (length) send(text.data(), length, MPI_CHAR, to, TEXT_TAG);
}

std::string receiveString(int from) {
    int length = 0;
    receive(&length, 1, MPI_INT, from, LENGTH_TAG);
    std::string text(static_cast<std::size_t>(std::max(0, length)), '\0');
    if (length) receive(text.data(), length, MPI_CHAR, from, TEXT_TAG);
    return text;
}

void sendTask(int worker, int index, int attempt,
              const std::vector<TargetInfo>& targets) {
    int info[2] = {index, attempt};
    send(info, 2, MPI_INT, worker, TASK_TAG);
    sendString(targets[index].url, worker);
    sendString(targets[index].data, worker);
}

void stopWorker(int worker) {
    int info[2] = {-1, 0};
    send(info, 2, MPI_INT, worker, TASK_TAG);
}

void workerLoop(const Options& options) {
    while (true) {
        int info[2]{};
        receive(info, 2, MPI_INT, 0, TASK_TAG);
        if (info[0] < 0) return;

        TargetInfo target{receiveString(0), receiveString(0)};
        const Scan result = scanTarget(target, options);
        int reply[4] = {info[0], info[1], result.exitCode, result.vulnerable ? 1 : 0};
        send(reply, 4, MPI_INT, 0, RESULT_TAG);
        send(&result.seconds, 1, MPI_DOUBLE, 0, TIME_TAG);
    }
}

struct WorkerReply {
    int index, attempt, exitCode, worker;
    bool vulnerable;
    double seconds;
};

WorkerReply receiveReply() {
    int reply[4]{};
    MPI_Status status{};
    receive(reply, 4, MPI_INT, MPI_ANY_SOURCE, RESULT_TAG, &status);
    WorkerReply result{reply[0], reply[1], reply[2], status.MPI_SOURCE,
                       reply[3] != 0, 0};
    receive(&result.seconds, 1, MPI_DOUBLE, result.worker, TIME_TAG);
    return result;
}

std::string label(const Result& result) {
    if (!result.successful) return "ошибка сканирования";
    return result.vulnerable ? "уязвимость найдена" : "уязвимость не найдена";
}

void printProgress(int done, int total, int vulnerabilities,
                   const std::vector<int>& assigned, const std::vector<int>& finished,
                   std::chrono::steady_clock::time_point start) {
    const double elapsed =
        std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    std::cout << "  Прогресс " << done << '/' << total << "; уязвимостей: "
              << vulnerabilities << "; прошло: " << std::fixed << std::setprecision(2)
              << elapsed << " сек.\n  Загрузка: rank 0 — диспетчер";
    for (std::size_t rank = 1; rank < assigned.size(); ++rank) {
        std::cout << "; rank " << rank << " — ";
        if (assigned[rank] >= 0) std::cout << "цель " << assigned[rank] + 1;
        else std::cout << "ожидает";
        std::cout << " (завершено " << finished[rank] << ')';
    }
    std::cout << '\n' << std::flush;
}

void writeReport(const Options& options, const std::vector<TargetInfo>& targets,
                 const std::vector<Result>& results, int retries, double elapsed) {
    std::ofstream out("sqlmap_report.txt");
    out << "Распределённое сканирование sqlmap\nПрофиль: " << options.profile
        << "\nЦелей: " << targets.size() << "\nПовторов: " << retries
        << "\nОбщее время: " << std::fixed << std::setprecision(2) << elapsed << " сек.\n\n";
    for (std::size_t i = 0; i < targets.size(); ++i) {
        out << i + 1 << ". " << targets[i].url << "\n   " << label(results[i])
            << "; rank " << results[i].worker << "; попыток: " << results[i].attempts
            << "; время: " << results[i].seconds << " сек.\n";
    }
}

int runSequential(const Options& options, const std::vector<TargetInfo>& targets) {
    std::vector<Result> results(targets.size());
    const auto start = std::chrono::steady_clock::now();
    int retries = 0, found = 0, errors = 0;
    for (std::size_t i = 0; i < targets.size(); ++i) {
        Scan scan = scanTarget(targets[i], options);
        int attempts = 1;
        if (scan.exitCode != 0) {
            scan = scanTarget(targets[i], options);
            attempts = 2;
            ++retries;
        }
        results[i] = {scan.exitCode == 0, scan.vulnerable, attempts, 0, scan.seconds};
        found += scan.vulnerable ? 1 : 0;
        errors += scan.exitCode != 0 ? 1 : 0;
        std::cout << '[' << i + 1 << '/' << targets.size() << "] rank 0: "
                  << label(results[i]) << " — " << targets[i].url << '\n';
        const double elapsed = std::chrono::duration<double>(
            std::chrono::steady_clock::now() - start).count();
        std::cout << "  Прогресс: " << i + 1 << '/' << targets.size()
                  << "; уязвимостей: " << found << "; прошло: "
                  << std::fixed << std::setprecision(2) << elapsed << " сек.\n"
                  << "  Загрузка: rank 0 сканирует цель " << i + 1 << '\n' << std::flush;
    }
    const double elapsed =
        std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    writeReport(options, targets, results, retries, elapsed);
    std::cout << "Готово. Повторов: " << retries << "; ошибок: " << errors
              << "; отчет: sqlmap_report.txt\n";
    return errors ? 1 : 0;
}

int runMaster(const Options& options, const std::vector<TargetInfo>& targets, int size) {
    if (size == 1) return runSequential(options, targets);

    std::vector<Result> results(targets.size());
    std::vector<int> assigned(size, -1), finished(size, 0);
    const auto start = std::chrono::steady_clock::now();
    int next = 0, done = 0, retries = 0, found = 0, errors = 0;

    for (int worker = 1; worker < size; ++worker) {
        if (next < static_cast<int>(targets.size())) {
            sendTask(worker, next, 0, targets);
            assigned[worker] = next++;
        } else stopWorker(worker);
    }

    while (done < static_cast<int>(targets.size())) {
        const WorkerReply reply = receiveReply();
        assigned[reply.worker] = -1;
        if (reply.exitCode != 0 && reply.attempt == 0) {
            ++retries;
            sendTask(reply.worker, reply.index, 1, targets);
            assigned[reply.worker] = reply.index;
        } else {
            results[reply.index] = {reply.exitCode == 0, reply.vulnerable,
                                    reply.attempt + 1, reply.worker, reply.seconds};
            ++done;
            ++finished[reply.worker];
            found += reply.vulnerable ? 1 : 0;
            errors += reply.exitCode != 0 ? 1 : 0;
            std::cout << '[' << done << '/' << targets.size() << "] rank "
                      << reply.worker << ": " << label(results[reply.index])
                      << " — " << targets[reply.index].url << '\n';
            if (next < static_cast<int>(targets.size())) {
                sendTask(reply.worker, next, 0, targets);
                assigned[reply.worker] = next++;
            } else stopWorker(reply.worker);
        }
        printProgress(done, static_cast<int>(targets.size()), found, assigned, finished, start);
    }

    const double elapsed =
        std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    writeReport(options, targets, results, retries, elapsed);
    std::cout << "Готово. Уязвимостей: " << found << "; повторов: " << retries
              << "; ошибок: " << errors << "; отчет: sqlmap_report.txt\n";
    return errors ? 1 : 0;
}

} // namespace

int main(int argc, char** argv) {
    if (MPI_Init(&argc, &argv) != MPI_SUCCESS) return 1;
    MPI_Comm_set_errhandler(MPI_COMM_WORLD, MPI_ERRORS_RETURN);

    int rank = 0, size = 1;
    mpi([&] { return MPI_Comm_rank(MPI_COMM_WORLD, &rank); }, "MPI_Comm_rank");
    mpi([&] { return MPI_Comm_size(MPI_COMM_WORLD, &size); }, "MPI_Comm_size");
    const Options options = parseOptions(argc, argv);
    if (!options.valid || options.help) {
        if (rank == 0) {
            if (!options.valid) std::cerr << "Некорректные аргументы.\n";
            usage();
        }
        MPI_Finalize();
        return options.valid ? 0 : 1;
    }

    std::vector<TargetInfo> targets;
    int ready = 1;
    if (rank == 0) {
        XMLParser parser;
        targets = parser.parseFile(options.input);
        if (targets.empty()) {
            std::cerr << "Не удалось прочитать цели из " << options.input << '\n';
            ready = 0;
        }
    }
    broadcast(&ready, 1, MPI_INT);
    if (!ready) {
        MPI_Finalize();
        return 1;
    }

    int exitCode = 0;
    if (rank == 0) {
        const auto [level, risk] = profile(options.profile);
        std::cout << "Профиль " << options.profile << " (level " << level
                  << ", risk " << risk << "), целей: " << targets.size()
                  << ", MPI-процессов: " << size << '\n';
        exitCode = runMaster(options, targets, size);
    } else workerLoop(options);

    broadcast(&exitCode, 1, MPI_INT);
    MPI_Finalize();
    return exitCode;
}
