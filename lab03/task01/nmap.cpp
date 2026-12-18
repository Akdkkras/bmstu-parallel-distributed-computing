#include <mpi.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

namespace {

constexpr int kJobTag = 1;
constexpr int kResultTag = 2;

struct ScanTask {
    int id;
    char target[16];
    char ports[128];
};

struct ResultHeader {
    int id;
    int success;
    int outputSize;
};

struct ScanResult {
    std::string output;
    bool success;
};

bool hasOnly(const std::string& value, const std::string& allowed) {
    return !value.empty() && std::all_of(value.begin(), value.end(), [&](char ch) {
        return allowed.find(ch) != std::string::npos;
    });
}

bool makeTasks(int argc, char** argv, std::vector<ScanTask>& tasks) {
    std::vector<std::array<std::string, 3>> ranges;
    if (argc == 1) {
        ranges.push_back({"192.168.1", "1-10", "22,80,443"});
    } else {
        if ((argc - 1) % 3 != 0) {
            return false;
        }
        for (int i = 1; i < argc; i += 3) {
            ranges.push_back({argv[i], argv[i + 1], argv[i + 2]});
        }
    }

    for (const auto& range : ranges) {
        const std::string& prefix = range[0];
        const std::string& hostRange = range[1];
        const std::string& ports = range[2];
        int first = 0;
        int last = 0;
        char extra = '\0';

        if (prefix.size() > 11 ||
            std::count(prefix.begin(), prefix.end(), '.') != 2 ||
            !hasOnly(prefix, "0123456789.") ||
            std::sscanf(hostRange.c_str(), "%d-%d%c", &first, &last, &extra) != 2 ||
            first < 1 || last > 254 || first > last ||
            ports.size() >= sizeof(ScanTask::ports) ||
            !hasOnly(ports, "0123456789,-")) {
            return false;
        }

        for (int host = first; host <= last; ++host) {
            ScanTask task{};
            task.id = static_cast<int>(tasks.size());
            std::snprintf(task.target, sizeof(task.target), "%s.%d", prefix.c_str(), host);
            std::snprintf(task.ports, sizeof(task.ports), "%s", ports.c_str());
            tasks.push_back(task);
        }
    }

    return !tasks.empty();
}

ScanTask stopTask() {
    ScanTask task{};
    task.id = -1;
    return task;
}

void sendTask(int worker, const ScanTask& task) {
    MPI_Send(&task, static_cast<int>(sizeof(task)), MPI_BYTE,
             worker, kJobTag, MPI_COMM_WORLD);
}

ScanResult scanTarget(const ScanTask& task) {
    const std::string command = "nmap -T3 -p " + std::string(task.ports) +
                                " " + task.target + " 2>&1";
    ScanResult result;
    result.success = false;

    FILE* pipe = popen(command.c_str(), "r");
    if (pipe == nullptr) {
        result.output = "Не удалось запустить nmap.";
        return result;
    }

    std::array<char, 256> buffer{};
    while (fgets(buffer.data(), static_cast<int>(buffer.size()), pipe) != nullptr) {
        result.output += buffer.data();
    }
    result.success = pclose(pipe) == 0;
    return result;
}

void runWorker() {
    while (true) {
        ScanTask task{};
        MPI_Recv(&task, static_cast<int>(sizeof(task)), MPI_BYTE,
                 0, kJobTag, MPI_COMM_WORLD, MPI_STATUS_IGNORE);
        if (task.id < 0) {
            return;
        }

        const ScanResult result = scanTarget(task);
        ResultHeader header{task.id, result.success ? 1 : 0,
                            static_cast<int>(result.output.size())};
        MPI_Send(&header, static_cast<int>(sizeof(header)), MPI_BYTE,
                 0, kResultTag, MPI_COMM_WORLD);
        if (header.outputSize > 0) {
            MPI_Send(result.output.data(), header.outputSize, MPI_CHAR,
                     0, kResultTag, MPI_COMM_WORLD);
        }
    }
}

void printResult(const ScanTask& task, int success, const std::string& output) {
    std::cout << "\n" << task.target << ", порты " << task.ports << ": "
              << (success ? "готово" : "ошибка") << '\n' << output;
}

void runMaster(const std::vector<ScanTask>& tasks, int processCount) {
    std::cout << "MPI-процессов: " << processCount
              << "; заданий: " << tasks.size() << '\n';

    if (processCount == 1) {
        for (const ScanTask& task : tasks) {
            const ScanResult result = scanTarget(task);
            printResult(task, result.success ? 1 : 0, result.output);
        }
        return;
    }

    std::size_t nextTask = 0;
    for (int worker = 1; worker < processCount; ++worker) {
        sendTask(worker, nextTask < tasks.size() ? tasks[nextTask++] : stopTask());
    }

    std::size_t completed = 0;
    while (completed < tasks.size()) {
        ResultHeader header{};
        MPI_Status status{};
        MPI_Recv(&header, static_cast<int>(sizeof(header)), MPI_BYTE,
                 MPI_ANY_SOURCE, kResultTag, MPI_COMM_WORLD, &status);

        std::string output(static_cast<std::size_t>(header.outputSize), '\0');
        if (header.outputSize > 0) {
            MPI_Recv(output.data(), header.outputSize, MPI_CHAR,
                     status.MPI_SOURCE, kResultTag, MPI_COMM_WORLD,
                     MPI_STATUS_IGNORE);
        }
        printResult(tasks[header.id], header.success, output);
        ++completed;

        sendTask(status.MPI_SOURCE,
                 nextTask < tasks.size() ? tasks[nextTask++] : stopTask());
    }
}

} // namespace

int main(int argc, char** argv) {
    MPI_Init(&argc, &argv);

    int rank = 0;
    int processCount = 1;
    MPI_Comm_rank(MPI_COMM_WORLD, &rank);
    MPI_Comm_size(MPI_COMM_WORLD, &processCount);

    int validArguments = 1;
    std::vector<ScanTask> tasks;
    if (rank == 0 && !makeTasks(argc, argv, tasks)) {
        std::cerr << "Формат: " << argv[0]
                  << " [PREFIX HOSTS PORTS]...\n"
                  << "Пример: " << argv[0]
                  << " 192.168.1 1-10 22,80 10.0.0 1-10 1-1024\n";
        validArguments = 0;
    }

    MPI_Bcast(&validArguments, 1, MPI_INT, 0, MPI_COMM_WORLD);
    if (!validArguments) {
        MPI_Finalize();
        return 1;
    }

    if (rank == 0) {
        runMaster(tasks, processCount);
    } else {
        runWorker();
    }

    MPI_Finalize();
    return 0;
}
