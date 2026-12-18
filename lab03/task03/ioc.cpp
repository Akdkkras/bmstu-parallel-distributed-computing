#include <mpi.h>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

struct IOCPattern {
    std::string type;
    std::string value;
    std::string description;
    std::string severity;
};

// Два целых числа можно передать одним элементом MPI_2INT.
struct Match {
    int line;
    int ioc;
};

std::string trim(const std::string& text) {
    size_t start = text.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) {
        return "";
    }
    size_t end = text.find_last_not_of(" \t\r\n");
    return text.substr(start, end - start + 1);
}

std::vector<IOCPattern> load_iocs(std::istream& feed, int rank) {
    std::vector<IOCPattern> iocs;
    std::string line;
    while (std::getline(feed, line)) {
        line = trim(line);
        if (line.empty() || line[0] == '#') {
            continue;
        }
        if (line.find(';') == std::string::npos) {
            iocs.push_back({"string", line, "Текстовый индикатор", "UNKNOWN"});
            continue;
        }

        std::stringstream stream(line);
        std::vector<std::string> parts;
        std::string part;
        while (std::getline(stream, part, ';')) {
            parts.push_back(trim(part));
        }
        if (line.back() == ';' || parts.size() != 4 || parts[0].empty() ||
            parts[1].empty() || parts[2].empty() || parts[3].empty()) {
            if (rank == 0) {
                std::cerr << "[WARN] Пропущена некорректная запись: " << line << '\n';
            }
            continue;
        }
        iocs.push_back({parts[0], parts[1], parts[2], parts[3]});
    }
    return iocs;
}

std::vector<Match> scan_file(const fs::path& path, const std::vector<IOCPattern>& iocs) {
    std::error_code error;
    if (!fs::is_regular_file(fs::symlink_status(path, error))) {
        std::cerr << "[WARN] Пропуск файла: " + path.string() + '\n';
        return {};
    }
    std::ifstream file(path);
    if (!file) {
        std::cerr << "[ERROR] Не удалось открыть " + path.string() + '\n';
        return {};
    }

    std::vector<Match> matches;
    std::string line;
    int line_number = 0;
    while (std::getline(file, line)) {
        ++line_number;
        for (int i = 0; i < static_cast<int>(iocs.size()); ++i) {
            if (line.find(iocs[i].value) != std::string::npos) {
                matches.push_back({line_number, i});
            }
        }
    }
    return matches;
}

void distribute_files(int size, std::vector<std::vector<Match>>& results) {
    int next = 0;
    int file_count = static_cast<int>(results.size());
    auto send_job = [&](int worker) {
        int job = next < file_count ? next++ : -1;
        MPI_Send(&job, 1, MPI_INT, worker, 0, MPI_COMM_WORLD);
    };

    for (int worker = 1; worker < size; ++worker) {
        send_job(worker);
    }
    for (int done = 0; done < file_count; ++done) {
        int header[2];
        MPI_Status status;
        MPI_Recv(header, 2, MPI_INT, MPI_ANY_SOURCE, 1, MPI_COMM_WORLD, &status);
        int worker = status.MPI_SOURCE;
        auto& matches = results[header[0]];
        matches.resize(header[1]);
        MPI_Recv(matches.data(), header[1], MPI_2INT, worker, 2, MPI_COMM_WORLD, MPI_STATUS_IGNORE);
        send_job(worker);
    }
}

void generate_ioc_report(const std::vector<std::string>& sources,
                         const std::vector<IOCPattern>& iocs,
                         const std::vector<std::vector<Match>>& results) {
    std::map<std::string, int> severity_stats;
    int total = 0;
    for (size_t i = 0; i < sources.size(); ++i) {
        for (const Match& match : results[i]) {
            const auto& ioc = iocs[match.ioc];
            std::cout << sources[i] << ':' << match.line << " [" << ioc.severity << "] "
                      << ioc.type << " " << ioc.value << " — " << ioc.description << '\n';
            ++severity_stats[ioc.severity];
            ++total;
        }
    }
    std::cout << "Всего найдено совпадений: " << total << '\n';
    for (const auto& [severity, count] : severity_stats) {
        std::cout << severity << ": " << count << '\n';
    }
}

int main(int argc, char** argv) {
    MPI_Init(&argc, &argv);
    int rank, size;
    MPI_Comm_rank(MPI_COMM_WORLD, &rank);
    MPI_Comm_size(MPI_COMM_WORLD, &size);

    // У всех процессов одинаковые списки, поэтому достаточно передавать номера.
    fs::path dir = argc > 1 ? argv[1] : "";
    std::ifstream feed(dir / "ioc/dataset/iocs.txt");
    std::ifstream list(dir / "ioc/dataset/sources.txt");
    if (!feed || !list) {
        std::cerr << "[ERROR] Не удалось открыть базу IoC или список файлов\n";
        MPI_Abort(MPI_COMM_WORLD, 1);
    }
    auto iocs = load_iocs(feed, rank);
    std::vector<std::string> sources;
    std::string line;
    while (std::getline(list, line)) {
        line = trim(line);
        if (!line.empty() && line[0] != '#') {
            sources.push_back(line);
        }
    }

    MPI_Barrier(MPI_COMM_WORLD);
    double start = MPI_Wtime();
    if (rank == 0) {
        std::vector<std::vector<Match>> results(sources.size());
        if (size == 1) {
            for (size_t i = 0; i < sources.size(); ++i) {
                results[i] = scan_file(dir / sources[i], iocs);
            }
        } else {
            distribute_files(size, results);
        }
        double elapsed = (MPI_Wtime() - start) * 1000;
        std::cout << "[INFO] Файлов в списке: " << sources.size() << ", процессов: " << size << '\n';
        std::cout << "[INFO] Время сканирования: " << elapsed << " мс\n";
        generate_ioc_report(sources, iocs, results);
    } else {
        while (true) {
            int job;
            MPI_Recv(&job, 1, MPI_INT, 0, 0, MPI_COMM_WORLD, MPI_STATUS_IGNORE);
            if (job == -1) {
                break;
            }
            if (std::getenv("IOC_DEBUG")) {
                std::cerr << "[DEBUG] Процесс " + std::to_string(rank) +
                             " проверяет " + sources[job] + '\n';
            }
            auto matches = scan_file(dir / sources[job], iocs);
            int header[2] = {job, static_cast<int>(matches.size())};
            MPI_Send(header, 2, MPI_INT, 0, 1, MPI_COMM_WORLD);
            MPI_Send(matches.data(), header[1], MPI_2INT, 0, 2, MPI_COMM_WORLD);
        }
    }

    MPI_Finalize();
    return 0;
}
