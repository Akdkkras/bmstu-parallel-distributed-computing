#include "http_client.h"
#include <iostream>
#include <sstream>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <cstring>
#include <algorithm>
#include <cctype>
#include <stdexcept>
#include <fstream>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <openssl/err.h>

namespace {

std::string toLower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char symbol) { return std::tolower(symbol); });
    return value;
}

std::string normalizePath(const std::string& path) {
    std::vector<std::string> parts;
    size_t start = 0;

    while (start <= path.length()) {
        size_t end = path.find('/', start);
        std::string part = path.substr(start, end - start);

        if (part == "..") {
            if (!parts.empty()) {
                parts.pop_back();
            }
        } else if (!part.empty() && part != ".") {
            parts.push_back(part);
        }

        if (end == std::string::npos) {
            break;
        }
        start = end + 1;
    }

    std::string result = "/";
    for (size_t i = 0; i < parts.size(); i++) {
        if (i > 0) {
            result += "/";
        }
        result += parts[i];
    }

    if (path.length() > 1 && path.back() == '/' && result.back() != '/') {
        result += "/";
    }

    return result;
}

std::string escapeXml(const std::string& text) {
    std::string result;

    for (char symbol : text) {
        switch (symbol) {
            case '&':  result += "&amp;";  break;
            case '<':  result += "&lt;";   break;
            case '>':  result += "&gt;";   break;
            case '\"': result += "&quot;"; break;
            case '\'': result += "&apos;"; break;
            default:   result += symbol;
        }
    }

    return result;
}

} // namespace

// Парсинг URL на компоненты
HttpClient::ParsedUrl HttpClient::parseUrl(const std::string& url) {
    ParsedUrl parsed;

    // Фрагмент страницы не отправляется в HTTP-запросе
    std::string cleanUrl = url.substr(0, url.find('#'));

    // Определяем протокол
    size_t protocol_end = cleanUrl.find("://");
    size_t host_start = 0;
    if (protocol_end != std::string::npos) {
        parsed.protocol = toLower(cleanUrl.substr(0, protocol_end));
        host_start = protocol_end + 3;
    } else {
        // Если протокол не указан, используем HTTP по умолчанию
        parsed.protocol = "http";
    }

    // Хост заканчивается перед путем или параметрами запроса
    size_t host_end = cleanUrl.find_first_of("/?", host_start);
    if (host_end == std::string::npos) {
        host_end = cleanUrl.length();
    }

    std::string hostWithPort = cleanUrl.substr(host_start, host_end - host_start);
    size_t port_pos = hostWithPort.rfind(':');

    if (port_pos != std::string::npos) {
        parsed.host = toLower(hostWithPort.substr(0, port_pos));
        parsed.port = std::stoi(hostWithPort.substr(port_pos + 1));
        if (parsed.port < 1 || parsed.port > 65535) {
            throw std::invalid_argument("Некорректный порт в URL");
        }
    } else {
        parsed.host = toLower(hostWithPort);
        parsed.port = (parsed.protocol == "https") ? 443 : 80;
    }

    if (parsed.host.empty()) {
        throw std::invalid_argument("В URL не указан хост");
    }

    // Отделяем путь от параметров запроса
    parsed.path = "/";
    if (host_end < cleanUrl.length()) {
        size_t query_pos = cleanUrl.find('?', host_end);
        if (cleanUrl[host_end] == '/') {
            parsed.path = cleanUrl.substr(
                host_end,
                query_pos == std::string::npos ? std::string::npos : query_pos - host_end
            );
        }
        if (query_pos != std::string::npos) {
            parsed.query = cleanUrl.substr(query_pos + 1);
        }
    }

    return parsed;
}

// Разделение HTTP-ответа на статус, заголовки и тело
HttpClient::HttpResponse HttpClient::parseResponse(const std::string& response) {
    size_t headers_end = response.find("\r\n\r\n");
    if (headers_end == std::string::npos) {
        throw std::runtime_error("Некорректный HTTP-ответ");
    }

    HttpResponse result{};
    std::istringstream headerStream(response.substr(0, headers_end));
    std::string line;

    // Первая строка имеет вид: HTTP/1.1 200 OK
    std::getline(headerStream, line);
    if (!line.empty() && line.back() == '\r') {
        line.pop_back();
    }
    std::istringstream statusLine(line);
    std::string httpVersion;
    statusLine >> httpVersion >> result.statusCode;
    if (httpVersion.find("HTTP/") != 0 || result.statusCode == 0) {
        throw std::runtime_error("Не удалось определить статус HTTP-ответа");
    }

    // Имена заголовков сохраняются в нижнем регистре для удобного поиска
    while (std::getline(headerStream, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }

        size_t colon_pos = line.find(':');
        if (colon_pos == std::string::npos) {
            continue;
        }

        std::string name = toLower(line.substr(0, colon_pos));
        std::string value = line.substr(colon_pos + 1);
        size_t value_start = value.find_first_not_of(" \t");
        value = value_start == std::string::npos ? "" : value.substr(value_start);
        result.headers[name] = value;
    }

    result.body = response.substr(headers_end + 4);

    auto transferEncoding = result.headers.find("transfer-encoding");
    if (transferEncoding != result.headers.end() &&
        toLower(transferEncoding->second).find("chunked") != std::string::npos) {
        result.body = decodeChunked(result.body);
    }

    return result;
}

// Объединение частей тела при Transfer-Encoding: chunked
std::string HttpClient::decodeChunked(const std::string& body) {
    std::string decoded;
    size_t position = 0;

    while (position < body.length()) {
        size_t size_end = body.find("\r\n", position);
        if (size_end == std::string::npos) {
            throw std::runtime_error("Некорректный размер HTTP-чанка");
        }

        std::string sizeText = body.substr(position, size_end - position);
        size_t extension_pos = sizeText.find(';');
        if (extension_pos != std::string::npos) {
            sizeText = sizeText.substr(0, extension_pos);
        }

        size_t chunkSize;
        try {
            chunkSize = std::stoul(sizeText, nullptr, 16);
        } catch (const std::exception&) {
            throw std::runtime_error("Некорректный размер HTTP-чанка");
        }

        if (chunkSize == 0) {
            break;
        }

        position = size_end + 2;
        if (position + chunkSize > body.length()) {
            throw std::runtime_error("HTTP-чанк короче указанного размера");
        }

        decoded.append(body, position, chunkSize);
        position += chunkSize;

        if (body.compare(position, 2, "\r\n") != 0) {
            throw std::runtime_error("Некорректное окончание HTTP-чанка");
        }
        position += 2;
    }

    return decoded;
}

// Создание и подключение сокета к указанному хосту
void HttpClient::createSocket(const std::string& host, int port) {
    struct addrinfo hints, *result;

    // Обнуляем структуру hints
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;      // Используем IPv4
    hints.ai_socktype = SOCK_STREAM; // Используем потоковый сокет (TCP)

    // Преобразуем доменное имя в IP-адрес
    if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &result) != 0) {
        throw std::runtime_error("Ошибка разрешения доменного имени: " + host);
    }

    // Создаем сокет
    sock = socket(result->ai_family, result->ai_socktype, result->ai_protocol);
    if (sock < 0) {
        freeaddrinfo(result);
        throw std::runtime_error("Ошибка создания сокета");
    }

    // Подключаемся к серверу
    if (connect(sock, result->ai_addr, result->ai_addrlen) < 0) {
        freeaddrinfo(result);
        close(sock);
        sock = -1;
        throw std::runtime_error("Ошибка подключения к серверу: " + host);
    }

    freeaddrinfo(result);
}

// Инициализация SSL контекста
void HttpClient::initSSL() {
    // Загружаем криптографические алгоритмы и строки ошибок
    SSL_load_error_strings();
    OpenSSL_add_ssl_algorithms();

    // Создаем SSL контекст с методом TLS
    ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!ssl_ctx) {
        throw std::runtime_error("Ошибка создания SSL контекста");
    }
}

// Установка SSL соединения
void HttpClient::setupSSL(const std::string& host) {
    // Создаем SSL структуру
    ssl = SSL_new(ssl_ctx);
    if (!ssl) {
        throw std::runtime_error("Ошибка создания SSL структуры");
    }

    // Привязываем SSL к сокету
    if (SSL_set_fd(ssl, sock) == 0) {
        SSL_free(ssl);
        ssl = nullptr;
        throw std::runtime_error("Ошибка привязки SSL к сокету");
    }

    // Устанавливаем имя хоста для проверки сертификата
    if (SSL_set_tlsext_host_name(ssl, host.c_str()) == 0) {
        SSL_free(ssl);
        ssl = nullptr;
        throw std::runtime_error("Ошибка установки имени хоста");
    }

    // Устанавливаем SSL соединение
    if (SSL_connect(ssl) <= 0) {
        SSL_free(ssl);
        ssl = nullptr;
        throw std::runtime_error("Ошибка SSL handshake");
    }
}

// Отправка данных через сокет или SSL
void HttpClient::sendData(const std::string& data) {
    size_t total_sent = 0;

    while (total_sent < data.length()) {
        int bytes_sent;
        const char* currentData = data.data() + total_sent;
        int remaining = static_cast<int>(data.length() - total_sent);

        if (use_https) {
            bytes_sent = SSL_write(ssl, currentData, remaining);
        } else {
            bytes_sent = send(sock, currentData, remaining, 0);
        }

        if (bytes_sent <= 0) {
            throw std::runtime_error("Ошибка отправки данных");
        }

        total_sent += bytes_sent;
    }
}

// Получение данных из сокета или SSL
std::string HttpClient::receiveData() {
    std::string response;
    char buffer[4096];
    int bytes_received;

    while (true) {
        if (use_https) {
            bytes_received = SSL_read(ssl, buffer, sizeof(buffer));
        } else {
            bytes_received = recv(sock, buffer, sizeof(buffer), 0);
        }

        if (bytes_received > 0) {
            response.append(buffer, bytes_received);
        } else if (bytes_received == 0) {
            // Соединение закрыто
            break;
        } else {
            throw std::runtime_error("Ошибка получения данных");
        }
    }

    return response;
}

// Закрытие соединения после выполнения одного запроса
void HttpClient::closeConnection() {
    if (ssl) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
        ssl = nullptr;
    }

    if (ssl_ctx) {
        SSL_CTX_free(ssl_ctx);
        ssl_ctx = nullptr;
    }

    if (sock >= 0) {
        close(sock);
        sock = -1;
    }
}

// Конструктор
HttpClient::HttpClient() : sock(-1), ssl_ctx(nullptr), ssl(nullptr), use_https(false) {
    // Инициализируем OpenSSL
    SSL_library_init();
}

// Деструктор
HttpClient::~HttpClient() {
    closeConnection();

    // Очищаем OpenSSL
    EVP_cleanup();
}

// Выполнение HTTP GET запроса
std::string HttpClient::get(const std::string& url, const std::map<std::string, std::string>& headers) {
    return getWithRedirects(url, headers, 0);
}

std::string HttpClient::getWithRedirects(
    const std::string& url,
    const std::map<std::string, std::string>& headers,
    int redirectCount
) {
    // Парсим URL
    ParsedUrl parsed = parseUrl(url);
    use_https = (parsed.protocol == "https");

    // Формируем путь с параметрами, если они есть
    std::string full_path = parsed.path;
    if (!parsed.query.empty()) {
        full_path += "?" + parsed.query;
    }

    // Формируем HTTP-запрос
    std::stringstream request;
    request << "GET " << full_path << " HTTP/1.1\r\n";
    request << "Host: " << parsed.host << "\r\n";
    request << "Connection: close\r\n";
    request << "User-Agent: Simple-CPP-HttpClient/1.0\r\n";

    // Добавляем заголовки
    for (const auto& header : headers) {
        request << header.first << ": " << header.second << "\r\n";
    }

    request << "\r\n";  // Конец заголовков

    std::string rawResponse;
    try {
        // Создаем и подключаем сокет
        createSocket(parsed.host, parsed.port);

        // Если используем HTTPS, инициализируем SSL
        if (use_https) {
            initSSL();
            setupSSL(parsed.host);
        }

        sendData(request.str());
        rawResponse = receiveData();
    } catch (...) {
        // Соединение должно закрываться и при сетевой ошибке
        closeConnection();
        throw;
    }

    closeConnection();

    HttpResponse response = parseResponse(rawResponse);

    if (response.statusCode >= 200 && response.statusCode < 300) {
        return response.body;
    }

    bool isRedirect = response.statusCode == 301 || response.statusCode == 302 ||
                      response.statusCode == 303 || response.statusCode == 307 ||
                      response.statusCode == 308;
    if (isRedirect) {
        auto location = response.headers.find("location");
        if (location == response.headers.end()) {
            throw std::runtime_error("В ответе перенаправления отсутствует Location");
        }
        if (redirectCount >= 5) {
            throw std::runtime_error("Превышено допустимое количество перенаправлений");
        }

        std::string redirectUrl = normalizeUrl(url, location->second);
        if (redirectUrl.empty()) {
            throw std::runtime_error("Некорректный адрес перенаправления");
        }

        return getWithRedirects(redirectUrl, headers, redirectCount + 1);
    }

    std::cerr << "HTTP-ошибка " << response.statusCode
              << " при запросе " << url << std::endl;
    return "";
}

std::vector<std::string> HttpClient::extractLinks(const std::string &page)
{
    std::vector<std::string> links;
    
    // Парсим HTML
    htmlDocPtr doc = htmlReadDoc((const xmlChar*)page.c_str(), 
                                NULL, NULL, HTML_PARSE_RECOVER | HTML_PARSE_NOERROR | HTML_PARSE_NOWARNING);
    if (doc == NULL) {
        std::cerr << "Не удалось распарсить HTML" << std::endl;
        return links;
    }
    
    // Создаем контекст XPath
    xmlXPathContextPtr context = xmlXPathNewContext(doc);
    if (context == NULL) {
        std::cerr << "Ошибка создания XPath контекста" << std::endl;
        xmlFreeDoc(doc);
        return links;
    }
    
    // Выполняем XPath запрос для поиска всех ссылок
    xmlXPathObjectPtr result = xmlXPathEvalExpression((const xmlChar*)"//a/@href", context);
    if (result == NULL) {
        std::cerr << "Ошибка выполнения XPath запроса" << std::endl;
        xmlXPathFreeContext(context);
        xmlFreeDoc(doc);
        return links;
    }
    
    // Обрабатываем результаты
    xmlNodeSetPtr nodeset = result->nodesetval;
    if (nodeset != NULL) {
        for (int i = 0; i < nodeset->nodeNr; i++) {
            xmlChar* value = xmlNodeListGetString(doc, nodeset->nodeTab[i]->xmlChildrenNode, 1);
            if (value != NULL) {
                std::string link((char*)value);
                links.push_back(link);
                xmlFree(value);
            }
        }
    }
    
    // Освобождаем ресурсы
    xmlXPathFreeObject(result);
    xmlXPathFreeContext(context);
    xmlFreeDoc(doc);
    
    return links;
}

std::string HttpClient::normalizeUrl(const std::string &baseUrl, const std::string &link)
{
    std::string cleanLink = link.substr(0, link.find('#'));
    if (cleanLink.empty()) {
        return "";
    }

    ParsedUrl base = parseUrl(baseUrl);
    ParsedUrl result;
    std::string lowerLink = toLower(cleanLink);

    if (lowerLink.find("http://") == 0 || lowerLink.find("https://") == 0) {
        result = parseUrl(cleanLink);
    } else if (cleanLink.find("//") == 0) {
        // Ссылка вида //example.com/page использует протокол текущей страницы
        result = parseUrl(base.protocol + ":" + cleanLink);
    } else {
        // mailto:, javascript: и другие схемы обходчику не нужны
        size_t colon_pos = cleanLink.find(':');
        size_t separator_pos = cleanLink.find_first_of("/?");
        if (colon_pos != std::string::npos &&
            (separator_pos == std::string::npos || colon_pos < separator_pos)) {
            return "";
        }

        result = base;
        size_t query_pos = cleanLink.find('?');
        std::string linkPath = cleanLink.substr(0, query_pos);
        result.query = query_pos == std::string::npos
            ? ""
            : cleanLink.substr(query_pos + 1);

        if (!linkPath.empty() && linkPath.front() == '/') {
            result.path = linkPath;
        } else if (!linkPath.empty()) {
            size_t last_slash = base.path.rfind('/');
            std::string baseDirectory = base.path.substr(0, last_slash + 1);
            result.path = baseDirectory + linkPath;
        }
    }

    if (result.protocol != "http" && result.protocol != "https") {
        return "";
    }

    std::string normalized = result.protocol + "://" + result.host;
    bool defaultPort = (result.protocol == "http" && result.port == 80) ||
                       (result.protocol == "https" && result.port == 443);
    if (!defaultPort) {
        normalized += ":" + std::to_string(result.port);
    }
    normalized += normalizePath(result.path);
    if (!result.query.empty()) {
        normalized += "?" + result.query;
    }

    return normalized;
}

std::string HttpClient::getDomain(const std::string &url)
{
    try {
        return parseUrl(url).host;
    } catch (const std::exception&) {
        return "";
    }
}

void HttpClient::saveSiteMap(
    const std::map<std::string, std::set<std::string>>& siteMap,
    const std::string& domain,
    const std::string& outputFile
) {
    std::ofstream file(outputFile);
    if (!file.is_open()) {
        throw std::runtime_error("Не удалось открыть файл карты сайта: " + outputFile);
    }

    file << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
    file << "<site domain=\"" << escapeXml(domain) << "\">\n";

    for (const auto& [page, links] : siteMap) {
        file << "  <page url=\"" << escapeXml(page) << "\">\n";
        for (const std::string& link : links) {
            file << "    <link url=\"" << escapeXml(link) << "\"/>\n";
        }
        file << "  </page>\n";
    }

    file << "</site>\n";
}

void HttpClient::crawlWebsite(
    const std::string &startUrl,
    int maxPages,
    const std::string& outputFile
)
{
    if (maxPages <= 0) {
        return;
    }

    unsigned int threadCount = std::thread::hardware_concurrency();
    if (threadCount == 0) {
        threadCount = 1;
    }

    std::set<std::string> visited;
    std::set<std::string> discovered;
    std::queue<std::string> toVisit;
    std::map<std::string, std::set<std::string>> siteMap;

    std::mutex dataMutex;
    std::condition_variable condition;
    size_t pendingTasks = 1;

    toVisit.push(startUrl);
    discovered.insert(startUrl);
    std::string domain = getDomain(startUrl);

    std::cout << "Начинаем обход сайта: " << startUrl << std::endl;
    std::cout << "Домен: " << domain << std::endl;

    // libxml2 будет использоваться одновременно несколькими потоками
    xmlInitParser();

    auto worker = [&]() {
        // Сокет и SSL-состояние не разделяются между потоками
        HttpClient workerClient;

        while (true) {
            std::string currentUrl;

            {
                std::unique_lock<std::mutex> lock(dataMutex);
                condition.wait(lock, [&]() {
                    return !toVisit.empty() || pendingTasks == 0;
                });

                if (pendingTasks == 0) {
                    return;
                }

                currentUrl = toVisit.front();
                toVisit.pop();
                std::cout << "Обрабатываем: " << currentUrl << std::endl;
            }

            bool loaded = false;
            std::set<std::string> pageLinks;
            std::vector<std::string> errors;

            try {
                std::string page = workerClient.get(currentUrl);
                if (!page.empty()) {
                    loaded = true;

                    std::vector<std::string> links = workerClient.extractLinks(page);
                    for (const std::string& link : links) {
                        try {
                            std::string normalizedLink =
                                workerClient.normalizeUrl(currentUrl, link);

                            if (!normalizedLink.empty() &&
                                workerClient.getDomain(normalizedLink) == domain) {
                                pageLinks.insert(normalizedLink);
                            }
                        } catch (const std::exception& error) {
                            errors.push_back(
                                "Пропущена некорректная ссылка " + link +
                                ": " + error.what()
                            );
                        }
                    }
                }
            } catch (const std::exception& error) {
                errors.push_back(
                    "Не удалось загрузить " + currentUrl + ": " + error.what()
                );
            }

            bool shouldNotify = false;
            {
                std::lock_guard<std::mutex> lock(dataMutex);
                const bool queueWasEmpty = toVisit.empty();

                for (const std::string& error : errors) {
                    std::cerr << error << std::endl;
                }

                if (loaded) {
                    visited.insert(currentUrl);
                    siteMap[currentUrl] = pageLinks;

                    for (const std::string& link : pageLinks) {
                        if (discovered.size() < static_cast<size_t>(maxPages) &&
                            discovered.insert(link).second) {
                            toVisit.push(link);
                            pendingTasks++;
                        }
                    }
                }

                pendingTasks--;
                // Уведомляем при появлении работы в пустой очереди или завершении обхода.
                shouldNotify =
                    (queueWasEmpty && !toVisit.empty()) || pendingTasks == 0;
            }

            if (shouldNotify) {
                condition.notify_all();
            }
        }
    };

    std::vector<std::thread> workers;
    workers.reserve(threadCount);
    for (unsigned int i = 0; i < threadCount; i++) {
        workers.emplace_back(worker);
    }

    for (std::thread& thread : workers) {
        thread.join();
    }

    std::cout << "Обход завершен. Посещено страниц: " << visited.size() << std::endl;
    std::cout << "Список посещенных страниц:" << std::endl;
    for (const std::string& url : visited) {
        std::cout << "  " << url << std::endl;
    }

    saveSiteMap(siteMap, domain, outputFile);
    std::cout << "Карта ссылок сохранена в: " << outputFile << std::endl;
}
