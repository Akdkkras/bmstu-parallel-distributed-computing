#ifndef HTTP_CLIENT_H
#define HTTP_CLIENT_H

#include <string>
#include <map>
#include <openssl/ssl.h>
#include <vector>
#include <set>
#include <queue>
#include <libxml/HTMLparser.h>
#include <libxml/xpath.h>

class HttpClient {
private:
    int sock;               // Дескриптор сокета
    SSL_CTX* ssl_ctx;       // Контекст SSL
    SSL* ssl;               // SSL соединение
    bool use_https;         // Флаг использования HTTPS

    // Структура для хранения компонентов URL
    struct ParsedUrl {
        std::string protocol;
        std::string host;
        int port;
        std::string path;
        std::string query;
    };

    // Результат разбора HTTP-ответа
    struct HttpResponse {
        int statusCode;
        std::map<std::string, std::string> headers;
        std::string body;
    };

    // Внутренние методы
    ParsedUrl parseUrl(const std::string& url);
    HttpResponse parseResponse(const std::string& response);
    std::string decodeChunked(const std::string& body);
    std::string getWithRedirects(
        const std::string& url,
        const std::map<std::string, std::string>& headers,
        int redirectCount
    );
    void createSocket(const std::string& host, int port);
    void initSSL();
    void setupSSL(const std::string& host);
    void sendData(const std::string& data);
    std::string receiveData();
    void closeConnection();
    void saveSiteMap(
        const std::map<std::string, std::set<std::string>>& siteMap,
        const std::string& domain,
        const std::string& outputFile
    );

public:
    // Конструктор и деструктор
    HttpClient();
    ~HttpClient();

    // Основные методы для выполнения запросов
    std::string get(const std::string& url,
                   const std::map<std::string, std::string>& headers = {});

    // Функция для извлечения ссылок из HTML
    std::vector<std::string> extractLinks(const std::string& page);
    // Функция для нормализации URL
    std::string normalizeUrl(const std::string& baseUrl, const std::string& link);
    // Функция для извлечения домена из URL
    std::string getDomain(const std::string& url);
    // Основная функция обхода сайта
    void crawlWebsite(
        const std::string& startUrl,
        int maxPages = 100,
        const std::string& outputFile = "sitemap.xml"
    );
};

#endif // HTTP_CLIENT_H
