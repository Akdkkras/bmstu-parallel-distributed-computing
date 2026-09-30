#include <iostream>
#include <regex>
#include "http_client.h"

int main()
{
    HttpClient client;
    client.crawlWebsite("https://habr.com/ru/articles/944742/");

    return 0;
}
