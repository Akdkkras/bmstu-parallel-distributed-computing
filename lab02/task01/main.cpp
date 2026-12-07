#include "spam_filter.h"
#include <iostream>
#include <string>
#include <vector>

int main(int argc, char* argv[]) {
    SpamFilter filter;
    
    // Обучение: CSV формата Category,Message (создаётся generate_emails.py)
    std::string trainFile = (argc > 1) ? argv[1] : "spam.csv";
    filter.trainFromCsv(trainFile);
    filter.saveModel("spam_model.dat");
    
    // Классификация контрольной выборки из CSV файла
    if (argc > 2) {
        std::string controlFile = argv[2];
        filter.evaluate(controlFile);
        
        // Повторная оценка после загрузки модели проверяет saveModel/loadModel
        SpamFilter loaded;
        loaded.loadModel("spam_model.dat");
        std::cout << "\n--- Контрольная выборка после загрузки модели из файла ---" << std::endl;
        loaded.evaluate(controlFile);
    } else {
        std::vector<std::string> testEmails = {
            "Get cheap viagra now!!! Special offer!!!",
            "WINNER! You have won $1000, claim now at http://win-prize.example.com",
            "URGENT! Text WIN to 87121 to receive your free prize",
            "Hey, are we still meeting for lunch tomorrow?",
            "Thanks for your help with the report, really appreciate it.",
            "Do not forget about the team meeting at 14:00."
        };
        
        std::cout << "\n=== ТЕСТИРОВАНИЕ ===" << std::endl;
        for (const auto& email : testEmails) {
            bool isSpam = filter.classify(email);
            std::cout << (isSpam ? "SPAM" : "HAM ") << " | " << email << std::endl;
        }
    }
    
    return 0;
}
