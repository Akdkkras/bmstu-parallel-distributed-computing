#include <cmath>
#include <iostream>
#include <random>
#include <omp.h>

int main() {
    const int total_points = 10000000;
    long long points_inside = 0;

    #pragma omp parallel reduction(+:points_inside)
    {
        // У каждого потока свой генератор с отдельным начальным значением.
        std::mt19937 gen(omp_get_thread_num());
        std::uniform_real_distribution<> dis(0.0, 1.0);

        #pragma omp for
        for (int i = 0; i < total_points; ++i) {
            double x = dis(gen);
            double y = dis(gen);

            if (x * x + y * y <= 1.0) {
                ++points_inside;
            }
        }
    }

    double pi = 4.0 * points_inside / total_points;
    double exact_pi = std::acos(-1.0);

    std::cout << "Приближенное значение π: " << pi << '\n';
    std::cout << "Абсолютная погрешность: " << std::abs(pi - exact_pi) << '\n';
    std::cout << "Точек внутри круга: " << points_inside << '\n';
    std::cout << "Всего точек: " << total_points << '\n';

    return 0;
}
