#include <algorithm>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>

struct SARHead {
    double g[3] = {0.0, 0.0, 0.0};
    double tau = 0.25;
    int wins[3] = {0, 0, 0};

    int step(const double L[3], double& max_alpha, double& entropy) {
        double logits[3], mx = -1e9, sum = 0.0, alpha[3];
        for (int m = 0; m < 3; ++m) { logits[m] = g[m] - L[m] / tau; mx = std::max(mx, logits[m]); }
        for (int m = 0; m < 3; ++m) { alpha[m] = std::exp(logits[m] - mx); sum += alpha[m]; }
        int winner = 0; max_alpha = 0.0; entropy = 0.0;
        for (int m = 0; m < 3; ++m) {
            alpha[m] /= sum;
            if (alpha[m] > max_alpha) { max_alpha = alpha[m]; winner = m; }
            if (alpha[m] > 1e-12) entropy -= alpha[m] * std::log2(alpha[m]);
        }
        for (int m = 0; m < 3; ++m) {
            double adv = (m == winner) ? 1.0 : -0.5;
            g[m] = std::clamp(g[m] + 0.05 * (adv - g[m]), -1.0, 1.0);
        }
        ++wins[winner];
        return winner;
    }
};

int main(int argc, char** argv) {
    std::string path = (argc > 1) ? argv[1] : "sample_1kb.txt";
    std::ifstream ifs(path, std::ios::binary);
    std::string data((std::istreambuf_iterator<char>(ifs)), {});
    SARHead sar;
    double mean_ent = 0.0, mean_a = 0.0, prev = 96.0, prev2 = 96.0;
    for (unsigned char c : data) {
        double x = static_cast<double>(c);
        double L[3] = { std::fabs(x - prev) / 64.0, std::fabs(x - (2.0 * prev - prev2)) / 64.0, std::fabs(x - 96.0) / 64.0 };
        double a = 0.0, H = 0.0;
        sar.step(L, a, H);
        mean_a += a; mean_ent += H; prev2 = prev; prev = x;
    }
    std::cout << "[sar.cpp] len=" << data.size() << " B"
              << " | wins=[B0:" << sar.wins[0] << ", B1:" << sar.wins[1] << ", B2:" << sar.wins[2] << "]"
              << " | mean_alpha=" << std::fixed << std::setprecision(3) << (mean_a / data.size())
              << " | mean_H=" << (mean_ent / data.size()) << " bits\n";
    return 0;
}
