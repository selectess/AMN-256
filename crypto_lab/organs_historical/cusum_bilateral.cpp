#include <algorithm>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>

struct MorphState { double u[4] = {0.0, 0.0, 0.0, 0.0}; };

struct BilateralCUSUM_Doubt {
    double Cp = 0.0, Cm = 0.0, Cdrift = 0.0, tau = 0.0, base_dev = 1.0, r_cur = 0.0;
    int r1_alerts = 0, doubt_ticks = 0;

    MorphState step(double z_win, double dev_now, double g_mem) {
        Cp = std::clamp(0.92 * Cp + std::max(0.0, z_win - 1.5), 0.0, 100.0);
        Cm = std::clamp(0.92 * Cm + std::max(0.0, -z_win - 1.5), 0.0, 100.0);
        Cdrift = std::clamp(0.96 * Cdrift + 0.1 * std::fabs(z_win), 0.0, 100.0);
        base_dev = 0.96 * base_dev + 0.04 * dev_now;
        double d = std::clamp((dev_now / std::max(base_dev, 0.25) - 2.2) / 2.5, 0.0, 1.0);
        tau = std::clamp(0.72 * tau + 0.28 * d, 0.0, 1.0);
        r_cur = (tau > 0.20) ? std::clamp(0.35 * tau, 0.0, 0.35) : 0.0;
        if (tau > 0.20) ++doubt_ticks;
        if ((std::fabs(z_win) > 3.5) || (std::max(Cp, Cm) > 8.0) || (Cdrift > 12.0)) ++r1_alerts;
        MorphState ms;
        ms.u[0] = std::tanh(z_win * 0.5);
        ms.u[1] = std::tanh((Cp - Cm) * 0.1);
        ms.u[2] = std::clamp(g_mem * (1.0 - r_cur), -1.0, 1.0);
        ms.u[3] = std::clamp(2.0 * tau - 1.0, -1.0, 1.0);
        return ms;
    }
};

int main(int argc, char** argv) {
    std::string path = (argc > 1) ? argv[1] : "sample_1kb.txt";
    std::ifstream ifs(path, std::ios::binary);
    std::string data((std::istreambuf_iterator<char>(ifs)), {});
    BilateralCUSUM_Doubt mod;
    double prev = 96.0;
    MorphState last{};
    for (unsigned char c : data) {
        double x = static_cast<double>(c);
        last = mod.step((x - prev) / 24.0, std::fabs(x - prev), 0.75);
        prev = x;
    }
    std::cout << "[cusum_bilateral.cpp] len=" << data.size() << " B"
              << " | sizeof(MorphState)=" << sizeof(MorphState) << " B"
              << " | r1_alerts=" << mod.r1_alerts
              << " | doubt_ticks=" << mod.doubt_ticks
              << " | final_u=[" << std::fixed << std::setprecision(3)
              << last.u[0] << ", " << last.u[1] << ", " << last.u[2] << ", " << last.u[3] << "]\n";
    return 0;
}
