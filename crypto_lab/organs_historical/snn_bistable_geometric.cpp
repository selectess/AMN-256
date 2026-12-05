#include <algorithm>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>

struct BistableSNN {
    double V = 0.0, beta = 0.85, theta_p = 1.25, g = 0.1, lam_bist = 0.08, eta = 0.06;
    int sp_pos = 0, sp_neg = 0, sp_zero = 0;

    int step(double z_win, double adv) {
        V = beta * V + std::fabs(z_win);
        int S = 0;
        if (V >= theta_p) { S = +1; V -= theta_p; ++sp_pos; }
        else if (std::fabs(z_win) < 0.45 && V < 0.30 * theta_p) { S = -1; V = 0.0; ++sp_neg; }
        else { ++sp_zero; }
        if (S != 0) {
            double dg = lam_bist * g * (1.0 - g * g) + eta * (adv - g);
            g = std::clamp(g + dg, -1.0, 1.0);
        }
        return S;
    }
    double lyapunov() const { return -0.5 * lam_bist * g * g + 0.25 * lam_bist * g * g * g * g; }
};

int main(int argc, char** argv) {
    std::string path = (argc > 1) ? argv[1] : "sample_1kb.txt";
    std::ifstream ifs(path, std::ios::binary);
    std::string data((std::istreambuf_iterator<char>(ifs)), {});
    BistableSNN snn;
    double prev = 96.0, min_g = 1.0, max_g = -1.0;
    for (unsigned char c : data) {
        double x = static_cast<double>(c);
        double z = (x - prev) / 32.0;
        snn.step(z, (std::fabs(z) > 0.6) ? 1.0 : -1.0);
        min_g = std::min(min_g, snn.g); max_g = std::max(max_g, snn.g); prev = x;
    }
    std::cout << "[snn_bistable_geometric.cpp] len=" << data.size() << " B"
              << " | spikes={+1:" << snn.sp_pos << ", -1:" << snn.sp_neg << ", 0:" << snn.sp_zero << "}"
              << " | g_range=[" << std::fixed << std::setprecision(3) << min_g << ", " << max_g << "]"
              << " | final_g=" << snn.g << " | V_lyap=" << snn.lyapunov() << "\n";
    return 0;
}
