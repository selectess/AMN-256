#include <algorithm>
#include <array>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>

struct TOR_RLS {
    static constexpr int C = 4;
    double rho = 0.15;
    double K[3] = {0.02, 0.06, 0.14};
    double Dbar[C][3]{}, b0[C]{}, b1_lvl[C]{}, b1_tr[C]{}, W[C][C]{}, P[C][C]{}, prev_z[C]{};
    int pruned_b2 = 0, total_evals = 0, lb_violations = 0;

    TOR_RLS() { for (int i = 0; i < C; ++i) P[i][i] = 1.0; }

    std::array<double, C> step(const std::array<double, C>& z) {
        std::array<double, C> out_err{};
        for (int i = 0; i < C; ++i) {
            ++total_evals;
            double e0 = z[i] - b0[i];
            Dbar[i][0] = (1.0 - rho) * Dbar[i][0] + rho * std::min(e0 * e0, 25.0);
            double L0 = Dbar[i][0] + K[0];
            b0[i] = 0.8 * b0[i] + 0.2 * z[i];

            double pred1 = b1_lvl[i] + 0.6 * b1_tr[i];
            double e1 = z[i] - pred1;
            Dbar[i][1] = (1.0 - rho) * Dbar[i][1] + rho * std::min(e1 * e1, 25.0);
            double L1 = Dbar[i][1] + K[1];
            double nl = 0.75 * z[i] + 0.25 * pred1;
            b1_tr[i] = 0.2 * (nl - b1_lvl[i]) + 0.8 * b1_tr[i];
            b1_lvl[i] = nl;

            double LB2 = (1.0 - rho) * Dbar[i][2] + K[2];
            double pred2 = 0.0;
            for (int j = 0; j < C; ++j) pred2 += W[i][j] * prev_z[j];
            double e2 = z[i] - pred2;
            double true_L2 = (1.0 - rho) * Dbar[i][2] + rho * std::min(e2 * e2, 25.0) + K[2];
            if (LB2 > true_L2 + 1e-12) ++lb_violations;

            if (std::min(L0, L1) <= LB2) {
                ++pruned_b2;
                out_err[i] = (L0 <= L1) ? e0 : e1;
            } else {
                Dbar[i][2] = true_L2 - K[2];
                double lam = 0.985, Pz[C]{}, denom = lam, k[C]{}, newP[C][C]{};
                for (int r = 0; r < C; ++r) {
                    for (int c = 0; c < C; ++c) Pz[r] += P[r][c] * prev_z[c];
                    denom += prev_z[r] * Pz[r];
                }
                for (int r = 0; r < C; ++r) k[r] = Pz[r] / denom;
                for (int c = 0; c < C; ++c) W[i][c] += k[c] * e2;
                for (int r = 0; r < C; ++r)
                    for (int c = 0; c < C; ++c)
                        newP[r][c] = (P[r][c] - k[r] * Pz[c]) / lam;
                for (int r = 0; r < C; ++r)
                    for (int c = 0; c < C; ++c) P[r][c] = newP[r][c];
                out_err[i] = e2;
            }
        }
        for (int i = 0; i < C; ++i) prev_z[i] = z[i];
        return out_err;
    }
};

int main(int argc, char** argv) {
    std::string path = (argc > 1) ? argv[1] : "sample_1kb.txt";
    std::ifstream ifs(path, std::ios::binary);
    std::string data((std::istreambuf_iterator<char>(ifs)), {});
    TOR_RLS tor;
    double mean_sq = 0.0;
    int blocks = static_cast<int>(data.size()) / 4;
    for (int b = 0; b < blocks; ++b) {
        std::array<double, 4> z{};
        for (int c = 0; c < 4; ++c)
            z[c] = (static_cast<double>(static_cast<unsigned char>(data[b * 4 + c])) - 96.0) / 32.0;
        auto e = tor.step(z);
        for (double v : e) mean_sq += v * v;
    }
    std::cout << "[tor.cpp] len=" << data.size() << " B (" << blocks << "x4 blocks)"
              << " | B2_pruned=" << std::fixed << std::setprecision(1) << (100.0 * tor.pruned_b2 / tor.total_evals) << "%"
              << " | LB_violations=" << tor.lb_violations
              << " | RMSE=" << std::setprecision(3) << std::sqrt(mean_sq / (blocks * 4)) << "\n";
    return 0;
}
