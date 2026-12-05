#include <algorithm>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

struct MultiScaleTrunk {
    double l0 = 0.0, base_slow = 0.0, base_dev = 1.0, sigma_min = 1.0;
    bool init = false;

    double step(double x) {
        if (!init) {
            l0 = base_slow = x; base_dev = 1.0; sigma_min = 1.0; init = true;
            return 0.0;
        }
        l0 = 0.70 * l0 + 0.30 * x;
        double dev = std::fabs(x - base_slow);
        base_dev = 0.95 * base_dev + 0.05 * dev;
        double sigma = std::max({sigma_min, 1e-6, 0.16 * base_dev});
        if (dev < 5.0 * sigma) base_slow = 0.98 * base_slow + 0.02 * l0;
        sigma_min = std::max(1e-6, 0.92 * sigma_min);
        return (x - base_slow) / sigma;
    }
};

int main(int argc, char** argv) {
    std::string path = (argc > 1) ? argv[1] : "sample_1kb.txt";
    std::ifstream ifs(path, std::ios::binary);
    std::string data((std::istreambuf_iterator<char>(ifs)), {});
    MultiScaleTrunk tr1, tr2;
    std::vector<double> z1(data.size());
    double min_z = 1e9, max_z = -1e9, sum_abs = 0.0;
    for (size_t i = 0; i < data.size(); ++i) {
        z1[i] = tr1.step(static_cast<double>(static_cast<unsigned char>(data[i])));
        min_z = std::min(min_z, z1[i]);
        max_z = std::max(max_z, z1[i]);
        sum_abs += std::fabs(z1[i]);
    }
    std::string flip = data;
    flip[512] ^= 0x01;
    int diff_after = 0;
    double max_diff = 0.0;
    for (size_t i = 0; i < flip.size(); ++i) {
        double z2 = tr2.step(static_cast<double>(static_cast<unsigned char>(flip[i])));
        if (i >= 512) {
            double d = std::fabs(z1[i] - z2);
            if (d > 1e-12) ++diff_after;
            max_diff = std::max(max_diff, d);
        }
    }
    std::cout << "[trunk.cpp] len=" << data.size()
              << " B | z_range=[" << std::fixed << std::setprecision(2) << min_z << ", " << max_z << "]"
              << " | mean_|z|=" << (sum_abs / data.size())
              << " | 1bit_flip_ticks=" << diff_after << "/512"
              << " | max_delta=" << std::setprecision(4) << max_diff << "\n";
    return 0;
}
