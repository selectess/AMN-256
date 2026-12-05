#include <cmath>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>

struct TopologicalGate {
    double l0 = 0.0;
    double drift_cusum = 0.0;
    int corrupt_cd = 0;
    uint64_t sanitized = 0;
    uint64_t exact_0ulp = 0;

    double step(double x) {
        if (!std::isfinite(x) || std::fabs(x) > 1e8) {
            ++sanitized;
            corrupt_cd = 25;
            return l0;
        }
        if (corrupt_cd > 0) {
            drift_cusum *= 0.72;
            --corrupt_cd;
        }
        l0 = x;
        ++exact_0ulp;
        return x;
    }
};

int main(int argc, char** argv) {
    std::string path = (argc > 1) ? argv[1] : "sample_1kb.txt";
    std::ifstream ifs(path, std::ios::binary);
    std::string data((std::istreambuf_iterator<char>(ifs)), {});
    TopologicalGate gate;
    int mismatches = 0;
    for (unsigned char c : data) {
        double y = gate.step(static_cast<double>(c));
        if (static_cast<unsigned char>(y) != c) ++mismatches;
    }
    TopologicalGate gate_fault;
    int non_finite_out = 0;
    for (size_t i = 0; i < data.size(); ++i) {
        double x = static_cast<double>(static_cast<unsigned char>(data[i]));
        if (i >= 500 && i < 510) x = (i % 2 == 0) ? NAN : 1e200;
        if (!std::isfinite(gate_fault.step(x))) ++non_finite_out;
    }
    std::cout << "[port_topological.cpp] len=" << data.size()
              << " B | clean_0ULP_mismatches=" << mismatches
              << " | fault_sanitized=" << gate_fault.sanitized
              << " | non_finite_out=" << non_finite_out
              << " | decay_21t=" << std::scientific << std::setprecision(3) << std::pow(0.72, 21) << "\n";
    return 0;
}
