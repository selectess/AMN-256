CXX      ?= c++
CXXFLAGS ?= -std=c++17 -O3 -Wall -Wextra -Werror
BUILD    ?= build

CORE_HDR := app_core_sdk/amn256_sdk.hpp

TESTS := \
	$(BUILD)/amn256_selftest \
	$(BUILD)/amn256_verify_morphism \
	$(BUILD)/test_p2p_2phones_direct \
	$(BUILD)/test_voice_sdk \
	$(BUILD)/amn256_telecom_redteam \
	$(BUILD)/amn256_forensic_trace \
	$(BUILD)/amn256_warzone_duplex

BENCH := $(BUILD)/amn256_exhaustive_bench

ORGANS := port_topological trunk tor sar snn_bistable_geometric cusum_bilateral

.PHONY: all test bench organs ubsan sanitizers paper clean

all: $(TESTS) $(BENCH) $(BUILD)/amn256_c_bridge.o

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/amn256_c_bridge.o: app_core_sdk/amn256_c_bridge.cpp $(CORE_HDR) | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/amn256_selftest: app_core_sdk/amn256_selftest.cpp $(CORE_HDR) app_core_sdk/amn256_testkit.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -pthread $< -o $@

$(BUILD)/amn256_verify_morphism: app_core_sdk/amn256_verify_morphism.cpp $(CORE_HDR) app_core_sdk/amn256_testkit.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) $< -o $@

$(BUILD)/test_p2p_2phones_direct: app_core_sdk/test_p2p_2phones_direct.cpp $(CORE_HDR) app_core_sdk/amn256_testkit.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) $< -o $@

$(BUILD)/test_voice_sdk: app_core_sdk/test_voice_sdk.cpp $(CORE_HDR) app_core_sdk/amn256_testkit.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) $< -o $@

$(BUILD)/amn256_telecom_redteam: crypto_lab/amn256_telecom_redteam.cpp $(CORE_HDR) app_core_sdk/amn256_testkit.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) $< -o $@

$(BUILD)/amn256_forensic_trace: crypto_lab/amn256_forensic_trace.cpp $(CORE_HDR) app_core_sdk/amn256_testkit.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) $< -o $@

$(BUILD)/amn256_warzone_duplex: crypto_lab/amn256_warzone_duplex.cpp $(CORE_HDR) app_core_sdk/amn256_testkit.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) $< -o $@

$(BUILD)/amn256_exhaustive_bench: crypto_lab/amn256_exhaustive_bench.cpp $(CORE_HDR) app_core_sdk/amn256_testkit.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) $< -o $@

test: $(TESTS) $(BUILD)/amn256_c_bridge.o
	@for t in $(TESTS); do echo "=== $$t ==="; $$t || exit 1; done

bench: $(BENCH)
	$(BENCH)

organs: | $(BUILD)
	@for o in $(ORGANS); do \
		$(CXX) -std=c++17 -O2 crypto_lab/organs_historical/$$o.cpp -o $(BUILD)/organ_$$o || exit 1; \
		(cd crypto_lab/organs_historical && ../../$(BUILD)/organ_$$o) || exit 1; \
	done

ubsan: | $(BUILD)
	$(CXX) -std=c++17 -O1 -g -Wall -Wextra -Werror -pthread -fsanitize=undefined -fno-sanitize-recover=undefined \
		app_core_sdk/amn256_selftest.cpp -o $(BUILD)/selftest_ubsan
	$(BUILD)/selftest_ubsan
	$(CXX) -std=c++17 -O1 -g -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=undefined \
		crypto_lab/amn256_warzone_duplex.cpp -o $(BUILD)/warzone_ubsan
	$(BUILD)/warzone_ubsan

sanitizers: ubsan | $(BUILD)
	$(CXX) -std=c++17 -O1 -g -Wall -Wextra -Werror -pthread -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		app_core_sdk/amn256_selftest.cpp -o $(BUILD)/selftest_asan
	$(BUILD)/selftest_asan
	$(CXX) -std=c++17 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		crypto_lab/amn256_telecom_redteam.cpp -o $(BUILD)/redteam_asan
	$(BUILD)/redteam_asan
	$(CXX) -std=c++17 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=undefined \
		crypto_lab/amn256_warzone_duplex.cpp -o $(BUILD)/warzone_asan
	$(BUILD)/warzone_asan

paper:
	cd paper && tectonic --only-cached AMN-256_Beyond_Static_Cryptography_v1.0.tex

clean:
	rm -rf $(BUILD)
