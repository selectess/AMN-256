# Historical Signal-Processing Organ Isolation Studies

These 6 standalone C++17 programs + `sample_1kb.txt` (1,024-byte ASCII corpus) are the **historical exploratory isolation studies** that preceded `AMN-256`. They are kept unmodified for scientific provenance and transparency:

| File | What the file actually implements | Role in `AMN-256` |
| :--- | :--- | :--- |
| `port_topological.cpp` | Scalar non-finite (`NaN` / `>1e8`) sanitization gate (`double`) | Conceptual inspiration for receiver input validation (`valid_mask`) |
| `trunk.cpp` | Continuous floating-point multi-scale smoother (`double`) | **Discarded** (not bit-exact) |
| `tor.cpp` | 4-channel floating-point RLS predictor (`double`) — **not** the `GF(2)` erasure code | Conceptual inspiration only; the actual 4-branch `GF(2)` projection + `rotl64(..., 17)` solver is implemented in `app_core_sdk/amn256_sdk.hpp` |
| `sar.cpp` | 3-branch softmax competitive selector (`double`) | Conceptual inspiration for branch selection |
| `snn_bistable_geometric.cpp` | Cubic bistable spiking neuron (`double`) | Adapted to integer Q24 arithmetic inside `amn256::Codec::advance_epoch` and `field_with_epoch` |
| `cusum_bilateral.cpp` | Bilateral CUSUM drift detector producing 4D `MorphState` (`double`) | Conceptual inspiration for the discrete *Doubt Loop* and `morph_u[4]` state |

Run all six from the repository root with `make organs`.
