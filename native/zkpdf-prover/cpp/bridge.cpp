// A narrow, exception-safe ABI for the frozen UltraZK/Poseidon2 backend.
#include "barretenberg/bbapi/bbapi_ultra_honk.hpp"
#include "barretenberg/srs/global_crs.hpp"
#include "barretenberg/srs/factories/bn254_crs_data.hpp"
#include "barretenberg/common/serialize.hpp"
#include <atomic>
#include <cstring>
#include <stdexcept>

extern bool slow_low_memory;

// Barretenberg's environment hooks must never emit private diagnostics.
extern "C" void logstr(char const*) {}
// The threads one proof uses. The Rust caller sets the number (bbthread.rs) before its first call; every thread that
// enters Barretenberg reads it once.
static std::atomic<uint32_t> worker_count{ 2 };
extern "C" void zkpdf_bb_set_workers(uint32_t count) noexcept { worker_count = count < 1 ? 1 : count; }
extern "C" uint32_t env_hardware_concurrency() { return worker_count; }
extern "C" [[noreturn]] void throw_or_abort_impl(char const*) { throw std::runtime_error("bb_failure"); }
// The env module is not linked; memory checkpoints are never logged, and macOS rejects undefined symbols.
std::size_t peak_rss_bytes() { return 0; }

namespace {
std::vector<uint8_t> bytes(const uint8_t* data, size_t size) { return { data, data + size }; }
std::vector<bb::numeric::uint256_t> fields(const uint8_t* data, size_t size) {
    if (size % 32) throw std::runtime_error("field_size");
    std::vector<bb::numeric::uint256_t> result;
    result.reserve(size / 32);
    for (size_t i = 0; i < size; i += 32) result.push_back(from_buffer<bb::numeric::uint256_t>(data, i));
    return result;
}
void output(const std::vector<bb::numeric::uint256_t>& values, uint8_t* out, size_t size) {
    if (values.size() * 32 != size) throw std::runtime_error("output_size");
    for (size_t i = 0; i < values.size(); ++i) {
        auto encoded = to_buffer(values[i]);
        std::memcpy(out + i * 32, encoded.data(), 32);
    }
}
bb::bbapi::ProofSystemSettings settings() {
    bb::bbapi::ProofSystemSettings value;
    value.oracle_hash_type = "poseidon2";
    value.disable_zk = false;
    return value;
}
}

// The Rust caller authenticates exact CRS bytes, holds the global backend lock,
// and keeps all slices alive for the duration of each synchronous call.
extern "C" int zkpdf_bb_init(const uint8_t* g1, size_t g1_size, const uint8_t* g2, size_t g2_size) noexcept {
    try {
        if (g1_size != 134217792 || g2_size != 128) return 1;
        // Never spill witness polynomials to files through an environment flag.
        slow_low_memory = false;
        std::vector<bb::g1::affine_element> points;
        points.reserve(g1_size / 64);
        for (size_t i = 0; i < g1_size; i += 64) points.push_back(from_buffer<bb::g1::affine_element>(g1, i));
        // Memory factories have no file or network fallback.
        bb::srs::init_bn254_mem_crs_factory(points, from_buffer<bb::g2::affine_element>(g2));
        return 0;
    } catch (...) { return 1; }
}
// Verification only needs [1]_1 and the trusted-setup point [x]_2, both constants of the Aztec ceremony,
// so other UltraHonk proofs can be verified without the 134 MB G1 prefix. Barretenberg keeps the first CRS
// it is given; the Rust caller only uses this when no full CRS was installed.
extern "C" int zkpdf_bb_init_verifier() noexcept {
    try {
        slow_low_memory = false;
        std::vector<bb::g1::affine_element> points{ bb::g1::affine_one };
        bb::srs::init_bn254_mem_crs_factory(points, bb::srs::get_bn254_g2_crs_element());
        return 0;
    } catch (...) { return 1; }
}
extern "C" int zkpdf_bb_prove(const uint8_t* acir, size_t acir_size, const uint8_t* vk, size_t vk_size,
                              const uint8_t* witness, size_t witness_size,
                              uint8_t* proof, size_t proof_capacity, size_t* proof_size,
                              uint8_t* pi, size_t pi_size) noexcept {
    try {
        bb::bbapi::CircuitProve request;
        request.circuit.bytecode = bytes(acir, acir_size);
        request.circuit.verification_key = bytes(vk, vk_size);
        request.witness = bytes(witness, witness_size);
        request.settings = settings();
        auto result = std::move(request).execute();
        if (result.proof.size() * 32 > proof_capacity) return 1;
        output(result.proof, proof, result.proof.size() * 32);
        *proof_size = result.proof.size() * 32;
        output(result.public_inputs, pi, pi_size);
        return 0;
    } catch (...) { return 1; }
}
extern "C" int zkpdf_bb_verify(const uint8_t* vk, size_t vk_size, const uint8_t* proof, size_t proof_size,
                               const uint8_t* pi, size_t pi_size) noexcept {
    try {
        bb::bbapi::CircuitVerify request;
        request.verification_key = bytes(vk, vk_size);
        request.proof = fields(proof, proof_size);
        request.public_inputs = fields(pi, pi_size);
        request.settings = settings();
        return std::move(request).execute().verified ? 0 : 1;
    } catch (...) { return 1; }
}
// Build-time only: derives the verification key exactly as `bb write_vk` does.
extern "C" int zkpdf_bb_vk(const uint8_t* acir, size_t acir_size, uint8_t* vk, size_t capacity, size_t* written) noexcept {
    try {
        bb::bbapi::CircuitComputeVk request;
        request.circuit.name = "circuit";
        request.circuit.bytecode = bytes(acir, acir_size);
        request.settings = settings();
        auto result = std::move(request).execute();
        if (result.bytes.size() > capacity) return 1;
        std::memcpy(vk, result.bytes.data(), result.bytes.size());
        *written = result.bytes.size();
        return 0;
    } catch (...) { return 1; }
}

#ifdef DIW_GLIBC_FLOOR
// Barretenberg's memory profile calls mallinfo2, which glibc has only from 2.33. A Linux library built for an older
// floor (native/build.sh, DIW_ZK_LINUX_LIBCXX=1) answers it here from mallinfo, inside the library only.
#include <malloc.h>
extern "C" __attribute__((visibility("hidden"))) struct mallinfo2 mallinfo2() noexcept {
    struct mallinfo old = mallinfo();
    struct mallinfo2 info {};
    info.arena = static_cast<unsigned>(old.arena);
    info.ordblks = static_cast<unsigned>(old.ordblks);
    info.smblks = static_cast<unsigned>(old.smblks);
    info.hblks = static_cast<unsigned>(old.hblks);
    info.hblkhd = static_cast<unsigned>(old.hblkhd);
    info.usmblks = static_cast<unsigned>(old.usmblks);
    info.fsmblks = static_cast<unsigned>(old.fsmblks);
    info.uordblks = static_cast<unsigned>(old.uordblks);
    info.fordblks = static_cast<unsigned>(old.fordblks);
    info.keepcost = static_cast<unsigned>(old.keepcost);
    return info;
}
#endif
