// rng.cpp - hash based DRBG built on our SHA-256.
//
// state is a 32 byte secret. To make output we hash (state || counter) over and over.
// After every request we replace the state with H(state || "next") so if someone
// steals the state later they can't go backwards and get old outputs (old session keys).
//
// Seed comes from /dev/urandom + the time + pid. The seed is just entropy input,
// the generator itself is ours.
// TODO(team): if whoever is doing the RNG part has a different generator, swap it in here.
#include "rng.h"
#include "sha256.h"
#include <chrono>
#include <fstream>
#include <mutex>
#include <unistd.h>

namespace {

std::mutex rng_mutex;
Bytes state;
uint64_t counter = 0;
bool seeded = false;

void seed_rng() {
    Bytes seed(32, 0);
    std::ifstream f("/dev/urandom", std::ios::binary);
    if (f) f.read(reinterpret_cast<char*>(seed.data()), seed.size());

    auto now = std::chrono::high_resolution_clock::now().time_since_epoch().count();
    seed = concat(seed, u64_be((uint64_t)now));
    seed = concat(seed, u64_be((uint64_t)getpid()));
    state = sha256(seed);
    seeded = true;
}

}  // namespace

Bytes random_bytes(size_t n) {
    std::lock_guard<std::mutex> lock(rng_mutex);
    if (!seeded) seed_rng();

    Bytes out;
    while (out.size() < n) {
        counter++;
        Bytes block = sha256(concat(state, u64_be(counter)));
        out.insert(out.end(), block.begin(), block.end());
    }
    out.resize(n);
    state = sha256(concat(state, to_bytes("next")));  // move state forward
    return out;
}
