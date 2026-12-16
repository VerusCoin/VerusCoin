// Copyright (c) 2026 The Verus developers
// Distributed under the MIT software license.
#ifndef VERUS_STARTUP_GUTS_H
#define VERUS_STARTUP_GUTS_H

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <exception>
#include <fstream>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <queue>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#include <boost/thread.hpp>
#include <leveldb/slice.h>
#include "uint256.h"
#include "startup_solution_pool.h"
#if defined(__linux__)
#include <sched.h>
#endif

class StartupGutsBufferLimit : public std::runtime_error {
public:
    StartupGutsBufferLimit():std::runtime_error("startup guts buffer budget exceeded"){}
};

// Read once at entry to the parallel boot load. Missing/unreadable availability
// fails closed (zero budget); this is an accounted-payload limit, not an RSS cap.
inline uint64_t StartupGutsBufferBudget()
{
    std::ifstream meminfo("/proc/meminfo");
    std::string line;
    while(std::getline(meminfo,line)) {
        std::istringstream fields(line);
        std::string name,unit; uint64_t kb=0;
        if(!(fields>>name) || name!="MemAvailable:") continue;
        if(!(fields>>kb>>unit) || unit!="kB" ||
           kb>std::numeric_limits<uint64_t>::max()/1024) return 0;
        const uint64_t available=kb*1024;
        const uint64_t sixtyPercent=(available/5)*3+(available%5)*3/5;
        // Retained compact metadata is accounted separately from the fixed
        // reusable full-solution pool. This is not an RSS guarantee.
        return std::min<uint64_t>(uint64_t(32)<<30, sixtyPercent);
    }
    return 0;
}

// Each producer owns a distinct preallocated buffer and its iterator's ENTIRE
// lifetime. No borrowed Slice/iterator or permanent CBlockIndex crosses threads.
// Produce ALL ranges before committing: small bounded streaming mailboxes would
// stall every later range behind range 0, serializing almost the whole decode.
// The caller must enforce a payload budget and may fall back BEFORE any commit.
// Key comparison is LevelDB byte order, NOT uint256 numeric/display order.
template <typename T, typename Produce, typename Commit>
void StartupGutsMerge(size_t count, Produce produce, Commit commit,
                      std::atomic<uint64_t>* backpressureWaits = nullptr)
{
    if(backpressureWaits) backpressureWaits->store(0); // no producer backpressure
    struct Item { std::string key; std::unique_ptr<T> value; };
    struct Head { std::string key; size_t shard; };
    struct Later {
        bool operator()(const Head&a,const Head&b) const {
            const int c=leveldb::Slice(a.key).compare(b.key);
            return c ? c>0 : a.shard>b.shard;
        }
    };
    std::vector<std::deque<Item>> buffers(count);
    std::atomic<bool> cancel(false);
    std::atomic<size_t> finished(0);
    std::mutex errorMutex,doneMutex;
    std::condition_variable done;
    std::exception_ptr failure;
    std::vector<std::thread> threads;
    threads.reserve(count);
    auto join = [&] { for(auto &thread:threads) if(thread.joinable()) thread.join(); };
    auto check = [&] {
        if(cancel.load()) {
            std::lock_guard<std::mutex> lock(errorMutex);
            if(failure) std::rethrow_exception(failure);
            throw std::runtime_error("startup guts cancelled");
        }
    };
    try {
        for(size_t i=0;i<count;++i) threads.emplace_back([&,i] {
            try {
                produce(i,[&](std::string key,std::unique_ptr<T> value) {
                    if(cancel.load()) throw std::runtime_error("startup guts cancelled");
                    buffers[i].push_back(Item{std::move(key),std::move(value)});
                });
            } catch(...) {
                { std::lock_guard<std::mutex> lock(errorMutex);
                  if(!failure) failure=std::current_exception(); }
                cancel.store(true);
            }
            ++finished;done.notify_one();
        });
        {
            std::unique_lock<std::mutex> lock(doneMutex);
            while(finished.load()!=count) {
                done.wait_for(lock,std::chrono::milliseconds(50));
                boost::this_thread::interruption_point();check();
            }
        }
        join();check(); // publishes owned results; all iterators already destroyed
        std::priority_queue<Head,std::vector<Head>,Later> heap;
        auto next = [&](size_t i) {
            if(!buffers[i].empty()) heap.push(Head{buffers[i].front().key,i});
        };
        for(size_t i=0;i<count;++i) next(i);
        while(!heap.empty()) {
            boost::this_thread::interruption_point();
            auto head=heap.top();heap.pop();
            auto &buffer=buffers[head.shard];
            auto value=std::move(buffer.front().value);buffer.pop_front();
            commit(head.key,std::move(value));
            next(head.shard);
        }
    } catch(...) { cancel.store(true);join();throw; }
}

// Determine the number of usable CPUs for parallel work. On Linux, respects
// CPU affinity (cgroups, taskset); elsewhere falls back to hardware_concurrency.
// Caller supplies the reserve count (how many CPUs to leave for other work).
inline int GetUsableCPUs(int reserve)
{
    int count;
#if defined(__linux__)
    {
        cpu_set_t cs;
        CPU_ZERO(&cs);
        if (sched_getaffinity(0, sizeof(cs), &cs) == 0)
            count = CPU_COUNT(&cs);
        else
            count = static_cast<int>(std::thread::hardware_concurrency());
    }
#else
    count = static_cast<int>(std::thread::hardware_concurrency());
#endif
    return std::max(1, count - reserve);
}

// VerifiedSlot: per-record verification state. Padded to 64 bytes to avoid
// false sharing between adjacent slots accessed by different threads.
// Platform requirement: x86_64/ARM64 with 64-byte cache lines. The static_assert
// below enforces this; on platforms with different cache-line sizes, the alignas(64)
// will ensure proper alignment and the compiler will add necessary padding.
struct alignas(64) VerifiedSlot {
    enum State : uint8_t { PENDING = 0, VERIFIED = 1, FAILED = 2 };
    std::atomic<uint8_t> state{PENDING};
    uint256 hash;
    std::exception_ptr exception;
    bool exceptionCaptureFailure{false};  // Fix #3: Set if std::current_exception() threw
    // Compiler adds padding to reach alignas(64) requirement (22 bytes on typical x86_64)
};
static_assert(sizeof(VerifiedSlot) == 64, "VerifiedSlot must be 64 bytes for cache-line alignment");

// VerifyAheadPipeline: K verifier threads compute hashes in parallel ahead of
// main-thread ordered commit. Records must be immutable during verification.
//
// Template parameters:
//   T: record type (must have GetDiskBlockHeader() returning a header with GetHash())
//   GetHeader: callable (const T&) -> header type with GetHash()
//
// LIFETIME CONTRACT: This pipeline holds a REFERENCE to the records vector.
// The caller MUST ensure records outlive the pipeline. Use VerifyAheadScope
// to guarantee verifiers are joined before records are destroyed.
//
// The pipeline MUST be used as follows:
//   1. Construct with records vector
//   2. Call StartVerifiers() to spawn K threads
//   3. For each record i in order: call WaitForSlot(i), check result
//   4. Call Shutdown() on completion or exception (destructor handles this)
template <typename T, typename GetHeader>
class VerifyAheadPipeline {
public:
    VerifyAheadPipeline(std::vector<std::pair<std::string, std::unique_ptr<T>>>& records,
                        GetHeader getHeader)
        : records_(records), getHeader_(getHeader),
          slots_(records.size()), nextToVerify_(0), cancel_(false) {}

    ~VerifyAheadPipeline() { Shutdown(); }

    // Spawn K verifier threads. Each thread picks work atomically from nextToVerify_.
    void StartVerifiers(int K) {
        verifiers_.reserve(K);
        for (int t = 0; t < K; ++t) {
            verifiers_.emplace_back([this] { VerifierLoop(); });
        }
    }

    // Wait for slot i to leave PENDING state. Returns true if VERIFIED, false if FAILED.
    // Rethrows any exception captured by the verifier for that slot.
    // Includes boost interruption_point for clean shutdown on node interrupt.
    // Fix #3: Single acquire load; reuse that local for exception check.
    bool WaitForSlot(size_t i) {
        uint8_t localState;
        while (true) {
            boost::this_thread::interruption_point();
            // Single load into local to avoid TOCTOU race on exception read
            localState = slots_[i].state.load(std::memory_order_acquire);
            if (localState != VerifiedSlot::PENDING)
                break;
            // Yield to avoid burning CPU while waiting for verifier
            for (int spin = 0; spin < 1000; ++spin) {
#if defined(__x86_64__) || defined(__i386__)
                __builtin_ia32_pause();
#endif
            }
            std::this_thread::yield();
        }
        // localState already holds the terminal state from the final acquire above
        if (localState == VerifiedSlot::FAILED) {
            // Fix #3: Check exceptionCaptureFailure flag first
            if (slots_[i].exceptionCaptureFailure) {
                throw std::runtime_error("verifier exception capture failed (possible OOM)");
            }
            if (slots_[i].exception)
                std::rethrow_exception(slots_[i].exception);
            return false;
        }
        return true;
    }

    // Get the verified hash for slot i. Only valid after WaitForSlot returns true.
    const uint256& GetVerifiedHash(size_t i) const { return slots_[i].hash; }

    // Timing instrumentation (production-safe: atomics only, no locks, read at
    // end-of-run from the summary log line).
    // VerifyBusyMs: total wall time verifier threads spent inside the verify
    //   section (header reconstruction + hash), summed across all verifiers.
    //   Compare against commit elapsed: busy<=elapsed/1 with K threads means
    //   verifiers underworked; busy>>elapsed means hashing dominates.
    uint64_t VerifyBusyMs() const { return verifyBusyNs_.load(std::memory_order_relaxed) / 1000000ull; }
    // VerifiedCount: how many records verifiers actually finished hashing.
    uint64_t VerifiedCount() const { return verifiedCount_.load(std::memory_order_relaxed); }
    // NextToVerify: current verifier frontier (how many records picked up).
    // Caller samples this each commit to measure overlap depth (max_ahead).
    size_t NextToVerify() const { return nextToVerify_.load(std::memory_order_relaxed); }

    // Signal cancellation and join all verifier threads. Safe to call multiple times.
    void Shutdown() {
        cancel_.store(true, std::memory_order_release);
        for (auto& t : verifiers_) {
            if (t.joinable()) t.join();
        }
        verifiers_.clear();
    }

    // Check if cancellation was requested
    bool IsCancelled() const { return cancel_.load(std::memory_order_acquire); }

private:
    void VerifierLoop() {
        while (!cancel_.load(std::memory_order_relaxed)) {
            size_t i = nextToVerify_.fetch_add(1, std::memory_order_relaxed);
            if (i >= records_.size()) break;

            // Timing instrumentation: measure the verify section (header
            // reconstruction + hash) for both success and failure paths.
            // Cost: two clock reads + one atomic add per record (nanoseconds
            // against tens of microseconds of verify work).
            const auto verifyStart = std::chrono::steady_clock::now();
            try {
                auto header = getHeader_(*records_[i].second);
                slots_[i].hash = header.GetHash();
                // Legacy generic verification keeps records immutable. Full
                // solution ownership/compaction now belongs to the startup pool,
                // not a hard-coded T::disk mutation (which broke generic tests).
                slots_[i].state.store(VerifiedSlot::VERIFIED, std::memory_order_release);
            } catch (...) {
                // Fix #3: Guard exception capture - assignment to exception_ptr can throw
                try {
                    slots_[i].exception = std::current_exception();
                } catch (...) {
                    // std::current_exception() threw (likely OOM); set failure flag instead
                    slots_[i].exceptionCaptureFailure = true;
                }
                slots_[i].state.store(VerifiedSlot::FAILED, std::memory_order_release);
            }
            const auto verifyNs = std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - verifyStart).count();
            verifyBusyNs_.fetch_add(static_cast<uint64_t>(verifyNs), std::memory_order_relaxed);
            verifiedCount_.fetch_add(1, std::memory_order_relaxed);
        }
    }

    std::vector<std::pair<std::string, std::unique_ptr<T>>>& records_;
    GetHeader getHeader_;
    // Fix #5: Removed unused GetStoredHash_ member
    std::vector<VerifiedSlot> slots_;
    std::atomic<size_t> nextToVerify_;
    std::atomic<bool> cancel_;
    // Timing instrumentation accumulators (relaxed atomics, no contention hot spots)
    std::atomic<uint64_t> verifyBusyNs_{0};
    std::atomic<uint64_t> verifiedCount_{0};
    std::vector<std::thread> verifiers_;
};

// RAII scope guard that guarantees verifier threads are cancelled and joined
// BEFORE the guarded scope exits. Use this to ensure records outlive verifiers.
// Fix #1: Structural cleanup order - verifiers joined before records destroyed.
template <typename T, typename GetHeader>
class VerifyAheadScope {
public:
    using Pipeline = VerifyAheadPipeline<T, GetHeader>;

    VerifyAheadScope(std::vector<std::pair<std::string, std::unique_ptr<T>>>& records,
                     GetHeader getHeader, int K)
        : pipeline_(records, getHeader), started_(false) {
        pipeline_.StartVerifiers(K);
        started_ = true;
    }

    ~VerifyAheadScope() {
        if (started_) {
            pipeline_.Shutdown();
        }
    }

    // Non-copyable, non-movable
    VerifyAheadScope(const VerifyAheadScope&) = delete;
    VerifyAheadScope& operator=(const VerifyAheadScope&) = delete;

    Pipeline& pipeline() { return pipeline_; }
    const Pipeline& pipeline() const { return pipeline_; }

private:
    Pipeline pipeline_;
    bool started_;
};

// Two-phase variant of StartupGutsMerge that returns the merged records instead
// of immediately invoking callbacks. This allows the caller to run a verification
// pipeline before the commit phase.
template <typename T, typename Produce>
std::vector<std::pair<std::string, std::unique_ptr<T>>>
StartupGutsMergeCollect(size_t count, Produce produce,
                        std::atomic<uint64_t>* backpressureWaits = nullptr)
{
    if (backpressureWaits) backpressureWaits->store(0);
    struct Item { std::string key; std::unique_ptr<T> value; };
    struct Head { std::string key; size_t shard; };
    struct Later {
        bool operator()(const Head& a, const Head& b) const {
            const int c = leveldb::Slice(a.key).compare(b.key);
            return c ? c > 0 : a.shard > b.shard;
        }
    };
    std::vector<std::deque<Item>> buffers(count);
    std::atomic<bool> cancel(false);
    std::atomic<size_t> finished(0);
    std::mutex errorMutex, doneMutex;
    std::condition_variable done;
    std::exception_ptr failure;
    std::vector<std::thread> threads;
    threads.reserve(count);
    auto join = [&] { for (auto& thread : threads) if (thread.joinable()) thread.join(); };
    auto check = [&] {
        if (cancel.load()) {
            std::lock_guard<std::mutex> lock(errorMutex);
            if (failure) std::rethrow_exception(failure);
            throw std::runtime_error("startup guts cancelled");
        }
    };
    std::vector<std::pair<std::string, std::unique_ptr<T>>> result;
    try {
        for (size_t i = 0; i < count; ++i) threads.emplace_back([&, i] {
            try {
                produce(i, [&](std::string key, std::unique_ptr<T> value) {
                    if (cancel.load()) throw std::runtime_error("startup guts cancelled");
                    buffers[i].push_back(Item{std::move(key), std::move(value)});
                });
            } catch (...) {
                { std::lock_guard<std::mutex> lock(errorMutex);
                  if (!failure) failure = std::current_exception(); }
                cancel.store(true);
            }
            ++finished; done.notify_one();
        });
        {
            std::unique_lock<std::mutex> lock(doneMutex);
            while (finished.load() != count) {
                done.wait_for(lock, std::chrono::milliseconds(50));
                boost::this_thread::interruption_point(); check();
            }
        }
        join(); check();
        // Merge phase: collect all items in key order
        std::priority_queue<Head, std::vector<Head>, Later> heap;
        auto next = [&](size_t i) {
            if (!buffers[i].empty()) heap.push(Head{buffers[i].front().key, i});
        };
        for (size_t i = 0; i < count; ++i) next(i);
        while (!heap.empty()) {
            boost::this_thread::interruption_point();
            auto head = heap.top(); heap.pop();
            auto& buffer = buffers[head.shard];
            result.emplace_back(std::move(buffer.front().key), std::move(buffer.front().value));
            buffer.pop_front();
            next(head.shard);
        }
    } catch (...) { cancel.store(true); join(); throw; }
    return result;
}
#endif
