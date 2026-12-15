// Copyright (c) 2026 The Verus developers
// Distributed under the MIT software license.
#ifndef VERUS_STARTUP_SOLUTION_POOL_H
#define VERUS_STARTUP_SOLUTION_POOL_H
#include <condition_variable>
#include <deque>
#include <exception>
#include <functional>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>

// Fixed capacity full-solution ownership. A leased buffer belongs exclusively to
// its decoder, then to one verifier, then returns to free_. Never waits on commit.
// Caller cancels and joins producers before Finish/destruction. Retained metadata
// must outlive Finish. Only the coordinating thread calls Finish/joins.
class StartupSolutionPool {
    struct Slot {
        enum State { FREE, ACQUIRED, SUBMITTED, VERIFYING } state=FREE;
        std::vector<unsigned char> bytes;
        std::function<void(std::vector<unsigned char>&)> verify;
    };
    std::vector<Slot> slots_;
    size_t initialCapacityBytes_=0;
    std::deque<size_t> free_, ready_;
    std::vector<std::thread> threads_;
    std::mutex mutex_;
    std::condition_variable changed_;
    bool cancelled_=false, closed_=false;
    std::exception_ptr failure_;
    void Check() {
        if(failure_) std::rethrow_exception(failure_);
        if(cancelled_) throw std::runtime_error("startup solution pool cancelled");
    }
    void Loop() {
        try {
            for(;;) {
                size_t i;
                {
                    std::unique_lock<std::mutex> lock(mutex_);
                    changed_.wait(lock,[&]{return cancelled_ || closed_ || !ready_.empty();});
                    if(cancelled_ || (closed_ && ready_.empty())) return;
                    i=ready_.front();ready_.pop_front();
                    slots_[i].state=Slot::VERIFYING;
                }
                slots_[i].verify(slots_[i].bytes);
                slots_[i].verify=nullptr;
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    slots_[i].state=Slot::FREE;free_.push_back(i);
                }
                changed_.notify_all();
            }
        } catch(...) {
            {std::lock_guard<std::mutex> lock(mutex_);
             if(!failure_) failure_=std::current_exception(); cancelled_=true;}
            changed_.notify_all();
        }
    }
public:
    StartupSolutionPool(size_t workers,size_t buffers,size_t capacity):slots_(buffers) {
        if(!workers || !buffers) throw std::invalid_argument("empty solution pool");
        for(size_t i=0;i<buffers;++i) {
            slots_[i].bytes.reserve(capacity);
            initialCapacityBytes_+=slots_[i].bytes.capacity();free_.push_back(i);
        }
        try {for(size_t i=0;i<workers;++i) threads_.emplace_back([this]{Loop();});}
        catch(...) {Cancel();for(auto &t:threads_) if(t.joinable()) t.join();throw;}
    }
    ~StartupSolutionPool() {Cancel();for(auto &t:threads_) if(t.joinable()) t.join();}
    StartupSolutionPool(const StartupSolutionPool&)=delete;
    StartupSolutionPool& operator=(const StartupSolutionPool&)=delete;
    // Immutable initial vector capacity, excluding allocator overhead. The loader
    // rejects solutions beyond the reserved size; callers must not grow leases.
    size_t InitialCapacityBytes() const {return initialCapacityBytes_;}
    size_t Acquire() {
        std::unique_lock<std::mutex> lock(mutex_);
        changed_.wait(lock,[&]{return cancelled_ || closed_ || !free_.empty();});
        Check();
        if(closed_) throw std::runtime_error("solution pool closed");
        size_t i=free_.front();free_.pop_front();slots_[i].state=Slot::ACQUIRED;return i;
    }
    std::vector<unsigned char>& Buffer(size_t i) {
        std::lock_guard<std::mutex> lock(mutex_);Check();
        auto &slot=slots_.at(i);
        if(slot.state!=Slot::ACQUIRED) throw std::logic_error("solution slot not acquired");
        return slot.bytes;
    }
    void Submit(size_t i,std::function<void(std::vector<unsigned char>&)> verify) {
        std::lock_guard<std::mutex> lock(mutex_);Check();
        if(closed_) throw std::runtime_error("solution pool closed");
        auto &slot=slots_.at(i);
        if(slot.state!=Slot::ACQUIRED) throw std::logic_error("solution slot not acquired");
        slot.verify=std::move(verify);ready_.push_back(i);
        slot.state=Slot::SUBMITTED;changed_.notify_all();
    }
    void Cancel(std::exception_ptr failure = nullptr) {
        {std::lock_guard<std::mutex> lock(mutex_);
         if(failure && !failure_) failure_=failure;
         cancelled_=true;}
        changed_.notify_all();
    }
    void Finish() {
        {std::lock_guard<std::mutex> lock(mutex_);
         closed_=true;
         for(const auto &slot:slots_) if(slot.state==Slot::ACQUIRED) {
             if(!failure_) failure_=std::make_exception_ptr(std::logic_error("unsubmitted solution slot"));
             cancelled_=true;break;
         }}
        changed_.notify_all();
        for(auto &t:threads_) if(t.joinable()) t.join();
        std::lock_guard<std::mutex> lock(mutex_);Check();
    }
};
#endif
