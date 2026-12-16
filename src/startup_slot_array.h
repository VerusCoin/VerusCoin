// Copyright (c) 2026 The Verus developers
// Distributed under the MIT software license.
#ifndef VERUS_STARTUP_SLOT_ARRAY_H
#define VERUS_STARTUP_SLOT_ARRAY_H
#include <cstdint>
#include <cstddef>
#include <algorithm>
#include <cstdio>
#include <limits>
#include <new>
#include <stdexcept>
#include <type_traits>
#include <vector>
#include <sys/mman.h>
#include <unistd.h>

class StartupSlotLimit : public std::runtime_error {
public:
    StartupSlotLimit():std::runtime_error("startup slot block budget exceeded"){}
};

inline int64_t StartupSlotRSS()
{
#if defined(__linux__)
    FILE *f=std::fopen("/proc/self/statm","r");
    if(!f) return -1;
    unsigned long pages=0, resident=0;
    const bool ok=std::fscanf(f,"%lu %lu",&pages,&resident)==2;
    std::fclose(f);
    const long pageSize=sysconf(_SC_PAGESIZE);
    if(ok && pageSize>0 && resident<=uint64_t(INT64_MAX)/uint64_t(pageSize))
        return resident*uint64_t(pageSize);
#endif
    return -1;
}

// Only staged metadata is region-owned. Worker streams, keys, hashing and pool
// callbacks still make small allocations. Each decoder exclusively owns one
// block and its bump counter. Caller MUST join decoders AND verifiers before
// reading counts, ordered commit, Release, or destruction.
template<class Slot> class StartupSlotArray {
    static_assert(std::is_trivial<Slot>::value && std::is_standard_layout<Slot>::value,
                  "mmap slots must be fixed PODs");
    Slot *base_=nullptr;
    size_t cap_=0, mapped_=0;
    std::vector<size_t> used_;
public:
    struct Telemetry {
        uint64_t logical=0, mapped=0;
        int64_t rssDelta=0;
        bool rssAvailable=false;
    };
    StartupSlotArray()=default;
    StartupSlotArray(const StartupSlotArray&)=delete;
    StartupSlotArray& operator=(const StartupSlotArray&)=delete;
    ~StartupSlotArray(){Release();}
    void Init(uint64_t budget,size_t workers) {
        if(base_ || !workers) throw std::logic_error("invalid slot initialization");
        const uint64_t addressLimit=static_cast<uint64_t>(std::numeric_limits<ptrdiff_t>::max());
        const uint64_t limit=std::min(budget,addressLimit);
        if(workers>limit/sizeof(Slot)) throw StartupSlotLimit();
        const uint64_t cap=limit/sizeof(Slot)/workers;
        if(!cap) throw StartupSlotLimit();
        used_.assign(workers,0);
        cap_=static_cast<size_t>(cap);
        mapped_=cap_*workers*sizeof(Slot); // product <= limit <= PTRDIFF_MAX
        int flags=MAP_PRIVATE|MAP_ANONYMOUS;
#ifdef MAP_NORESERVE
        flags|=MAP_NORESERVE;
#endif
        void *p=mmap(nullptr,mapped_,PROT_READ|PROT_WRITE,flags,-1,0);
        if(p==MAP_FAILED){mapped_=0;throw StartupSlotLimit();}
        base_=static_cast<Slot*>(p);
#if defined(MADV_NOHUGEPAGE)
        if(madvise(base_,mapped_,MADV_NOHUGEPAGE)!=0) {
            munmap(base_,mapped_);base_=nullptr;mapped_=0;
            throw StartupSlotLimit();
        }
#endif
    }
    Slot &Claim(size_t worker) {
        if(!base_ || worker>=used_.size()) throw std::logic_error("invalid slot block");
        size_t &n=used_[worker]; // single decoder writer; no shared claim atomic
        if(n>=cap_) throw StartupSlotLimit();
        Slot *p=base_+worker*cap_+n++;
        return *::new(static_cast<void*>(p)) Slot{};
    }
    size_t Count(size_t worker) const {return used_.at(worker);}
    size_t Workers() const {return used_.size();}
    size_t CapacityPerWorker() const {return cap_;}
    uint64_t MappedBytes() const {return mapped_;}
    uint64_t LogicalBytes() const {
        uint64_t n=0;
        for(auto used:used_) {
            // Init bounds the sum of all blocks by mapped_, including slack.
            if(used>cap_ || used>(mapped_-n)/sizeof(Slot)) std::terminate();
            n+=uint64_t(used)*sizeof(Slot);
        }
        return n;
    }
    Slot &At(size_t worker,size_t i) {
        if(!base_ || i>=used_.at(worker)) throw std::out_of_range("startup slot");
        return base_[worker*cap_+i];
    }
    Telemetry Release() {
        Telemetry t;
        if(!base_) return t;
        t.logical=LogicalBytes();t.mapped=mapped_;
        const int64_t before=StartupSlotRSS();
        if(munmap(base_,mapped_)!=0) std::terminate();
        base_=nullptr;mapped_=0;cap_=0;used_.clear();
        const int64_t after=StartupSlotRSS();
        t.rssAvailable=before>=0 && after>=0;
        if(t.rssAvailable) t.rssDelta=after-before; // signed observation, not map size
        return t;
    }
};
#endif
