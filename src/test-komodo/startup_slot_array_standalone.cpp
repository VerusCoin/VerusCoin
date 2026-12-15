// Standalone tests use real CDiskBlockIndex wire serialization and pool leases.
#include "startup_disk_slot.h"
#include "startup_solution_pool.h"
#include "streams.h"
#include <atomic>
#include <cassert>
#include <iostream>
#include <thread>
#include <algorithm>
#include <random>

static void Roundtrip(size_t length, unsigned status, int version) {
    CDiskBlockIndex original;
    original.SetHeight(123);original.nStatus=status;original.nTx=97;
    original.nFile=8;original.nDataPos=200;original.nUndoPos=311;
    original.nCachedBranchId=123456;
    original.nSproutValue=-123;original.nSaplingValue=456;
    original.nVersion=4;original.nTime=12345;original.nBits=0x1f00ffff;
    original.hashPrev=uint256S("1234");original.hashSproutAnchor=uint256S("abcd");
    original.hashMerkleRoot=uint256S("4321");original.hashFinalSaplingRoot=uint256S("5678");
    original.nNonce=uint256S("9876");
    std::vector<unsigned char> bytes(length);
    for(size_t i=0;i<length;++i) bytes[i]=i*37;
    original.nSolution=bytes;
    CDataStream wire(SER_DISK,version);wire<<original;
    CDataStream referenceWire=wire;
    CDiskBlockIndex reference;referenceWire>>reference;
    StartupDiskSlot slot{};
    std::vector<unsigned char> storage;storage.reserve(UINT16_MAX);
    const auto *allocation=storage.data();
    StartupDiskSlotReader reader{slot,storage};wire>>reader;
    assert(wire.empty() && referenceWire.empty());
    assert(storage==bytes && storage.data()==allocation && slot.MatchesWhole(storage));
    if(length) {
        storage[0]^=1;assert(!slot.MatchesWhole(storage));storage[0]^=1;
    }
    storage.push_back(0);assert(!slot.MatchesWhole(storage));storage.pop_back();
    auto disk=slot.Disk();
    assert(disk->GetHeight()==reference.GetHeight());
    assert(disk->nStatus==reference.nStatus && disk->nTx==reference.nTx);
    assert(disk->nFile==reference.nFile && disk->nDataPos==reference.nDataPos && disk->nUndoPos==reference.nUndoPos);
    assert(disk->nCachedBranchId==reference.nCachedBranchId);
    assert(disk->nSproutValue==reference.nSproutValue && disk->nSaplingValue==reference.nSaplingValue);
    assert(disk->hashSproutAnchor==reference.hashSproutAnchor);
    auto h=slot.Header(), ref=reference.GetDiskBlockHeader();
    assert(h.nVersion==ref.nVersion && h.hashPrevBlock==ref.hashPrevBlock);
    assert(h.hashMerkleRoot==ref.hashMerkleRoot && h.hashFinalSaplingRoot==ref.hashFinalSaplingRoot);
    assert(h.nTime==ref.nTime && h.nBits==ref.nBits && h.nNonce==ref.nNonce);
    auto expected=reference.nSolution;
    std::vector<unsigned char> returned;
    expected.ReleaseWhole(returned);
    assert(disk->nSolution.vch==expected.vch && disk->nSolution.size()==expected.size());
    assert(disk->nSolution.IsWhole()==expected.IsWhole());
    auto owned=disk->nSolution.vch;
    std::fill(slot.prefix,slot.prefix+128,0xff);
    assert(disk->nSolution.vch==owned); // real deep ownership
}

static void PrefixBounds() {
    StartupDiskSlot slot{};
    std::vector<unsigned char> p(129,42);
    for(size_t n:{0,72,128}) {
        slot.StorePrefix(p.data(),n);assert(slot.prefixLen==n);
        assert(std::equal(slot.prefix,slot.prefix+n,p.begin()));
    }
    bool rejected=false;
    try{slot.StorePrefix(p.data(),129);}catch(const std::runtime_error&){rejected=true;}
    assert(rejected && slot.prefixLen==128);
    // Whole solution size 129 is valid: retained prefix is descriptor-sized,
    // unlike a retained prefix of length 129, which must fail closed.
}

using Slots=StartupSlotArray<StartupDiskSlot>;
static std::vector<unsigned> Ordered(bool tiny, bool &fallback) {
    constexpr size_t workers=4;
    Slots slots;
    slots.Init(sizeof(StartupDiskSlot)*workers*(tiny?1:100),workers);
    std::vector<unsigned> keys;
    for(unsigned i=0;i<256;++i) if(i%3!=0) keys.push_back(i);
    std::vector<std::thread> threads;
    StartupSolutionPool pool(2,8,UINT16_MAX);
    for(size_t w=0;w<workers;++w) threads.emplace_back([&,w]{
        try {
            // Sorted synthetic LevelDB first-byte keys in disjoint ranges.
            for(auto key:keys) if(key>=w*64 && key<(w+1)*64) {
                const auto lease=pool.Acquire();auto &bytes=pool.Buffer(lease);
                auto *s=&slots.Claim(w);s->nTime=key;s->height=key?key-1:0;
                bytes.assign(1,static_cast<unsigned char>(key));
                pool.Submit(lease,[s](std::vector<unsigned char> &v){
                    assert(s->nTime==v.at(0));s->state=StartupDiskSlot::VERIFIED;
                });
            }
        } catch(...) {pool.Cancel(std::current_exception());}
    });
    for(auto &t:threads) t.join();
    std::vector<unsigned> inserted;
    try{pool.Finish();}
    catch(const StartupSlotLimit&) {
        fallback=true;
        const auto t=slots.Release();assert(t.logical<=t.mapped);
        assert(slots.MappedBytes()==0); // serial begins only after unmap
        for(auto key:keys){inserted.push_back(key);inserted.push_back(key?key-1:0);}
        return inserted;
    }
    for(size_t w=0;w<workers;++w) for(size_t i=0;i<slots.Count(w);++i) {
        auto &s=slots.At(w,i);assert(s.state==StartupDiskSlot::VERIFIED);
        inserted.push_back(s.nTime); // current before predecessor
        inserted.push_back(s.height);
    }
    auto t=slots.Release();assert(t.logical<=t.mapped && t.logical>0);
    assert(t.rssAvailable); // Linux test host: separately measured, signed delta
    std::cout<<"telemetry logical_consumed_bytes="<<t.logical<<" mapped_bytes="<<t.mapped
             <<" observed_rss_delta_bytes="<<t.rssDelta<<" rss_sample_available="<<t.rssAvailable<<"\n";
    assert(slots.MappedBytes()==0 && slots.LogicalBytes()==0);
    assert(slots.Release().mapped==0);
    return inserted;
}

static void Cancellation() {
    // A decoder fails with an acquired, unsubmitted lease, while other decoders
    // and verifiers still retain slot pointers. First error must survive waking
    // blocked acquirers, all joins, and Finish's unsubmitted-lease check.
    Slots slots;slots.Init(sizeof(StartupDiskSlot)*4096,4);
    StartupSolutionPool pool(2,4,UINT16_MAX);
    std::atomic<unsigned> started(0),verified(0);
    std::atomic<bool> failed(false);
    std::vector<std::thread> decoders;
    for(size_t w=0;w<4;++w) decoders.emplace_back([&,w]{
        try {
            ++started;
            while(started.load()!=4) std::this_thread::yield();
            for(unsigned i=0;i<1000;++i) {
                auto lease=pool.Acquire();auto &bytes=pool.Buffer(lease);
                auto *s=&slots.Claim(w);s->nTime=i;bytes.assign(1,1);
                if(w==0 && i==8) throw std::runtime_error("first decode failure");
                pool.Submit(lease,[s,&verified](std::vector<unsigned char>&){
                    std::this_thread::yield();s->state=StartupDiskSlot::VERIFIED;++verified;
                });
            }
        } catch(...) {failed.store(true);pool.Cancel(std::current_exception());}
    });
    for(auto &t:decoders) t.join();
    bool first=false;
    try{pool.Finish();}catch(const std::runtime_error &e){first=std::string(e.what())=="first decode failure";}
    assert(first && failed && verified>0);
    const auto t=slots.Release();assert(t.logical<=t.mapped && t.logical>0);
    assert(slots.MappedBytes()==0);
}

// Scratch streams/buffers may be consumed, but destination metadata must not
// change on error. Exhaust every byte cut, including header, solution and suffix.
static void BadWire() {
    CDiskBlockIndex original;
    original.nStatus=BLOCK_HAVE_DATA|BLOCK_HAVE_UNDO|BLOCK_ACTIVATES_UPGRADE;
    original.nCachedBranchId=123;
    original.nSproutValue=456; original.nSaplingValue=789;
    original.nSolution=std::vector<unsigned char>(129,42);
    CDataStream full(SER_DISK,PROTOCOL_VERSION);full<<original;
    std::vector<unsigned char> storage;storage.reserve(UINT16_MAX);
    StartupDiskSlot sentinel{}; sentinel.nTime=777;sentinel.prefixLen=72;
    std::fill(sentinel.prefix,sentinel.prefix+128,99);
    for(size_t cut=0;cut<full.size();++cut) {
        auto slot=sentinel;
        const auto before=slot;
        CDataStream truncated(full.begin(),full.begin()+cut,SER_DISK,PROTOCOL_VERSION);
        StartupDiskSlotReader reader{slot,storage};
        bool failed=false;try{truncated>>reader;}catch(const std::exception&){failed=true;}
        assert(failed && std::memcmp(&slot,&before,sizeof(slot))==0);
    }
    auto slot=sentinel;const auto before=slot;
    std::vector<unsigned char> tooSmall;tooSmall.reserve(1);
    StartupDiskSlotReader bounded{slot,tooSmall};
    bool failed=false;try{full>>bounded;}catch(const std::exception&){failed=true;}
    assert(failed && tooSmall.capacity()==1 && std::memcmp(&slot,&before,sizeof(slot))==0);
    // Real owning prefix setter must reject before mutating an existing owner.
    CCompactSolutionVector owner(std::vector<unsigned char>(1344,17));
    const auto owned=owner.vch;const auto size=owner.size();const bool whole=owner.IsWhole();
    unsigned char prefix[129]={};
    for(size_t bad:{0,71,73,128,129}) {
        failed=false;try{owner.SetStartupPrefix(prefix,bad,1344);}catch(const std::runtime_error&){failed=true;}
        assert(failed && owner.vch==owned && owner.size()==size && owner.IsWhole()==whole);
    }
}

static void FailedBatch(bool verifierFailure) {
    Slots slots;slots.Init(sizeof(StartupDiskSlot)*16,1);
    StartupSolutionPool pool(1,4,UINT16_MAX);
    unsigned callbacks=0,goodSubmitted=0;
    std::atomic<unsigned> goodVerified(0);
    try {
        CDiskBlockIndex d;d.nSolution=std::vector<unsigned char>(129,42);
        for(unsigned i=0;i<3;++i) {
            auto lease=pool.Acquire();auto &bytes=pool.Buffer(lease);
            auto *slot=&slots.Claim(0);slot->accounted=sizeof(StartupDiskSlot);
            if(i==2) while(goodVerified.load()!=2) std::this_thread::yield();
            CDataStream wire(SER_DISK,PROTOCOL_VERSION);wire<<d;
            if(i==2 && !verifierFailure) wire.resize(wire.size()-1);
            StartupDiskSlotReader reader{*slot,bytes};wire>>reader;
            assert(slot->accounted==sizeof(StartupDiskSlot));
            if(i==2) bytes[0]^=1;
            pool.Submit(lease,[slot,&goodVerified](std::vector<unsigned char> &v){
                if(!slot->MatchesWhole(v)) throw std::runtime_error("injected verifier failure");
                slot->state=StartupDiskSlot::VERIFIED;++goodVerified;
            });
            if(i<2) ++goodSubmitted;
        }
    } catch(...) {pool.Cancel(std::current_exception());}
    bool failed=false;
    try {
        pool.Finish();
        // Deliberately model production's Finish-before-first-callback gate.
        for(size_t i=0;i<slots.Count(0);++i) {assert(slots.At(0,i).state==StartupDiskSlot::VERIFIED);++callbacks;}
    } catch(const std::exception&) {failed=true;}
    assert(failed && goodSubmitted==2 && goodVerified==2 && callbacks==0 && slots.Count(0)==3);
    auto telemetry=slots.Release();assert(telemetry.logical>0 && slots.MappedBytes()==0);
}

static void ArithmeticBounds() {
    Slots slots;
    bool rejected=false;
    try{slots.Init(UINT64_MAX,std::numeric_limits<size_t>::max());}
    catch(const StartupSlotLimit&){rejected=true;}
    assert(rejected && slots.MappedBytes()==0);
    slots.Init(sizeof(StartupDiskSlot)*8+sizeof(StartupDiskSlot)-1,2);
    assert(slots.CapacityPerWorker()==4 && slots.MappedBytes()==sizeof(StartupDiskSlot)*8);
    for(size_t w=0;w<2;++w) for(size_t i=0;i<4;++i) slots.Claim(w);
    assert(slots.LogicalBytes()==slots.MappedBytes());
    rejected=false;try{slots.Claim(1);}catch(const StartupSlotLimit&){rejected=true;}
    assert(rejected);slots.Release();
}

int main() {
    PrefixBounds();
    for(size_t n:{0,72,128,129,1344,65535})
        for(unsigned status:{0u,unsigned(BLOCK_HAVE_DATA),unsigned(BLOCK_HAVE_UNDO),
                             unsigned(BLOCK_HAVE_DATA|BLOCK_HAVE_UNDO|BLOCK_ACTIVATES_UPGRADE)})
            for(int version:{SPROUT_VALUE_VERSION-1,SPROUT_VALUE_VERSION,SAPLING_VALUE_VERSION,PROTOCOL_VERSION})
                Roundtrip(n,status,version);
    BadWire(); FailedBatch(false); FailedBatch(true); ArithmeticBounds();
    bool fallback=false;auto parallel=Ordered(false,fallback);assert(!fallback);
    auto serial=Ordered(true,fallback);assert(fallback && parallel==serial);
    for(int i=0;i<25;++i) Cancellation();
    Slots noBudget;bool rejected=false;
    try{noBudget.Init(0,4);}catch(const StartupSlotLimit&){rejected=true;}
    assert(rejected && noBudget.MappedBytes()==0);
    std::cout<<"PASS: slot wire roundtrip, prefix boundaries, overflow serial fallback, commit order, cancellation, transactional decode/batch failure, arithmetic, telemetry; slot_size="<<sizeof(StartupDiskSlot)<<"\n";
}
