// Standalone focused regression. Build with the same includes as txdb.cpp.
#include "chain.h"
#include "streams.h"
#include "clientversion.h"
#include "startup_solution_pool.h"
#include <cassert>
#include <atomic>
#include <future>
#include <set>
#include <iostream>
int main() {
    // Use real CDiskBlockIndex serialization, not a mock byte decoder.
    std::vector<unsigned char> lease;lease.reserve(UINT16_MAX);
    auto address=lease.data();
    for(size_t length: {size_t(0),size_t(1),sizeof(CPBaaSSolutionDescriptor),size_t(1344),size_t(65535),size_t(900)}) {
        CDiskBlockIndex original;
        original.nVersion=4;original.nTime=123;original.nTx=3;
        original.nSolution=std::vector<unsigned char>(length,0x59);
        CDataStream wire(SER_DISK,CLIENT_VERSION);wire<<original;
        const auto serialized=wire.str();
        assert(::GetSerializeSize(original,SER_DISK,CLIENT_VERSION)==serialized.size());
        const auto identity=SerializeHash(original.GetDiskBlockHeader());
        CDiskBlockIndex decoded;
        lease.clear();decoded.nSolution.vch.swap(lease);
        wire>>decoded;
        assert(decoded.nSolution.vch.data()==address);
        assert(decoded.nSolution.IsWhole() && decoded.nSolution.size()==length);
        assert(decoded.nSolution.FullSolution()==original.nSolution.FullSolution());
        CDataStream roundtrip(SER_DISK,CLIENT_VERSION);roundtrip<<decoded;
        assert(roundtrip.str()==serialized);
        decoded.nSolution.ReleaseWhole(lease);
        assert(lease.data()==address && lease.capacity()>=UINT16_MAX);
        assert(decoded.nSolution.size()==length && decoded.nSolution.Prefix()==original.nSolution.Prefix());
        assert(decoded.nSolution.IsWhole()==(length<=sizeof(CPBaaSSolutionDescriptor)));
        assert(decoded.nSolution.MatchesReleasedWhole(lease));
        if(length) {
            decoded.nSolution.vch[0]^=1;
            assert(!decoded.nSolution.MatchesReleasedWhole(lease));
            decoded.nSolution.vch[0]^=1;
        }
        ++decoded.nSolution._size;
        assert(!decoded.nSolution.MatchesReleasedWhole(lease));
        --decoded.nSolution._size;
        auto verification=decoded.GetBlockHeaderPrefix();
        verification.hashPrevBlock=decoded.hashPrev;
        verification.nSolution.swap(lease);
        assert(SerializeHash(verification)==identity);
        verification.nSolution.swap(lease);
        assert(lease.data()==address);
    }
    {CDataStream bad(SER_DISK,CLIENT_VERSION);WriteCompactSize(bad,65536);
     CCompactSolutionVector solution;bool rejected=false;
     try{solution.ReadWhole(bad);}catch(const std::ios_base::failure&){rejected=true;}assert(rejected);}
    {CDataStream bad(SER_DISK,CLIENT_VERSION);WriteCompactSize(bad,1344);
     CCompactSolutionVector solution;bool rejected=false;
     try{solution.ReadWhole(bad);}catch(const std::ios_base::failure&){rejected=true;}assert(rejected);}
    std::atomic<int> verified{0};
    StartupSolutionPool pool(2,3,UINT16_MAX);
    std::set<const unsigned char*> addresses;
    for(int i=0;i<3000;++i) {
        auto slot=pool.Acquire();auto &b=pool.Buffer(slot);addresses.insert(b.data());
        b.resize(4000);b[0]=i%251;
        pool.Submit(slot,[&,i](std::vector<unsigned char>& bytes){
            assert(bytes.size()==4000 && bytes[0]==i%251);++verified;
        });
    }
    pool.Finish();assert(verified==3000 && addresses.size()<=3);
    StartupSolutionPool failed(1,1,UINT16_MAX);
    failed.Submit(failed.Acquire(),[](std::vector<unsigned char>&){throw std::runtime_error("verify failed");});
    bool threw=false;try{failed.Finish();}catch(const std::runtime_error&){threw=true;}assert(threw);
    StartupSolutionPool cancelled(1,1,UINT16_MAX);cancelled.Acquire();
    auto waiter=std::async(std::launch::async,[&]{try{cancelled.Acquire();return false;}catch(...){return true;}});
    cancelled.Cancel();assert(waiter.wait_for(std::chrono::seconds(2))==std::future_status::ready && waiter.get());
    // Multiple decoders overlap real disk deserialization with verification.
    // Fixed metadata entries outlive workers; full byte allocations remain 5.
    struct Item {CDiskBlockIndex disk; uint256 hash;};
    std::vector<Item> items(1600);
    StartupSolutionPool concurrent(3,5,UINT16_MAX);
    std::atomic<size_t> decoded{0},overlapped{0};
    std::vector<std::thread> producers;
    for(size_t shard=0;shard<16;++shard) producers.emplace_back([&,shard]{
        for(size_t i=shard;i<items.size();i+=16) {
            CDiskBlockIndex original;original.nVersion=4;original.nTime=i;
            original.hashPrev=uint256S("1234");
            original.nSolution=std::vector<unsigned char>(1344,static_cast<unsigned char>(i));
            CDataStream wire(SER_DISK,CLIENT_VERSION);wire<<original;
            const auto slot=concurrent.Acquire();auto &bytes=concurrent.Buffer(slot);
            bytes.clear();items[i].disk.nSolution.vch.swap(bytes);wire>>items[i].disk;
            auto header=items[i].disk.GetBlockHeaderPrefix();header.hashPrevBlock=items[i].disk.hashPrev;
            header.nSolution.swap(items[i].disk.nSolution.vch);
            items[i].hash=SerializeHash(header);
            header.nSolution.swap(items[i].disk.nSolution.vch);
            items[i].disk.nSolution.ReleaseWhole(bytes);
            ++decoded;
            concurrent.Submit(slot,[&,i](std::vector<unsigned char>& full){
                if(decoded.load()<items.size()) ++overlapped;
                auto header=items[i].disk.GetBlockHeaderPrefix();header.hashPrevBlock=items[i].disk.hashPrev;
                header.nSolution.swap(full);assert(SerializeHash(header)==items[i].hash);header.nSolution.swap(full);
            });
        }
    });
    for(auto &t:producers)t.join();concurrent.Finish();
    assert(decoded==items.size() && overlapped>0);
    std::cout<<"PASS: real disk serialization, roundtrip, retained capacity/prefix, limits, 3000 pooled verifications, 1600 concurrent disk/hash checks, failure, cancellation\n";
}
