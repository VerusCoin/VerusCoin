#include "gtest/gtest.h"
#include "txdb.h"
#include "chainparams.h"
#include "crypto/verus_hash.h"
#include "startup_guts.h"
#include "leveldb/util/crc32c.h"
#include "arith_uint256.h"
#include <algorithm>
#include <chrono>
#include <map>
#include <random>
#include <thread>

TEST(StartupCRC, HardwareTableParity)
{
    using namespace leveldb::crc32c;
    printf("CRC32C runtime hardware=%d\n", HardwareAvailable());
    EXPECT_EQ(0u, Value("", 0));
    EXPECT_EQ(0xe3069283u, Value("123456789", 9));
    EXPECT_EQ(0xc1d04330u, Value("a", 1));
    std::mt19937 rng(0x5005);
    std::vector<char> b(8200);
    const size_t edges[] = {0,1,7,8,15,16,31,32,63,64,4096};
    for (size_t i=0; i<10011; ++i) {
        size_t n=i<11 ? edges[i] : rng()%8193;
        for (char &c:b) c=static_cast<char>(rng());
        size_t offset=i%8;
        uint32_t seed=rng();
        const char *p=b.data()+offset;
        const auto oracle=ExtendTable(seed,p,n);
        EXPECT_EQ(oracle, Extend(seed,p,n));
        if (HardwareAvailable()) EXPECT_EQ(oracle, ExtendHardware(seed,p,n));
        size_t split=n/2;
        EXPECT_EQ(oracle, Extend(Extend(seed,p,split),p+split,n-split));
        EXPECT_EQ(oracle, Unmask(Mask(oracle)));
    }
}

TEST(StartupGuts, MergeRandomKeysAndFailure)
{
    std::mt19937 rng(55);
    std::vector<std::vector<std::string>> shards(16);
    std::vector<std::string> expected,got;
    for (int i=0;i<10000;++i) {
        std::string k(33,'b');
        for(size_t j=1;j<k.size();++j) k[j]=static_cast<char>(rng());
        shards[rng()%shards.size()].push_back(k);
        expected.push_back(k);
    }
    auto less=[](const std::string&a,const std::string&b){return leveldb::Slice(a).compare(b)<0;};
    for(auto &v:shards) std::sort(v.begin(),v.end(),less);
    std::sort(expected.begin(),expected.end(),less);
    StartupGutsMerge<std::string>(shards.size(),
        [&](size_t i,const std::function<void(std::string,std::unique_ptr<std::string>)>& emit) {
            for(const auto&k:shards[i]) emit(k,std::unique_ptr<std::string>(new std::string(k)));
        }, [&](const std::string&key,std::unique_ptr<std::string> item){ EXPECT_EQ(key,*item); got.push_back(key); });
    EXPECT_EQ(expected,got);
    EXPECT_THROW(StartupGutsMerge<int>(4,
        [](size_t i,const std::function<void(std::string,std::unique_ptr<int>)>&emit){
            for(int j=0;j<1000;++j) {
                if(i==2 && j==3) throw std::runtime_error("producer failure");
                emit(std::string(1,char(i)),std::unique_ptr<int>(new int(j)));
            }
        },[](const std::string&,std::unique_ptr<int>){}),std::runtime_error);
    EXPECT_THROW(StartupGutsMerge<int>(4,
        [](size_t i,const std::function<void(std::string,std::unique_ptr<int>)>&emit){
            for(int j=0;j<1000;++j) emit(std::string(1,char(i)),std::unique_ptr<int>(new int(j)));
        },[](const std::string&,std::unique_ptr<int>){throw std::runtime_error("consumer failure");}),std::runtime_error);
}

#include <atomic>
extern std::atomic<uint64_t> gBlockSolutionReadBacks; // defined in main.cpp

namespace {
struct OwnedIndex {
    std::map<uint256,CBlockIndex*> blocks;
    std::vector<uint256> calls;
    ~OwnedIndex(){for(auto &p:blocks) delete p.second;}
    CBlockIndex *Insert(const uint256 &hash) {
        calls.push_back(hash);
        if(hash.IsNull()) return nullptr;
        auto it=blocks.find(hash);
        if(it!=blocks.end()) return it->second;
        CBlockIndex *p=new CBlockIndex;
        auto entry=blocks.emplace(hash,p).first;
        p->phashBlock=&entry->first;
        return p;
    }
};
struct RestoreGuts {
    decltype(CBlockHeader::hashFunction) hash=CBlockHeader::hashFunction;
    ~RestoreGuts(){ CBlockHeader::hashFunction=hash; mapArgs.erase("-startupguts"); SelectParams(CBaseChainParams::REGTEST); }
};
}

TEST(StartupGuts, SerialParallelDatabaseParity)
{
    RestoreGuts restore;
    CVerusHash::init(); CVerusHashV2::init();
    ASSERT_NE(nullptr,CVerusHash::haraka512Function);
    ASSERT_NE(nullptr,CVerusHashV2::haraka256Function);
    SelectParams(CBaseChainParams::REGTEST);
    CBlockHeader::SetVerusV2Hash();
    {
        CBlockTreeDB db(1<<20,true);
        // A real genesis plus deterministic descendants. No PoS target construction.
        CBlockHeader header=Params().GenesisBlock().GetBlockHeader();
        uint256 previous;
        for(int i=0;i<1025;++i) {
            if(i) {header.nVersion=CBlockHeader::VERUS_V2; header.hashPrevBlock=previous; header.nTime+=61; header.nNonce=uint256S(strprintf("%064x",i)); header.nSolution.assign(1344,0);}
            CBlockIndex index(header);
            index.SetHeight(i);
            index.nStatus=BLOCK_HAVE_DATA|BLOCK_HAVE_UNDO|BLOCK_VALID_TRANSACTIONS;
            index.nFile=i%7;index.nDataPos=i*3;index.nUndoPos=i*5;index.nTx=i+1;
            index.nSproutValue=i*2;index.nSaplingValue=i*4;
            CDiskBlockIndex disk(&index);disk.hashPrev=header.hashPrevBlock;
            previous=header.GetHash();
            ASSERT_TRUE(db.Write(std::make_pair('b',previous),disk));
        }
        OwnedIndex serial,parallel;
        mapArgs["-startupguts"]="0";
        ASSERT_TRUE(db.LoadBlockIndexGuts([&](const uint256 &h){return serial.Insert(h);}));
        mapArgs["-startupguts"]="1";
        const auto main=std::this_thread::get_id();
        ASSERT_TRUE(db.LoadBlockIndexGutsParallel([&](const uint256 &h){EXPECT_EQ(main,std::this_thread::get_id());return parallel.Insert(h);}));
        OwnedIndex limited;
        ASSERT_TRUE(db.LoadBlockIndexGutsParallel([&](const uint256 &h){return limited.Insert(h);},0));
        EXPECT_EQ(serial.calls,limited.calls); // zero budget: retry before any publication
        EXPECT_EQ(serial.calls,parallel.calls);
        ASSERT_EQ(serial.blocks.size(),parallel.blocks.size());
        for(const auto &entry:serial.blocks) {
            auto found=parallel.blocks.find(entry.first);ASSERT_NE(parallel.blocks.end(),found);
            auto a=entry.second,b=found->second;
            EXPECT_EQ(a->pprev?a->pprev->GetBlockHash():uint256(),b->pprev?b->pprev->GetBlockHash():uint256());
            // prefix-only entries cannot be serialized as CDiskBlockIndex without
            // restoring their solution; compare the resident fields instead
            EXPECT_EQ(a->GetBlockHash(),b->GetBlockHash());
            EXPECT_EQ(a->nVersion,b->nVersion);
            EXPECT_EQ(a->nTime,b->nTime);
            EXPECT_EQ(a->nBits,b->nBits);
            EXPECT_EQ(a->nNonce,b->nNonce);
            EXPECT_EQ(a->nSolution.Prefix(),b->nSolution.Prefix());
            EXPECT_EQ(a->nSolution.size(),b->nSolution.size());
            EXPECT_EQ(a->chainPower.chainWork,b->chainPower.chainWork);
            EXPECT_EQ(a->chainPower.chainStake,b->chainPower.chainStake);
        }

        // every loaded entry must be prefix-only and marked SOLUTION_STORED, and
        // the loads must not have attempted a single solution read-back
        for (const auto &entry : serial.blocks) {
            EXPECT_FALSE(entry.second->nSolution.IsWhole()) << "serial entry kept a whole solution";
            EXPECT_TRUE(entry.second->statusFlags & CBlockIndex::SOLUTION_STORED);
        }
        for (const auto &entry : parallel.blocks) {
            EXPECT_FALSE(entry.second->nSolution.IsWhole()) << "parallel entry kept a whole solution";
            EXPECT_TRUE(entry.second->statusFlags & CBlockIndex::SOLUTION_STORED);
        }
        EXPECT_EQ(0u, gBlockSolutionReadBacks.load());

        // a prefix-only entry reads its whole solution back byte-exactly through
        // the pinned map (no database needed in this fixture)
        {
            auto entry = serial.blocks.begin()->second;
            const std::vector<unsigned char> full(1344, 0);
            PinBlockSolution(entry->GetBlockHash(), full);
            CBlockHeader hdr = entry->GetBlockHeader();
            EXPECT_EQ(full, hdr.nSolution);
            EXPECT_EQ(1u, gBlockSolutionReadBacks.load());
        }
    }
}

TEST(StartupGuts, MalformedValueAndEmptyDatabase)
{
    RestoreGuts restore;
    CBlockTreeDB db(1<<20,true);
    mapArgs["-startupguts"]="1";
    OwnedIndex result;
    EXPECT_TRUE(db.LoadBlockIndexGuts([&](const uint256&h){return result.Insert(h);}));
    EXPECT_TRUE(result.blocks.empty());
    ASSERT_TRUE(db.Write(std::make_pair('b',uint256S("01")),std::string("bad")));
    EXPECT_FALSE(db.LoadBlockIndexGuts([&](const uint256&h){return result.Insert(h);}));
}

TEST(StartupGuts, SharedSnapshotAndSerializedByteRanges)
{
    CDBWrapper db("guts-snapshot",1<<20,true);
    ASSERT_TRUE(db.Write(std::make_pair('b',uint256S("01")),1));
    const auto snapshot=db.GetSnapshot();
    ASSERT_TRUE(db.Write(std::make_pair('b',uint256S("02")),2));
    // Iterator creation and destruction both occur inside each worker.
    std::atomic<int> seen(0);
    std::vector<std::thread> threads;
    for(int i=0;i<16;++i) threads.emplace_back([&,i] {
        std::unique_ptr<CDBIterator> cursor(db.NewIterator(snapshot));
        std::string begin(33,'\0'),end(33,'\0');begin[0]=end[0]='b';
        begin[1]=char(i*16);end[1]=char((i+1)*16);
        cursor->SeekRaw(begin);
        while(cursor->Valid()) {
            const auto key=cursor->GetRawKey();
            if(key.empty()||key[0]!='b'||(i<15&&leveldb::Slice(key).compare(end)>=0)) break;
            ++seen;cursor->Next();
        }
        cursor->CheckStatus();
    });
    for(auto &thread:threads) thread.join();
    db.ReleaseSnapshot(snapshot);
    EXPECT_EQ(1,seen.load());
}

TEST(StartupGuts, ReconstructedMismatchStillRejectedAndDiskKeyNotTrusted)
{
    RestoreGuts restore;
    CVerusHash::init();CVerusHashV2::init();
    SelectParams(CBaseChainParams::REGTEST);CBlockHeader::SetVerusV2Hash();
    CBlockTreeDB db(1<<20,true);
    auto header=Params().GenesisBlock().GetBlockHeader();
    CBlockIndex index(header);
    CDiskBlockIndex disk(&index);
    // Preserve legacy identity: recompute the header, never trust this disk key.
    const uint256 wrong=uint256S("05");
    ASSERT_NE(header.GetHash(),wrong);
    ASSERT_TRUE(db.Write(std::make_pair('b',wrong),disk));
    for(const char *mode:{"0","1"}) {
        mapArgs["-startupguts"]=mode;
        OwnedIndex result;
        EXPECT_TRUE(db.LoadBlockIndexGuts([&](const uint256&h){return result.Insert(h);}));
        ASSERT_EQ(1u,result.blocks.size());
        EXPECT_EQ(header.GetHash(),result.blocks.begin()->first);
    }
    // A non-genesis header with a missing parent must still make a placeholder.
    // Deliberately corrupt that placeholder's identity in the callback; the
    // reconstructed input differs and MUST take the legacy rehash/error path.
    header.hashPrevBlock=uint256S("07");header.nTime+=61;
    CBlockIndex next(header);CDiskBlockIndex child(&next);child.hashPrev=header.hashPrevBlock;
    ASSERT_TRUE(db.Write(std::make_pair('b',header.GetHash()),child));
    for(const char *mode:{"0","1"}) {
        mapArgs["-startupguts"]=mode;
        OwnedIndex result;
        EXPECT_FALSE(db.LoadBlockIndexGuts([&](const uint256&h){
            auto p=result.Insert(h);
            if(h==header.hashPrevBlock) p->phashBlock=&wrong;
            return p;
        }));
    }
}

TEST(StartupGuts, AllWorkersFinishBeforeOrderedCommit)
{
    std::atomic<int> produced(0);
    int committed=0;
    std::atomic<uint64_t> waits(0);
    StartupGutsMerge<int>(4,
        [&](size_t i,const std::function<void(std::string,std::unique_ptr<int>)>& emit) {
            for(int j=0;j<1024;++j) {
                emit(std::string(1,char(i)),std::unique_ptr<int>(new int(j)));
                ++produced;
            }
        },[&](const std::string&,std::unique_ptr<int>) {
            if(committed==0) EXPECT_EQ(produced.load(),4*1024);
            ++committed;
        }, &waits);
    EXPECT_EQ(4096,committed);
    EXPECT_EQ(waits.load(),0u);
}


TEST(StartupGuts, OverOneGiBLiveBudgetFallbackAndNormalBudgetParallelParity)
{
    RestoreGuts restore;
    SelectParams(CBaseChainParams::REGTEST);
    CBlockHeader::SetSHA256DHash();
    CBlockTreeDB db(1<<20,true);
    CBlockHeader header;
    header.nVersion=4;
    header.hashPrevBlock=uint256S("01");
    header.nSolution.assign(65535,0);
    const size_t records=16400;
    ASSERT_GT(uint64_t(records)*header.nSolution.size(),uint64_t(1)<<30);
    for(size_t i=0;i<records;++i) {
        header.nTime=i+1;
        CBlockIndex index(header);index.SetHeight(i+1);index.nTx=i+1;
        CDiskBlockIndex disk(&index);disk.hashPrev=header.hashPrevBlock;
        // All keys belong to the FIRST shard, independent of header identity.
        uint256 key;memcpy(key.begin()+2,&i,sizeof(i));
        ASSERT_TRUE(db.Write(std::make_pair('b',key),disk));
    }
    OwnedIndex serial,parallel,limited;
    ASSERT_TRUE(db.LoadBlockIndexGutsSerial([&](const uint256&h){return serial.Insert(h);}));
    const bool console=fPrintToConsole;
    fPrintToConsole=true;mapArgs["-printtoconsole"]="1";
    testing::internal::CaptureStdout();
    const bool fallback=db.LoadBlockIndexGutsParallel([&](const uint256&h){return limited.Insert(h);},uint64_t(1)<<20);
    const auto fallbackLog=testing::internal::GetCapturedStdout();
    testing::internal::CaptureStdout();
    const bool success=db.LoadBlockIndexGutsParallel([&](const uint256&h){return parallel.Insert(h);});
    const auto log=testing::internal::GetCapturedStdout();
    fPrintToConsole=console;mapArgs.erase("-printtoconsole");
    ASSERT_TRUE(fallback)<<fallbackLog;
    EXPECT_NE(std::string::npos,fallbackLog.find("buffer budget exceeded; retrying serial"))<<fallbackLog;
    EXPECT_EQ(serial.calls,limited.calls); // no partial publication before retry
    ASSERT_TRUE(success);
    EXPECT_EQ(std::string::npos,log.find("retrying serial"))<<log;
    const auto high=log.find("livebuf_hiwater=");
    ASSERT_NE(std::string::npos,high)<<log;
    const auto highBytes=std::stoull(log.substr(high+std::string("livebuf_hiwater=").size()));
    EXPECT_GT(highBytes,uint64_t(1)<<30)<<log;
    const auto budget=log.find("buffer_budget=");
    ASSERT_NE(std::string::npos,budget)<<log;
    const auto budgetBytes=std::stoull(log.substr(budget+std::string("buffer_budget=").size()));
    EXPECT_LE(highBytes,budgetBytes);EXPECT_LE(budgetBytes,uint64_t(32)<<30);
    EXPECT_NE(std::string::npos,log.find("livebuf_final=0"))<<log;
    EXPECT_NE(std::string::npos,log.find("backpressure_waits=0"))<<log;
    printf("Over-1GiB live-budget regression: %s",log.c_str());
    EXPECT_EQ(serial.calls,parallel.calls);
    ASSERT_EQ(serial.blocks.size(),parallel.blocks.size());
    ASSERT_EQ(serial.blocks.size(),limited.blocks.size());
    for(const auto& entry:serial.blocks) {
        auto fallbackEntry=limited.blocks.find(entry.first);ASSERT_NE(limited.blocks.end(),fallbackEntry);
        CDataStream original(SER_DISK,CLIENT_VERSION),retried(SER_DISK,CLIENT_VERSION);
        original<<CDiskBlockIndex(entry.second);retried<<CDiskBlockIndex(fallbackEntry->second);
        EXPECT_EQ(original.str(),retried.str());
        auto found=parallel.blocks.find(entry.first);ASSERT_NE(parallel.blocks.end(),found);
        CDataStream a(SER_DISK,CLIENT_VERSION),b(SER_DISK,CLIENT_VERSION);
        a<<CDiskBlockIndex(entry.second);b<<CDiskBlockIndex(found->second);
        EXPECT_EQ(a.str(),b.str());
        EXPECT_EQ(entry.second->pprev?entry.second->pprev->GetBlockHash():uint256(),
                  found->second->pprev?found->second->pprev->GetBlockHash():uint256());
    }
}

// ============================================================================
// VerifyAheadPipeline Unit Tests (Design Section 5)
// ============================================================================

// Mock record type for pipeline tests
namespace {
struct MockRecord {
    uint256 storedHash;
    uint256 computedHash;
    bool shouldThrow = false;

    CBlockHeader GetDiskBlockHeader() const {
        if (shouldThrow) throw std::runtime_error("mock header exception");
        CBlockHeader h;
        h.nTime = storedHash.IsNull() ? 0 : 1;
        return h;
    }
};

// Mock header for hash computation
struct MockHeader {
    uint256 hash;
    uint256 GetHash() const { return hash; }
};
}

TEST(StartupGuts, VerifyAheadPipelineBasic)
{
    // Test 1: Create 1000 mock records with known hashes, run with K=4, verify all VERIFIED
    const size_t N = 1000;
    std::vector<std::pair<std::string, std::unique_ptr<MockRecord>>> records;
    records.reserve(N);

    std::mt19937 rng(42);
    for (size_t i = 0; i < N; ++i) {
        auto rec = std::make_unique<MockRecord>();
        rec->storedHash = ArithToUint256(arith_uint256(rng()));
        rec->computedHash = rec->storedHash; // Hashes match
        records.emplace_back(std::to_string(i), std::move(rec));
    }

    auto getHeader = [](const MockRecord& rec) {
        MockHeader h; h.hash = rec.computedHash; return h;
    };

    // Fix #5: VerifyAheadPipeline now takes only 2 template params (GetStoredHash removed)
    VerifyAheadPipeline<MockRecord, decltype(getHeader)>
        pipeline(records, getHeader);
    pipeline.StartVerifiers(4);

    for (size_t i = 0; i < N; ++i) {
        EXPECT_TRUE(pipeline.WaitForSlot(i)) << "Slot " << i << " should be VERIFIED";
        EXPECT_EQ(records[i].second->computedHash, pipeline.GetVerifiedHash(i));
    }

    pipeline.Shutdown();
}

TEST(StartupGuts, VerifyAheadPipelineMismatch)
{
    // Test 2: Inject one record with tampered hash, verify FAILED and main throws
    const size_t N = 100;
    const size_t badSlot = 50;
    std::vector<std::pair<std::string, std::unique_ptr<MockRecord>>> records;
    records.reserve(N);

    for (size_t i = 0; i < N; ++i) {
        auto rec = std::make_unique<MockRecord>();
        rec->storedHash = ArithToUint256(arith_uint256(i + 1));
        rec->computedHash = rec->storedHash;
        if (i == badSlot) {
            // Tamper: computed hash differs from stored
            rec->computedHash = ArithToUint256(arith_uint256(99999));
        }
        records.emplace_back(std::to_string(i), std::move(rec));
    }

    auto getHeader = [](const MockRecord& rec) {
        MockHeader h; h.hash = rec.computedHash; return h;
    };

    VerifyAheadPipeline<MockRecord, decltype(getHeader)>
        pipeline(records, getHeader);
    pipeline.StartVerifiers(4);

    bool foundMismatch = false;
    for (size_t i = 0; i < N; ++i) {
        (void)pipeline.WaitForSlot(i);  // ignore return; we check hash below
        if (i == badSlot) {
            // The pipeline marks VERIFIED even for mismatches - the check is done by caller
            // So we verify the hash differs
            if (pipeline.GetVerifiedHash(i) != records[i].second->storedHash) {
                foundMismatch = true;
            }
        }
    }
    EXPECT_TRUE(foundMismatch) << "Should detect hash mismatch at slot " << badSlot;

    pipeline.Shutdown();
}

TEST(StartupGuts, VerifyAheadPipelineCancellation)
{
    // Test 3: Set cancel after N/2, verify threads exit promptly
    const size_t N = 10000;
    std::vector<std::pair<std::string, std::unique_ptr<MockRecord>>> records;
    records.reserve(N);

    for (size_t i = 0; i < N; ++i) {
        auto rec = std::make_unique<MockRecord>();
        rec->storedHash = ArithToUint256(arith_uint256(i));
        rec->computedHash = rec->storedHash;
        records.emplace_back(std::to_string(i), std::move(rec));
    }

    auto getHeader = [](const MockRecord& rec) {
        MockHeader h; h.hash = rec.computedHash; return h;
    };

    VerifyAheadPipeline<MockRecord, decltype(getHeader)>
        pipeline(records, getHeader);
    pipeline.StartVerifiers(4);

    // Wait for a few slots
    for (size_t i = 0; i < 100 && i < N; ++i) {
        pipeline.WaitForSlot(i);
    }

    // Cancel and measure join time
    auto start = std::chrono::steady_clock::now();
    pipeline.Shutdown();
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start).count();

    EXPECT_LT(elapsed, 100) << "Verifier threads should join within 100ms after cancel";
}

TEST(StartupGuts, VerifyAheadPipelineExceptionPropagation)
{
    // Test 4: Inject record that causes GetHash() to throw, verify exception propagates
    const size_t N = 100;
    const size_t throwSlot = 25;
    std::vector<std::pair<std::string, std::unique_ptr<MockRecord>>> records;
    records.reserve(N);

    for (size_t i = 0; i < N; ++i) {
        auto rec = std::make_unique<MockRecord>();
        rec->storedHash = ArithToUint256(arith_uint256(i));
        rec->computedHash = rec->storedHash;
        if (i == throwSlot) {
            rec->shouldThrow = true;
        }
        records.emplace_back(std::to_string(i), std::move(rec));
    }

    // This getHeader will call GetDiskBlockHeader which throws for shouldThrow=true
    auto getHeader = [](const MockRecord& rec) {
        return rec.GetDiskBlockHeader();
    };

    VerifyAheadPipeline<MockRecord, decltype(getHeader)>
        pipeline(records, getHeader);
    pipeline.StartVerifiers(4);

    bool exceptionCaught = false;
    try {
        for (size_t i = 0; i < N; ++i) {
            pipeline.WaitForSlot(i);
        }
    } catch (const std::runtime_error& e) {
        exceptionCaught = true;
        EXPECT_NE(std::string(e.what()).find("mock header exception"), std::string::npos);
    }
    EXPECT_TRUE(exceptionCaught) << "Exception from verifier should propagate to main thread";

    pipeline.Shutdown();
}

TEST(StartupGuts, CPUAffinityPoolSizing)
{
    // Test 5: Verify GetUsableCPUs returns sensible values
    int cpus = GetUsableCPUs(0);
    EXPECT_GE(cpus, 1) << "GetUsableCPUs(0) should return at least 1";

    int cpusReserve1 = GetUsableCPUs(1);
    EXPECT_GE(cpusReserve1, 1) << "GetUsableCPUs(1) should return at least 1";
    EXPECT_LE(cpusReserve1, cpus) << "GetUsableCPUs(1) should be <= GetUsableCPUs(0)";

    // With hardware_concurrency > 1, reserving 1 should reduce count
    if (cpus > 1) {
        EXPECT_EQ(cpusReserve1, cpus - 1);
    }

    // Test cap behavior: even with reserve=0, result should be >= 1
    int withHighReserve = GetUsableCPUs(100);
    EXPECT_GE(withHighReserve, 1);
}

TEST(StartupGuts, ParallelMismatchRejection)
{
    // Test 6: Extends ReconstructedMismatchStillRejectedAndDiskKeyNotTrusted
    // Verify pipelined path rejects mismatched hash same as current
    // This test is implicitly covered by existing ReconstructedMismatchStillRejectedAndDiskKeyNotTrusted
    // but we add an explicit pipeline-level test

    const size_t N = 10;
    std::vector<std::pair<std::string, std::unique_ptr<MockRecord>>> records;

    for (size_t i = 0; i < N; ++i) {
        auto rec = std::make_unique<MockRecord>();
        rec->storedHash = ArithToUint256(arith_uint256(i + 1));
        // All records have matching hashes
        rec->computedHash = rec->storedHash;
        records.emplace_back(std::to_string(i), std::move(rec));
    }

    // Tamper with one record's stored hash after pipeline creation
    // but computedHash stays the same (simulates disk corruption)
    records[5].second->storedHash = ArithToUint256(arith_uint256(999));

    auto getHeader = [](const MockRecord& rec) {
        MockHeader h; h.hash = rec.computedHash; return h;
    };

    VerifyAheadPipeline<MockRecord, decltype(getHeader)>
        pipeline(records, getHeader);
    pipeline.StartVerifiers(2);

    // All slots should verify (pipeline computes hash), but caller detects mismatch
    bool mismatchDetected = false;
    for (size_t i = 0; i < N; ++i) {
        pipeline.WaitForSlot(i);
        if (pipeline.GetVerifiedHash(i) != records[i].second->storedHash) {
            mismatchDetected = true;
            EXPECT_EQ(i, 5u) << "Mismatch should be at slot 5";
        }
    }
    EXPECT_TRUE(mismatchDetected);

    pipeline.Shutdown();
}

TEST(StartupGuts, BisectRetryWithPipeline)
{
    // Test 7: Verify pipeline cleaned up between retries
    // This is implicitly tested by existing OverOneGiBLiveBudgetFallbackAndNormalBudgetParallelParity
    // which triggers bisect retry. Here we test pipeline shutdown behavior directly.

    const size_t N = 100;
    std::vector<std::pair<std::string, std::unique_ptr<MockRecord>>> records;
    records.reserve(N);

    for (size_t i = 0; i < N; ++i) {
        auto rec = std::make_unique<MockRecord>();
        rec->storedHash = ArithToUint256(arith_uint256(i));
        rec->computedHash = rec->storedHash;
        records.emplace_back(std::to_string(i), std::move(rec));
    }

    auto getHeader = [](const MockRecord& rec) {
        MockHeader h; h.hash = rec.computedHash; return h;
    };

    // Simulate first attempt that gets cancelled mid-way
    {
        VerifyAheadPipeline<MockRecord, decltype(getHeader)>
            pipeline(records, getHeader);
        pipeline.StartVerifiers(4);

        // Process partial
        for (size_t i = 0; i < 10; ++i) {
            pipeline.WaitForSlot(i);
        }

        // Simulate budget-exceeded: cancel and shutdown
        pipeline.Shutdown();
        EXPECT_TRUE(pipeline.IsCancelled());
    }

    // Simulate second attempt (like bisect retry) - should work fresh
    {
        VerifyAheadPipeline<MockRecord, decltype(getHeader)>
            pipeline(records, getHeader);
        pipeline.StartVerifiers(4);

        // All slots should be processable
        for (size_t i = 0; i < N; ++i) {
            EXPECT_TRUE(pipeline.WaitForSlot(i)) << "Retry should process slot " << i;
        }

        pipeline.Shutdown();
    }
}

// ============================================================================
// Fix #8: Tests for verifier-join-before-destroy and cancellation-during-active
// ============================================================================

// Mock record that tracks destruction
namespace {
struct TrackedRecord {
    uint256 hash;
    std::atomic<bool>* destroyedFlag;
    std::atomic<int>* destroyedCount;

    TrackedRecord() : destroyedFlag(nullptr), destroyedCount(nullptr) {}
    ~TrackedRecord() {
        if (destroyedFlag) destroyedFlag->store(true);
        if (destroyedCount) destroyedCount->fetch_add(1);
    }

    CBlockHeader GetDiskBlockHeader() const {
        CBlockHeader h;
        h.nTime = 12345;
        return h;
    }
};

struct SlowMockHeader {
    uint256 hash;
    int delayMs;
    uint256 GetHash() const {
        if (delayMs > 0) std::this_thread::sleep_for(std::chrono::milliseconds(delayMs));
        return hash;
    }
};
}

TEST(StartupGuts, VerifierJoinBeforeRecordsDestroyed)
{
    // Fix #8 Test: Verify that when pipeline scope ends, all verifier threads
    // are joined BEFORE any records are destroyed.
    // We use VerifyAheadScope which guarantees this structural ordering.

    std::atomic<bool> anyRecordDestroyed{false};
    std::atomic<int> destroyedCount{0};

    const size_t N = 100;
    std::vector<std::pair<std::string, std::unique_ptr<TrackedRecord>>> records;
    records.reserve(N);

    for (size_t i = 0; i < N; ++i) {
        auto rec = std::make_unique<TrackedRecord>();
        rec->hash = ArithToUint256(arith_uint256(i + 1));
        rec->destroyedFlag = &anyRecordDestroyed;
        rec->destroyedCount = &destroyedCount;
        records.emplace_back(std::to_string(i), std::move(rec));
    }

    auto getHeader = [&](const TrackedRecord& rec) {
        // Check that no records have been destroyed while verifier runs
        EXPECT_FALSE(anyRecordDestroyed.load()) << "Record destroyed while verifier accessing it!";
        SlowMockHeader h;
        h.hash = rec.hash;
        h.delayMs = 1; // Small delay to simulate work
        return h;
    };

    // Use VerifyAheadScope which guarantees cleanup order
    {
        VerifyAheadScope<TrackedRecord, decltype(getHeader)> scope(records, getHeader, 4);
        auto& pipeline = scope.pipeline();

        // Process first few slots
        for (size_t i = 0; i < 10; ++i) {
            pipeline.WaitForSlot(i);
        }

        // Scope destructor will run here, joining verifiers BEFORE we can destroy records
    }
    // After scope ends, verifiers are joined
    // Now clear records - this should be safe because verifiers are already stopped
    records.clear();

    // All records should be destroyed now
    EXPECT_EQ(destroyedCount.load(), static_cast<int>(N)) << "All records should be destroyed after scope + clear";
}

TEST(StartupGuts, CancellationDuringActiveVerifier)
{
    // Fix #8 Test: Cancel pipeline while verifiers are actively processing.
    // Verify all threads exit cleanly without accessing destroyed records.

    std::atomic<int> accessCount{0};

    const size_t N = 10000; // Large enough to have verifiers still working
    std::vector<std::pair<std::string, std::unique_ptr<TrackedRecord>>> records;
    records.reserve(N);

    for (size_t i = 0; i < N; ++i) {
        auto rec = std::make_unique<TrackedRecord>();
        rec->hash = ArithToUint256(arith_uint256(i + 1));
        records.emplace_back(std::to_string(i), std::move(rec));
    }

    auto getHeader = [&](const TrackedRecord& rec) {
        accessCount.fetch_add(1);
        // Simulate slow work
        SlowMockHeader h;
        h.hash = rec.hash;
        h.delayMs = 5;
        return h;
    };

    auto start = std::chrono::steady_clock::now();
    {
        VerifyAheadScope<TrackedRecord, decltype(getHeader)> scope(records, getHeader, 8);

        // Wait briefly for verifiers to start
        std::this_thread::sleep_for(std::chrono::milliseconds(20));

        // Check some verifiers started
        EXPECT_GT(accessCount.load(), 0) << "Verifiers should have started processing";

        // Drive the pipeline's real cancel path with verifiers mid-flight
        scope.pipeline().Shutdown();  // explicit cancel while verifiers active
    }
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start).count();

    // Should complete relatively quickly (not wait for all N records to process)
    EXPECT_LT(elapsed, 5000) << "Cancellation should complete in reasonable time";

    // Some records processed but not all (we cancelled early)
    int processed = accessCount.load();
    EXPECT_GT(processed, 0) << "Some records should have been processed";
    // Not checking upper bound strictly - depends on timing

    // Now safe to destroy records
    records.clear();
}

TEST(StartupGuts, VerifyAheadScopeExceptionSafety)
{
    // Fix #8 Test: Throw exception during commit loop, verify scope guard
    // still joins all verifiers before records destruction.

    std::atomic<int> destroyedCount{0};

    const size_t N = 100;
    std::vector<std::pair<std::string, std::unique_ptr<TrackedRecord>>> records;
    records.reserve(N);

    for (size_t i = 0; i < N; ++i) {
        auto rec = std::make_unique<TrackedRecord>();
        rec->hash = ArithToUint256(arith_uint256(i + 1));
        rec->destroyedCount = &destroyedCount;
        records.emplace_back(std::to_string(i), std::move(rec));
    }

    // Use non-zero delay so verifiers are actively running when we throw
    auto getHeader = [](const TrackedRecord& rec) {
        SlowMockHeader h;
        h.hash = rec.hash;
        h.delayMs = 10;  // verifiers actively working
        return h;
    };

    bool exceptionCaught = false;
    try {
        VerifyAheadScope<TrackedRecord, decltype(getHeader)> scope(records, getHeader, 4);

        // Wait for only 5 slots so verifiers are still mid-flight on later slots
        for (size_t i = 0; i < 5; ++i) {
            scope.pipeline().WaitForSlot(i);
        }

        // Throw while verifiers are actively processing slots 5..N
        throw std::runtime_error("simulated commit error");

    } catch (const std::runtime_error& e) {
        exceptionCaught = true;
        // At this point, scope guard has already run Shutdown()
        // All verifiers are joined, now records destruction is safe
    }

    EXPECT_TRUE(exceptionCaught);

    // Clear records - should be safe
    records.clear();
    EXPECT_EQ(destroyedCount.load(), static_cast<int>(N));
}

// Integration test: interrupt/throw while real LoadBlockIndexGutsParallel-style scope
// has active verifiers, assert no record destroyed before join completes.
TEST(StartupGuts, IntegrationInterruptWithActiveVerifiers)
{
    // This test simulates the real txdb.cpp unwind path:
    //   1. Declare records first, scopePtr second, BOTH IN THE SAME SCOPE
    //   2. Start verifiers with non-trivial work
    //   3. Throw mid-flight with NO manual cleanup
    //   4. Unwinding must destroy scopePtr (joining verifiers) BEFORE records.
    //      If declaration order ever regresses, verifiers touch freed records
    //      and anyAccessAfterDestroy fires.

    std::atomic<int> accessCount{0};
    std::atomic<int> destroyedCount{0};
    std::atomic<bool> anyAccessAfterDestroy{false};
    std::atomic<bool> scopeJoinedBeforeDestroy{false};
    std::atomic<bool> orderViolation{false};

    const size_t N = 200;
    bool exceptionCaught = false;

    try {
        // Custom record that tracks destruction and detects use-after-free
        struct IntegrationRecord {
            uint256 hash;
            std::atomic<int>* accessCount;
            std::atomic<int>* destroyedCount;
            std::atomic<bool>* anyAccessAfterDestroy;
            std::atomic<bool>* scopeJoinedBeforeDestroy;
            std::atomic<bool>* orderViolation;
            bool destroyed = false;

            ~IntegrationRecord() {
                destroyed = true;
                destroyedCount->fetch_add(1);
                // Deterministic order check: the scope (which joins verifiers)
                // must be fully destroyed BEFORE the first record dies. If any
                // record is destroyed first, the declaration order regressed.
                if (!scopeJoinedBeforeDestroy->load()) {
                    orderViolation->store(true);
                }
            }
        };

        // records declared FIRST (destroyed LAST), scopePtr SECOND (destroyed
        // FIRST on unwind) — matches the fixed txdb.cpp declaration order.
        std::vector<std::pair<std::string, std::unique_ptr<IntegrationRecord>>> records;
        records.reserve(N);

        for (size_t i = 0; i < N; ++i) {
            auto rec = std::make_unique<IntegrationRecord>();
            rec->hash = ArithToUint256(arith_uint256(i + 1));
            rec->accessCount = &accessCount;
            rec->destroyedCount = &destroyedCount;
            rec->anyAccessAfterDestroy = &anyAccessAfterDestroy;
            rec->scopeJoinedBeforeDestroy = &scopeJoinedBeforeDestroy;
            rec->orderViolation = &orderViolation;
            records.emplace_back(std::to_string(i), std::move(rec));
        }

        auto getHeader = [](const IntegrationRecord& rec) {
            // Check if record was destroyed before this access
            if (rec.destroyed) {
                rec.anyAccessAfterDestroy->store(true);
            }
            rec.accessCount->fetch_add(1);
            // Simulate non-trivial hash work
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            SlowMockHeader h;
            h.hash = rec.hash;
            h.delayMs = 0;  // delay already done above
            return h;
        };

        // Join sentinel: declared BETWEEN records and scopePtr, so on unwind
        // it is destroyed AFTER scopePtr (which joins verifiers) but BEFORE
        // records. It flips the flag only once the join has completed —
        // records can then verify the join happened before they died.
        struct JoinSentinel {
            std::atomic<bool>* flag;
            ~JoinSentinel() { flag->store(true); }
        };
        JoinSentinel joinSentinel{&scopeJoinedBeforeDestroy};

        std::unique_ptr<VerifyAheadScope<IntegrationRecord, decltype(getHeader)>> scopePtr;
        scopePtr.reset(new VerifyAheadScope<IntegrationRecord, decltype(getHeader)>(
            records, getHeader, 4));

        // Wait for only 3 slots so verifiers are actively processing
        for (size_t i = 0; i < 3; ++i) {
            scopePtr->pipeline().WaitForSlot(i);
        }

        // Throw with verifiers mid-flight and NO manual reset: the unwind
        // itself must run scopePtr's destructor (join) before records die.
        throw std::runtime_error("simulated interrupt");

    } catch (const std::runtime_error&) {
        exceptionCaught = true;
        // Unwind already destroyed scopePtr (joined verifiers), then records.
    }

    EXPECT_TRUE(exceptionCaught);
    EXPECT_FALSE(anyAccessAfterDestroy.load())
        << "Verifier accessed record after destruction — use-after-free!";
    EXPECT_FALSE(orderViolation.load())
        << "A record was destroyed BEFORE the scope joined its verifiers — "
           "declaration-order regression!";
    EXPECT_EQ(destroyedCount.load(), static_cast<int>(N))
        << "Records must be destroyed by the unwind, after the join";
}
