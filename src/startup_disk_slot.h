// Copyright (c) 2026 The Verus developers
// Distributed under the MIT software license.
#ifndef VERUS_STARTUP_DISK_SLOT_H
#define VERUS_STARTUP_DISK_SLOT_H
#include "chain.h"
#include "startup_slot_array.h"
#include <cstring>

// Hash the canonical implementation tokens (before nested macro expansion),
// not a hand-maintained schema version. This is independent of NDEBUG, source
// paths/line numbers and VERUSHASHDEBUG. Wire edits require adapter review.
#define VERUS_SLOT_WIRE_TEXT(...) #__VA_ARGS__
constexpr uint64_t StartupDiskWireFingerprint(const char *s) {
    uint64_t h=14695981039346656037ULL;
    while(*s) {h=(h ^ static_cast<unsigned char>(*s++))*1099511628211ULL;}
    return h;
}
static_assert(StartupDiskWireFingerprint(VERUS_DISK_INDEX_WIRE_IMPLEMENTATION(VERUS_SLOT_WIRE_TEXT))
              == 12744224589035329736ULL,
              "CDiskBlockIndex wire implementation changed: review StartupDiskSlotReader and roundtrips");
#undef VERUS_SLOT_WIRE_TEXT


// Raw hashes keep the complete slot trivial, including default construction.
struct StartupSlotHash {
    unsigned char bytes[32];
    uint256 Get() const {uint256 h;std::memcpy(h.begin(),bytes,32);return h;}
    void Set(const uint256 &h){std::memcpy(bytes,h.begin(),32);}
    template<class Stream> void Read(Stream &s){s.read(reinterpret_cast<char*>(bytes),32);}
};

static_assert(sizeof(CPBaaSSolutionDescriptor)<=128,"startup prefix exceeds slot storage");
struct StartupDiskSlot {
    enum State : uint32_t {PENDING=0, VERIFIED=1};
    unsigned char prefix[128];
    uint16_t prefixLen, wholeSize;
    StartupSlotHash hash,verifiedHash;
    StartupSlotHash hashPrev,hashSproutAnchor,hashMerkleRoot,hashFinalSaplingRoot,nNonce;
    int32_t height,nFile,nVersion;
    uint32_t nStatus,nTx,nDataPos,nUndoPos,nTime,nBits,branchId,state;
    int64_t sproutValue,saplingValue;
    bool hasBranchId,hasSproutValue;
    uint64_t accounted;

    void StorePrefix(const unsigned char *p,size_t length) {
        if(length>sizeof(prefix)) throw std::runtime_error("startup solution prefix exceeds slot");
        if(length) std::memcpy(prefix,p,length);
        prefixLen=length;
    }
    bool MatchesWhole(const std::vector<unsigned char> &bytes) const {
        const size_t length=std::min(bytes.size(),sizeof(CPBaaSSolutionDescriptor));
        return bytes.size()==wholeSize && prefixLen==length &&
            std::equal(prefix,prefix+prefixLen,bytes.begin());
    }
    CBlockHeader Header() const {
        CBlockHeader h;
        h.nVersion=nVersion;h.hashPrevBlock=hashPrev.Get();
        h.hashMerkleRoot=hashMerkleRoot.Get();h.hashFinalSaplingRoot=hashFinalSaplingRoot.Get();
        h.nTime=nTime;h.nBits=nBits;h.nNonce=nNonce.Get();
        return h;
    }
    // The only owning disk object is constructed by the commit thread. Field
    // assignments deliberately mirror CDiskBlockIndex deserialization, not a
    // whole-object memcpy (which would corrupt solution vector ownership).
    std::unique_ptr<CDiskBlockIndex> Disk() const {
        std::unique_ptr<CDiskBlockIndex> d(new CDiskBlockIndex);
        d->SetHeight(height);d->nFile=nFile;d->nStatus=nStatus;d->nTx=nTx;
        d->nDataPos=nDataPos;d->nUndoPos=nUndoPos;
        if(hasBranchId) d->nCachedBranchId=branchId;
        d->hashSproutAnchor=hashSproutAnchor.Get();d->nVersion=nVersion;
        d->hashPrev=hashPrev.Get();d->hashMerkleRoot=hashMerkleRoot.Get();
        d->hashFinalSaplingRoot=hashFinalSaplingRoot.Get();d->nTime=nTime;d->nBits=nBits;
        d->nNonce=nNonce.Get();d->nSolution.SetStartupPrefix(prefix,prefixLen,wholeSize);
        if(hasSproutValue) d->nSproutValue=sproutValue;
        d->nSaplingValue=saplingValue;
        return d;
    }
};
static_assert(std::is_trivial<StartupDiskSlot>::value &&
              std::is_standard_layout<StartupDiskSlot>::value,"startup disk slot must be POD");

// Read-only adapter: exactly CDiskBlockIndex's wire order and default values,
// with full bytes decoded into the existing fixed pool lease. Never constructs
// CDiskBlockIndex on a decoder. Keep in sync with chain.h SerializationOp.
struct StartupDiskSlotReader {
    StartupDiskSlot &d;
    std::vector<unsigned char> &whole;
    template<class Stream> void Unserialize(Stream &s) {
        StartupDiskSlot pending{};
        pending.accounted=d.accounted; // caller-owned ledger is not a wire field
        Read(s,pending);
        d=pending; // publish metadata only after every field is decoded
    }
    template<class Stream> void Read(Stream &s,StartupDiskSlot &d) {
        int version=s.GetVersion();
        if(!(s.GetType() & SER_GETHASH)) ::Unserialize(s,VARINT(version));
        ::Unserialize(s,VARINT(d.height));
        ::Unserialize(s,VARINT(d.nStatus));
        ::Unserialize(s,VARINT(d.nTx));
        if(d.nStatus & (BLOCK_HAVE_DATA|BLOCK_HAVE_UNDO)) ::Unserialize(s,VARINT(d.nFile));
        if(d.nStatus & BLOCK_HAVE_DATA) ::Unserialize(s,VARINT(d.nDataPos));
        if(d.nStatus & BLOCK_HAVE_UNDO) ::Unserialize(s,VARINT(d.nUndoPos));
        d.hasBranchId=(d.nStatus & BLOCK_ACTIVATES_UPGRADE)!=0;
        if(d.hasBranchId) ::Unserialize(s,d.branchId);
        d.hashSproutAnchor.Read(s);
        ::Unserialize(s,d.nVersion);d.hashPrev.Read(s);d.hashMerkleRoot.Read(s);
        d.hashFinalSaplingRoot.Read(s);::Unserialize(s,d.nTime);::Unserialize(s,d.nBits);d.nNonce.Read(s);
        const uint64_t length=ReadCompactSize(s);
        if(length>UINT16_MAX || length>whole.capacity())
            throw std::ios_base::failure("block-index solution exceeds pool capacity");
        whole.resize(length);
        if(length) s.read(reinterpret_cast<char*>(whole.data()),length);
        d.wholeSize=length;
        d.StorePrefix(whole.data(),std::min(whole.size(),sizeof(CPBaaSSolutionDescriptor)));
        if((s.GetType() & SER_DISK) && version>=SPROUT_VALUE_VERSION) {
            boost::optional<CAmount> value;
            ::Unserialize(s,value);d.hasSproutValue=bool(value);
            if(value) d.sproutValue=*value;
        }
        if((s.GetType() & SER_DISK) && version>=SAPLING_VALUE_VERSION) ::Unserialize(s,d.saplingValue);
    }
};
#endif
