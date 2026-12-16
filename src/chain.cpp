// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "chain.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <exception>
#include <mutex>
#include <stdexcept>
#include <thread>

using namespace std;

// as part of syncing to a new chain, block 1 as a new candidate is evaluated under the rules of its nTime
thread_local uint32_t PBAAS_BLOCK1_TIME_CANDIDATE = 0;

/**
 * CChain implementation
 */
void CChain::SetTip(CBlockIndex *pindex) {
    lastTip = pindex;
    if (pindex == NULL) {
        vChain.clear();
        mmrLeafCache.clear();
        mmr.Truncate(0);
        return;
    }
    uint32_t modCount = 0;
    vChain.resize(pindex->GetHeight() + 1);
    while (pindex && vChain[pindex->GetHeight()] != pindex) {
        modCount++;
        vChain[pindex->GetHeight()] = pindex;
        pindex = pindex->pprev;
    }
    const size_t total = vChain.size();
    size_t first = total - modCount;
    // A build that failed part-way leaves the mountain range shorter than the
    // chain, so rebuild from where the range actually ends.
    if (mmr.size() < first)
        first = mmr.size();
    mmr.Truncate(first);

    // One leaf per block. A leaf depends only on its own block index record, so
    // the leaves can be built on several threads; they are then fed to the
    // mountain range in chain order, which keeps the result identical.
    try
    {
        mmrLeafCache.resize(first);
        if (total > mmrLeafCache.capacity())
            mmrLeafCache.reserve(std::max(total + 4096, mmrLeafCache.capacity() * 2));
        mmrLeafCache.resize(total);
        const size_t pending = total - first;
        if (pending)
        {
            auto leaf = [this](size_t i) { mmrLeafCache[i] = vChain[i]->GetBlockMMRNode(); };
            unsigned threads = std::thread::hardware_concurrency();
            if (pending < 1024 || threads < 2)
            {
                for (size_t i = first; i < total; i++)
                    leaf(i);
            }
            else
            {
                if (threads > 16)
                    threads = 16;
                std::vector<char> built(pending, 0);
                std::atomic<size_t> next(first);
                std::exception_ptr failure;
                std::mutex failureLock;
                std::vector<std::thread> pool;
                auto worker = [&]() {
                    try
                    {
                        for (size_t i; (i = next.fetch_add(1)) < total; )
                        {
                            leaf(i);
                            built[i - first] = 1;
                        }
                    }
                    catch (...)
                    {
                        std::lock_guard<std::mutex> guard(failureLock);
                        if (!failure)
                            failure = std::current_exception();
                    }
                };
                try
                {
                    pool.reserve(threads);
                    for (unsigned t = 0; t < threads; t++)
                        pool.emplace_back(worker);
                }
                catch (...)
                {
                    // fewer workers than hoped for; the serial pass below covers the rest
                }
                for (auto &thread : pool)
                    thread.join();
                for (size_t i = first; i < total; i++)
                    if (!built[i - first])
                        leaf(i);
                if (failure)
                    std::rethrow_exception(failure);
            }
        }
    }
    catch (...)
    {
        // Nothing is added to the range when the leaves cannot be built, so keep
        // the cache no longer than the range itself and let reads recompute.
        mmrLeafCache.resize(first);
        throw;
    }
    for (size_t i = first; i < total; i++)
    {
        // add this block to the Merkle Mountain Range
        mmr.Add(mmrLeafCache[i]);
    }
}

// returns false if unable to fast calculate the VerusPOSHash from the header.
// if it returns false, value is set to 0, but it can still be calculated from the full block
// in that case. the only difference between this and the POS hash for the contest is that it is not divided by the value out
// this is used as a source of entropy
bool CBlockIndex::GetRawVerusPOSHash(uint256 &ret) const
{
    // if below the required height or no storage space in the solution, we can't get
    // a cached txid value to calculate the POSHash from the header
    if (!(CPOSNonce::NewNonceActive(GetHeight()) && IsVerusPOSBlock()))
    {
        ret = uint256();
        return false;
    }

    // if we can calculate, this assumes the protocol that the POSHash calculation is:
    //    hashWriter << ASSETCHAINS_MAGIC;
    //    hashWriter << nNonce; (nNonce is:
    //                           (high 128 bits == low 128 bits of verus hash of low 128 bits of nonce)
    //                           (low 32 bits == compact PoS difficult)
    //                           (mid 96 bits == low 96 bits of HASH(pastHash, txid, voutnum)
    //                              pastHash is hash of height - 100, either PoW hash of block or PoS hash, if new PoS
    //                          )
    //    hashWriter << height;
    //    return hashWriter.GetHash();
    ret = CBlockHeader::GetRawVerusPOSHash(nVersion, SolutionVersion(), ASSETCHAINS_MAGIC, nNonce, GetHeight());
    return true;
}

// depending on the height of the block and its type, this returns the POS hash or the POW hash
uint256 CBlockIndex::GetVerusEntropyHashComponent() const
{
    uint256 retVal;
    // if we qualify as PoW, use PoW hash, regardless of PoS state
    if (GetRawVerusPOSHash(retVal))
    {
        // POS hash
        return retVal;
    }
    return GetBlockHash();
}

CBlock1TimeScope::CBlock1TimeScope(uint32_t block1Time) : prev(PBAAS_BLOCK1_TIME_CANDIDATE) { if (block1Time) PBAAS_BLOCK1_TIME_CANDIDATE = block1Time; }
CBlock1TimeScope::~CBlock1TimeScope() { PBAAS_BLOCK1_TIME_CANDIDATE = prev; }

uint256 CChain::CombineForPastHash(const uint256 &firstComponent, const uint256 &secondComponent)
{
    CVerusHashV2Writer hashWriter = CVerusHashV2Writer(SER_GETHASH, 0);
    if (firstComponent.IsNull())
    {
        return firstComponent;
    }
    hashWriter << firstComponent;
    if (!secondComponent.IsNull())
    {
        hashWriter << secondComponent;
    }
    return hashWriter.GetHash();
}

// if pointers are passed for the int output values, two of them will indicate the height that provides one of two
// entropy values. the other will be -1. if pALTheight is not -1, its block type is the same as the other, which is
// not -1.
uint256 CChain::GetVerusEntropyHash(int forHeight, int *pPOSheight, int *pPOWheight, int *pALTheight, int *pProveHeight, int *pSecondHeight) const
{
    uint256 retVal;
    int height = forHeight - 100;

    // we want the last value hashed to be a POW hash to make it difficult to predict at source tx creation, then we hash it with the
    // POS entropy. for old version, we just do what we used to and return the type of hash with the -100 height
    int _posh, _powh, _alth;
    int &posh = pPOSheight ? *pPOSheight : _posh;
    int &powh = pPOWheight ? *pPOWheight : _powh;
    int &alth = pALTheight ? *pALTheight : _alth;
    posh = powh = alth = -1;

    if (!(height >= 0 && height < vChain.size()))
    {
        LogPrint("notarization", "%s: invalid height for entropy hash %d, chain height is %d\n", __func__, height, vChain.size() - 1);
        return retVal;
    }
    if (CConstVerusSolutionVector::GetVersionByHeight(forHeight) < CActivationHeight::ACTIVATE_EXTENDEDSTAKE || height < 11)
    {
        if (vChain[height]->IsVerusPOSBlock())
        {
            posh = height;
        }
        else
        {
            powh = height;
        }
        return vChain[height]->GetVerusEntropyHashComponent();
    }

    int i;
    for (i = 0; i < 10; i++)
    {
        if (posh == -1 && vChain[height - i]->IsVerusPOSBlock())
        {
            posh = height - i;
        }
        else if (powh == -1)
        {
            powh = height - i;
        }
        if (posh != -1 && powh != -1)
        {
            break;
        }
    }

    // only one type of block found, set alt
    if (i == 10)
    {
        alth = height - i;
    }

    CVerusHashV2Writer hashWriter = CVerusHashV2Writer(SER_GETHASH, 0);
    if (posh != -1)
    {
        hashWriter << vChain[posh]->GetVerusEntropyHashComponent();
    }
    if (powh != -1)
    {
        hashWriter << vChain[powh]->GetVerusEntropyHashComponent();
    }
    if (alth != -1)
    {
        hashWriter << vChain[alth]->GetVerusEntropyHashComponent();
    }

    // secondBlockHeight is either less than first or -1 if there isn't one
    if (pProveHeight || pSecondHeight)
    {
        int secondBlockHeight = alth != -1 ?
                                    alth :
                                    posh == -1 ?
                                        posh :
                                        powh == -1 ?
                                            powh :
                                            (posh > powh ?
                                                powh :
                                                posh);

        if (pSecondHeight)
        {
            *pSecondHeight = secondBlockHeight;
        }
        if (pProveHeight)
        {
            *pProveHeight = posh > secondBlockHeight ? posh : ((powh == -1) ? posh : powh);
        }
    }

    return hashWriter.GetHash();
}

uint32_t CChain::ChainTimeAtOrBefore(uint32_t height) const
{
    CBlockIndex *pIndex = ChainIndexAtOrBefore(height);
    if (!pIndex || pIndex->GetHeight() < 1)
    {
        if (PBAAS_BLOCK1_TIME_CANDIDATE) return PBAAS_BLOCK1_TIME_CANDIDATE;
        if (Height() >= 1) return (*this)[1]->nTime;
    }
    return pIndex ? pIndex->nTime : 0;
}


CBlockLocator CChain::GetLocator(const CBlockIndex *pindex) const {
    int nStep = 1;
    std::vector<uint256> vHave;
    vHave.reserve(32);

    if (!pindex)
        pindex = Tip();
    while (pindex) {
        vHave.push_back(pindex->GetBlockHash());
        // Stop when we have added the genesis block.
        if (pindex->GetHeight() == 0)
            break;
        // Exponentially larger steps back, plus the genesis block.
        int nHeight = std::max(pindex->GetHeight() - nStep, 0);
        if (Contains(pindex)) {
            // Use O(1) CChain index if possible.
            pindex = (*this)[nHeight];
        } else {
            // Otherwise, use O(log n) skiplist.
            pindex = pindex->GetAncestor(nHeight);
        }
        if (vHave.size() > 10)
            nStep *= 2;
    }

    return CBlockLocator(vHave);
}

const CBlockIndex *CChain::FindFork(const CBlockIndex *pindex) const {
    if ( pindex == 0 )
        return(0);
    if (pindex->GetHeight() > Height())
        pindex = pindex->GetAncestor(Height());
    while (pindex && !Contains(pindex))
        pindex = pindex->pprev;
    return pindex;
}

bool CChain::GetBlockProof(ChainMerkleMountainView &view, CMMRProof &retProof, int index) const
{
    CBlockIndex *pindex = (index < 0 || index >= (int)vChain.size()) ? NULL : vChain[index];
    if (pindex)
    {
        retProof << pindex->BlockProofBridge();
        return view.GetProof(retProof, index);
    }
    else
    {
        return false;
    }
}

bool CChain::GetMerkleProof(ChainMerkleMountainView &view, CMMRProof &retProof, int index) const
{
    CBlockIndex *pindex = (index < 0 || index >= (int)vChain.size()) ? NULL : vChain[index];
    if (pindex)
    {
        retProof << pindex->MMRProofBridge();
        return view.GetProof(retProof, index);
    }
    else
    {
        return false;
    }
}

CPartialTransactionProof CChain::GetPreHeaderProof(const CBlock &block, uint32_t blockHeight, uint32_t proofAtHeight) const
{
    CMMRProof txProof;
    uint256 entropyHash;
    if (block.IsAdvancedHeader() != 0)
    {
        bool posEntropyInfo = (*this)[blockHeight]->SolutionVersion() >= CActivationHeight::ACTIVATE_PBAAS;

        if (posEntropyInfo)
        {
            entropyHash = (*this)[blockHeight]->GetVerusEntropyHashComponent();
        }
        BlockMMRange blockMMR(block.GetBlockMMRTree(entropyHash));
        BlockMMView blockMMV(blockMMR);

        if (!blockMMV.GetProof(txProof, block.vtx.size()))
        {
            LogPrintf("%s: Cannot make pre header proof in block\n", __func__);
            printf("%s: Cannot make pre header in block\n", __func__);
            CPartialTransactionProof errorProof;
            errorProof.version = errorProof.VERSION_INVALID;
            return errorProof;
        }
    }
    else
    {
        // invalid proof
        CPartialTransactionProof errorProof;
        errorProof.version = errorProof.VERSION_INVALID;
        return errorProof;
    }

    ChainMerkleMountainView mmv = GetMMV();
    mmv.resize(proofAtHeight + 1);
    GetMerkleProof(mmv, txProof, blockHeight);
    if (LogAcceptCategory("notarization"))
    {
        auto substitutedPreHeader = block.GetSubstitutedPreHeader(entropyHash);
        if (LogAcceptCategory("notarization"))
        {
            LogPrintf("substitutedPreHeader: %s\n", substitutedPreHeader.ToUniValue().write(1,2).c_str());
        }
        return CPartialTransactionProof(txProof, substitutedPreHeader, block.PartialTransactionProofVersion());
    }
    else
    {
        return CPartialTransactionProof(txProof, block.GetSubstitutedPreHeader(entropyHash), block.PartialTransactionProofVersion());
    }
}

uint256 CChainPower::CompactChainPower() const
{
    arith_uint256 compactPower = (chainStake << 128) + chainWork;
    return ArithToUint256(compactPower);
}

CChainPower::CChainPower(CBlockIndex *pblockIndex)
{
     nHeight = pblockIndex->GetHeight();
     chainStake = arith_uint256(0);
     chainWork = arith_uint256(0);
     stakeWeighted = pblockIndex->IsStakeWeightedPower();
}

CChainPower::CChainPower(CBlockIndex *pblockIndex, const arith_uint256 &stake, const arith_uint256 &work)
{
     nHeight = pblockIndex->GetHeight();
     chainStake = stake;
     chainWork = work;
     stakeWeighted = pblockIndex->IsStakeWeightedPower();
}


namespace {

#ifdef __SIZEOF_INT128__
// Keep the literal wrapped expression as both the fallback and debug oracle.
inline arith_uint256 CertifiedRatio16(const arith_uint256 &value,
                                     const arith_uint256 &divisor, uint64_t q)
{
    const arith_uint256 result(q);
#ifdef VERUS_CHAINPOWER_VERIFY
    if (result != (value << 16) / divisor)
        throw std::logic_error("VERUS_CHAINPOWER_VERIFY: scaled ratio mismatch");
#endif
    return result;
}
#endif

// Estimate from the WRAPPED numerator, then certify with non-wrapping
// five-limb bounds. No arith_uint256 multiply or repeated limb shifts.
arith_uint256 ScaledRatio16(const arith_uint256 &value, const arith_uint256 &divisor)
{
#ifdef __SIZEOF_INT128__
    // base_uint<256> stores eight native uint32_t limbs, low limb first.
    // memcpy avoids aliasing violations and works on either host byte order.
    uint32_t v[8], d[8];
    static_assert(sizeof(value) == sizeof(v), "arith_uint256 limb layout");
    std::memcpy(v, &value, sizeof(v));
    std::memcpy(d, &divisor, sizeof(d));
    uint64_t vl[4], dl[4], n[4];
    for (unsigned i = 0; i < 4; ++i)
    {
        vl[i] = uint64_t(v[2 * i]) | (uint64_t(v[2 * i + 1]) << 32);
        dl[i] = uint64_t(d[2 * i]) | (uint64_t(d[2 * i + 1]) << 32);
        n[i] = (vl[i] << 16) | (i ? vl[i - 1] >> 48 : 0);
    }
    if (!(dl[0] | dl[1] | dl[2] | dl[3])) return (value << 16) / divisor;
    bool valueAtMostDivisor = true;
    for (int i = 3; i >= 0; --i)
        if (vl[i] != dl[i])
        {
            valueAtMostDivisor = vl[i] < dl[i];
            break;
        }
    if (valueAtMostDivisor)
    {
        // Exact original <=112-bit guard, without bits() scans or a static
        // TWO_POW112 object (whose inclusive comparison admits 113 bits).
        if (!(dl[2] | dl[3]) && !(dl[1] >> 48))
        {
            const unsigned __int128 num = ((unsigned __int128)vl[1] << 64) | vl[0];
            const unsigned __int128 den = ((unsigned __int128)dl[1] << 64) | dl[0];
            return CertifiedRatio16(value, divisor, uint64_t((num << 16) / den));
        }
        unsigned k = 3;
        while (!dl[k]) --k;
        const unsigned bits = 64 - __builtin_clzll(dl[k]);
        // Normalize denominator to 64 bits; numerator needs up to 80 bits.
        // Truncating it to GetLow64() loses significant wrapped bits when
        // divisor has 241..255 bits, causing the previous frequent fallback.
        const uint64_t den = bits == 64 ? dl[k] :
            (dl[k] << (64 - bits)) | (k ? dl[k - 1] >> bits : 0);
        const unsigned __int128 num = bits == 64 ? n[k] :
            ((unsigned __int128)n[k] << (64 - bits)) | (k ? n[k - 1] >> bits : 0);
        const unsigned __int128 hi = k < 3 ?
            (unsigned __int128)n[k + 1] << (bits == 64 ? 64 : 128 - bits) : 0;
        // q <= 65536 because value <= divisor, including after shift-wrap.
        // With a normalized >=2^63 denominator the discarded window changes
        // the estimate by at most one. Bounds below remain the authority.
        const uint64_t q0 = uint64_t((num | hi) / den);
        if (q0 <= 65536)
        {
            const uint64_t candidates[3] = {q0, q0 ? q0 - 1 : 0, q0 + 1};
            for (uint64_t c : candidates)
            {
                // 256 x <=17-bit scalar, retaining the fifth carry limb.
                unsigned __int128 carry = 0;
                uint64_t product[5];
                for (unsigned i = 0; i < 4; ++i)
                {
                    carry += (unsigned __int128)dl[i] * c;
                    product[i] = uint64_t(carry);
                    carry >>= 64;
                }
                product[4] = uint64_t(carry);
                auto atMost = [&]() {
                    if (product[4]) return false;
                    for (int i = 3; i >= 0; --i)
                        if (product[i] != n[i]) return product[i] < n[i];
                    return true;
                };
                if (!atMost()) continue;
                carry = 0;
                for (unsigned i = 0; i < 4; ++i)
                {
                    carry += (unsigned __int128)product[i] + dl[i];
                    product[i] = uint64_t(carry);
                    carry >>= 64;
                }
                product[4] += uint64_t(carry);
                if (!atMost()) return CertifiedRatio16(value, divisor, c);
            }
        }
    }
#endif
    return (value << 16) / divisor;
}

} // anonymous namespace

// orders two chain powers: negative when p1 is weaker, zero when equal, positive when stronger
// - one side from a solution version 9 chain and the other not: the version 9 side is stronger; a version 9 block
//   exists only after the switch, and a version 8 chain extended past the switch is invalid
// - both version 9: work and stake each normalized to 64 bits of precision and summed
// - otherwise the historical form, unchanged, which notarization comparisons on expanded compact powers also use
int CChainPower::Compare(const CChainPower &p1, const CChainPower &p2)
{
    if (p1.stakeWeighted != p2.stakeWeighted)
    {
        return p1.stakeWeighted ? 1 : -1;
    }

    arith_uint256 bigZero = arith_uint256(0);
    arith_uint256 stake1 = p1.chainStake, stake2 = p2.chainStake;

    arith_uint256 workDivisor = p1.chainWork > p2.chainWork ? p1.chainWork : (p2.chainWork != bigZero ? p2.chainWork : 1);
    arith_uint256 stakeDivisor = stake1 > stake2 ? stake1 : (stake2 != bigZero ? stake2 : 1);

    // The historical 16-bit class keeps its exact comparison but drops the four
    // 256-bit long divisions per call; ScaledRatio16 evaluates the same wrapped
    // numerator quotient with 64-bit limb math and certified bounds.
    if (!p1.stakeWeighted)
    {
        const arith_uint256 score1 = ScaledRatio16(p1.chainWork, workDivisor) + ScaledRatio16(stake1, stakeDivisor);
        const arith_uint256 score2 = ScaledRatio16(p2.chainWork, workDivisor) + ScaledRatio16(stake2, stakeDivisor);
        // Each quotient <= 65536 and each sum <= 131072, so their signed
        // low-limb difference is the exact relation.
        const int delta = int(score1.GetLow64()) - int(score2.GetLow64());
        return (delta > 0) - (delta < 0);
    }

    // 64 bits of precision for the stake-weighted class, unchanged upstream form
    unsigned int precision = 64;
    arith_uint256 power1 = (p1.chainWork << precision) / workDivisor + (stake1 << precision) / stakeDivisor;
    arith_uint256 power2 = (p2.chainWork << precision) / workDivisor + (stake2 << precision) / stakeDivisor;
    return power1 < power2 ? -1 : (power1 == power2 ? 0 : 1);
}

bool operator==(const CChainPower &p1, const CChainPower &p2)
{
    return CChainPower::Compare(p1, p2) == 0;
}

bool operator<(const CChainPower &p1, const CChainPower &p2)
{
    return CChainPower::Compare(p1, p2) < 0;
}

bool operator<=(const CChainPower &p1, const CChainPower &p2)
{
    return CChainPower::Compare(p1, p2) <= 0;
}

CChainPower CChainPower::ExpandCompactPower(uint256 compactPower, uint32_t height)
{
    return CChainPower(height, UintToArith256(compactPower) >> 128, (UintToArith256(compactPower) << 128) >> 128);
}

/** Turn the lowest '1' bit in the binary representation of a number into a '0'. */
int static inline InvertLowestOne(int n) { return n & (n - 1); }

/** Compute what height to jump back to with the CBlockIndex::pskip pointer. */
int static inline GetSkipHeight(int height) {
    if (height < 2)
        return 0;

    // Determine which height to jump back to. Any number strictly lower than height is acceptable,
    // but the following expression seems to perform well in simulations (max 110 steps to go back
    // up to 2**18 blocks).
    return (height & 1) ? InvertLowestOne(InvertLowestOne(height - 1)) + 1 : InvertLowestOne(height);
}

CBlockIndex* CBlockIndex::GetAncestor(int height)
{
    if (height > GetHeight() || height < 0)
        return NULL;

    CBlockIndex* pindexWalk = this;
    int heightWalk = GetHeight();
    while ( heightWalk > height && pindexWalk != 0 )
    {
        int heightSkip = GetSkipHeight(heightWalk);
        int heightSkipPrev = GetSkipHeight(heightWalk - 1);
        if (pindexWalk->pskip != NULL &&
            (heightSkip == height ||
             (heightSkip > height && !(heightSkipPrev < heightSkip - 2 &&
                                       heightSkipPrev >= height)))) {
            // Only follow pskip if pprev->pskip isn't better than pskip->pprev.
            pindexWalk = pindexWalk->pskip;
            heightWalk = heightSkip;
        } else {
            assert(pindexWalk->pprev);
            pindexWalk = pindexWalk->pprev;
            heightWalk--;
        }
    }
    return pindexWalk;
}

const CBlockIndex* CBlockIndex::GetAncestor(int height) const
{
    return const_cast<CBlockIndex*>(this)->GetAncestor(height);
}

void CBlockIndex::BuildSkip()
{
    if (pprev)
    {
        //printf("building skip - current:\n%s\nprev:\n%s\n", ToString().c_str(), pprev->ToString().c_str());
        pskip = pprev->GetAncestor(GetSkipHeight(GetHeight()));
    }
}

CBlockHeader CBlockIndex::GetBlockHeader() const
{
    CBlockHeader block = GetBlockHeaderPrefix();
    if (!nSolution.WholeSolution(block.nSolution) && !ReadBlockIndexSolution(this, block.nSolution))
    {
        block.SetNull();
    }
    return block;
}
