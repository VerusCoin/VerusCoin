// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "chain.h"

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
    mmr.Truncate(vChain.size() - modCount);
    for (int i = (vChain.size() - modCount); i < vChain.size(); i++)
    {
        // add this block to the Merkle Mountain Range
        mmr.Add(vChain[i]->GetBlockMMRNode());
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

    // 64 bits of precision for the stake-weighted class, the historical 16 for everything else
    unsigned int precision = p1.stakeWeighted ? 64 : 16;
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
