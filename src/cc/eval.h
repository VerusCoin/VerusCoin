/******************************************************************************
 * Copyright © 2014-2018 The SuperNET Developers.                             *
 *                                                                            *
 * See the AUTHORS, DEVELOPER-AGREEMENT and LICENSE files at                  *
 * the top-level directory of this distribution for the individual copyright  *
 * holder information and the developer policies on copyright and licensing.  *
 *                                                                            *
 * Unless otherwise agreed in a custom licensing agreement, no part of the    *
 * SuperNET software, including this file may be copied, modified, propagated *
 * or distributed except according to the terms contained in the LICENSE file *
 *                                                                            *
 * Removal or modification of this copyright notice is prohibited.            *
 *                                                                            *
 ******************************************************************************/

#ifndef CC_EVAL_H
#define CC_EVAL_H

#include <cryptoconditions.h>

#include "cc/utils.h"
#include "chain.h"
#include "streams.h"
#include "version.h"
#include "consensus/validation.h"
#include "primitives/transaction.h"

#define KOMODO_FIRSTFUNGIBLEID 100

/*
 * Eval codes
 *
 * Add to below macro to generate new code.
 *
 * If at some point a new interpretation model is introduced,
 * there should be a code identifying it. For example,
 * a possible code is EVAL_BITCOIN_SCRIPT, where the entire binary
 * after the code is interpreted as a bitcoin script.
 */
#define FOREACH_EVAL(EVAL) \
        EVAL(EVAL_NONE, 0x0) \
        EVAL(EVAL_STAKEGUARD, 0x1)  \
        EVAL(EVAL_CURRENCY_DEFINITION, 0x2)  \
        EVAL(EVAL_NOTARY_EVIDENCE, 0x3)  \
        EVAL(EVAL_EARNEDNOTARIZATION, 0x4)  \
        EVAL(EVAL_ACCEPTEDNOTARIZATION, 0x5)  \
        EVAL(EVAL_FINALIZE_NOTARIZATION, 0x6)  \
        EVAL(EVAL_CURRENCYSTATE, 0x7)  \
        EVAL(EVAL_RESERVE_TRANSFER, 0x8)  \
        EVAL(EVAL_RESERVE_OUTPUT, 0x9)  \
        EVAL(EVAL_IDENTITY_ADVANCEDRESERVATION, 0xa)  \
        EVAL(EVAL_RESERVE_DEPOSIT, 0xb)  \
        EVAL(EVAL_CROSSCHAIN_EXPORT, 0xc)  \
        EVAL(EVAL_CROSSCHAIN_IMPORT, 0xd)  \
        EVAL(EVAL_IDENTITY_PRIMARY, 0xe)  \
        EVAL(EVAL_IDENTITY_REVOKE, 0xf)  \
        EVAL(EVAL_IDENTITY_RECOVER, 0x10)  \
        EVAL(EVAL_IDENTITY_COMMITMENT, 0x11)  \
        EVAL(EVAL_IDENTITY_RESERVATION, 0x12)  \
        EVAL(EVAL_FINALIZE_EXPORT, 0x13)  \
        EVAL(EVAL_FEE_POOL, 0x14)  \
        EVAL(EVAL_NOTARY_SIGNATURE, 0x15)  \
        EVAL(EVAL_VOTING_GOVERNANCE, 0x16)  \
        EVAL(EVAL_VOTING_VOTE, 0x17)  \
        EVAL(EVAL_VOTING_POLL, 0x18)  \
        EVAL(EVAL_VOTING_SPEND, 0x19)  \
        EVAL(EVAL_QUANTUM_KEY, 0x1a)  \
        EVAL(EVAL_IMPORTPAYOUT, 0xe1)  \
        EVAL(EVAL_IMPORTCOIN, 0xe2)  \
        EVAL(EVAL_ASSETS, 0xe3)  \
        EVAL(EVAL_FAUCET, 0xe4) \
        EVAL(EVAL_REWARDS, 0xe5) \
        EVAL(EVAL_DICE, 0xe6) \
        EVAL(EVAL_FSM, 0xe7) \
        EVAL(EVAL_AUCTION, 0xe8) \
        EVAL(EVAL_LOTTO, 0xe9) \
        EVAL(EVAL_MOFN, 0xea) \
        EVAL(EVAL_CHANNELS, 0xeb) \
        EVAL(EVAL_ORACLES, 0xec) \
        EVAL(EVAL_PRICES, 0xed) \
        EVAL(EVAL_PEGS, 0xee) \
        EVAL(EVAL_TRIGGERS, 0xef) \
        EVAL(EVAL_PAYMENTS, 0xf0) \
        EVAL(EVAL_GATEWAYS, 0xf1)

// last used eval code
enum {
    EVAL_LAST = 0x14
};

typedef uint8_t EvalCode;


class AppVM;

class Eval
{
public:
    CValidationState state;

    // the script of the output being spent, when the caller holds it; null otherwise
    const CScript *pSpentScript = nullptr;

    bool Invalid(std::string s) { return state.Invalid(false, 0, s); }
    bool Error(std::string s) { return state.Error(s); }
    bool Valid() { return true; }

    /*
     * Test validity of a CC_Eval node
     */
    virtual bool Dispatch(const CC *cond, const CTransaction &tx, unsigned int nIn, bool fulfilled);

    /*
     * IO functions
     */
    virtual bool GetTxUnconfirmed(const uint256 &hash, CTransaction &txOut, uint256 &hashBlock) const;
    virtual bool GetTxConfirmed(const uint256 &hash, CTransaction &txOut, CBlockIndex &block) const;
    virtual bool GetBlock(uint256 hash, CBlockIndex& blockIdx) const;
};


extern Eval* EVAL_TEST;


/*
 * Get a pointer to an Eval to use
 */
typedef std::unique_ptr<Eval,void(*)(Eval*)> EvalRef_;
class EvalRef : public EvalRef_
{
public:
    EvalRef() : EvalRef_(
            EVAL_TEST ? EVAL_TEST : new Eval(),
            [](Eval* e){if (e!=EVAL_TEST) delete e;}) { }
};



bool RunCCEval(const CC *cond, const CTransaction &tx, unsigned int nIn, bool fulfilled, const CScript *pSpentScript=nullptr);


/*
 * Virtual machine to use in the case of on-chain app evaluation
 */
class AppVM
{
public:
    /*
     * in:  header   - paramters agreed upon by all players
     * in:  body     - gamestate
     * out: length   - length of game (longest wins)
     * out: payments - vector of CTxOut, always deterministically sorted.
     */
    virtual std::pair<int,std::vector<CTxOut>>
        evaluate(std::vector<unsigned char> header, std::vector<unsigned char> body) = 0;
};


extern char ASSETCHAINS_SYMBOL[65];


/*
 * Eval code utilities.
 */
#define EVAL_GENERATE_DEF(L,I) const uint8_t L = I;
#define EVAL_GENERATE_STRING(L,I) if (c == I) return #L;

FOREACH_EVAL(EVAL_GENERATE_DEF);

std::string EvalToStr(EvalCode c);


/*
 * Merkle stuff
 */
uint256 SafeCheckMerkleBranch(uint256 hash, const std::vector<uint256>& vMerkleBranch, int nIndex);


class MerkleBranch
{
public:
    int nIndex;
    std::vector<uint256> branch;

    MerkleBranch() {}
    MerkleBranch(int i, std::vector<uint256> b) : nIndex(i), branch(b) {}
    uint256 Exec(uint256 hash) const { return SafeCheckMerkleBranch(hash, branch, nIndex); }

    MerkleBranch& operator<<(MerkleBranch append)
    {
        nIndex += append.nIndex << branch.size();
        branch.insert(branch.end(), append.branch.begin(), append.branch.end());
        return *this;
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(VARINT(nIndex));
        READWRITE(branch);
    }
};


typedef std::pair<uint256,MerkleBranch> TxProof;

bool DefaultCCContextualPreCheck(const CTransaction &tx, int32_t outNum, CValidationState &state, uint32_t height);
bool EvalNoneContextualPreCheck(const CTransaction &tx, int32_t outNum, CValidationState &state, uint32_t height);
struct CCcontract_info *CCinit(struct CCcontract_info *cp,uint8_t evalcode);
bool ProcessCC(struct CCcontract_info *cp,Eval* eval, std::vector<uint8_t> paramsNull, const CTransaction &tx, unsigned int nIn, bool fulfilled);


#endif /* CC_EVAL_H */
