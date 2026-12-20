/*
 * This uses veriations of the clhash algorithm for Verus Coin, licensed
 * with the Apache-2.0 open source license.
 *
 * Copyright (c) 2018 Michael Toutonghi
 * Distributed under the Apache 2.0 software license, available in the original form for clhash
 * here: https://github.com/lemire/clhash/commit/934da700a2a54d8202929a826e2763831bd43cf7#diff-9879d6db96fd29134fc802214163b95a
 *
 * Original CLHash code and any portions herein, (C) 2017, 2018 Daniel Lemire and Owen Kaser
 * Faster 64-bit universal hashing
 * using carry-less multiplications, Journal of Cryptographic Engineering (to appear)
 *
 * Best used on recent x64 processors (Haswell or better).
 *
 * This implements an intermediate step in the last part of a Verus block hash. The intent of this step
 * is to more effectively equalize FPGAs over GPUs and CPUs.
 *
 **/
#include "hash.h"
#include "primitives/block.h"

#include <assert.h>
#include <string.h>

#ifdef _WIN32
#pragma warning (disable : 4146)
#include <intrin.h>
#endif

#if defined(__arm__)  || defined(__aarch64__)
#define SSE2NEON_SUPPRESS_WARNINGS
#if !defined(__clang__) && defined(__GNUC__) && __GNUC__ < 10
#include "crypto/compat/sse2neon.h"
#else
#include "crypto/sse2neon.h"
#endif
#else
#include <x86intrin.h>
#endif

#ifdef _WIN32
#define posix_memalign(p, a, s) (((*(p)) = _aligned_malloc((s), (a))), *(p) ?0 :errno)
#endif

// multiply the length and the some key, no modulo
    static inline __attribute__((always_inline)) __m128i lazyLengthHash(uint64_t keylength, uint64_t length) {

    const __m128i lengthvector = _mm_set_epi64x(keylength,length);
    const __m128i clprod1 = _mm_clmulepi64_si128( lengthvector, lengthvector, 0x10);
    return clprod1;
}

// modulo reduction to 64-bit value. The high 64 bits contain garbage, see precompReduction64
  static inline __attribute__((always_inline)) __m128i precompReduction64_si128( __m128i A) {
    //const __m128i C = _mm_set_epi64x(1U,(1U<<4)+(1U<<3)+(1U<<1)+(1U<<0)); // C is the irreducible poly. (64,4,3,1,0)
    const __m128i C = _mm_cvtsi64_si128((1U<<4)+(1U<<3)+(1U<<1)+(1U<<0));
    __m128i Q2 = _mm_clmulepi64_si128( A, C, 0x01);
    __m128i Q3 = _mm_shuffle_epi8(_mm_setr_epi8(0, 27, 54, 45, 108, 119, 90, 65, (char)216, (char)195, (char)238, (char)245, (char)180, (char)175, (char)130, (char)153),
                                  _mm_srli_si128(Q2,8));
    __m128i Q4 = _mm_xor_si128(Q2,A);
    const __m128i final = _mm_xor_si128(Q3,Q4);
    return final;/// WARNING: HIGH 64 BITS CONTAIN GARBAGE
}

    static inline __attribute__((always_inline)) uint64_t precompReduction64( __m128i A) {
    return _mm_cvtsi128_si64(precompReduction64_si128(A));
}

    static inline __attribute__((always_inline)) void fixupkey(__m128i **pMoveScratch, verusclhash_descr *pdesc) {
    uint32_t ofs = pdesc->keySizeInBytes >> 4;
    for (__m128i *pfixup = *pMoveScratch; pfixup; pfixup = *++pMoveScratch)
    {
        const __m128i fixup = _mm_load_si128((__m128i *)(pfixup + ofs));
        _mm_store_si128((__m128i *)pfixup, fixup);
    }
}

    static inline __attribute__((always_inline)) void haraka512_keyed_local(unsigned char *out, const unsigned char *in, const u128 *rc) {
  u128 s[4], tmp;

  s[0] = LOAD(in);
  s[1] = LOAD(in + 16);
  s[2] = LOAD(in + 32);
  s[3] = LOAD(in + 48);

  AES4(s[0], s[1], s[2], s[3], 0);
  MIX4(s[0], s[1], s[2], s[3]);

  AES4(s[0], s[1], s[2], s[3], 8);
  MIX4(s[0], s[1], s[2], s[3]);

  AES4(s[0], s[1], s[2], s[3], 16);
  MIX4(s[0], s[1], s[2], s[3]);

  AES4(s[0], s[1], s[2], s[3], 24);
  MIX4(s[0], s[1], s[2], s[3]);

  AES4(s[0], s[1], s[2], s[3], 32);
  MIX4(s[0], s[1], s[2], s[3]);

  s[0] = _mm_xor_si128(s[0], LOAD(in));
  s[1] = _mm_xor_si128(s[1], LOAD(in + 16));
  s[2] = _mm_xor_si128(s[2], LOAD(in + 32));
  s[3] = _mm_xor_si128(s[3], LOAD(in + 48));

  TRUNCSTORE(out, s[0], s[1], s[2], s[3]);
}

/*
inline void fixupkey(__m128i **pMoveScratch, verusclhash_descr *pdesc)
{
    __m128i **ppfixup = pMoveScratch;
    uint64_t fixupofs = (pdesc->keySizeInBytes >> 4);
    for (__m128i *pfixup = *ppfixup; pfixup; pfixup = *++ppfixup)
    {
        *pfixup = *(pfixup + fixupofs);
    }
}
*/

static u128 *minekey(CVerusHashV2 &vh)
{
    verusclhasher &vclh = vh.vclh;

    u128 *hashKey = (u128 *)verusclhasher_key.get();
    verusclhash_descr *pdesc = (verusclhash_descr *)verusclhasher_descr.get();
    const uint32_t keysize = pdesc->keySizeInBytes;
    void *hasherrefresh = ((unsigned char *)hashKey) + keysize;
	__m128i **pMoveScratch = vclh.getpmovescratch(hasherrefresh);
    const int keyrefreshsize = vclh.keyrefreshsize(); // number of 256 bit blocks

	unsigned char *curBuf = vh.CurBuffer();

    // skip keygen if it is the current key
    if (pdesc->seed != *((uint256 *)curBuf))
    {
        // generate a new key by chain hashing with Haraka256 from the last curbuf
        // assume 256 bit boundary
        int n256blks = keysize >> 5;
        unsigned char *pkey = ((unsigned char *)hashKey);
        unsigned char *psrc = curBuf;
        for (int i = 0; i < n256blks; i++)
        {
            haraka256(pkey, psrc);
            psrc = pkey;
            pkey += 32;
        }
        pdesc->seed = *((uint256 *)curBuf);
        memcpy(hasherrefresh, hashKey, keyrefreshsize);
        memset(((unsigned char *)hasherrefresh) + keyrefreshsize, 0, keysize - keyrefreshsize);
    }
    else
    {
        fixupkey(pMoveScratch, pdesc);
    }
    return hashKey;
}

bool mine_verus_v2(CBlockHeader &bh, CVerusHashV2bWriter &vhw, uint256 &finalHash, uint256 &target, uint64_t start, uint64_t *count)
{
	CVerusHashV2 &vh = vhw.GetState();
    verusclhasher &vclh = vh.vclh;

	alignas(16) uint256 curHash, curTarget = target;

    const uint64_t *compResult = (uint64_t *)&curHash;
    const uint64_t *compTarget = (uint64_t *)&curTarget;

    vhw.Reset();
	vhw << bh;

    u128 *hashKey = minekey(vh);
    verusclhash_descr *pdesc = (verusclhash_descr *)verusclhasher_descr.get();
    void *hasherrefresh = ((unsigned char *)hashKey) + pdesc->keySizeInBytes;
	__m128i **pMoveScratch = vclh.getpmovescratch(hasherrefresh);

	int64_t *extraPtr = vhw.xI64p();
	unsigned char *curBuf = vh.CurBuffer();

    const __m128i shuf1 = _mm_setr_epi8(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0);
    const __m128i fill1 = _mm_shuffle_epi8(_mm_load_si128((u128 *)curBuf), shuf1);
    const __m128i shuf2 = _mm_setr_epi8(1, 2, 3, 4, 5, 6, 7, 0, 1, 2, 3, 4, 5, 6, 7, 0);
    unsigned char ch = curBuf[0];

	// loop the requested number of times or until canceled. determine if we
	// found a winner, and send all winners found as solutions. count only one hash.
	// hashrate is determined by multiplying hash by VERUSHASHES_PER_SOLVE, with VerusHash, only
	// hashrate and sharerate are valid, solutionrate will equal sharerate
    uint64_t i, end = start + *count;
	for (i = start; i < end; i++)
	{
		*extraPtr = i;

		// prepare the buffer
        _mm_store_si128((u128 *)(&curBuf[32 + 16]), fill1);
        curBuf[32 + 15] = ch;

		// run verusclhash on the buffer
        //const uint64_t intermediate = vclh(curBuf, hashKey, pMoveScratch);
        __m128i  acc = (*vclh.verusinternalclhashfunction)(hashKey, (const __m128i *)curBuf, vclh.keyMask, pMoveScratch);
        acc = _mm_xor_si128(acc, lazyLengthHash(1024, 64));
		const uint64_t intermediate = precompReduction64(acc);

		// fill buffer to the end with the result and final hash
        __m128i fill2 = _mm_shuffle_epi8(_mm_loadl_epi64((u128 *)&intermediate), shuf2);
        _mm_store_si128((u128 *)(&curBuf[32 + 16]), fill2);
        curBuf[32 + 15] = *((unsigned char *)&intermediate);

		haraka512_keyed_local((unsigned char *)&curHash, curBuf, hashKey + vh.IntermediateTo128Offset(intermediate));

        if (compResult[3] > compTarget[3] || (compResult[3] == compTarget[3] && compResult[2] > compTarget[2]) ||
            (compResult[3] == compTarget[3] && compResult[2] == compTarget[2] && compResult[1] > compTarget[1]) ||
            (compResult[3] == compTarget[3] && compResult[2] == compTarget[2] && compResult[1] == compTarget[1] && compResult[0] > compTarget[0]))
        {
            // refresh the key
            fixupkey(pMoveScratch, pdesc);
			continue;
        }

        std::vector<unsigned char> solution = bh.nSolution;
		int extraSpace = (solution.size() % 32) + 15;
		assert(solution.size() > 32);
        memcpy(&solution[solution.size() - extraSpace], &i, sizeof(i));
        bh.nSolution = solution;
        finalHash = curHash;
        *count = (i - start) + 1;
        return true;
	}
	return false;
}

// the masks every shipped binary computes for (0x10000000 << rounds) as a 32-bit int sign-extended to 64 bits,
// written out so a compiler change cannot alter v2.0 hashes; rounds is selector >> 61, 0-7
static const uint64_t roundSelectorMasks[8] = {0x10000000ULL, 0x20000000ULL, 0x40000000ULL, 0xffffffff80000000ULL, 0, 0, 0, 0};

// verus intermediate hash extra
__m128i __verusclmulwithoutreduction64alignedrepeat(__m128i *randomsource, const __m128i buf[4], uint64_t keyMask, __m128i **pMoveScratch)
{
    __m128i const *pbuf;

    // divide key mask by 16 from bytes to __m128i
    keyMask >>= 4;

    // the random buffer must have at least 32 16 byte dwords after the keymask to work with this
    // algorithm. we take the value from the last element inside the keyMask + 2, as that will never
    // be used to xor into the accumulator before it is hashed with other values first
    __m128i acc = _mm_load_si128(randomsource + (keyMask + 2));

    for (int64_t i = 0; i < 32; i++)
    {
        const uint64_t selector = _mm_cvtsi128_si64(acc);

        // get two random locations in the key, which will be mutated and swapped
        __m128i *prand = randomsource + ((selector >> 5) & keyMask);
        __m128i *prandex = randomsource + ((selector >> 32) & keyMask);

        *(pMoveScratch++) = prand;
        *(pMoveScratch++) = prandex;

        // select random start and order of pbuf processing
        pbuf = buf + (selector & 3);

        switch (selector & 0x1c)
        {
            case 0:
            {
                const __m128i temp1 = _mm_load_si128(prandex);
                const __m128i temp2 = _mm_load_si128(pbuf - (((selector & 1) << 1) - 1));
                const __m128i add1 = _mm_xor_si128(temp1, temp2);
                const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
                acc = _mm_xor_si128(clprod1, acc);

                const __m128i tempa1 = _mm_mulhrs_epi16(acc, temp1);
                const __m128i tempa2 = _mm_xor_si128(tempa1, temp1);

                const __m128i temp12 = _mm_load_si128(prand);
                _mm_store_si128(prand, tempa2);

                const __m128i temp22 = _mm_load_si128(pbuf);
                const __m128i add12 = _mm_xor_si128(temp12, temp22);
                const __m128i clprod12 = _mm_clmulepi64_si128(add12, add12, 0x10);
                acc = _mm_xor_si128(clprod12, acc);

                const __m128i tempb1 = _mm_mulhrs_epi16(acc, temp12);
                const __m128i tempb2 = _mm_xor_si128(tempb1, temp12);
                _mm_store_si128(prandex, tempb2);
                break;
            }
            case 4:
            {
                const __m128i temp1 = _mm_load_si128(prand);
                const __m128i temp2 = _mm_load_si128(pbuf);
                const __m128i add1 = _mm_xor_si128(temp1, temp2);
                const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
                acc = _mm_xor_si128(clprod1, acc);
                const __m128i clprod2 = _mm_clmulepi64_si128(temp2, temp2, 0x10);
                acc = _mm_xor_si128(clprod2, acc);

                const __m128i tempa1 = _mm_mulhrs_epi16(acc, temp1);
                const __m128i tempa2 = _mm_xor_si128(tempa1, temp1);

                const __m128i temp12 = _mm_load_si128(prandex);
                _mm_store_si128(prandex, tempa2);

                const __m128i temp22 = _mm_load_si128(pbuf - (((selector & 1) << 1) - 1));
                const __m128i add12 = _mm_xor_si128(temp12, temp22);
                acc = _mm_xor_si128(add12, acc);

                const __m128i tempb1 = _mm_mulhrs_epi16(acc, temp12);
                const __m128i tempb2 = _mm_xor_si128(tempb1, temp12);
                _mm_store_si128(prand, tempb2);
                break;
            }
            case 8:
            {
                const __m128i temp1 = _mm_load_si128(prandex);
                const __m128i temp2 = _mm_load_si128(pbuf);
                const __m128i add1 = _mm_xor_si128(temp1, temp2);
                acc = _mm_xor_si128(add1, acc);

                const __m128i tempa1 = _mm_mulhrs_epi16(acc, temp1);
                const __m128i tempa2 = _mm_xor_si128(tempa1, temp1);

                const __m128i temp12 = _mm_load_si128(prand);
                _mm_store_si128(prand, tempa2);

                const __m128i temp22 = _mm_load_si128(pbuf - (((selector & 1) << 1) - 1));
                const __m128i add12 = _mm_xor_si128(temp12, temp22);
                const __m128i clprod12 = _mm_clmulepi64_si128(add12, add12, 0x10);
                acc = _mm_xor_si128(clprod12, acc);
                const __m128i clprod22 = _mm_clmulepi64_si128(temp22, temp22, 0x10);
                acc = _mm_xor_si128(clprod22, acc);

                const __m128i tempb1 = _mm_mulhrs_epi16(acc, temp12);
                const __m128i tempb2 = _mm_xor_si128(tempb1, temp12);
                _mm_store_si128(prandex, tempb2);
                break;
            }
            case 0xc:
            {
                const __m128i temp1 = _mm_load_si128(prand);
                const __m128i temp2 = _mm_load_si128(pbuf - (((selector & 1) << 1) - 1));
                const __m128i add1 = _mm_xor_si128(temp1, temp2);

                // cannot be zero here
                const int32_t divisor = (uint32_t)selector;

                acc = _mm_xor_si128(add1, acc);

                const int64_t dividend = _mm_cvtsi128_si64(acc);
                const __m128i modulo = _mm_cvtsi32_si128(dividend % divisor);
                acc = _mm_xor_si128(modulo, acc);

                const __m128i tempa1 = _mm_mulhrs_epi16(acc, temp1);
                const __m128i tempa2 = _mm_xor_si128(tempa1, temp1);

                if (dividend & 1)
                {
                    const __m128i temp12 = _mm_load_si128(prandex);
                    _mm_store_si128(prandex, tempa2);

                    const __m128i temp22 = _mm_load_si128(pbuf);
                    const __m128i add12 = _mm_xor_si128(temp12, temp22);
                    const __m128i clprod12 = _mm_clmulepi64_si128(add12, add12, 0x10);
                    acc = _mm_xor_si128(clprod12, acc);
                    const __m128i clprod22 = _mm_clmulepi64_si128(temp22, temp22, 0x10);
                    acc = _mm_xor_si128(clprod22, acc);

                    const __m128i tempb1 = _mm_mulhrs_epi16(acc, temp12);
                    const __m128i tempb2 = _mm_xor_si128(tempb1, temp12);
                    _mm_store_si128(prand, tempb2);
                }
                else
                {
                    const __m128i tempb3 = _mm_load_si128(prandex);
                    _mm_store_si128(prandex, tempa2);
                    _mm_store_si128(prand, tempb3);
                }
                break;
            }
            case 0x10:
            {
                // a few AES operations
                const __m128i *rc = prand;
                __m128i tmp;

                __m128i temp1 = _mm_load_si128(pbuf - (((selector & 1) << 1) - 1));
                __m128i temp2 = _mm_load_si128(pbuf);

                AES2(temp1, temp2, 0);
                MIX2(temp1, temp2);

                AES2(temp1, temp2, 4);
                MIX2(temp1, temp2);

                AES2(temp1, temp2, 8);
                MIX2(temp1, temp2);

                acc = _mm_xor_si128(temp2, _mm_xor_si128(temp1, acc));

                const __m128i tempa1 = _mm_load_si128(prand);
                const __m128i tempa2 = _mm_mulhrs_epi16(acc, tempa1);
                const __m128i tempa3 = _mm_xor_si128(tempa1, tempa2);

                const __m128i tempa4 = _mm_load_si128(prandex);
                _mm_store_si128(prandex, tempa3);
                _mm_store_si128(prand, tempa4);
                break;
            }
            case 0x14:
            {
                // we'll just call this one the monkins loop, inspired by Chris
                const __m128i *buftmp = pbuf - (((selector & 1) << 1) - 1);
                __m128i tmp; // used by MIX2

                uint64_t rounds = selector >> 61; // loop randomly between 1 and 8 times
                __m128i *rc = prand;
                uint64_t aesroundoffset = 0;
                __m128i onekey;

                do
                {
                    if (selector & roundSelectorMasks[rounds])
                    {
                        onekey = _mm_load_si128(rc++);
                        const __m128i temp2 = _mm_load_si128(rounds & 1 ? pbuf : buftmp);
                        const __m128i add1 = _mm_xor_si128(onekey, temp2);
                        const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
                        acc = _mm_xor_si128(clprod1, acc);
                    }
                    else
                    {
                        onekey = _mm_load_si128(rc++);
                        __m128i temp2 = _mm_load_si128(rounds & 1 ? buftmp : pbuf);
                        AES2(onekey, temp2, aesroundoffset);
                        aesroundoffset += 4;
                        MIX2(onekey, temp2);
                        acc = _mm_xor_si128(onekey, acc);
                        acc = _mm_xor_si128(temp2, acc);
                    }
                } while (rounds--);

                const __m128i tempa1 = _mm_load_si128(prand);
                const __m128i tempa2 = _mm_mulhrs_epi16(acc, tempa1);
                const __m128i tempa3 = _mm_xor_si128(tempa1, tempa2);

                const __m128i tempa4 = _mm_load_si128(prandex);
                _mm_store_si128(prandex, tempa3);
                _mm_store_si128(prand, tempa4);
                break;
            }
            case 0x18:
            {
                const __m128i temp1 = _mm_load_si128(pbuf - (((selector & 1) << 1) - 1));
                const __m128i temp2 = _mm_load_si128(prand);
                const __m128i add1 = _mm_xor_si128(temp1, temp2);
                const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
                acc = _mm_xor_si128(clprod1, acc);

                const __m128i tempa1 = _mm_mulhrs_epi16(acc, temp2);
                const __m128i tempa2 = _mm_xor_si128(tempa1, temp2);

                const __m128i tempb3 = _mm_load_si128(prandex);
                _mm_store_si128(prandex, tempa2);
                _mm_store_si128(prand, tempb3);
                break;
            }
            case 0x1c:
            {
                const __m128i temp1 = _mm_load_si128(pbuf);
                const __m128i temp2 = _mm_load_si128(prandex);
                const __m128i add1 = _mm_xor_si128(temp1, temp2);
                const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
                acc = _mm_xor_si128(clprod1, acc);

                const __m128i tempa1 = _mm_mulhrs_epi16(acc, temp2);
                const __m128i tempa2 = _mm_xor_si128(tempa1, temp2);

                const __m128i tempa3 = _mm_load_si128(prand);
                _mm_store_si128(prand, tempa2);

                acc = _mm_xor_si128(tempa3, acc);

                const __m128i tempb1 = _mm_mulhrs_epi16(acc, tempa3);
                const __m128i tempb2 = _mm_xor_si128(tempb1, tempa3);
                _mm_store_si128(prandex, tempb2);
                break;
            }
        }
    }
    return acc;
}

// hashes 64 bytes only by doing a carryless multiplication and reduction of the repeated 64 byte sequence 16 times,
// returning a 64 bit hash value
uint64_t verusclhash(void * random, const unsigned char buf[64], uint64_t keyMask, __m128i **pMoveScratch) {
    __m128i  acc = __verusclmulwithoutreduction64alignedrepeat((__m128i *)random, (const __m128i *)buf, keyMask, pMoveScratch);
    acc = _mm_xor_si128(acc, lazyLengthHash(1024, 64));
    return precompReduction64(acc);
}

// hashes 64 bytes only by doing a carryless multiplication and reduction of the repeated 64 byte sequence 16 times,
// returning a 64 bit hash value
uint64_t verusclhash_sv2_1(void * random, const unsigned char buf[64], uint64_t keyMask, __m128i **pMoveScratch) {
    __m128i acc = __verusclmulwithoutreduction64alignedrepeat_sv2_1((__m128i *)random, (const __m128i *)buf, keyMask, pMoveScratch);
    acc = _mm_xor_si128(acc, lazyLengthHash(1024, 64));
    return precompReduction64(acc);
}

uint64_t verusclhash_sv2_2(void * random, const unsigned char buf[64], uint64_t keyMask, __m128i **pMoveScratch) {
    __m128i acc = __verusclmulwithoutreduction64alignedrepeat_sv2_2((__m128i *)random, (const __m128i *)buf, keyMask, pMoveScratch);
    acc = _mm_xor_si128(acc, lazyLengthHash(1024, 64));
    return precompReduction64(acc);
}

uint64_t verusclhash_sv2_3(void * random, const unsigned char buf[64], uint64_t keyMask, __m128i **pMoveScratch) {
    __m128i acc = __verusclmulwithoutreduction64alignedrepeat_sv2_3((__m128i *)random, (const __m128i *)buf, keyMask, pMoveScratch);
    acc = _mm_xor_si128(acc, lazyLengthHash(1024, 64));
    return precompReduction64(acc);
}

__m128i __verusclmulwithoutreduction64alignedrepeat_sv2_1(__m128i *randomsource, const __m128i buf[4], uint64_t keyMask, __m128i **pMoveScratch)
{
    const __m128i pbuf_copy[4] = {_mm_xor_si128(buf[0], buf[2]), _mm_xor_si128(buf[1], buf[3]), buf[2], buf[3]};
    const __m128i *pbuf;

    // divide key mask by 16 from bytes to __m128i
    keyMask >>= 4;

    // the random buffer must have at least 32 16 byte dwords after the keymask to work with this
    // algorithm. we take the value from the last element inside the keyMask + 2, as that will never
    // be used to xor into the accumulator before it is hashed with other values first
    __m128i acc = _mm_load_si128(randomsource + (keyMask + 2));

    for (int64_t i = 0; i < 32; i++)
    {
        const uint64_t selector = _mm_cvtsi128_si64(acc);

        // get two random locations in the key, which will be mutated and swapped
        __m128i *prand = randomsource + ((selector >> 5) & keyMask);
        __m128i *prandex = randomsource + ((selector >> 32) & keyMask);

        *(pMoveScratch++) = prand;
        *(pMoveScratch++) = prandex;

        // select random start and order of pbuf processing
        pbuf = pbuf_copy + (selector & 3);

        switch (selector & 0x1c)
        {
            case 0:
            {
                const __m128i temp1 = _mm_load_si128(prandex);
                const __m128i temp2 = _mm_load_si128(pbuf - (((selector & 1) << 1) - 1));
                const __m128i add1 = _mm_xor_si128(temp1, temp2);
                const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
                acc = _mm_xor_si128(clprod1, acc);

                const __m128i tempa1 = _mm_mulhrs_epi16(acc, temp1);
                const __m128i tempa2 = _mm_xor_si128(tempa1, temp1);

                const __m128i temp12 = _mm_load_si128(prand);
                _mm_store_si128(prand, tempa2);

                const __m128i temp22 = _mm_load_si128(pbuf);
                const __m128i add12 = _mm_xor_si128(temp12, temp22);
                const __m128i clprod12 = _mm_clmulepi64_si128(add12, add12, 0x10);
                acc = _mm_xor_si128(clprod12, acc);

                const __m128i tempb1 = _mm_mulhrs_epi16(acc, temp12);
                const __m128i tempb2 = _mm_xor_si128(tempb1, temp12);
                _mm_store_si128(prandex, tempb2);
                break;
            }
            case 4:
            {
                const __m128i temp1 = _mm_load_si128(prand);
                const __m128i temp2 = _mm_load_si128(pbuf);
                const __m128i add1 = _mm_xor_si128(temp1, temp2);
                const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
                acc = _mm_xor_si128(clprod1, acc);
                const __m128i clprod2 = _mm_clmulepi64_si128(temp2, temp2, 0x10);
                acc = _mm_xor_si128(clprod2, acc);

                const __m128i tempa1 = _mm_mulhrs_epi16(acc, temp1);
                const __m128i tempa2 = _mm_xor_si128(tempa1, temp1);

                const __m128i temp12 = _mm_load_si128(prandex);
                _mm_store_si128(prandex, tempa2);

                const __m128i temp22 = _mm_load_si128(pbuf - (((selector & 1) << 1) - 1));
                const __m128i add12 = _mm_xor_si128(temp12, temp22);
                acc = _mm_xor_si128(add12, acc);

                const __m128i tempb1 = _mm_mulhrs_epi16(acc, temp12);
                const __m128i tempb2 = _mm_xor_si128(tempb1, temp12);
                _mm_store_si128(prand, tempb2);
                break;
            }
            case 8:
            {
                const __m128i temp1 = _mm_load_si128(prandex);
                const __m128i temp2 = _mm_load_si128(pbuf);
                const __m128i add1 = _mm_xor_si128(temp1, temp2);
                acc = _mm_xor_si128(add1, acc);

                const __m128i tempa1 = _mm_mulhrs_epi16(acc, temp1);
                const __m128i tempa2 = _mm_xor_si128(tempa1, temp1);

                const __m128i temp12 = _mm_load_si128(prand);
                _mm_store_si128(prand, tempa2);

                const __m128i temp22 = _mm_load_si128(pbuf - (((selector & 1) << 1) - 1));
                const __m128i add12 = _mm_xor_si128(temp12, temp22);
                const __m128i clprod12 = _mm_clmulepi64_si128(add12, add12, 0x10);
                acc = _mm_xor_si128(clprod12, acc);
                const __m128i clprod22 = _mm_clmulepi64_si128(temp22, temp22, 0x10);
                acc = _mm_xor_si128(clprod22, acc);

                const __m128i tempb1 = _mm_mulhrs_epi16(acc, temp12);
                const __m128i tempb2 = _mm_xor_si128(tempb1, temp12);
                _mm_store_si128(prandex, tempb2);
                break;
            }
            case 0xc:
            {
                const __m128i temp1 = _mm_load_si128(prand);
                const __m128i temp2 = _mm_load_si128(pbuf - (((selector & 1) << 1) - 1));
                const __m128i add1 = _mm_xor_si128(temp1, temp2);

                // cannot be zero here
                const int32_t divisor = (uint32_t)selector;

                acc = _mm_xor_si128(add1, acc);

                const int64_t dividend = _mm_cvtsi128_si64(acc);
                const __m128i modulo = _mm_cvtsi32_si128(dividend % divisor);
                acc = _mm_xor_si128(modulo, acc);

                const __m128i tempa1 = _mm_mulhrs_epi16(acc, temp1);
                const __m128i tempa2 = _mm_xor_si128(tempa1, temp1);

                if (dividend & 1)
                {
                    const __m128i temp12 = _mm_load_si128(prandex);
                    _mm_store_si128(prandex, tempa2);

                    const __m128i temp22 = _mm_load_si128(pbuf);
                    const __m128i add12 = _mm_xor_si128(temp12, temp22);
                    const __m128i clprod12 = _mm_clmulepi64_si128(add12, add12, 0x10);
                    acc = _mm_xor_si128(clprod12, acc);
                    const __m128i clprod22 = _mm_clmulepi64_si128(temp22, temp22, 0x10);
                    acc = _mm_xor_si128(clprod22, acc);

                    const __m128i tempb1 = _mm_mulhrs_epi16(acc, temp12);
                    const __m128i tempb2 = _mm_xor_si128(tempb1, temp12);
                    _mm_store_si128(prand, tempb2);
                }
                else
                {
                    const __m128i tempb3 = _mm_load_si128(prandex);
                    _mm_store_si128(prandex, tempa2);
                    _mm_store_si128(prand, tempb3);
                }
                break;
            }
            case 0x10:
            {
                // a few AES operations
                const __m128i *rc = prand;
                __m128i tmp;

                __m128i temp1 = _mm_load_si128(pbuf - (((selector & 1) << 1) - 1));
                __m128i temp2 = _mm_load_si128(pbuf);

                AES2(temp1, temp2, 0);
                MIX2(temp1, temp2);

                AES2(temp1, temp2, 4);
                MIX2(temp1, temp2);

                AES2(temp1, temp2, 8);
                MIX2(temp1, temp2);

                acc = _mm_xor_si128(temp2, _mm_xor_si128(temp1, acc));

                const __m128i tempa1 = _mm_load_si128(prand);
                const __m128i tempa2 = _mm_mulhrs_epi16(acc, tempa1);
                const __m128i tempa3 = _mm_xor_si128(tempa1, tempa2);

                const __m128i tempa4 = _mm_load_si128(prandex);
                _mm_store_si128(prandex, tempa3);
                _mm_store_si128(prand, tempa4);
                break;
            }
            case 0x14:
            {
                // we'll just call this one the monkins loop, inspired by Chris - modified to cast to uint64_t on shift for more variability in the loop
                const __m128i *buftmp = pbuf - (((selector & 1) << 1) - 1);
                __m128i tmp; // used by MIX2

                uint64_t rounds = selector >> 61; // loop randomly between 1 and 8 times
                __m128i *rc = prand;
                uint64_t aesroundoffset = 0;
                __m128i onekey;

                do
                {
                    if (selector & (((uint64_t)0x10000000) << rounds))
                    {
                        onekey = _mm_load_si128(rc++);
                        const __m128i temp2 = _mm_load_si128(rounds & 1 ? pbuf : buftmp);
                        const __m128i add1 = _mm_xor_si128(onekey, temp2);
                        const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
                        acc = _mm_xor_si128(clprod1, acc);
                    }
                    else
                    {
                        onekey = _mm_load_si128(rc++);
                        __m128i temp2 = _mm_load_si128(rounds & 1 ? buftmp : pbuf);
                        AES2(onekey, temp2, aesroundoffset);
                        aesroundoffset += 4;
                        MIX2(onekey, temp2);
                        acc = _mm_xor_si128(onekey, acc);
                        acc = _mm_xor_si128(temp2, acc);
                    }
                } while (rounds--);

                const __m128i tempa1 = _mm_load_si128(prand);
                const __m128i tempa2 = _mm_mulhrs_epi16(acc, tempa1);
                const __m128i tempa3 = _mm_xor_si128(tempa1, tempa2);

                const __m128i tempa4 = _mm_load_si128(prandex);
                _mm_store_si128(prandex, tempa3);
                _mm_store_si128(prand, tempa4);
                break;
            }
            case 0x18:
            {
                const __m128i *buftmp = pbuf - (((selector & 1) << 1) - 1);
                __m128i tmp; // used by MIX2

                uint64_t rounds = selector >> 61; // loop randomly between 1 and 8 times
                __m128i *rc = prand;
                __m128i onekey;

                do
                {
                    if (selector & (((uint64_t)0x10000000) << rounds))
                    {
                        onekey = _mm_load_si128(rc++);
                        const __m128i temp2 = _mm_load_si128(rounds & 1 ? pbuf : buftmp);
                        const __m128i add1 = _mm_xor_si128(onekey, temp2);
                        // cannot be zero here, may be negative
                        const int32_t divisor = (uint32_t)selector;
                        const int64_t dividend = _mm_cvtsi128_si64(add1);
                        const __m128i modulo = _mm_cvtsi32_si128(dividend % divisor);
                        acc = _mm_xor_si128(modulo, acc);
                    }
                    else
                    {
                        onekey = _mm_load_si128(rc++);
                        __m128i temp2 = _mm_load_si128(rounds & 1 ? buftmp : pbuf);
                        const __m128i add1 = _mm_xor_si128(onekey, temp2);
                        const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
                        const __m128i clprod2 = _mm_mulhrs_epi16(acc, clprod1);
                        acc = _mm_xor_si128(clprod2, acc);
                    }
                } while (rounds--);

                const __m128i tempa3 = _mm_load_si128(prandex);
                const __m128i tempa4 = _mm_xor_si128(tempa3, acc);
                _mm_store_si128(prandex, tempa4);
                _mm_store_si128(prand, onekey);
                break;
            }
            case 0x1c:
            {
                const __m128i temp1 = _mm_load_si128(pbuf);
                const __m128i temp2 = _mm_load_si128(prandex);
                const __m128i add1 = _mm_xor_si128(temp1, temp2);
                const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
                acc = _mm_xor_si128(clprod1, acc);

                const __m128i tempa1 = _mm_mulhrs_epi16(acc, temp2);
                const __m128i tempa2 = _mm_xor_si128(tempa1, temp2);

                const __m128i tempa3 = _mm_load_si128(prand);
                _mm_store_si128(prand, tempa2);

                acc = _mm_xor_si128(tempa3, acc);

                const __m128i tempb1 = _mm_mulhrs_epi16(acc, tempa3);
                const __m128i tempb2 = _mm_xor_si128(tempb1, tempa3);
                _mm_store_si128(prandex, tempb2);
                break;
            }
        }
    }
    return acc;
}

static inline __m128i verusclhash_sv2_2_loop(__m128i *randomsource, const __m128i buf[4], uint64_t keyMask, __m128i **pMoveScratch, bool v2_3)
{
    const __m128i pbuf_copy[4] = {_mm_xor_si128(buf[0], buf[2]), _mm_xor_si128(buf[1], buf[3]), buf[2], buf[3]};
    const __m128i *pbuf;

    // divide key mask by 16 from bytes to __m128i
    keyMask >>= 4;

    // the random buffer must have at least 32 16 byte dwords after the keymask to work with this
    // algorithm. we take the value from the last element inside the keyMask + 2, as that will never
    // be used to xor into the accumulator before it is hashed with other values first
    __m128i acc = _mm_load_si128(randomsource + (keyMask + 2));

    for (int64_t i = 0; i < 32; i++)
    {
        const uint64_t selector = _mm_cvtsi128_si64(acc);

        // get two random locations in the key, which will be mutated and swapped
        __m128i *prand = randomsource + ((selector >> 5) & keyMask);
        __m128i *prandex = randomsource + ((selector >> 32) & keyMask);

        *(pMoveScratch++) = prand;
        *(pMoveScratch++) = prandex;

        // select random start and order of pbuf processing
        pbuf = pbuf_copy + (selector & 3);

        switch (selector & 0x1c)
        {
            case 0:
            {
                const __m128i temp1 = _mm_load_si128(prandex);
                const __m128i temp2 = _mm_load_si128(pbuf - (((selector & 1) << 1) - 1));
                const __m128i add1 = _mm_xor_si128(temp1, temp2);
                const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
                acc = _mm_xor_si128(clprod1, acc);

                const __m128i tempa1 = _mm_mulhrs_epi16(acc, temp1);
                const __m128i tempa2 = _mm_xor_si128(tempa1, temp1);

                const __m128i temp12 = _mm_load_si128(prand);
                _mm_store_si128(prand, tempa2);

                const __m128i temp22 = _mm_load_si128(pbuf);
                const __m128i add12 = _mm_xor_si128(temp12, temp22);
                const __m128i clprod12 = _mm_clmulepi64_si128(add12, add12, 0x10);
                acc = _mm_xor_si128(clprod12, acc);

                const __m128i tempb1 = _mm_mulhrs_epi16(acc, temp12);
                const __m128i tempb2 = _mm_xor_si128(tempb1, temp12);
                _mm_store_si128(prandex, tempb2);
                break;
            }
            case 4:
            {
                const __m128i temp1 = _mm_load_si128(prand);
                const __m128i temp2 = _mm_load_si128(pbuf);
                const __m128i add1 = _mm_xor_si128(temp1, temp2);
                const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
                acc = _mm_xor_si128(clprod1, acc);
                const __m128i clprod2 = _mm_clmulepi64_si128(temp2, temp2, 0x10);
                acc = _mm_xor_si128(clprod2, acc);

                const __m128i tempa1 = _mm_mulhrs_epi16(acc, temp1);
                const __m128i tempa2 = _mm_xor_si128(tempa1, temp1);

                const __m128i temp12 = _mm_load_si128(prandex);
                _mm_store_si128(prandex, tempa2);

                const __m128i temp22 = _mm_load_si128(pbuf - (((selector & 1) << 1) - 1));
                const __m128i add12 = _mm_xor_si128(temp12, temp22);
                acc = _mm_xor_si128(add12, acc);

                const __m128i tempb1 = _mm_mulhrs_epi16(acc, temp12);
                const __m128i tempb2 = _mm_xor_si128(tempb1, temp12);
                _mm_store_si128(prand, tempb2);
                break;
            }
            case 8:
            {
                const __m128i temp1 = _mm_load_si128(prandex);
                const __m128i temp2 = _mm_load_si128(pbuf);
                const __m128i add1 = _mm_xor_si128(temp1, temp2);
                acc = _mm_xor_si128(add1, acc);

                const __m128i tempa1 = _mm_mulhrs_epi16(acc, temp1);
                const __m128i tempa2 = _mm_xor_si128(tempa1, temp1);

                const __m128i temp12 = _mm_load_si128(prand);
                _mm_store_si128(prand, tempa2);

                const __m128i temp22 = _mm_load_si128(pbuf - (((selector & 1) << 1) - 1));
                const __m128i add12 = _mm_xor_si128(temp12, temp22);
                const __m128i clprod12 = _mm_clmulepi64_si128(add12, add12, 0x10);
                acc = _mm_xor_si128(clprod12, acc);
                const __m128i clprod22 = _mm_clmulepi64_si128(temp22, temp22, 0x10);
                acc = _mm_xor_si128(clprod22, acc);

                const __m128i tempb1 = _mm_mulhrs_epi16(acc, temp12);
                const __m128i tempb2 = _mm_xor_si128(tempb1, temp12);
                _mm_store_si128(prandex, tempb2);
                break;
            }
            case 0xc:
            {
                const __m128i temp1 = _mm_load_si128(prand);
                const __m128i temp2 = _mm_load_si128(pbuf - (((selector & 1) << 1) - 1));
                const __m128i add1 = _mm_xor_si128(temp1, temp2);

                // cannot be zero here
                const int32_t divisor = (uint32_t)selector;

                acc = _mm_xor_si128(add1, acc);

                const int64_t dividend = _mm_cvtsi128_si64(acc);
                const __m128i modulo = _mm_cvtsi32_si128(dividend % divisor);
                acc = _mm_xor_si128(modulo, acc);

                const __m128i tempa1 = _mm_mulhrs_epi16(acc, temp1);
                const __m128i tempa2 = _mm_xor_si128(tempa1, temp1);

                if (dividend & 1)
                {
                    const __m128i temp12 = _mm_load_si128(prandex);
                    _mm_store_si128(prandex, tempa2);

                    const __m128i temp22 = _mm_load_si128(pbuf);
                    const __m128i add12 = _mm_xor_si128(temp12, temp22);
                    const __m128i clprod12 = _mm_clmulepi64_si128(add12, add12, 0x10);
                    acc = _mm_xor_si128(clprod12, acc);
                    const __m128i clprod22 = _mm_clmulepi64_si128(temp22, temp22, 0x10);
                    acc = _mm_xor_si128(clprod22, acc);

                    const __m128i tempb1 = _mm_mulhrs_epi16(acc, temp12);
                    const __m128i tempb2 = _mm_xor_si128(tempb1, temp12);
                    _mm_store_si128(prand, tempb2);
                }
                else
                {
                    const __m128i tempb3 = _mm_load_si128(prandex);
                    _mm_store_si128(prandex, tempa2);
                    _mm_store_si128(prand, tempb3);
                    const __m128i tempb4 = _mm_load_si128(pbuf);
                    acc = _mm_xor_si128(tempb4, acc);
                }
                break;
            }
            case 0x10:
            {
                // a few AES operations
                const __m128i *rc = prand;
                __m128i tmp;

                __m128i temp1 = _mm_load_si128(pbuf - (((selector & 1) << 1) - 1));
                __m128i temp2 = _mm_load_si128(pbuf);

                AES2(temp1, temp2, 0);
                MIX2(temp1, temp2);

                AES2(temp1, temp2, 4);
                MIX2(temp1, temp2);

                AES2(temp1, temp2, 8);
                MIX2(temp1, temp2);

                acc = _mm_xor_si128(temp2, _mm_xor_si128(temp1, acc));

                const __m128i tempa1 = _mm_load_si128(prand);
                const __m128i tempa2 = _mm_mulhrs_epi16(acc, tempa1);
                const __m128i tempa3 = _mm_xor_si128(tempa1, tempa2);

                const __m128i tempa4 = _mm_load_si128(prandex);
                _mm_store_si128(prandex, tempa3);
                _mm_store_si128(prand, tempa4);
                break;
            }
            case 0x14:
            {
                // we'll just call this one the monkins loop, inspired by Chris - modified to cast to uint64_t on shift for more variability in the loop
                const __m128i *buftmp = pbuf - (((selector & 1) << 1) - 1);
                __m128i tmp; // used by MIX2

                uint64_t rounds = selector >> 61; // loop randomly between 1 and 8 times
                __m128i *rc = prand;
                uint64_t aesroundoffset = 0;
                __m128i onekey;

                do
                {
                    if (selector & (((uint64_t)0x10000000) << rounds))
                    {
                        onekey = _mm_load_si128(rc++);
                        const __m128i temp2 = _mm_load_si128(rounds & 1 ? pbuf : buftmp);
                        const __m128i add1 = _mm_xor_si128(onekey, temp2);
                        const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
                        acc = _mm_xor_si128(clprod1, acc);
                    }
                    else
                    {
                        onekey = _mm_load_si128(rc++);
                        __m128i temp2 = _mm_load_si128(rounds & 1 ? buftmp : pbuf);
                        AES2(onekey, temp2, aesroundoffset);
                        aesroundoffset += 4;
                        MIX2(onekey, temp2);
                        acc = _mm_xor_si128(onekey, acc);
                        acc = _mm_xor_si128(temp2, acc);
                    }
                } while (rounds--);

                const __m128i tempa1 = _mm_load_si128(prand);
                const __m128i tempa2 = _mm_mulhrs_epi16(acc, tempa1);
                const __m128i tempa3 = _mm_xor_si128(tempa1, tempa2);

                const __m128i tempa4 = _mm_load_si128(prandex);
                _mm_store_si128(prandex, tempa3);
                _mm_store_si128(prand, tempa4);
                break;
            }
            case 0x18:
            {
                const __m128i *buftmp = pbuf - (((selector & 1) << 1) - 1);
                __m128i tmp; // used by MIX2

                uint64_t rounds = selector >> 61; // loop randomly between 1 and 8 times
                __m128i *rc = prand;
                __m128i onekey;

                do
                {
                    if (selector & (((uint64_t)0x10000000) << rounds))
                    {
                        onekey = _mm_load_si128(rc++);
                        const __m128i temp2 = _mm_load_si128(rounds & 1 ? pbuf : buftmp);
                        onekey = _mm_xor_si128(onekey, temp2);
                        // cannot be zero here, may be negative
                        const int32_t divisor = (uint32_t)selector;
                        const int64_t dividend = _mm_cvtsi128_si64(onekey);
                        const __m128i modulo = _mm_cvtsi32_si128(dividend % divisor);
                        acc = _mm_xor_si128(modulo, acc);
                    }
                    else
                    {
                        onekey = _mm_load_si128(rc++);
                        __m128i temp2 = _mm_load_si128(rounds & 1 ? buftmp : pbuf);
                        const __m128i add1 = _mm_xor_si128(onekey, temp2);
                        onekey = _mm_clmulepi64_si128(add1, add1, 0x10);
                        const __m128i clprod2 = _mm_mulhrs_epi16(acc, onekey);
                        acc = _mm_xor_si128(clprod2, acc);
                    }
                } while (rounds--);

                const __m128i tempa3 = _mm_load_si128(prandex);
                const __m128i tempa4 = _mm_xor_si128(tempa3, acc);

                _mm_store_si128(prandex, onekey);
                _mm_store_si128(prand, tempa4);
                break;
            }
            case 0x1c:
            {
                const __m128i temp1 = _mm_load_si128(pbuf);
                const __m128i temp2 = _mm_load_si128(prandex);
                const __m128i add1 = _mm_xor_si128(temp1, temp2);
                const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
                acc = _mm_xor_si128(clprod1, acc);

                const __m128i tempa1 = _mm_mulhrs_epi16(acc, temp2);
                const __m128i tempa2 = _mm_xor_si128(tempa1, temp2);

                const __m128i tempa3 = _mm_load_si128(prand);
                _mm_store_si128(prand, tempa2);

                acc = _mm_xor_si128(tempa3, acc);
                const __m128i temp4 = _mm_load_si128(pbuf - (((selector & 1) << 1) - 1));
                acc = _mm_xor_si128(temp4,acc);
                const __m128i tempb1 = _mm_mulhrs_epi16(acc, tempa3);
                const __m128i tempb2 = _mm_xor_si128(tempb1, tempa3);
                _mm_store_si128(prandex, tempb2);
                break;
            }
        }

        if (v2_3)
        {
            // every case passes through here, so acc always changes. all four buffer lanes (including the
            // nonce lanes [2..3]) feed the two clmuls, with the two key blocks just written at prand and prandex as the round key
            const uint64_t pi = selector & 3;
            const __m128i p = _mm_load_si128(pbuf_copy + pi);
            const __m128i q = _mm_load_si128(pbuf_copy + (pi ^ 1));
            const __m128i px = _mm_load_si128(pbuf_copy + (pi ^ 2));
            const __m128i qx = _mm_load_si128(pbuf_copy + (pi ^ 3));
            const __m128i rcst = _mm_set_epi64x(-1, i + 1);

            // with the two key blocks just written at prand and prandex as the round key
            const __m128i addp = _mm_xor_si128(_mm_xor_si128(p, qx), _mm_xor_si128(_mm_load_si128(prand), _mm_load_si128(prandex)));
            const __m128i clp = _mm_clmulepi64_si128(addp, addp, 0x10);
            const __m128i p2 = _mm_xor_si128(_mm_xor_si128(p, clp), rcst);

            const __m128i addq = _mm_xor_si128(_mm_xor_si128(q, px), p2);
            const __m128i clq = _mm_clmulepi64_si128(addq, addq, 0x10);

            acc = _mm_xor_si128(acc, _mm_xor_si128(_mm_xor_si128(clp, clq), rcst));
        }
    }
    return acc;
}

__m128i __verusclmulwithoutreduction64alignedrepeat_sv2_2(__m128i *randomsource, const __m128i buf[4], uint64_t keyMask, __m128i **pMoveScratch)
{
    return verusclhash_sv2_2_loop(randomsource, buf, keyMask, pMoveScratch, false);
}

__m128i __verusclmulwithoutreduction64alignedrepeat_sv2_3(__m128i *randomsource, const __m128i buf[4], uint64_t keyMask, __m128i **pMoveScratch)
{
    return verusclhash_sv2_2_loop(randomsource, buf, keyMask, pMoveScratch, true);
}

enum
{
    VERUS_MINE_LANES = 64,
    VERUS_MINE_ROUNDS = 32,
    VERUS_MINE_CLASSES = 10,
    VERUS_MINE_IDLE = 0xff
};

struct verus_lane_operands
{
    __m128i buf;
    __m128i pairBuf;
    __m128i mixFirst;
    __m128i mixSecond;
};

struct alignas(64) verus_mine_lanes
{
    verus_lane_operands operands[VERUS_MINE_LANES][4];
    __m128i acc[VERUS_MINE_LANES];
    unsigned char buf[VERUS_MINE_LANES][64];
    uint32_t touched[VERUS_MINE_LANES][2 * VERUS_MINE_ROUNDS];
    unsigned char *laneKey[VERUS_MINE_LANES];
    unsigned char nextClass[VERUS_MINE_LANES];
    unsigned char seed[32];
    uint64_t keySize;
    uint32_t keyedLanes;
};

struct verus_lane_step
{
    __m128i acc;
    __m128i rand;
    __m128i randex;
    __m128i buf;
    __m128i pairBuf;
    __m128i *prand;
    __m128i *prandex;
    uint64_t selector;
};

static inline __attribute__((always_inline)) uint64_t lanekeybytes(uint64_t keySize)
{
    return (keySize + 127) & ~static_cast<uint64_t>(63);
}

static verus_mine_lanes *minelanes(uint64_t keySize)
{
    void *buffer = verusclhasher_lanes.get();
    verus_mine_lanes *lanes = reinterpret_cast<verus_mine_lanes *>((reinterpret_cast<uintptr_t>(buffer) + 63) & ~static_cast<uintptr_t>(63));
    if (buffer && lanes->keySize == keySize)
    {
        return lanes;
    }
    buffer = alloc_aligned_buffer(sizeof(verus_mine_lanes) + VERUS_MINE_LANES * lanekeybytes(keySize) + 64);
    verusclhasher_lanes.reset(buffer);
    if (!buffer)
    {
        return nullptr;
    }
    lanes = reinterpret_cast<verus_mine_lanes *>((reinterpret_cast<uintptr_t>(buffer) + 63) & ~static_cast<uintptr_t>(63));
    lanes->keySize = keySize;
    lanes->keyedLanes = 0;
    return lanes;
}

static inline __attribute__((always_inline)) unsigned char mineclass(uint64_t selector)
{
    static const unsigned char classes[64] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4, 4, 4, 5, 8, 5, 8, 5, 8, 5, 8, 6, 9, 6, 9, 6, 9, 6, 9, 7, 7, 7, 7, 7, 7, 7, 7};
    return classes[((selector << 1) | (selector >> 63)) & 0x39];
}

static inline __attribute__((always_inline)) uint64_t classlanes(const unsigned char *nextClass, int minedClass)
{
    const __m128i wanted = _mm_set1_epi8(static_cast<char>(minedClass));
    uint64_t lanes = 0;
    for (int i = 0; i < VERUS_MINE_LANES; i += 16)
    {
        const __m128i classes = _mm_load_si128(reinterpret_cast<const __m128i *>(nextClass + i));
        lanes |= static_cast<uint64_t>(static_cast<uint32_t>(_mm_movemask_epi8(_mm_cmpeq_epi8(classes, wanted)))) << i;
    }
    return lanes;
}

#if defined(__aarch64__)
static inline __attribute__((always_inline)) void laneclasses(const unsigned char *nextClass, uint64_t *pending)
{
    static const uint8_t laneBits[16] = {1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128};
    const uint8x16_t bits = vld1q_u8(laneBits);
    const uint8x16_t classes[4] = {vld1q_u8(nextClass), vld1q_u8(nextClass + 16), vld1q_u8(nextClass + 32), vld1q_u8(nextClass + 48)};
    uint64_t plane[4];
    for (int i = 0; i < 4; i++)
    {
        const uint8x16_t wanted = vdupq_n_u8(static_cast<uint8_t>(1 << i));
        const uint8x16_t low = vpaddq_u8(vandq_u8(vtstq_u8(classes[0], wanted), bits), vandq_u8(vtstq_u8(classes[1], wanted), bits));
        const uint8x16_t high = vpaddq_u8(vandq_u8(vtstq_u8(classes[2], wanted), bits), vandq_u8(vtstq_u8(classes[3], wanted), bits));
        const uint8x16_t nibbles = vpaddq_u8(low, high);
        plane[i] = vgetq_lane_u64(vreinterpretq_u64_u8(vpaddq_u8(nibbles, nibbles)), 0);
    }
    const uint64_t low2[4] = {~(plane[0] | plane[1]), plane[0] & ~plane[1], ~plane[0] & plane[1], plane[0] & plane[1]};
    const uint64_t high2[3] = {~(plane[2] | plane[3]), plane[2] & ~plane[3], ~plane[2] & plane[3]};
    for (int i = 0; i < VERUS_MINE_CLASSES; i++)
    {
        pending[i] = low2[i & 3] & high2[i >> 2];
    }
}

static inline __attribute__((always_inline)) __m128i lanemulhrs(__m128i a, __m128i b)
{
    const int16x8_t x = vreinterpretq_s16_s64(a);
    const int16x8_t y = vreinterpretq_s16_s64(b);
    const uint16x8_t wraps = vceqq_s16(vmaxq_s16(x, y), vdupq_n_s16(INT16_MIN));
    return vreinterpretq_s64_s16(vsubq_s16(vqrdmulhq_s16(x, y), vreinterpretq_s16_u16(wraps)));
}
#else
#define lanemulhrs _mm_mulhrs_epi16
#endif

static inline __attribute__((always_inline)) __m128i selectbits(__m128i whenClear, __m128i whenSet, uint64_t bit)
{
    const __m128i mask = _mm_set1_epi64x(-static_cast<int64_t>(bit));
    return _mm_xor_si128(whenClear, _mm_and_si128(_mm_xor_si128(whenClear, whenSet), mask));
}

static inline __attribute__((always_inline)) int32_t signedremainder(int64_t dividend, uint64_t divisorSize, uint64_t reciprocal)
{
    const uint64_t sign = static_cast<uint64_t>(dividend >> 63);
    const uint64_t dividendSize = (static_cast<uint64_t>(dividend) ^ sign) - sign;
    const uint64_t quotient = static_cast<uint64_t>((static_cast<unsigned __int128>(dividendSize) * reciprocal) >> 64);
    uint64_t remainder = dividendSize - quotient * divisorSize;
    remainder -= divisorSize & (0 - static_cast<uint64_t>(remainder >= divisorSize));
    return static_cast<int32_t>((remainder ^ sign) - sign);
}

static inline __attribute__((always_inline)) verus_lane_step beginlanestep(verus_mine_lanes *lanes, __m128i *laneKey, uint32_t lane, uint32_t round, uint64_t keyMask)
{
    verus_lane_step step;
    step.acc = _mm_load_si128(lanes->acc + lane);
    memcpy(&step.selector, lanes->acc + lane, sizeof(step.selector));
    const uint64_t randOffset = (step.selector >> 1) & (keyMask << 4);
    const uint64_t randexOffset = (step.selector >> 28) & (keyMask << 4);
    const uint64_t offsets = randOffset | (randexOffset << 32);
    memcpy(&lanes->touched[lane][2 * round], &offsets, sizeof(offsets));
    step.prand = reinterpret_cast<__m128i *>(reinterpret_cast<unsigned char *>(laneKey) + randOffset);
    step.prandex = reinterpret_cast<__m128i *>(reinterpret_cast<unsigned char *>(laneKey) + randexOffset);
    step.rand = _mm_load_si128(step.prand);
    step.randex = _mm_load_si128(step.prandex);
    const verus_lane_operands &operands = lanes->operands[lane][step.selector & 3];
    step.buf = operands.buf;
    step.pairBuf = operands.pairBuf;
    return step;
}

static inline __attribute__((always_inline)) void finishlanestep(verus_mine_lanes *lanes, uint32_t lane, uint32_t round, const verus_lane_step &step, bool v2_3)
{
    __m128i acc = step.acc;
    if (v2_3)
    {
        const verus_lane_operands &operands = lanes->operands[lane][step.selector & 3];
        const __m128i rcst = _mm_set_epi64x(-1, static_cast<int64_t>(round) + 1);
        __m128i written = _mm_setzero_si128();
        if (__builtin_expect(step.prand != step.prandex, 1))
            written = _mm_xor_si128(step.rand, step.randex);
        const __m128i addp = _mm_xor_si128(operands.mixFirst, written);
        const __m128i clp = _mm_xor_si128(_mm_clmulepi64_si128(addp, addp, 0x10), rcst);
        const __m128i addq = _mm_xor_si128(operands.mixSecond, clp);
        const __m128i clq = _mm_clmulepi64_si128(addq, addq, 0x10);
        acc = _mm_xor_si128(acc, _mm_xor_si128(clp, clq));
    }
    _mm_store_si128(lanes->acc + lane, acc);
    lanes->nextClass[lane] = mineclass(_mm_cvtsi128_si64(acc));
}

static inline __attribute__((always_inline)) void minecase00(verus_lane_step &step)
{
    const __m128i add1 = _mm_xor_si128(step.randex, step.pairBuf);
    const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
    __m128i acc = _mm_xor_si128(clprod1, step.acc);
    const __m128i newRand = _mm_xor_si128(lanemulhrs(acc, step.randex), step.randex);
    _mm_store_si128(step.prand, newRand);

    const __m128i add12 = _mm_xor_si128(step.rand, step.buf);
    const __m128i clprod12 = _mm_clmulepi64_si128(add12, add12, 0x10);
    acc = _mm_xor_si128(clprod12, acc);
    const __m128i newRandex = _mm_xor_si128(lanemulhrs(acc, step.rand), step.rand);
    _mm_store_si128(step.prandex, newRandex);

    step.acc = acc;
    step.rand = newRand;
    step.randex = newRandex;
}

static inline __attribute__((always_inline)) void minecase04(verus_lane_step &step)
{
    const __m128i add1 = _mm_xor_si128(step.rand, step.buf);
    const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
    __m128i acc = _mm_xor_si128(clprod1, step.acc);
    const __m128i clprod2 = _mm_clmulepi64_si128(step.buf, step.buf, 0x10);
    acc = _mm_xor_si128(clprod2, acc);
    const __m128i newRandex = _mm_xor_si128(lanemulhrs(acc, step.rand), step.rand);
    _mm_store_si128(step.prandex, newRandex);

    const __m128i add12 = _mm_xor_si128(step.randex, step.pairBuf);
    acc = _mm_xor_si128(add12, acc);
    const __m128i newRand = _mm_xor_si128(lanemulhrs(acc, step.randex), step.randex);
    _mm_store_si128(step.prand, newRand);

    step.acc = acc;
    step.rand = newRand;
    step.randex = newRandex;
}

static inline __attribute__((always_inline)) void minecase08(verus_lane_step &step)
{
    const __m128i add1 = _mm_xor_si128(step.randex, step.buf);
    __m128i acc = _mm_xor_si128(add1, step.acc);
    const __m128i newRand = _mm_xor_si128(lanemulhrs(acc, step.randex), step.randex);
    _mm_store_si128(step.prand, newRand);

    const __m128i add12 = _mm_xor_si128(step.rand, step.pairBuf);
    const __m128i clprod12 = _mm_clmulepi64_si128(add12, add12, 0x10);
    acc = _mm_xor_si128(clprod12, acc);
    const __m128i clprod22 = _mm_clmulepi64_si128(step.pairBuf, step.pairBuf, 0x10);
    acc = _mm_xor_si128(clprod22, acc);
    const __m128i newRandex = _mm_xor_si128(lanemulhrs(acc, step.rand), step.rand);
    _mm_store_si128(step.prandex, newRandex);

    step.acc = acc;
    step.rand = newRand;
    step.randex = newRandex;
}

static inline __attribute__((always_inline)) void minecase0c(verus_lane_step &step)
{
    const __m128i add1 = _mm_xor_si128(step.rand, step.pairBuf);
    const int32_t divisor = static_cast<uint32_t>(step.selector);
    __m128i acc = _mm_xor_si128(add1, step.acc);
    const int64_t dividend = _mm_cvtsi128_si64(acc);
    const __m128i modulo = _mm_cvtsi32_si128(dividend % divisor);
    acc = _mm_xor_si128(modulo, acc);
    const __m128i newRandex = _mm_xor_si128(lanemulhrs(acc, step.rand), step.rand);
    _mm_store_si128(step.prandex, newRandex);

    const __m128i add12 = _mm_xor_si128(step.randex, step.buf);
    const __m128i clprod12 = _mm_clmulepi64_si128(add12, add12, 0x10);
    const __m128i clprod22 = _mm_clmulepi64_si128(step.buf, step.buf, 0x10);
    const __m128i oddAcc = _mm_xor_si128(clprod22, _mm_xor_si128(clprod12, acc));
    const __m128i oddRand = _mm_xor_si128(lanemulhrs(oddAcc, step.randex), step.randex);
    const __m128i evenAcc = _mm_xor_si128(step.buf, acc);
    const __m128i newRand = selectbits(step.randex, oddRand, dividend & 1);
    _mm_store_si128(step.prand, newRand);

    step.acc = selectbits(evenAcc, oddAcc, dividend & 1);
    step.rand = newRand;
    step.randex = newRandex;
}

static inline __attribute__((always_inline)) void minecase10(verus_lane_step &step)
{
    const __m128i *rc = step.prand;
    __m128i tmp;
    __m128i temp1 = step.pairBuf;
    __m128i temp2 = step.buf;

    AES2(temp1, temp2, 0);
    MIX2(temp1, temp2);

    AES2(temp1, temp2, 4);
    MIX2(temp1, temp2);

    AES2(temp1, temp2, 8);
    MIX2(temp1, temp2);

    const __m128i acc = _mm_xor_si128(temp2, _mm_xor_si128(temp1, step.acc));
    const __m128i newRandex = _mm_xor_si128(step.rand, lanemulhrs(acc, step.rand));
    _mm_store_si128(step.prandex, newRandex);
    _mm_store_si128(step.prand, step.randex);

    step.acc = acc;
    step.rand = step.randex;
    step.randex = newRandex;
}

static inline __attribute__((always_inline)) __m128i selectorbit(__m128i selector, int bit)
{
    return _mm_cmpgt_epi64(_mm_setzero_si128(), _mm_slli_epi64(selector, 63 - bit));
}

static inline __attribute__((always_inline)) __m128i roundsatleast(__m128i selector, int round)
{
    return _mm_cmpgt_epi64(_mm_srli_epi64(selector, 61), _mm_set1_epi64x(round - 1));
}

static inline __attribute__((always_inline)) __m128i choose(__m128i whenClear, __m128i whenSet, __m128i mask)
{
    return _mm_xor_si128(whenClear, _mm_and_si128(_mm_xor_si128(whenClear, whenSet), mask));
}

#if !defined(__clang__) && !defined(__arm__) && !defined(__aarch64__)
static inline __attribute__((always_inline)) __m128i choosesign(__m128i whenClear, __m128i whenSet, __m128i sign)
{
    return _mm_castpd_si128(_mm_blendv_pd(_mm_castsi128_pd(whenClear), _mm_castsi128_pd(whenSet), _mm_castsi128_pd(sign)));
}

static inline __attribute__((always_inline)) __m128i choosebit(__m128i whenClear, __m128i whenSet, __m128i selector, int bit)
{
    return choosesign(whenClear, whenSet, _mm_slli_epi64(selector, 63 - bit));
}

static inline __attribute__((always_inline)) __m128i chooseifround(__m128i whenClear, __m128i whenSet, __m128i selector, int round)
{
    return choosesign(whenClear, whenSet, _mm_sub_epi64(_mm_set1_epi64x(round - 1), _mm_srli_epi64(selector, 61)));
}
#else
static inline __attribute__((always_inline)) __m128i choosebit(__m128i whenClear, __m128i whenSet, __m128i selector, int bit)
{
    return choose(whenClear, whenSet, selectorbit(selector, bit));
}

static inline __attribute__((always_inline)) __m128i chooseifround(__m128i whenClear, __m128i whenSet, __m128i selector, int round)
{
    return choose(whenClear, whenSet, roundsatleast(selector, round));
}
#endif

static inline __attribute__((always_inline)) void aesclmulround(verus_lane_step &step, const __m128i *&roundKey, uint64_t &aesRoundOffset, uint64_t round, uint64_t active)
{
    const uint64_t clmul = (step.selector >> (28 + round)) & 1;
    const __m128i onekey = _mm_load_si128(roundKey);
    roundKey += active;

    const __m128i add1 = _mm_xor_si128(onekey, round & 1 ? step.buf : step.pairBuf);
    const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);

    __m128i temp1 = _mm_aesenc_si128(onekey, roundKey[aesRoundOffset]);
    __m128i temp2 = _mm_aesenc_si128(round & 1 ? step.pairBuf : step.buf, roundKey[aesRoundOffset + 1]);
    temp1 = _mm_aesenc_si128(temp1, roundKey[aesRoundOffset + 2]);
    temp2 = _mm_aesenc_si128(temp2, roundKey[aesRoundOffset + 3]);
    const __m128i mixed = _mm_xor_si128(_mm_unpacklo_epi32(temp1, temp2), _mm_unpackhi_epi32(temp1, temp2));

    const __m128i selector = _mm_set1_epi64x(static_cast<int64_t>(step.selector));
    __m128i chosen = choosebit(mixed, clprod1, selector, 28 + static_cast<int>(round));
    if (!(__builtin_constant_p(active) && active))
        chosen = chooseifround(_mm_setzero_si128(), chosen, selector, static_cast<int>(round));
    step.acc = _mm_xor_si128(step.acc, chosen);
    aesRoundOffset += ((clmul ^ 1) & active) << 2;
}

static inline __attribute__((always_inline)) void minecase14(verus_lane_step &step, bool manyRounds)
{
    const uint64_t rounds = step.selector >> 61;
    const __m128i *roundKey = step.prand;
    uint64_t aesRoundOffset = 0;

    if (manyRounds)
    {
        aesclmulround(step, roundKey, aesRoundOffset, 7, rounds >= 7);
        aesclmulround(step, roundKey, aesRoundOffset, 6, rounds >= 6);
        aesclmulround(step, roundKey, aesRoundOffset, 5, rounds >= 5);
        aesclmulround(step, roundKey, aesRoundOffset, 4, 1);
        aesclmulround(step, roundKey, aesRoundOffset, 3, 1);
        aesclmulround(step, roundKey, aesRoundOffset, 2, 1);
        aesclmulround(step, roundKey, aesRoundOffset, 1, 1);
    }
    else
    {
        aesclmulround(step, roundKey, aesRoundOffset, 3, rounds >= 3);
        aesclmulround(step, roundKey, aesRoundOffset, 2, rounds >= 2);
        aesclmulround(step, roundKey, aesRoundOffset, 1, rounds >= 1);
    }
    aesclmulround(step, roundKey, aesRoundOffset, 0, 1);

    const __m128i newRandex = _mm_xor_si128(step.rand, lanemulhrs(step.acc, step.rand));
    _mm_store_si128(step.prandex, newRandex);
    _mm_store_si128(step.prand, step.randex);

    step.rand = step.randex;
    step.randex = newRandex;
}

static inline __attribute__((always_inline)) void minecase14few(verus_lane_step &step)
{
    minecase14(step, false);
}

static inline __attribute__((always_inline)) void minecase14many(verus_lane_step &step)
{
    minecase14(step, true);
}

static inline __attribute__((always_inline)) void moduloclmulround(verus_lane_step &step, const __m128i *&roundKey, __m128i &onekey, uint64_t divisorSize, uint64_t reciprocal, uint64_t round, uint64_t active)
{
    const uint64_t modulo = (step.selector >> (28 + round)) & 1;
    const __m128i key = _mm_load_si128(roundKey);
    roundKey += active;

    const __m128i dividendKey = _mm_xor_si128(key, round & 1 ? step.buf : step.pairBuf);
    const __m128i remainder = _mm_cvtsi32_si128(signedremainder(_mm_cvtsi128_si64(dividendKey), divisorSize, reciprocal));

    const __m128i add1 = _mm_xor_si128(key, round & 1 ? step.pairBuf : step.buf);
    const __m128i clmulKey = _mm_clmulepi64_si128(add1, add1, 0x10);
    const __m128i clprod2 = lanemulhrs(step.acc, clmulKey);

    const __m128i selector = _mm_set1_epi64x(static_cast<int64_t>(step.selector));
    __m128i picked = choosebit(clprod2, remainder, selector, 28 + static_cast<int>(round));
    const __m128i pickedKey = choosebit(clmulKey, dividendKey, selector, 28 + static_cast<int>(round));
    if (__builtin_constant_p(active) && active)
    {
        onekey = pickedKey;
    }
    else
    {
        picked = chooseifround(_mm_setzero_si128(), picked, selector, static_cast<int>(round));
        onekey = chooseifround(onekey, pickedKey, selector, static_cast<int>(round));
    }
    step.acc = _mm_xor_si128(step.acc, picked);
}

static inline __attribute__((always_inline)) void minecase18(verus_lane_step &step, bool manyRounds)
{
    const uint64_t rounds = step.selector >> 61;
    const int64_t divisor = static_cast<int32_t>(static_cast<uint32_t>(step.selector));
    const uint64_t divisorSign = static_cast<uint64_t>(divisor >> 63);
    const uint64_t divisorSize = (static_cast<uint64_t>(divisor) ^ divisorSign) - divisorSign;
    const uint64_t reciprocal = ~static_cast<uint64_t>(0) / divisorSize;
    const __m128i *roundKey = step.prand;
    __m128i onekey = _mm_setzero_si128();

    if (manyRounds)
    {
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 7, rounds >= 7);
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 6, rounds >= 6);
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 5, rounds >= 5);
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 4, 1);
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 3, 1);
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 2, 1);
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 1, 1);
    }
    else
    {
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 3, rounds >= 3);
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 2, rounds >= 2);
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 1, rounds >= 1);
    }
    moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 0, 1);

    const __m128i newRand = _mm_xor_si128(step.randex, step.acc);
    _mm_store_si128(step.prandex, onekey);
    _mm_store_si128(step.prand, newRand);

    step.rand = newRand;
    step.randex = onekey;
}

static inline __attribute__((always_inline)) void minecase18few(verus_lane_step &step)
{
    minecase18(step, false);
}

static inline __attribute__((always_inline)) void minecase18many(verus_lane_step &step)
{
    minecase18(step, true);
}

static inline __attribute__((always_inline)) void minecase1c(verus_lane_step &step)
{
    const __m128i add1 = _mm_xor_si128(step.buf, step.randex);
    const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
    __m128i acc = _mm_xor_si128(clprod1, step.acc);
    const __m128i newRand = _mm_xor_si128(lanemulhrs(acc, step.randex), step.randex);
    _mm_store_si128(step.prand, newRand);

    acc = _mm_xor_si128(step.rand, acc);
    acc = _mm_xor_si128(step.pairBuf, acc);
    const __m128i newRandex = _mm_xor_si128(lanemulhrs(acc, step.rand), step.rand);
    _mm_store_si128(step.prandex, newRandex);

    step.acc = acc;
    step.rand = newRand;
    step.randex = newRandex;
}

template <void (*MineCase)(verus_lane_step &)>
static inline __attribute__((always_inline)) void minelaneclass(verus_mine_lanes *lanes, uint64_t pending, uint32_t round, uint64_t keyMask, bool v2_3)
{
    for (; pending; pending &= pending - 1)
    {
        const uint32_t lane = static_cast<uint32_t>(__builtin_ctzll(pending));
        verus_lane_step step = beginlanestep(lanes, reinterpret_cast<__m128i *>(lanes->laneKey[lane]), lane, round, keyMask);
        MineCase(step);
        finishlanestep(lanes, lane, round, step, v2_3);
    }
}

static inline __attribute__((always_inline)) bool abovetarget(const unsigned char *hash, const unsigned char *target)
{
    uint64_t compResult[4], compTarget[4];
    memcpy(compResult, hash, sizeof(compResult));
    memcpy(compTarget, target, sizeof(compTarget));
    return compResult[3] > compTarget[3] || (compResult[3] == compTarget[3] && compResult[2] > compTarget[2]) ||
           (compResult[3] == compTarget[3] && compResult[2] == compTarget[2] && compResult[1] > compTarget[1]) ||
           (compResult[3] == compTarget[3] && compResult[2] == compTarget[2] && compResult[1] == compTarget[1] && compResult[0] > compTarget[0]);
}

static inline __attribute__((always_inline)) bool minelanegroups(CVerusHashV2 &vh, verus_mine_lanes *lanes, unsigned char *finalHash, const unsigned char *target, uint64_t start, uint64_t *count, bool v2_3)
{
    verusclhasher &vclh = vh.vclh;
    u128 *hashKey = minekey(vh);
    verusclhash_descr *pdesc = static_cast<verusclhash_descr *>(verusclhasher_descr.get());
    const uint64_t keySize = pdesc->keySizeInBytes;
    const uint64_t keyMask = vclh.keyMask >> 4;
    const uint64_t laneKeyBytes = lanekeybytes(keySize);
    unsigned char *laneKeys = reinterpret_cast<unsigned char *>(lanes) + sizeof(verus_mine_lanes);
    unsigned char *curBuf = vh.CurBuffer();

    if (!lanes->keyedLanes || memcmp(lanes->seed, pdesc->seed.begin(), sizeof(lanes->seed)) != 0)
    {
        memcpy(lanes->seed, pdesc->seed.begin(), sizeof(lanes->seed));
        lanes->keyedLanes = 0;
    }

    const __m128i shuf1 = _mm_setr_epi8(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0);
    const __m128i fill1 = _mm_shuffle_epi8(_mm_load_si128(reinterpret_cast<const __m128i *>(curBuf)), shuf1);
    const __m128i shuf2 = _mm_setr_epi8(1, 2, 3, 4, 5, 6, 7, 0, 1, 2, 3, 4, 5, 6, 7, 0);
    const unsigned char ch = curBuf[0];
    const __m128i firstAcc = _mm_load_si128(hashKey + (keyMask + 2));
    const unsigned char firstClass = mineclass(_mm_cvtsi128_si64(firstAcc));
    const uint64_t end = start + *count;

    for (uint64_t nonce = start; nonce < end;)
    {
        const uint32_t groupLanes = end - nonce < VERUS_MINE_LANES ? static_cast<uint32_t>(end - nonce) : static_cast<uint32_t>(VERUS_MINE_LANES);

        for (; lanes->keyedLanes < groupLanes; lanes->keyedLanes++)
        {
            memcpy(laneKeys + lanes->keyedLanes * laneKeyBytes, hashKey, keySize);
        }

        for (uint32_t lane = 0; lane < VERUS_MINE_LANES; lane++)
        {
            lanes->nextClass[lane] = lane < groupLanes ? firstClass : static_cast<unsigned char>(VERUS_MINE_IDLE);
            lanes->laneKey[lane] = laneKeys + lane * laneKeyBytes;
        }

        for (uint32_t lane = 0; lane < groupLanes; lane++)
        {
            unsigned char *buf = lanes->buf[lane];
            const int64_t extra = nonce + lane;
            memcpy(buf, curBuf, 32);
            memcpy(buf + 32, &extra, sizeof(extra));
            memcpy(buf + 32 + sizeof(extra), curBuf + 32 + sizeof(extra), 15 - sizeof(extra));
            buf[32 + 15] = ch;
            _mm_store_si128(reinterpret_cast<__m128i *>(buf + 32 + 16), fill1);

            const __m128i *block = reinterpret_cast<const __m128i *>(buf);
            const __m128i pbuf[4] = {_mm_xor_si128(block[0], block[2]), _mm_xor_si128(block[1], block[3]), block[2], block[3]};
            for (int i = 0; i < 4; i++)
            {
                verus_lane_operands &operands = lanes->operands[lane][i];
                operands.buf = pbuf[i];
                operands.pairBuf = pbuf[i ^ 1];
                operands.mixFirst = _mm_xor_si128(pbuf[i], pbuf[i ^ 3]);
                operands.mixSecond = _mm_xor_si128(_mm_xor_si128(pbuf[i ^ 1], pbuf[i ^ 2]), pbuf[i]);
            }
            _mm_store_si128(lanes->acc + lane, firstAcc);
        }

        for (uint32_t round = 0; round < VERUS_MINE_ROUNDS; round++)
        {
            uint64_t pending[VERUS_MINE_CLASSES];
#if defined(__aarch64__)
            laneclasses(lanes->nextClass, pending);
#else
            for (int i = 0; i < VERUS_MINE_CLASSES; i++)
            {
                pending[i] = classlanes(lanes->nextClass, i);
            }
#endif
            minelaneclass<minecase00>(lanes, pending[0], round, keyMask, v2_3);
            minelaneclass<minecase04>(lanes, pending[1], round, keyMask, v2_3);
            minelaneclass<minecase08>(lanes, pending[2], round, keyMask, v2_3);
            minelaneclass<minecase0c>(lanes, pending[3], round, keyMask, v2_3);
            minelaneclass<minecase10>(lanes, pending[4], round, keyMask, v2_3);
            minelaneclass<minecase14few>(lanes, pending[5], round, keyMask, v2_3);
            minelaneclass<minecase18few>(lanes, pending[6], round, keyMask, v2_3);
            minelaneclass<minecase1c>(lanes, pending[7], round, keyMask, v2_3);
            minelaneclass<minecase14many>(lanes, pending[8], round, keyMask, v2_3);
            minelaneclass<minecase18many>(lanes, pending[9], round, keyMask, v2_3);
        }

        uint32_t winner = groupLanes;
        alignas(16) unsigned char winnerHash[32];
        for (uint32_t lane = 0; lane < groupLanes; lane++)
        {
            unsigned char *buf = lanes->buf[lane];
            __m128i *laneKey = reinterpret_cast<__m128i *>(laneKeys + lane * laneKeyBytes);
            alignas(16) unsigned char curHash[32];

            const __m128i acc = _mm_xor_si128(_mm_load_si128(lanes->acc + lane), lazyLengthHash(1024, 64));
            const uint64_t intermediate = precompReduction64(acc);

            const __m128i fill2 = _mm_shuffle_epi8(_mm_loadl_epi64(reinterpret_cast<const __m128i *>(&intermediate)), shuf2);
            _mm_store_si128(reinterpret_cast<__m128i *>(buf + 32 + 16), fill2);
            memcpy(buf + 32 + 15, &intermediate, 1);

            haraka512_keyed_local(curHash, buf, laneKey + vh.IntermediateTo128Offset(intermediate));

            for (int i = 0; i < 2 * VERUS_MINE_ROUNDS; i++)
            {
                const uint32_t offset = lanes->touched[lane][i];
                _mm_store_si128(reinterpret_cast<__m128i *>(reinterpret_cast<unsigned char *>(laneKey) + offset), _mm_load_si128(reinterpret_cast<const __m128i *>(reinterpret_cast<const unsigned char *>(hashKey) + offset)));
            }

            if (winner == groupLanes && !abovetarget(curHash, target))
            {
                winner = lane;
                memcpy(winnerHash, curHash, sizeof(winnerHash));
            }
        }

        if (winner < groupLanes)
        {
            memcpy(curBuf, lanes->buf[winner], 64);
            memcpy(finalHash, winnerHash, sizeof(winnerHash));
            *count = (nonce + winner - start) + 1;
            return true;
        }
        memcpy(curBuf, lanes->buf[groupLanes - 1], 64);
        nonce += groupLanes;
    }
    return false;
}
bool mine_verus_v2_lanes(CBlockHeader &bh, CVerusHashV2bWriter &vhw, uint256 &finalHash, uint256 &target, uint64_t start, uint64_t *count)
{
    CVerusHashV2 &vh = vhw.GetState();
    verusclhasher &vclh = vh.vclh;
    const bool v2_3 = vclh.verusinternalclhashfunction == &__verusclmulwithoutreduction64alignedrepeat_sv2_3;
    const bool v2_2 = vclh.verusinternalclhashfunction == &__verusclmulwithoutreduction64alignedrepeat_sv2_2;
    verus_mine_lanes *lanes = v2_2 || v2_3 ? minelanes(static_cast<verusclhash_descr *>(verusclhasher_descr.get())->keySizeInBytes) : nullptr;

    if (!lanes)
    {
        return mine_verus_v2(bh, vhw, finalHash, target, start, count);
    }

    vhw.Reset();
    vhw << bh;

    const bool found = v2_3 ? minelanegroups(vh, lanes, finalHash.begin(), target.begin(), start, count, true) :
                              minelanegroups(vh, lanes, finalHash.begin(), target.begin(), start, count, false);
    if (!found)
    {
        return false;
    }

    const uint64_t nonce = start + *count - 1;
    std::vector<unsigned char> solution = bh.nSolution;
    int extraSpace = (solution.size() % 32) + 15;
    assert(solution.size() > 32);
    memcpy(&solution[solution.size() - extraSpace], &nonce, sizeof(nonce));
    bh.nSolution = solution;
    return true;
}
