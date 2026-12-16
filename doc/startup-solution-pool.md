# Startup reusable full-solution pool

The loader starts up to 15 verifiers before up to 16 decoders. There are exactly
2 * (decoders + verifiers) solution buffers, each reserved to at least UINT16_MAX
bytes. The initial actual vector capacities are charged, not merely requested sizes.
Decoders acquire before reading. CDiskBlockIndex reads directly into that capacity.
The decoder lends that allocation to a scalar/prefix-built header to hash, then
retains prefix-only metadata and transfers the full allocation to its verifier.
The verifier independently hashes those full bytes with the retained scalar
fields and explicit disk hashPrev, compares identities, and returns capacity.
Pool release never waits for ordered commit. All verification finishes and joins
before byte-key/range-ordered callback publication. The LevelDB key orders work;
it is never trusted as header identity. Wrong-key behavior remains the serial
behavior: publish the hash derived from bytes, not the key.

## Serialization ownership resolution

The review's instruction to leave serialization *implementation* unchanged cannot
provide genuine reuse: the previous read allocated a temporary vector, copied it
into another owning vector, and discarded the leased capacity. The read ownership
implementation therefore changes. CompactSize and all valid serialized fields and
write bytes remain unchanged. Operation overloads preserve support for write-only
size/hash streams. Lengths exceeding the uint16 compact-vector representation now
fail closed before allocation rather than silently becoming an empty solution.

## Memory and failure boundaries

Full buffers are bounded independently of retained metadata. The ledger charges
Record, key and prefix capacities plus conservative per-record container/allocation
slack; it does not charge bytes ever processed as though still retained. The
accounted-payload budget charges the fixed pool capacity up front. Metadata remains
O(N). The pool does not grow on valid solution reads. Allocator overhead is excluded.
This is an accounted-payload policy, NOT a precise allocator/RSS guarantee.
The summary reports `pool_capacity_bytes` (initial actual vector capacity),
`metadata_accounted_bytes` (estimated metadata high-water including slack),
`accounted_payload_hiwater` (their sum), and `accounted_payload_budget`.
`unaccounted_transient_bytes=unavailable rss_enforced=0` explicitly marks the
unmeasured remainder. These replace ambiguous `pool_bytes`, `metadata_hiwater`,
`livebuf_hiwater`, `buffer_budget`, and `livebuf_final` labels;
`metadata_accounted_final=0` only means retained metadata was released, not RSS.
The summary uses typed tinyformat via LogPrintf, not C variadic printf; `%d`
formats 64-bit integers without narrowing.
Additional bounded-count transients include one CDataStream serialized value per
decoder, prefix/header temporaries, pool queue/task/thread structures, and the
hash algorithm's own scratch. LevelDB snapshot/cache and index callback allocations
are separate. A corrupt database can itself contain oversized serialized values.

The old 6-GiB cap and repeated prefix-span retries are removed: the heavy full
solutions no longer accumulate with chain length. Metadata exhaustion cancels and
joins every worker before a single serial retry, before callback publication.
The dirty implementation removes the process-global eight-arena mallopt. It is
not a bound on live full buffers; its contention/performance effect is unmeasured.
No claim is made that allocator residue
vanishes or that performance improves without measurement.

Mutex/condition-variable ownership transfer publishes buffers and wakes blocked
acquirers on cancellation. On every path decoders join before pool destruction;
pool destruction joins verifiers before metadata or the shared snapshot dies.
Iterators are worker-local and CheckStatus is called on success and exceptions.
Main-thread interruption checks occur during coordinator waits and commit.

The existing callback contract is NOT atomic: insertBlockIndex may publish partial
state before subsequent field/genesis/reconstruction checks or callback failures.
No retry is allowed after callback publication begins. Transactional detached-index
publication is not implemented. This is not a regression: at baseline
`af5332f33`, txdb.cpp:2997-2998 already invokes both callbacks before the
reconstruction check at 3055-3056, genesis check at 3064-3066 and final hash
check at 3069-3074. Baseline serial does the same at 3193-3194 before
reconstruction/hash checks at 3225-3228 and the genesis check at 3231-3233.
No callback API transaction or rollback guarantee has been added.

Pool indices are single-owner leases, not generation-tagged handles. Acquire
marks ACQUIRED, Submit requires that state and marks SUBMITTED, the worker marks
VERIFYING and then FREE. Buffer requires ACQUIRED. Invalid indices and duplicate
transitions fail, as do submissions after close/cancel; Finish with an unsubmitted
lease cancels, joins, and reports an error. Producers must still be joined before
Finish, and references/indices must not be used after ownership transfer.

## Focused verification

From the repository root:

    bash src/test-komodo/run_startup_solution_pool.sh /home/snoby/verus_build_dev/astra-validation

This compiles real txdb.cpp and init.cpp, then executes real CDiskBlockIndex disk
serialization/roundtrip/write-only size computation, boundary lengths, preserved
prefix/full-size metadata and allocation addresses, SHA256 byte identities,
3,000 reuse cycles, 1,600 concurrent decoder/verifier identity checks with five
buffers and 16 producers, verifier failure, and cancellation wakeup. It is not a
linked end-to-end LoadBlockIndexGuts integration test or a VerusHash benchmark.
The runner also checks invalid pool ownership/index transitions, duplicate
submission, cancellation/close, unsubmitted Finish, first failure preservation,
actual initial capacity, and all production summary fields above INT_MAX through
the actual LogPrintf/tinyformat implementation. It tests UINT64_MAX too.
Production is neither started nor modified by these tests.
