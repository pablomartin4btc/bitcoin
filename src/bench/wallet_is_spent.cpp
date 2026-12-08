// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <primitives/transaction.h>
#include <random.h>
#include <sync.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <wallet/test/util.h>
#include <wallet/transaction.h>
#include <wallet/wallet.h>

#include <algorithm>
#include <cassert>
#include <memory>
#include <vector>

namespace wallet {
namespace {
enum class SpenderState { CONFIRMED, MEMPOOL, INACTIVE, ABANDONED, BLOCK_CONFLICTED, MEMPOOL_CONFLICTED };

TxState MakeState(SpenderState s, FastRandomContext& rng)
{
    switch (s) {
    case SpenderState::CONFIRMED: return TxStateConfirmed{rng.rand256(), 100, 1};
    case SpenderState::MEMPOOL: return TxStateInMempool{};
    case SpenderState::INACTIVE: return TxStateInactive{};
    case SpenderState::ABANDONED: return TxStateInactive{/*abandoned=*/true};
    case SpenderState::BLOCK_CONFLICTED: return TxStateBlockConflicted{rng.rand256(), 100};
    case SpenderState::MEMPOOL_CONFLICTED: return TxStateInactive{};
    }
    assert(false);
}

/**
 * Each of NUM_OUTPOINTS outpoints is spent by one tx per entry of `spenders`, in that order
 * (an empty list leaves the outpoints unspent). The benchmark calls IsSpent on every outpoint.
 */
void WalletIsSpent(benchmark::Bench& bench, const std::vector<SpenderState>& spenders)
{
    constexpr int NUM_OUTPOINTS{10'000};
    const auto test_setup = MakeNoLogFileContext<const TestingSetup>();
    CWallet wallet{test_setup->m_node.chain.get(), "", CreateMockableWalletDatabase()};
    FastRandomContext rng{/*fDeterministic=*/true};

    std::vector<COutPoint> outpoints;
    outpoints.reserve(NUM_OUTPOINTS);
    for (int i = 0; i < NUM_OUTPOINTS; ++i) {
        const COutPoint outpoint{Txid::FromUint256(rng.rand256()), 0};
        outpoints.push_back(outpoint);
        for (size_t n = 0; n < spenders.size(); ++n) {
            CMutableTransaction mtx;
            mtx.vin.emplace_back(outpoint);
            mtx.vout.emplace_back(1000, CScript{} << OP_TRUE);
            mtx.nLockTime = n; // distinct txid per spender
            const SpenderState s{spenders[n]};
            const auto* wtx = wallet.AddToWallet(MakeTransactionRef(mtx), MakeState(s, rng), [&](CWalletTx& wtx, bool) {
                if (s == SpenderState::MEMPOOL_CONFLICTED) wtx.mempool_conflicts.insert(Txid::FromUint256(rng.rand256()));
                return true;
            });
            assert(wtx);
        }
    }

    // An outpoint is spent if any spender is not abandoned or conflicted.
    const bool expect_spent{std::ranges::any_of(spenders, [](SpenderState s) {
        return s == SpenderState::CONFIRMED || s == SpenderState::MEMPOOL || s == SpenderState::INACTIVE;
    })};

    bench.batch(NUM_OUTPOINTS).unit("outpoint").run([&] {
        LOCK(wallet.cs_wallet);
        int spent{0};
        for (const auto& outpoint : outpoints) spent += wallet.IsSpent(outpoint);
        assert(spent == (expect_spent ? NUM_OUTPOINTS : 0));
        ankerl::nanobench::doNotOptimizeAway(spent);
    });
}

using S = SpenderState;
void WalletIsSpentUnspent(benchmark::Bench& bench) { WalletIsSpent(bench, {}); }
void WalletIsSpentConfirmed(benchmark::Bench& bench) { WalletIsSpent(bench, {S::CONFIRMED}); }
void WalletIsSpentMempool(benchmark::Bench& bench) { WalletIsSpent(bench, {S::MEMPOOL}); }
void WalletIsSpentInactive(benchmark::Bench& bench) { WalletIsSpent(bench, {S::INACTIVE}); }
void WalletIsSpentAbandoned(benchmark::Bench& bench) { WalletIsSpent(bench, {S::ABANDONED}); }
void WalletIsSpentBlockConflicted(benchmark::Bench& bench) { WalletIsSpent(bench, {S::BLOCK_CONFLICTED}); }
void WalletIsSpentMempoolConflicted(benchmark::Bench& bench) { WalletIsSpent(bench, {S::MEMPOOL_CONFLICTED}); }
// RBF-like history: two abandoned replacements, then the confirmed one.
void WalletIsSpentTwoAbandonedThenConfirmed(benchmark::Bench& bench) { WalletIsSpent(bench, {S::ABANDONED, S::ABANDONED, S::CONFIRMED}); }
} // namespace

BENCHMARK(WalletIsSpentUnspent);
BENCHMARK(WalletIsSpentConfirmed);
BENCHMARK(WalletIsSpentMempool);
BENCHMARK(WalletIsSpentInactive);
BENCHMARK(WalletIsSpentAbandoned);
BENCHMARK(WalletIsSpentBlockConflicted);
BENCHMARK(WalletIsSpentMempoolConflicted);
BENCHMARK(WalletIsSpentTwoAbandonedThenConfirmed);
} // namespace wallet
