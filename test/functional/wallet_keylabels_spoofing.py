#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php.
"""Show that key labels keyed by origin fingerprint follow what a descriptor
claims, not the key that is actually in the script."""

from test_framework.descriptors import descsum_create
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class WalletKeyLabelsSpoofingTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def account_key(self, name):
        """Create a participant wallet and return its BIP87 account key."""
        node = self.nodes[0]
        node.createwallet(wallet_name=name)
        key = node.get_wallet_rpc(name).derivehdkey("m/87h/1h/0h")
        # origin is "[fingerprint/87h/1h/0h]"
        fingerprint = key["origin"][1:9]
        return fingerprint, key["origin"], key["xpub"]

    def run_test(self):
        node = self.nodes[0]
        alice_fp, alice_origin, alice_xpub = self.account_key("alice")
        bob_fp, bob_origin, bob_xpub = self.account_key("bob")
        carol_fp, carol_origin, carol_xpub = self.account_key("carol")
        mallory_fp, _, mallory_xpub = self.account_key("mallory")
        assert len({alice_fp, bob_fp, carol_fp, mallory_fp}) == 4

        # Bob watches the multisig and labels the participants he expects.
        node.createwallet(wallet_name="bob_watch", disable_private_keys=True, blank=True)
        watch = node.get_wallet_rpc("bob_watch")
        watch.setkeylabel(alice_fp, "Alice")
        watch.setkeylabel(bob_fp, "Bob")
        watch.setkeylabel(carol_fp, "Carol")

        self.log.info("Honest descriptor: each key shows its owner's label")
        honest = descsum_create(
            f"wsh(sortedmulti(2,{alice_origin}{alice_xpub}/<0;1>/*,"
            f"{bob_origin}{bob_xpub}/<0;1>/*,{carol_origin}{carol_xpub}/<0;1>/*))")
        assert watch.importdescriptors([{"desc": honest, "timestamp": "now", "range": [0, 0]}])[0]["success"]
        addr = node.deriveaddresses(honest, [0, 0])[0][0]
        assert_equal(watch.getaddressinfo(addr)["key_labels"], {alice_fp: "Alice", bob_fp: "Bob", carol_fp: "Carol"})

        self.log.info("Mallory replaces Alice's key and writes Alice's fingerprint in its origin")
        # Only the origin text is changed; the key in the script is Mallory's.
        spoofed = descsum_create(
            f"wsh(sortedmulti(2,{alice_origin}{mallory_xpub}/<0;1>/*,"
            f"{bob_origin}{bob_xpub}/<0;1>/*,{carol_origin}{carol_xpub}/<0;1>/*))")
        assert watch.importdescriptors([{"desc": spoofed, "timestamp": "now", "range": [0, 0]}])[0]["success"]
        spoofed_addr = node.deriveaddresses(spoofed, [0, 0])[0][0]
        assert spoofed_addr != addr
        info = watch.getaddressinfo(spoofed_addr)
        # Alice's key is not in this script, yet the address reports her label.
        assert alice_xpub not in spoofed
        assert_equal(info["key_labels"], {alice_fp: "Alice", bob_fp: "Bob", carol_fp: "Carol"})

        self.log.info("gethdkeys does not show the labels for account-level keys")
        # gethdkeys reports each xpub's own fingerprint, while labels are set on
        # the master fingerprint from the origin, so a BIP87 cosigner key never
        # shows its label there.
        hdkeys = {k["xpub"]: k for k in watch.gethdkeys()}
        for xpub, master_fp in ((alice_xpub, alice_fp), (bob_xpub, bob_fp), (carol_xpub, carol_fp)):
            assert xpub in hdkeys
            assert hdkeys[xpub]["fingerprint"] != master_fp
            assert "label" not in hdkeys[xpub]


if __name__ == "__main__":
    WalletKeyLabelsSpoofingTest(__file__).main()
