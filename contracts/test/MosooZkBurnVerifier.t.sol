// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.20;

import "./MosooLocker.t.sol";
import "../MosooZkBurnVerifier.sol";

/// @dev Simulates RISC Zero `RiscZeroVerifierRouter` 4-byte selector routing (v3.1.0 = 0xe71e6620).
contract MockRiscZeroRouterV31 is IRiscZeroVerifier {
    bytes4 public constant SELECTOR_V3_1_0 = 0xe71e6620;
    error UnsupportedSelector(bytes4 selector);
    error InvalidRouterSeal();

    function expectedRoutedSeal(bytes32 imageId, bytes32 journalDigest) external pure returns (bytes memory) {
        return abi.encodePacked(SELECTOR_V3_1_0, keccak256(abi.encode(imageId, journalDigest)));
    }

    function verify(bytes calldata seal, bytes32 imageId, bytes32 journalDigest) external pure override {
        if (seal.length != 36) revert InvalidRouterSeal();
        bytes4 sel = bytes4(seal[:4]);
        if (sel != SELECTOR_V3_1_0) revert UnsupportedSelector(sel);
        bytes32 expected = keccak256(abi.encode(imageId, journalDigest));
        if (bytes32(seal[4:36]) != expected) revert InvalidRouterSeal();
    }
}

/// @dev Cryptographically binds (imageId, sha256(journal)) so any 1-bit flip in seal,
///      imageId, or journal reverts inside tests.
contract MockRiscZeroVerifier is IRiscZeroVerifier {
    error InvalidRiscZeroSeal();

    function expectedSeal(bytes32 imageId, bytes32 journalDigest) external pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encode(imageId, journalDigest)));
    }

    function verify(bytes calldata seal, bytes32 imageId, bytes32 journalDigest) external pure override {
        bytes32 expected = keccak256(abi.encode(imageId, journalDigest));
        if (seal.length != 32 || bytes32(seal) != expected) {
            revert InvalidRiscZeroSeal();
        }
    }
}

contract MosooZkBurnVerifierTest is Test {
    uint256 private constant ATTESTER1_PK = 0xA11CE;
    uint256 private constant ATTESTER2_PK = 0xB0B01;
    uint256 private constant GUARDIAN_PK = 0x60A9D;

    bytes32 private constant OUTBOUND_IMAGE_ID = keccak256("mosoo_outbound_burn_guest_v1");
    bytes32 private constant STATE_IMAGE_ID = keccak256("mosoo_lez_state_transition_guest_v1");
    bytes32 private constant SOURCE_INSTANCE = keccak256("CANONICAL_SEPOLIA_MOSOO_INSTANCE");
    bytes32 private constant GENESIS_ROOT = keccak256("lez_genesis_state_root_1");
    uint64 private constant GENESIS_SLOT = 81_000;

    MosooLocker private locker;
    MockRiscZeroVerifier private risc0;
    MosooZkBurnVerifier private zkVerifier;
    MockERC20 private token;

    address private attester1;
    address private attester2;
    address private guardian;
    address private user = address(0xCAFE01);

    function setUp() public {
        attester1 = vm.addr(ATTESTER1_PK);
        attester2 = vm.addr(ATTESTER2_PK);
        guardian = vm.addr(GUARDIAN_PK);

        locker = new MosooLocker(attester1, guardian, address(0));
        risc0 = new MockRiscZeroVerifier();

        address[] memory emptyCommittee = new address[](0);
        zkVerifier = new MosooZkBurnVerifier(
            address(risc0),
            OUTBOUND_IMAGE_ID,
            STATE_IMAGE_ID,
            address(locker),
            SOURCE_INSTANCE,
            GENESIS_ROOT,
            GENESIS_SLOT,
            true, // zkStrictMode = true
            emptyCommittee,
            0
        );

        locker.setZkBurnVerifier(address(zkVerifier));

        token = new MockERC20();
        locker.setTokenAllowed(address(token), true);
        locker.setStandardDenomination(100 * 10 ** 18, true);

        vm.deal(address(this), 50 ether);
        vm.deal(user, 50 ether);
    }

    receive() external payable {}

    function _commissionDefault() internal {
        address[] memory add = new address[](1);
        add[0] = attester2;
        locker.commissionLocker(add, 2);
    }

    function _encodeBurnJournal(
        uint256 chainId,
        address lockerAddr,
        bytes32 sourceInstance,
        bytes32 lezStateRoot,
        bytes32 burnNullifier,
        address assetToken,
        address recipient,
        uint256 amount,
        uint64 lezSlot
    ) internal pure returns (bytes memory) {
        return abi.encode(
            chainId,
            lockerAddr,
            sourceInstance,
            lezStateRoot,
            burnNullifier,
            assetToken,
            recipient,
            amount,
            lezSlot
        );
    }

    function _encodeStateJournal(
        uint256 chainId,
        address verifierAddr,
        bytes32 sourceInstance,
        bytes32 prevRoot,
        bytes32 newRoot,
        uint64 prevSlot,
        uint64 newSlot
    ) internal pure returns (bytes memory) {
        return abi.encode(
            chainId,
            verifierAddr,
            sourceInstance,
            prevRoot,
            newRoot,
            prevSlot,
            newSlot
        );
    }

    function test_zk_eth_state_advance_and_trustless_unlock() public {
        _commissionDefault();

        // 1. Shielded ETH deposit on Ethereum L1
        bytes32 depCommitment = keccak256("shielded_dep_1");
        vm.prank(user);
        locker.depositShieldedETH{value: 1 ether}(depCommitment);

        // 2. Permissionlessly advance LEZ state root using RISC Zero state-transition proof
        bytes32 root1 = keccak256("lez_state_root_81648");
        uint64 slot1 = 81_648;
        bytes memory stateJournal = _encodeStateJournal(
            block.chainid,
            address(zkVerifier),
            SOURCE_INSTANCE,
            GENESIS_ROOT,
            root1,
            GENESIS_SLOT,
            slot1
        );
        bytes memory stateSeal = risc0.expectedSeal(STATE_IMAGE_ID, sha256(stateJournal));
        zkVerifier.advanceLezStateRootWithProof(stateSeal, stateJournal);

        assertEq(zkVerifier.latestProvenRoot(), root1, "latest root updated");
        assertEq(uint256(zkVerifier.latestProvenSlot()), uint256(slot1), "latest slot updated");

        // ZK-02 regression: Competing stale/fork branch from GENESIS_ROOT MUST revert with NonCanonicalParentRoot
        bytes32 forkRoot = keccak256("lez_state_root_fork");
        bytes memory forkJournal = _encodeStateJournal(
            block.chainid,
            address(zkVerifier),
            SOURCE_INSTANCE,
            GENESIS_ROOT, // Stale parent root (canonical tip is already root1)
            forkRoot,
            GENESIS_SLOT,
            slot1
        );
        bytes memory forkSeal = risc0.expectedSeal(STATE_IMAGE_ID, sha256(forkJournal));
        try zkVerifier.advanceLezStateRootWithProof(forkSeal, forkJournal) {
            revert("competing stale/fork state transition MUST revert");
        } catch {}

        // 3. Trustless permissionless ETH unlock via ZK proof (NO attester signatures!)
        bytes32 nullifier1 = keccak256("burn_nullifier_eth_1");
        address recipient = address(0xBEEF01);
        bytes memory burnJournal = _encodeBurnJournal(
            block.chainid,
            address(locker),
            SOURCE_INSTANCE,
            root1,
            nullifier1,
            address(0),
            recipient,
            1 ether,
            slot1
        );
        bytes memory burnSeal = risc0.expectedSeal(OUTBOUND_IMAGE_ID, sha256(burnJournal));

        uint256 balBefore = recipient.balance;
        locker.unlockShieldedWithZkProof(burnSeal, burnJournal);
        assertEq(recipient.balance - balBefore, 1 ether, "ZK ETH unlock must transfer 1 ETH");
        assertTrue(locker.executedBurns(nullifier1), "nullifier must be marked spent");
        assertEq(locker.totalLockedETH(), 0, "totalLockedETH updated");

        // 4. Replay MUST fail
        try locker.unlockShieldedWithZkProof(burnSeal, burnJournal) {
            revert("replayed ZK burn proof MUST fail");
        } catch {}

        // 5. Tampering 1 byte of journal (recipient/amount/root) MUST fail RISC Zero verification
        bytes memory tamperedJournal = _encodeBurnJournal(
            block.chainid,
            address(locker),
            SOURCE_INSTANCE,
            root1,
            keccak256("burn_nullifier_eth_2"),
            address(0),
            address(0xDEAD),
            1 ether,
            slot1
        );
        try locker.unlockShieldedWithZkProof(burnSeal, tamperedJournal) {
            revert("mismatched seal vs journal MUST fail");
        } catch {}
    }

    function test_zk_erc20_unlock_and_guardian_veto_and_large_queue() public {
        // Queue daily limit ETH/ERC20 pre-commission
        locker.setLargeWithdrawalThresholdERC20(address(token), 10_000 * 10 ** 18);
        token.mint(user, 500 * 10 ** 18);
        vm.prank(user);
        token.approve(address(locker), 500 * 10 ** 18);
        vm.prank(user);
        locker.depositShieldedERC20(address(token), 100 * 10 ** 18, keccak256("erc20_dep_1"));

        // Configure ERC20 daily limit before testing unlock
        locker.proposeDailyWithdrawalLimitERC20(address(token), 1_000 * 10 ** 18);
        uint256 delay = locker.GOVERNANCE_TIMELOCK_DELAY();
        vm.warp(block.timestamp + delay + 1);
        locker.executeDailyWithdrawalLimitERC20(address(token));

        _commissionDefault();

        bytes32 erc20Nullifier = keccak256("burn_nullifier_erc20_1");
        address recipient = address(0xBEEF02);
        bytes memory journal = _encodeBurnJournal(
            block.chainid,
            address(locker),
            SOURCE_INSTANCE,
            GENESIS_ROOT,
            erc20Nullifier,
            address(token),
            recipient,
            100 * 10 ** 18,
            GENESIS_SLOT
        );
        bytes memory seal = risc0.expectedSeal(OUTBOUND_IMAGE_ID, sha256(journal));

        locker.unlockShieldedWithZkProof(seal, journal);
        assertEq(token.balanceOf(recipient), 100 * 10 ** 18, "ZK ERC20 unlock succeeded");

        // Guardian veto permanently blocks even a valid ZK proof for cancelled nullifier
        vm.deal(user, 20 ether);
        vm.prank(user);
        locker.depositShieldedETH{value: 10 ether}(keccak256("shielded_large_eth"));

        bytes32 vetoedNullifier = keccak256("burn_nullifier_veto");
        vm.prank(guardian);
        locker.cancelBurn(vetoedNullifier);

        bytes memory vetoJournal = _encodeBurnJournal(
            block.chainid,
            address(locker),
            SOURCE_INSTANCE,
            GENESIS_ROOT,
            vetoedNullifier,
            address(0),
            recipient,
            10 ether,
            GENESIS_SLOT
        );
        bytes memory vetoSeal = risc0.expectedSeal(OUTBOUND_IMAGE_ID, sha256(vetoJournal));
        try locker.unlockShieldedWithZkProof(vetoSeal, vetoJournal) {
            revert("guardian-vetoed burn MUST revert even with valid ZK proof");
        } catch {}

        // Large ETH withdrawal >= 10 ether enforces mandatory 24h queue
        bytes32 largeNullifier = keccak256("burn_nullifier_large");
        bytes memory largeJournal = _encodeBurnJournal(
            block.chainid,
            address(locker),
            SOURCE_INSTANCE,
            GENESIS_ROOT,
            largeNullifier,
            address(0),
            recipient,
            10 ether,
            GENESIS_SLOT
        );
        bytes memory largeSeal = risc0.expectedSeal(OUTBOUND_IMAGE_ID, sha256(largeJournal));

        uint256 beforeBal = recipient.balance;
        locker.unlockShieldedWithZkProof(largeSeal, largeJournal);
        assertEq(recipient.balance, beforeBal, "first call must queue, not settle immediately");
        assertFalse(locker.executedBurns(largeNullifier), "queued burn MUST NOT be marked executed");
        assertTrue(locker.queuedWithdrawalUnlockTime(largeNullifier) > 0, "queued timestamp must be set");

        try locker.unlockShieldedWithZkProof(largeSeal, largeJournal) {
            revert("settling before 24h large queue delay MUST revert");
        } catch {}

        uint256 t1 = block.timestamp;
        vm.warp(t1 + 1 days + 1);
        locker.unlockShieldedWithZkProof(largeSeal, largeJournal);
        assertEq(recipient.balance - beforeBal, 10 ether, "large ZK withdrawal settles after 24h");
    }

    function test_zk_padding_domain_and_committee_fallback_boundaries() public {
        _commissionDefault();

        // 1. Direct setZkBurnVerifier MUST revert post-commissioning
        try locker.setZkBurnVerifier(address(zkVerifier)) {
            revert("direct setZkBurnVerifier must be blocked once commissioned");
        } catch {}

        // 2. Dirty upper padding bits in `journal` word 1 (locker) MUST revert InvalidJournalPadding
        bytes memory validJournal = _encodeBurnJournal(
            block.chainid,
            address(locker),
            SOURCE_INSTANCE,
            GENESIS_ROOT,
            keccak256("nul_pad_test"),
            address(0),
            address(0xBEEF03),
            1 ether,
            GENESIS_SLOT
        );
        bytes memory dirtyJournal = new bytes(288);
        for (uint256 i = 0; i < 288; i++) {
            dirtyJournal[i] = validJournal[i];
        }
        dirtyJournal[32] = 0x01; // non-zero upper padding byte on address locker
        bytes memory dirtySeal = risc0.expectedSeal(OUTBOUND_IMAGE_ID, sha256(dirtyJournal));
        try locker.unlockShieldedWithZkProof(dirtySeal, dirtyJournal) {
            revert("dirty upper ABI padding on locker MUST revert");
        } catch {}

        // ZK-03 regression: Dirty upper padding on chainId (word 0, bytes 0..23) MUST revert
        dirtyJournal[32] = 0x00;
        dirtyJournal[0] = 0x01;
        dirtySeal = risc0.expectedSeal(OUTBOUND_IMAGE_ID, sha256(dirtyJournal));
        try locker.unlockShieldedWithZkProof(dirtySeal, dirtyJournal) {
            revert("dirty upper ABI padding on chainId MUST revert");
        } catch {}

        // ZK-03 regression: Dirty upper padding on amount (word 7, bytes 224..239) MUST revert
        dirtyJournal[0] = 0x00;
        dirtyJournal[224] = 0x01;
        dirtySeal = risc0.expectedSeal(OUTBOUND_IMAGE_ID, sha256(dirtyJournal));
        try locker.unlockShieldedWithZkProof(dirtySeal, dirtyJournal) {
            revert("dirty upper ABI padding on amount MUST revert");
        } catch {}

        // 3. Future slot claim (`lezSlot > rootSlot[lezStateRoot]`) MUST revert
        bytes memory futureJournal = _encodeBurnJournal(
            block.chainid,
            address(locker),
            SOURCE_INSTANCE,
            GENESIS_ROOT,
            keccak256("nul_future_slot"),
            address(0),
            address(0xBEEF03),
            1 ether,
            GENESIS_SLOT + 1
        );
        bytes memory futureSeal = risc0.expectedSeal(OUTBOUND_IMAGE_ID, sha256(futureJournal));
        try locker.unlockShieldedWithZkProof(futureSeal, futureJournal) {
            revert("future slot beyond proven root MUST revert");
        } catch {}

        // 4. Wrong sourceInstance MUST be rejected at L1 in both verifyOutboundBurn and advanceLezStateRootWithProof
        bytes32 wrongInstance = keccak256("ROGUE_INSTANCE");
        bytes memory rogueJournal = _encodeBurnJournal(
            block.chainid,
            address(locker),
            wrongInstance,
            GENESIS_ROOT,
            keccak256("nul_wrong_instance"),
            address(0),
            address(0xBEEF03),
            1 ether,
            GENESIS_SLOT
        );
        bytes memory rogueSeal = risc0.expectedSeal(OUTBOUND_IMAGE_ID, sha256(rogueJournal));
        try locker.unlockShieldedWithZkProof(rogueSeal, rogueJournal) {
            revert("mismatched sourceInstance MUST revert at L1");
        } catch {}

        // 5. Transitional verifier prevents committee lineage laundering once zkStrictMode is enabled
        address[] memory committee = new address[](2);
        (address a1, address a2) = attester1 < attester2 ? (attester1, attester2) : (attester2, attester1);
        uint256 pk1 = attester1 < attester2 ? ATTESTER1_PK : ATTESTER2_PK;
        uint256 pk2 = attester1 < attester2 ? ATTESTER2_PK : ATTESTER1_PK;
        committee[0] = a1;
        committee[1] = a2;

        MosooZkBurnVerifier phasedVerifier = new MosooZkBurnVerifier(
            address(risc0),
            OUTBOUND_IMAGE_ID,
            STATE_IMAGE_ID,
            address(locker),
            SOURCE_INSTANCE,
            GENESIS_ROOT,
            GENESIS_SLOT,
            false,
            committee,
            2
        );

        bytes32 ckRoot = keccak256("committee_ckpt_root");
        uint64 ckSlot = GENESIS_SLOT + 10;
        bytes32 digest = keccak256(
            abi.encodePacked(
                "\x19\x01",
                phasedVerifier.DOMAIN_SEPARATOR(),
                keccak256(abi.encode(phasedVerifier.LEZ_STATE_ROOT_TYPEHASH(), SOURCE_INSTANCE, ckRoot, ckSlot))
            )
        );
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(pk1, digest);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(pk2, digest);
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = abi.encodePacked(r1, s1, v1);
        sigs[1] = abi.encodePacked(r2, s2, v2);
        phasedVerifier.registerCommitteeStateRoot(SOURCE_INSTANCE, ckRoot, ckSlot, sigs);
        assertTrue(phasedVerifier.acceptedLezStateRoots(ckRoot), "committee root registered in phased mode");
        assertFalse(phasedVerifier.isPureZkRoot(ckRoot), "committee root MUST NOT be marked pure ZK");

        // Advance ckRoot -> childRoot BEFORE zkStrictMode is enabled; childRoot must NOT launder lineage
        bytes32 childRoot = keccak256("child_of_committee_root");
        uint64 childSlot = ckSlot + 5;
        bytes memory childStateJournal = _encodeStateJournal(
            block.chainid,
            address(phasedVerifier),
            SOURCE_INSTANCE,
            ckRoot,
            childRoot,
            ckSlot,
            childSlot
        );
        bytes memory childStateSeal = risc0.expectedSeal(STATE_IMAGE_ID, sha256(childStateJournal));
        phasedVerifier.advanceLezStateRootWithProof(childStateSeal, childStateJournal);
        assertFalse(phasedVerifier.isPureZkRoot(childRoot), "descendant of committee root stays non-pure-ZK");

        // Enable strict ZK mode -> committee checkpoint registration AND childRoot burn verification MUST fail,
        // and latestProvenRoot MUST roll back from committee-tainted childRoot to latest pure ZK root (GENESIS_ROOT)
        phasedVerifier.enableZkStrictMode();
        assertEq(phasedVerifier.latestProvenRoot(), GENESIS_ROOT, "strict mode must restore latestPureZkRoot");
        assertEq(uint256(phasedVerifier.latestProvenSlot()), uint256(GENESIS_SLOT), "strict mode must restore latestPureZkSlot");
        phasedVerifier.enableZkStrictMode();
        try phasedVerifier.registerCommitteeStateRoot(SOURCE_INSTANCE, keccak256("root_after_strict"), childSlot + 1, sigs) {
            revert("registerCommitteeStateRoot MUST revert once zkStrictMode is enabled");
        } catch {}
        bytes memory launderedBurn = _encodeBurnJournal(
            block.chainid,
            address(locker),
            SOURCE_INSTANCE,
            childRoot,
            keccak256("nul_laundered"),
            address(0),
            address(0xBEEF03),
            1 ether,
            childSlot
        );
        bytes memory launderedSeal = risc0.expectedSeal(OUTBOUND_IMAGE_ID, sha256(launderedBurn));
        try phasedVerifier.verifyOutboundBurn(launderedSeal, launderedBurn) {
            revert("committee lineage descendant MUST revert under zkStrictMode");
        } catch {}
    }

    function test_zk_verifier_one_time_binding_and_immutability() public {
        _commissionDefault();
        assertEq(locker.zkBurnVerifier(), address(zkVerifier), "zkBurnVerifier must be configured");

        address[] memory empty = new address[](0);
        MosooZkBurnVerifier nextVerifier = new MosooZkBurnVerifier(
            address(risc0),
            OUTBOUND_IMAGE_ID,
            STATE_IMAGE_ID,
            address(locker),
            SOURCE_INSTANCE,
            GENESIS_ROOT,
            GENESIS_SLOT,
            true,
            empty,
            0
        );

        // RFP-022 Security Rule #8: Verifier replacement is strictly disabled.
        // Attempting to overwrite the verifier MUST revert with VerifierAlreadyConfigured.
        try locker.setZkBurnVerifier(address(nextVerifier)) {
            revert("overwriting zkBurnVerifier MUST revert");
        } catch {}

        // Setting to address(0) MUST revert with ZeroAddress
        try locker.setZkBurnVerifier(address(0)) {
            revert("setting zero address verifier MUST revert");
        } catch {}

        // Setting to EOA with zero code length MUST revert
        try locker.setZkBurnVerifier(address(0x1337)) {
            revert("setting EOA verifier MUST revert");
        } catch {}

        // Verifier remains bound to original zkVerifier
        assertEq(locker.zkBurnVerifier(), address(zkVerifier), "zkBurnVerifier remains immutably bound");
    }

    function test_zk_verifier_constructor_binding() public {
        // Direct constructor binding when verifier is deployed first
        MosooLocker directLocker = new MosooLocker(attester1, guardian, address(zkVerifier));
        assertEq(directLocker.zkBurnVerifier(), address(zkVerifier), "bound directly in constructor");

        // Overwrite attempts MUST revert with VerifierAlreadyConfigured
        try directLocker.setZkBurnVerifier(address(zkVerifier)) {
            revert("cannot overwrite constructor-bound verifier");
        } catch {}

        // Post-commissioning direct setZkBurnVerifier MUST revert even when initially unset
        MosooLocker lateLocker = new MosooLocker(attester1, guardian, address(0));
        address[] memory add = new address[](1);
        add[0] = attester2;
        lateLocker.commissionLocker(add, 2);
        try lateLocker.setZkBurnVerifier(address(zkVerifier)) {
            revert("post-commission setZkBurnVerifier MUST revert with DirectGovernanceDeprecated");
        } catch {}
    }

    function test_zk_strict_mode_promotes_committee_checkpoint_root() public {
        address[] memory comm = new address[](2);
        comm[0] = attester1;
        comm[1] = attester2;
        MosooZkBurnVerifier transVerifier = new MosooZkBurnVerifier(
            address(risc0),
            OUTBOUND_IMAGE_ID,
            STATE_IMAGE_ID,
            address(locker),
            SOURCE_INSTANCE,
            GENESIS_ROOT,
            GENESIS_SLOT,
            false,
            comm,
            2
        );

        // 1. Committee checkpoints canonical root at slot 81_700 while in transitional mode
        bytes32 cpRoot = keccak256("committee_canonical_root_81700");
        uint64 cpSlot = 81_700;
        bytes32 cpStruct = keccak256(
            abi.encode(
                transVerifier.LEZ_STATE_ROOT_TYPEHASH(),
                SOURCE_INSTANCE,
                cpRoot,
                cpSlot
            )
        );
        bytes32 cpDigest = keccak256(abi.encodePacked("\x19\x01", transVerifier.DOMAIN_SEPARATOR(), cpStruct));
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(ATTESTER1_PK, cpDigest);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(ATTESTER2_PK, cpDigest);
        bytes[] memory sigs = new bytes[](2);
        if (attester1 < attester2) {
            sigs[0] = abi.encodePacked(r1, s1, v1);
            sigs[1] = abi.encodePacked(r2, s2, v2);
        } else {
            sigs[0] = abi.encodePacked(r2, s2, v2);
            sigs[1] = abi.encodePacked(r1, s1, v1);
        }
        transVerifier.registerCommitteeStateRoot(SOURCE_INSTANCE, cpRoot, cpSlot, sigs);
        assertFalse(transVerifier.isPureZkRoot(cpRoot), "committee root starts non-pure-ZK");

        // 2. Owner enables strict ZK mode, rolling tip back to GENESIS_ROOT
        transVerifier.enableZkStrictMode();
        assertEq(transVerifier.latestProvenRoot(), GENESIS_ROOT, "strict mode rolls tip back to pure-ZK root");

        // 3. Prover advances pure-ZK tip from GENESIS_ROOT through cpRoot (MUST NOT deadlock)
        bytes memory stateJournal = _encodeStateJournal(
            block.chainid,
            address(transVerifier),
            SOURCE_INSTANCE,
            GENESIS_ROOT,
            cpRoot,
            GENESIS_SLOT,
            cpSlot
        );
        bytes memory stateSeal = risc0.expectedSeal(STATE_IMAGE_ID, sha256(stateJournal));
        transVerifier.advanceLezStateRootWithProof(stateSeal, stateJournal);

        assertTrue(transVerifier.isPureZkRoot(cpRoot), "promoted root MUST now be pure-ZK");
        assertEq(transVerifier.latestPureZkRoot(), cpRoot, "pure-ZK tip MUST advance to promoted root");
        assertEq(uint256(transVerifier.latestPureZkSlot()), uint256(cpSlot), "pure-ZK slot MUST advance");

        // 4. Child ZkStateTransition root produced BEFORE enableZkStrictMode() MUST also promote (no deadlock)
        address[] memory comm2 = new address[](2);
        comm2[0] = attester1;
        comm2[1] = attester2;
        MosooZkBurnVerifier chainedVerifier = new MosooZkBurnVerifier(
            address(risc0),
            OUTBOUND_IMAGE_ID,
            STATE_IMAGE_ID,
            address(locker),
            SOURCE_INSTANCE,
            GENESIS_ROOT,
            GENESIS_SLOT,
            false,
            comm2,
            2
        );
        bytes32 cpDigest2 = keccak256(
            abi.encodePacked(
                "\x19\x01",
                chainedVerifier.DOMAIN_SEPARATOR(),
                keccak256(abi.encode(chainedVerifier.LEZ_STATE_ROOT_TYPEHASH(), SOURCE_INSTANCE, cpRoot, cpSlot))
            )
        );
        (uint8 v1b, bytes32 r1b, bytes32 s1b) = vm.sign(ATTESTER1_PK, cpDigest2);
        (uint8 v2b, bytes32 r2b, bytes32 s2b) = vm.sign(ATTESTER2_PK, cpDigest2);
        bytes[] memory sigs2 = new bytes[](2);
        if (attester1 < attester2) {
            sigs2[0] = abi.encodePacked(r1b, s1b, v1b);
            sigs2[1] = abi.encodePacked(r2b, s2b, v2b);
        } else {
            sigs2[0] = abi.encodePacked(r2b, s2b, v2b);
            sigs2[1] = abi.encodePacked(r1b, s1b, v1b);
        }
        chainedVerifier.registerCommitteeStateRoot(SOURCE_INSTANCE, cpRoot, cpSlot, sigs2);

        bytes32 preStrictChild = keccak256("pre_strict_zk_child_root");
        uint64 preStrictChildSlot = cpSlot + 10;
        bytes memory preChildJournal = _encodeStateJournal(
            block.chainid,
            address(chainedVerifier),
            SOURCE_INSTANCE,
            cpRoot,
            preStrictChild,
            cpSlot,
            preStrictChildSlot
        );
        chainedVerifier.advanceLezStateRootWithProof(
            risc0.expectedSeal(STATE_IMAGE_ID, sha256(preChildJournal)),
            preChildJournal
        );
        assertFalse(chainedVerifier.isPureZkRoot(preStrictChild), "pre-strict child starts non-pure-ZK");

        chainedVerifier.enableZkStrictMode();
        assertEq(chainedVerifier.latestProvenRoot(), GENESIS_ROOT, "strict mode rolls tip back to genesis");

        bytes memory reProveCp = _encodeStateJournal(
            block.chainid,
            address(chainedVerifier),
            SOURCE_INSTANCE,
            GENESIS_ROOT,
            cpRoot,
            GENESIS_SLOT,
            cpSlot
        );
        chainedVerifier.advanceLezStateRootWithProof(
            risc0.expectedSeal(STATE_IMAGE_ID, sha256(reProveCp)),
            reProveCp
        );
        bytes memory reProveChild = _encodeStateJournal(
            block.chainid,
            address(chainedVerifier),
            SOURCE_INSTANCE,
            cpRoot,
            preStrictChild,
            cpSlot,
            preStrictChildSlot
        );
        chainedVerifier.advanceLezStateRootWithProof(
            risc0.expectedSeal(STATE_IMAGE_ID, sha256(reProveChild)),
            reProveChild
        );
        assertTrue(chainedVerifier.isPureZkRoot(preStrictChild), "pre-strict ZkStateTransition child must promote cleanly");
        assertEq(chainedVerifier.latestPureZkRoot(), preStrictChild, "latestPureZkRoot must advance to promoted child");
        assertEq(uint256(chainedVerifier.latestPureZkSlot()), uint256(preStrictChildSlot), "latestPureZkSlot must advance");
    }

    function test_zk_verifier_ownership_transfer_and_quorum_validation() public {
        address[] memory empty = new address[](0);
        try new MosooZkBurnVerifier(
            address(risc0),
            OUTBOUND_IMAGE_ID,
            STATE_IMAGE_ID,
            address(locker),
            SOURCE_INSTANCE,
            GENESIS_ROOT,
            GENESIS_SLOT,
            false,
            empty,
            1
        ) {
            revert("empty committee with non-zero quorum MUST revert");
        } catch (bytes memory err) {
            assertEq(uint256(uint32(bytes4(err))), uint256(uint32(MosooZkBurnVerifier.InvalidQuorumSignatures.selector)), "expected InvalidQuorumSignatures");
        }

        address nextOwner = address(0xA11CE99);
        vm.prank(nextOwner);
        try zkVerifier.transferOwnership(nextOwner) {
            revert("non-owner transferOwnership MUST revert");
        } catch (bytes memory err) {
            assertEq(uint256(uint32(bytes4(err))), uint256(uint32(MosooZkBurnVerifier.Unauthorized.selector)), "expected Unauthorized");
        }

        try zkVerifier.transferOwnership(address(0)) {
            revert("zero pending owner MUST revert");
        } catch (bytes memory err) {
            assertEq(uint256(uint32(bytes4(err))), uint256(uint32(MosooZkBurnVerifier.ZeroAddress.selector)), "expected ZeroAddress");
        }

        zkVerifier.transferOwnership(nextOwner);
        assertEq(zkVerifier.pendingOwner(), nextOwner, "pendingOwner mismatch");

        vm.prank(address(0xDEAD));
        try zkVerifier.acceptOwnership() {
            revert("non-pending caller acceptOwnership MUST revert");
        } catch (bytes memory err) {
            assertEq(uint256(uint32(bytes4(err))), uint256(uint32(MosooZkBurnVerifier.Unauthorized.selector)), "expected Unauthorized on accept");
        }

        vm.prank(nextOwner);
        zkVerifier.acceptOwnership();
        assertEq(zkVerifier.owner(), nextOwner, "owner must transfer");
        assertEq(zkVerifier.pendingOwner(), address(0), "pendingOwner must clear");
    }

    function testFuzz_zk_journal_dirty_padding_always_reverts(uint8 wordSelector, uint8 byteOffset, uint8 nonZeroByte) public view {
        vm.assume(nonZeroByte != 0);
        uint256 sel = uint256(wordSelector) % 6;
        uint256 pos;
        if (sel == 0) {
            pos = uint256(byteOffset) % 24;
        } else if (sel == 1) {
            pos = 32 + (uint256(byteOffset) % 12);
        } else if (sel == 2) {
            pos = 160 + (uint256(byteOffset) % 12);
        } else if (sel == 3) {
            pos = 192 + (uint256(byteOffset) % 12);
        } else if (sel == 4) {
            pos = 224 + (uint256(byteOffset) % 16);
        } else {
            pos = 256 + (uint256(byteOffset) % 24);
        }

        bytes memory dirtyBurn = _encodeBurnJournal(
            block.chainid,
            address(locker),
            SOURCE_INSTANCE,
            GENESIS_ROOT,
            keccak256("fuzz_dirty_pad"),
            address(0),
            address(0xBEEF05),
            1 ether,
            GENESIS_SLOT
        );
        dirtyBurn[pos] = bytes1(nonZeroByte);
        bytes memory seal = risc0.expectedSeal(OUTBOUND_IMAGE_ID, sha256(dirtyBurn));
        try zkVerifier.verifyOutboundBurn(seal, dirtyBurn) {
            revert("dirty upper padding byte MUST revert");
        } catch (bytes memory err) {
            assertEq(uint256(uint32(bytes4(err))), uint256(uint32(MosooZkBurnVerifier.InvalidJournalPadding.selector)), "expected InvalidJournalPadding");
        }
    }

    function testFuzz_state_journal_dirty_padding_always_reverts(uint8 wordSelector, uint8 byteOffset, uint8 nonZeroByte) public {
        vm.assume(nonZeroByte != 0);
        uint256 sel = uint256(wordSelector) % 4;
        uint256 pos;
        if (sel == 0) {
            pos = uint256(byteOffset) % 24;
        } else if (sel == 1) {
            pos = 32 + (uint256(byteOffset) % 12);
        } else if (sel == 2) {
            pos = 160 + (uint256(byteOffset) % 24);
        } else {
            pos = 192 + (uint256(byteOffset) % 24);
        }

        bytes memory dirtyState = _encodeStateJournal(
            block.chainid,
            address(zkVerifier),
            SOURCE_INSTANCE,
            GENESIS_ROOT,
            keccak256("fuzz_state_root"),
            GENESIS_SLOT,
            GENESIS_SLOT + 1
        );
        dirtyState[pos] = bytes1(nonZeroByte);
        bytes memory seal = risc0.expectedSeal(STATE_IMAGE_ID, sha256(dirtyState));
        try zkVerifier.advanceLezStateRootWithProof(seal, dirtyState) {
            revert("dirty state journal padding byte MUST revert");
        } catch (bytes memory err) {
            assertEq(uint256(uint32(bytes4(err))), uint256(uint32(MosooZkBurnVerifier.InvalidJournalPadding.selector)), "expected state InvalidJournalPadding");
        }
    }

    function test_risc0_v3_1_0_router_selector_routing_and_rejection() public {
        MockRiscZeroRouterV31 router = new MockRiscZeroRouterV31();
        MosooLocker routerLocker = new MosooLocker(attester1, guardian, address(0));
        address[] memory emptyCommittee = new address[](0);
        MosooZkBurnVerifier routedVerifier = new MosooZkBurnVerifier(
            address(router),
            OUTBOUND_IMAGE_ID,
            STATE_IMAGE_ID,
            address(routerLocker),
            SOURCE_INSTANCE,
            GENESIS_ROOT,
            GENESIS_SLOT,
            true,
            emptyCommittee,
            0
        );
        routerLocker.setZkBurnVerifier(address(routedVerifier));
        routerLocker.setStandardDenomination(0.01 ether, true);
        routerLocker.depositShieldedETH{value: 0.01 ether}(keccak256("router_commitment_v31"));

        bytes32 nullifier = keccak256("router_burn_nullifier_v31");
        bytes memory journal = _encodeBurnJournal(
            block.chainid,
            address(routerLocker),
            SOURCE_INSTANCE,
            GENESIS_ROOT,
            nullifier,
            address(0),
            user,
            0.01 ether,
            GENESIS_SLOT
        );
        bytes memory goodSeal = router.expectedRoutedSeal(OUTBOUND_IMAGE_ID, sha256(journal));

        // Legacy v3.0 selector must revert through router before touching funds.
        bytes memory stoppedSelectorSeal = abi.encodePacked(
            bytes4(0x2a098664),
            keccak256(abi.encode(OUTBOUND_IMAGE_ID, sha256(journal)))
        );
        try routerLocker.unlockShieldedWithZkProof(stoppedSelectorSeal, journal) {
            revert("unsupported router selector MUST revert");
        } catch (bytes memory err) {
            assertEq(
                uint256(uint32(bytes4(err))),
                uint256(uint32(MockRiscZeroRouterV31.UnsupportedSelector.selector)),
                "expected UnsupportedSelector"
            );
        }

        uint256 balBefore = user.balance;
        routerLocker.unlockShieldedWithZkProof(goodSeal, journal);
        assertEq(user.balance - balBefore, 0.01 ether, "v3.1.0 selector unlock must settle");
        assertTrue(routerLocker.executedBurns(nullifier), "nullifier must be marked executed");
    }
}
