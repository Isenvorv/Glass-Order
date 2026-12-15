// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../src/GlassLog.sol";

contract MockEd25519Verifier is IEd25519Verifier {
    mapping(bytes32 => bool) public accepted;

    function allow(bytes32 pubkey, bytes32 digest, bytes calldata sig) external {
        accepted[keccak256(abi.encodePacked(pubkey, digest, sig))] = true;
    }

    function verify(
        bytes32 publicKey,
        bytes32 digest,
        bytes calldata signature
    ) external view returns (bool) {
        return accepted[keccak256(abi.encodePacked(publicKey, digest, signature))];
    }
}

contract GlassLogTest is Test {
    MockEd25519Verifier verifier;
    GlassLog logContract;

    bytes32 signingPk = bytes32(uint256(0x1111));
    bytes32 encPk = bytes32(uint256(0x2222));
    bytes32 devId;

    function setUp() public {
        verifier = new MockEd25519Verifier();
        logContract = new GlassLog(address(verifier));
        devId = sha256(abi.encodePacked("GO-DEVICE-v1", signingPk, encPk, uint8(1)));
    }

    function test_EnrollPostAndCountValidSignedCloseOnly() public {
        logContract.enrollDevice(devId, signingPk, encPk, 1);

        // Metadata-only postClose does NOT increment validCloseCount
        logContract.postClose(devId, 1, keccak256("dummy"), keccak256("ord"));
        assertEq(logContract.validCloseCount(devId), 0);

        bytes memory closeBytes = new bytes(299);
        closeBytes[0] = 0x02;
        closeBytes[1] = 0x01;
        bytes32 closeHash = sha256(abi.encodePacked("GO-CLOSE-HASH-v2", closeBytes));
        bytes memory sig = new bytes(64);
        sig[0] = 0x01;
        sig[32] = 0x02;

        // Without valid verifier signature -> reverts, count stays 0
        bytes32[] memory txs = new bytes32[](1);
        txs[0] = bytes32(uint256(0xABCD));
        vm.expectRevert(bytes("INVALID_DEVICE_SIGNATURE"));
        logContract.postCloseFull(devId, 1, closeHash, keccak256("ord"), closeBytes, sig, txs);
        assertEq(logContract.validCloseCount(devId), 0);

        // Allow signature -> succeeds and increments validCloseCount once
        bytes32 sigDig = sha256(abi.encodePacked("GO-CLOSE-v2", closeBytes));
        verifier.allow(signingPk, sigDig, sig);
        logContract.postCloseFull(devId, 1, closeHash, keccak256("ord"), closeBytes, sig, txs);
        assertEq(logContract.validCloseCount(devId), 1);

        // Duplicate epoch anchor reverts (anti-spam / non-equivocation)
        vm.expectRevert(bytes("EPOCH_ALREADY_ANCHORED"));
        logContract.postCloseFull(devId, 1, closeHash, keccak256("ord"), closeBytes, sig, txs);
    }

    function testFuzz_RejectSpamAndBadLengths(
        bytes32 randomDev,
        uint64 epoch,
        bytes calldata badClose,
        bytes calldata badSig
    ) public {
        vm.assume(randomDev != devId);
        vm.assume(badClose.length != 299 || badSig.length != 64);
        bytes32[] memory txs = new bytes32[](0);
        bytes32 closeHash = sha256(abi.encodePacked("GO-CLOSE-HASH-v2", badClose));
        vm.expectRevert();
        logContract.postCloseFull(
            randomDev,
            epoch,
            closeHash,
            bytes32(0),
            badClose,
            badSig,
            txs
        );
        assertEq(logContract.validCloseCount(randomDev), 0);
    }

    receive() external payable {}

    function _makeCloseBytes(bytes32 beacon) internal pure returns (bytes memory closeBytes) {
        closeBytes = new bytes(299);
        closeBytes[0] = 0x02;
        closeBytes[1] = 0x01;
        for (uint256 i = 0; i < 32; i++) {
            closeBytes[99 + i] = beacon[i];
        }
    }

    function test_StakeAndSlashForReorder() public {
        logContract.enrollDevice(devId, signingPk, encPk, 1);
        logContract.stakeSequencerBond{value: 1 ether}(devId);
        assertEq(logContract.sequencerBonds(devId), 1 ether);

        bytes32 beacon = keccak256("test-beacon");
        bytes memory closeBytes = _makeCloseBytes(beacon);
        bytes32 closeHash = sha256(abi.encodePacked("GO-CLOSE-HASH-v2", closeBytes));
        bytes memory sig = new bytes(64);
        sig[0] = 0x01;
        sig[32] = 0x02;
        verifier.allow(signingPk, sha256(abi.encodePacked("GO-CLOSE-v2", closeBytes)), sig);

        bytes32 txA = bytes32(uint256(1));
        bytes32 txB = bytes32(uint256(2));
        bytes32 wA = sha256(abi.encodePacked("GO-ORD-v2", beacon, txA));
        bytes32 wB = sha256(abi.encodePacked("GO-ORD-v2", beacon, txB));
        (bytes32 firstTx, bytes32 secondTx) = wA < wB ? (txA, txB) : (txB, txA);

        bytes32[] memory ordered = new bytes32[](2);
        ordered[0] = firstTx;
        ordered[1] = secondTx;
        logContract.postCloseFull(devId, 1, closeHash, keccak256("ord"), closeBytes, sig, ordered);

        bytes32[] memory badExec = new bytes32[](2);
        badExec[0] = secondTx;
        badExec[1] = firstTx;
        logContract.executeBatch(1, badExec);

        uint256 balBefore = address(this).balance;
        logContract.slashForReorder(devId, 1, firstTx, secondTx);
        assertEq(logContract.sequencerBonds(devId), 0);
        assertEq(address(this).balance, balBefore + 1 ether);
    }

    function test_StakeAndSlashForBeaconFraud() public {
        logContract.enrollDevice(devId, signingPk, encPk, 1);
        logContract.stakeSequencerBond{value: 2 ether}(devId);

        bytes32 beacon = keccak256("test-beacon-2");
        bytes memory closeBytes = _makeCloseBytes(beacon);
        bytes32 closeHash = sha256(abi.encodePacked("GO-CLOSE-HASH-v2", closeBytes));
        bytes memory sig = new bytes(64);
        sig[0] = 0x01;
        sig[32] = 0x02;
        verifier.allow(signingPk, sha256(abi.encodePacked("GO-CLOSE-v2", closeBytes)), sig);

        bytes32[] memory ordered = new bytes32[](0);
        logContract.anchorBeaconCommitment(devId, 2, bytes32(uint256(0xBAD)));
        logContract.postCloseFull(devId, 2, closeHash, keccak256("ord"), closeBytes, sig, ordered);

        uint256 balBefore = address(this).balance;
        logContract.slashForBeaconFraud(devId, 2);
        assertEq(logContract.sequencerBonds(devId), 0);
        assertEq(address(this).balance, balBefore + 2 ether);
    }
}
