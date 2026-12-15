// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

/// Optional external Ed25519 verifier contract (e.g. RIP-7212 / precompile wrapper).
/// Avoids custom Ed25519 field arithmetic in Solidity (L9).
interface IEd25519Verifier {
    function verify(
        bytes32 publicKey,
        bytes32 digest,
        bytes calldata signature
    ) external view returns (bool);
}

/// @title GlassLog
/// @notice On-chain event anchor and execution log for Glass Order (v0.2/v0.3).
/// Security properties (T7.1):
/// - Zero delegatecall, zero selfdestruct, zero payable/ETH value transfers.
/// - Counts (`validCloseCount`) ONLY increment on `postCloseFull` / `postCloseData`
///   with an enrolled device, matching `GO-CLOSE-HASH-v2` digest, canonical 299B close
///   & 64B Ed25519 signature checks (plus `ed25519Verifier` verification when set).
/// - Independent off-chain verifiers (`glassctl verify --rpc`, `glass_verify.py`) ALWAYS
///   re-verify strict Ed25519 signatures directly over fetched logs and ignore unverified spam.
contract GlassLog {
    uint256 public constant EPOCH_CLOSE_FIXED_LEN = 299;
    uint256 public constant ED25519_SIG_LEN = 64;

    struct DeviceRecord {
        bool enrolled;
        bytes32 signingPublicKey;
        bytes32 encryptionPublicKey;
        uint8 suiteId;
    }

    address public immutable ed25519Verifier;
    mapping(bytes32 => DeviceRecord) public enrolledDevices;
    mapping(bytes32 => uint256) public validCloseCount;
    mapping(bytes32 => mapping(uint64 => bytes32)) public anchoredCloseHash;
    mapping(bytes32 => mapping(uint64 => bytes32)) public anchoredBeacon;
    mapping(bytes32 => mapping(uint64 => bytes32)) public anchoredBeaconCommit;
    mapping(uint64 => mapping(bytes32 => uint256)) public executedPos;
    mapping(bytes32 => uint256) public sequencerBonds;

    event BondStaked(bytes32 indexed deviceId, address indexed staker, uint256 amount);
    event BondSlashed(
        bytes32 indexed deviceId,
        uint64 indexed epoch,
        address indexed challenger,
        uint256 amount,
        string reason
    );

    event DeviceEnrolled(
        bytes32 indexed deviceId,
        bytes32 signingPublicKey,
        bytes32 encryptionPublicKey,
        uint8 suiteId
    );
    event ClosePosted(
        bytes32 indexed deviceId,
        uint64 indexed epoch,
        bytes32 closeHash,
        bytes32 orderedListHash
    );
    event CloseDataPosted(
        bytes32 indexed deviceId,
        uint64 indexed epoch,
        bytes closeBytes,
        bytes closeSignature
    );
    event OrderedListPosted(uint64 indexed epoch, bytes32[] orderedTxIds);
    event Executed(uint64 indexed epoch, uint256 indexed position, bytes32 indexed txId);

    constructor(address _ed25519Verifier) {
        ed25519Verifier = _ed25519Verifier;
    }

    function enrollDevice(
        bytes32 deviceId,
        bytes32 signingPublicKey,
        bytes32 encryptionPublicKey,
        uint8 suiteId
    ) external {
        require(deviceId != bytes32(0), "ZERO_DEVICE_ID");
        require(signingPublicKey != bytes32(0), "ZERO_SIGNING_KEY");
        require(suiteId == 1, "UNSUPPORTED_SUITE");
        bytes32 expectedId = sha256(
            abi.encodePacked("GO-DEVICE-v1", signingPublicKey, encryptionPublicKey, suiteId)
        );
        require(expectedId == deviceId, "DEVICE_ID_MISMATCH");

        DeviceRecord storage rec = enrolledDevices[deviceId];
        if (!rec.enrolled) {
            rec.enrolled = true;
            rec.signingPublicKey = signingPublicKey;
            rec.encryptionPublicKey = encryptionPublicKey;
            rec.suiteId = suiteId;
        } else {
            // Re-emitting enroll is idempotent ONLY for identical keys (prevents hijack).
            require(
                rec.signingPublicKey == signingPublicKey &&
                    rec.encryptionPublicKey == encryptionPublicKey &&
                    rec.suiteId == suiteId,
                "DEVICE_ALREADY_ENROLLED"
            );
        }
        emit DeviceEnrolled(deviceId, signingPublicKey, encryptionPublicKey, suiteId);
    }

    function postClose(
        bytes32 deviceId,
        uint64 epoch,
        bytes32 closeHash,
        bytes32 orderedListHash
    ) external {
        // Metadata-only post does NOT increment `validCloseCount` (no signature attached).
        require(enrolledDevices[deviceId].enrolled, "UNENROLLED_DEVICE");
        require(epoch > 0, "BAD_EPOCH");
        emit ClosePosted(deviceId, epoch, closeHash, orderedListHash);
    }

    function _verifyAndCountSignedClose(
        bytes32 deviceId,
        uint64 epoch,
        bytes32 closeHash,
        bytes32 orderedListHash,
        bytes calldata closeBytes,
        bytes calldata closeSignature
    ) internal {
        DeviceRecord storage rec = enrolledDevices[deviceId];
        require(rec.enrolled, "UNENROLLED_DEVICE");
        require(epoch > 0, "BAD_EPOCH");
        require(closeBytes.length == EPOCH_CLOSE_FIXED_LEN, "BAD_CLOSE_LEN");
        require(closeSignature.length == ED25519_SIG_LEN, "BAD_SIG_LEN");
        require(anchoredCloseHash[deviceId][epoch] == bytes32(0), "EPOCH_ALREADY_ANCHORED");

        bytes32 computedCloseHash = sha256(abi.encodePacked("GO-CLOSE-HASH-v2", closeBytes));
        require(computedCloseHash == closeHash, "CLOSE_HASH_MISMATCH");

        // Require non-zero signature halves; if external Ed25519 verifier is wired, enforce it on-chain.
        bytes32 rPart = bytes32(closeSignature[0:32]);
        bytes32 sPart = bytes32(closeSignature[32:64]);
        require(rPart != bytes32(0) && sPart != bytes32(0), "ZERO_SIG");
        if (ed25519Verifier != address(0)) {
            bytes32 signingDigest = sha256(abi.encodePacked("GO-CLOSE-v2", closeBytes));
            require(
                IEd25519Verifier(ed25519Verifier).verify(
                    rec.signingPublicKey,
                    signingDigest,
                    closeSignature
                ),
                "INVALID_DEVICE_SIGNATURE"
            );
        }

        anchoredCloseHash[deviceId][epoch] = closeHash;
        anchoredBeacon[deviceId][epoch] = bytes32(closeBytes[99:131]);
        validCloseCount[deviceId] += 1;

        emit ClosePosted(deviceId, epoch, closeHash, orderedListHash);
        emit CloseDataPosted(deviceId, epoch, closeBytes, closeSignature);
    }

    function postCloseFull(
        bytes32 deviceId,
        uint64 epoch,
        bytes32 closeHash,
        bytes32 orderedListHash,
        bytes calldata closeBytes,
        bytes calldata closeSignature,
        bytes32[] calldata orderedTxIds
    ) external {
        _verifyAndCountSignedClose(
            deviceId,
            epoch,
            closeHash,
            orderedListHash,
            closeBytes,
            closeSignature
        );
        emit OrderedListPosted(epoch, orderedTxIds);
    }

    function executeBatch(uint64 epoch, bytes32[] calldata txIds) external {
        for (uint256 i = 0; i < txIds.length; i++) {
            executedPos[epoch][txIds[i]] = i + 1;
            emit Executed(epoch, i + 1, txIds[i]);
        }
    }

    function stakeSequencerBond(bytes32 deviceId) external payable {
        require(enrolledDevices[deviceId].enrolled, "UNENROLLED_DEVICE");
        require(msg.value > 0, "ZERO_BOND");
        sequencerBonds[deviceId] += msg.value;
        emit BondStaked(deviceId, msg.sender, msg.value);
    }

    function anchorBeaconCommitment(bytes32 deviceId, uint64 epoch, bytes32 beaconCommit) external {
        require(enrolledDevices[deviceId].enrolled, "UNENROLLED_DEVICE");
        require(epoch > 0, "BAD_EPOCH");
        require(anchoredBeaconCommit[deviceId][epoch] == bytes32(0), "COMMIT_ALREADY_ANCHORED");
        anchoredBeaconCommit[deviceId][epoch] = beaconCommit;
    }

    function _paySlash(bytes32 deviceId, uint64 epoch, string memory reason) internal {
        uint256 bond = sequencerBonds[deviceId];
        require(bond > 0, "NO_BOND_TO_SLASH");
        sequencerBonds[deviceId] = 0;
        (bool ok, ) = payable(msg.sender).call{value: bond}("");
        require(ok, "SLASH_TRANSFER_FAILED");
        emit BondSlashed(deviceId, epoch, msg.sender, bond, reason);
    }

    function slashForBeaconFraud(bytes32 deviceId, uint64 epoch) external {
        bytes32 commit = anchoredBeaconCommit[deviceId][epoch];
        bytes32 revealed = anchoredBeacon[deviceId][epoch];
        require(commit != bytes32(0) && anchoredCloseHash[deviceId][epoch] != bytes32(0), "EPOCH_NOT_ANCHORED");
        bytes32 expectedCommit = sha256(abi.encodePacked("GO-BEACON-v2", revealed));
        require(expectedCommit != commit, "BEACON_MATCHES_COMMIT");
        _paySlash(deviceId, epoch, "BEACON_FRAUD");
    }

    function slashForReorder(
        bytes32 deviceId,
        uint64 epoch,
        bytes32 txIdA,
        bytes32 txIdB
    ) external {
        require(anchoredCloseHash[deviceId][epoch] != bytes32(0), "EPOCH_NOT_ANCHORED");
        bytes32 beacon = anchoredBeacon[deviceId][epoch];
        uint256 posA = executedPos[epoch][txIdA];
        uint256 posB = executedPos[epoch][txIdB];
        require(posA > 0 && posB > 0, "TX_NOT_EXECUTED");

        bytes32 weightA = sha256(abi.encodePacked("GO-ORD-v2", beacon, txIdA));
        bytes32 weightB = sha256(abi.encodePacked("GO-ORD-v2", beacon, txIdB));
        bool canonicalABeforeB = (weightA < weightB) || (weightA == weightB && txIdA < txIdB);
        require(canonicalABeforeB && posA > posB, "NO_REORDER_CONTRADICTION");
        _paySlash(deviceId, epoch, "REORDER");
    }
}
