// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface Vm {
    function expectRevert() external;
    function expectRevert(bytes calldata revertData) external;
    function assume(bool condition) external;
}

abstract contract Test {
    Vm internal constant vm =
        Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function assertEq(uint256 a, uint256 b) internal pure {
        require(a == b, "ASSERT_EQ_UINT_FAIL");
    }

    function assertEq(bytes32 a, bytes32 b) internal pure {
        require(a == b, "ASSERT_EQ_BYTES32_FAIL");
    }

    function assertTrue(bool ok) internal pure {
        require(ok, "ASSERT_TRUE_FAIL");
    }
}
