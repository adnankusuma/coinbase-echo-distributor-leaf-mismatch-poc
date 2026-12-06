// SPDX-License-Identifier: GPL-3.0-only
pragma solidity ^0.8.23;

import {IGenericRegistry} from "echo/interfaces/IGenericRegistry.sol";

/// @notice Minimal stand-in for GenericRegistry used only by the PoC harness.
/// The Distributor under test only reads PLATFORM_CARRY_RECEIVER from the
/// registry (in withdrawCarryPlatform, which the PoC does not exercise).
contract StubGenericRegistry is IGenericRegistry {
    mapping(bytes32 => bytes32) private _values;

    function setBytes32(bytes32 key, bytes32 value) external {
        _values[key] = value;
    }

    function setAddress(bytes32 key, address value) external {
        _values[key] = bytes32(uint256(uint160(value)));
    }

    function setUint256(bytes32 key, uint256 value) external {
        _values[key] = bytes32(value);
    }

    function setInt256(bytes32 key, int256 value) external {
        _values[key] = bytes32(uint256(value));
    }

    function setBool(bytes32 key, bool value) external {
        _values[key] = bytes32(uint256(value ? 1 : 0));
    }

    function readBytes32(bytes32 key) external view returns (bytes32) {
        return _values[key];
    }

    function readAddress(bytes32 key) external view returns (address) {
        return address(uint160(uint256(_values[key])));
    }

    function readUint256(bytes32 key) external view returns (uint256) {
        return uint256(_values[key]);
    }

    function readInt256(bytes32 key) external view returns (int256) {
        return int256(uint256(_values[key]));
    }

    function readBool(bytes32 key) external view returns (bool) {
        return uint256(_values[key]) == 1;
    }
}
