// SPDX-License-Identifier: GPL-3.0
pragma solidity >=0.8.12 <0.9.0;

import {IGuardianStorage} from "./IGuardianStorage.sol";
import {ISafe} from "./../../../interfaces/ISafe.sol";

// Custom errors with descriptive messages
error ModuleNotEnabled(string message);
error ZeroThreshold(string message);
error InvalidGuardian(string message);
error GuardianIsOwner(string message);
error DuplicateGuardian(string message);
error InvalidPreviousGuardian(string message);
error InvalidThreshold(string message);
error ThresholdExceedsGuardianCount(string message);
error CallerNotGuardian(string message);
error GuardianNotFound(string message);

/**
 * @title GuardianStorage
 * @notice Contract storing the state of wallets related to guardians.
 * This contract contains all guardian management rules, only enabled modules for a wallet can modify its state.
 * @author CANDIDE Labs team
 */
contract GuardianStorage is IGuardianStorage {
    address internal constant SENTINEL_GUARDIANS = address(0x1);

    struct GuardianStorageEntry {
        // the list of guardians, implemented as a linked list with a sentinel
        mapping(address => address) guardians;
        // guardians count
        uint256 count;
        // recovery threshold
        uint256 threshold;
    }

    mapping (address => GuardianStorageEntry) internal entries;

    event GuardianAdded(address indexed wallet, address indexed guardian);
    event GuardianRevoked(address indexed wallet, address indexed guardian);
    event ChangedThreshold(address indexed wallet, uint256 threshold);

    /**
     * @dev Reverts if the caller is not an enabled module.
     */
    modifier onlyWhenModuleIsEnabled() {
        if (!ISafe(payable(msg.sender)).isModuleEnabled(address(this)))
            revert ModuleNotEnabled("GS: module not enabled");
        _;
    }

    /**
     * @dev Lets an authorised module add a guardian to a wallet and change the threshold.
     * @param _guardian The guardian to add.
     */
    function addGuardianWithThreshold(address _guardian, uint256 _threshold) external onlyWhenModuleIsEnabled() {
        if (_threshold == 0) revert ZeroThreshold("GS: zero threshold");
        if (_guardian == address(0) || _guardian == SENTINEL_GUARDIANS || _guardian == msg.sender)
            revert InvalidGuardian("GS: invalid guardian");
        if (ISafe(payable(msg.sender)).isOwner(_guardian))
            revert GuardianIsOwner("GS: guardian is owner");
        GuardianStorageEntry storage entry = entries[msg.sender];
        if (entry.guardians[_guardian] != address(0))
            revert DuplicateGuardian("GS: duplicate guardian");
        if (entry.count == 0) {
            entry.guardians[SENTINEL_GUARDIANS] = _guardian;
            entry.guardians[_guardian] = SENTINEL_GUARDIANS;
        } else {
            entry.guardians[_guardian] = entry.guardians[SENTINEL_GUARDIANS];
            entry.guardians[SENTINEL_GUARDIANS] = _guardian;
        }
        entry.count++;
        emit GuardianAdded(msg.sender, _guardian);
        if (entry.threshold != _threshold) {
            _changeThreshold(msg.sender, _threshold);
        }
    }

    /**
     * @dev Lets an authorised module revoke a guardian from a wallet and change the threshold.
     * @param _prevGuardian Guardian that pointed to the guardian to be removed in the linked list
     * @param _guardian The guardian to revoke.
     */
    function revokeGuardianWithThreshold(address _prevGuardian, address _guardian, uint256 _threshold) external onlyWhenModuleIsEnabled() {
        GuardianStorageEntry storage entry = entries[msg.sender];
        if (_guardian == address(0) || _guardian == SENTINEL_GUARDIANS)
            revert InvalidGuardian("GS: invalid guardian");
        if (entry.guardians[_prevGuardian] != _guardian)
            revert InvalidPreviousGuardian("GS: invalid previous guardian");
        if (entry.count - 1 < _threshold)
            revert InvalidThreshold("GS: invalid threshold");
        
        _removeGuardian(msg.sender, _prevGuardian, _guardian, _threshold);
    }

    /**
     * @dev Allows to update the number of required confirmations by guardians.
     * @param _threshold New threshold.
     */
    function changeThreshold(uint256 _threshold) external onlyWhenModuleIsEnabled() {
        _changeThreshold(msg.sender, _threshold);
    }

    function _changeThreshold(address _wallet, uint256 _threshold) internal {
        GuardianStorageEntry storage entry = entries[_wallet];
        if (_threshold > entry.count)
            revert ThresholdExceedsGuardianCount("GS: threshold exceeds guardian count");
        if (entry.count > 0) {
            if (_threshold == 0)
                revert ZeroThreshold("GS: zero threshold");
        }
        entry.threshold = _threshold;
        emit ChangedThreshold(_wallet, _threshold);
    }

    /**
     * @dev Checks if an account is a guardian for a wallet.
     * @param _wallet The target wallet.
     * @param _guardian The account.
     * @return true if the account is a guardian for a wallet.
     */
    function isGuardian(address _wallet, address _guardian) public view returns (bool) {
        return _guardian != SENTINEL_GUARDIANS && entries[_wallet].guardians[_guardian] != address(0);
    }

    /**
     * @dev Returns the number of guardians for a wallet.
     * @param _wallet The target wallet.
     * @return the number of guardians.
     */
    function guardiansCount(address _wallet) public view returns (uint256) {
        return entries[_wallet].count;
    }

    /**
     * @dev Retrieves the wallet threshold count.
     * @param _wallet The target wallet.
     * @return uint256 Threshold count.
     */
    function threshold(address _wallet) public view returns (uint256) {
        return entries[_wallet].threshold;
    }

    /**
     * @dev Gets the list of guardians for a wallet.
     * @param _wallet The target wallet.
     * @return address[] list of guardians.
     */
    function getGuardians(address _wallet) public view returns (address[] memory) {
        GuardianStorageEntry storage entry = entries[_wallet];
        if (entry.count == 0) {
            return new address[](0);
        }
        address[] memory array = new address[](entry.count);

        uint256 index = 0;
        address currentGuardian = entry.guardians[SENTINEL_GUARDIANS];
        while (currentGuardian != SENTINEL_GUARDIANS) {
            array[index] = currentGuardian;
            currentGuardian = entry.guardians[currentGuardian];
            index++;
        }
        return array;
    }

    /**
     * @dev Allows a guardian to remove itself from a wallet.
     * Once the guardian is removed, if the current threshold is higher than the number of remaining guardians,
     * the threshold is automatically reduced to match the new guardian count.
     * @param _wallet The target wallet from which the guardian is removing itself.
     */
    function removeSelfGuardian(address _wallet) external onlyWhenModuleIsEnabled() {
        GuardianStorageEntry storage entry = entries[_wallet];
        if (!isGuardian(_wallet, msg.sender))
            revert CallerNotGuardian("GS: caller is not a guardian");

        // Find the previous guardian in the linked list.
        address prevGuardian = SENTINEL_GUARDIANS;
        while (entry.guardians[prevGuardian] != msg.sender) {
            prevGuardian = entry.guardians[prevGuardian];
            if (prevGuardian == SENTINEL_GUARDIANS)
                revert GuardianNotFound("GS: guardian not found");
        }
        
        // Compute new threshold automatically.
        uint256 newCount = entry.count - 1;
        uint256 newThreshold = entry.threshold;
        if (newThreshold > newCount) {
            newThreshold = newCount;
        }
        
        _removeGuardian(_wallet, prevGuardian, msg.sender, newThreshold);
    }

    // Internal helper to remove a guardian from the linked list.
    function _removeGuardian(address _wallet, address _prevGuardian, address _guardian, uint256 _threshold) internal {
        GuardianStorageEntry storage entry = entries[_wallet];
        // Remove the guardian.
        entry.guardians[_prevGuardian] = entry.guardians[_guardian];
        entry.guardians[_guardian] = address(0);
        entry.count--;
        emit GuardianRevoked(_wallet, _guardian);
        // Update threshold if required.
        if (entry.threshold != _threshold) {
            _changeThreshold(_wallet, _threshold);
        }
    }
}