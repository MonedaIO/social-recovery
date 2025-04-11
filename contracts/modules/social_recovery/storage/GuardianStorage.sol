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
 * This contract contains all guardian management rules; only enabled modules for a wallet can modify its state.
 * @author CANDIDE Labs team
 */
contract GuardianStorage is IGuardianStorage {
    // Sentinel value for implementing the linked list of guardians.
    address internal constant SENTINEL_GUARDIANS = address(0x1);

    /**
     * @notice Data structure holding guardians linked list, count and threshold for a wallet.
     */
    struct GuardianStorageEntry {
        // The list of guardians, implemented as a linked list with a sentinel.
        mapping(address => address) guardians;
        // Total count of guardians.
        uint256 count;
        // Recovery threshold.
        uint256 threshold;
    }

    // Mapping of wallet address to its guardians storage entry.
    mapping (address => GuardianStorageEntry) internal entries;

    // Events for tracking guardian changes and threshold updates.
    event GuardianAdded(address indexed wallet, address indexed guardian);
    event GuardianRevoked(address indexed wallet, address indexed guardian);
    event ChangedThreshold(address indexed wallet, uint256 threshold);

    /**
     * @dev Reverts if the caller is not an enabled module.
     */
    modifier onlyWhenModuleIsEnabled() {
        if (!ISafe(payable(msg.sender)).isModuleEnabled(address(this))) {
            revert ModuleNotEnabled("GS: method only callable when module is enabled");
        }
        _;
    }

    /**
     * @dev Lets an authorised module add a guardian to a wallet and change the threshold.
     * @param _guardian The guardian to add.
     * @param _threshold The new threshold.
     */
    function addGuardianWithThreshold(address _guardian, uint256 _threshold) external onlyWhenModuleIsEnabled() {
        // Validate threshold: it must be non-zero.
        if (_threshold == 0) {
            revert ZeroThreshold("GS: zero threshold");
        }

        // Validate guardian address: cannot be zero, the sentinel, or the module calling this function.
        if (_guardian == address(0) || _guardian == SENTINEL_GUARDIANS || _guardian == msg.sender) {
            revert InvalidGuardian("GS: invalid guardian");
        }

        // Ensure the guardian is not already an owner for this wallet.
        if (ISafe(payable(msg.sender)).isOwner(_guardian)) {
            revert GuardianIsOwner("GS: guardian cannot be an owner");
        }

        // Retrieve the wallet's guardian storage entry.
        GuardianStorageEntry storage entry = entries[msg.sender];

        // Check for duplicate guardian entry.
        if (entry.guardians[_guardian] != address(0)) {
            revert DuplicateGuardian("GS: duplicate guardian");
        }

        // Insert the new guardian into the linked list.
        if (entry.count == 0) {
            // Initialization: first guardian points to sentinel, and sentinel points to the first guardian.
            entry.guardians[SENTINEL_GUARDIANS] = _guardian;
            entry.guardians[_guardian] = SENTINEL_GUARDIANS;
        } else {
            // Insert the new guardian at the head of the list.
            entry.guardians[_guardian] = entry.guardians[SENTINEL_GUARDIANS];
            entry.guardians[SENTINEL_GUARDIANS] = _guardian;
        }
        // Increase the guardian count.
        entry.count++;
        emit GuardianAdded(msg.sender, _guardian);

        // Update threshold if the current threshold differs from the requested new threshold.
        if (entry.threshold != _threshold) {
            _changeThreshold(msg.sender, _threshold);
        }
    }

    /**
     * @dev Lets an authorised module revoke a guardian from a wallet and change the threshold.
     * @param _prevGuardian The guardian that points to the guardian to be removed in the linked list.
     * @param _guardian The guardian to revoke.
     * @param _threshold The new threshold.
     */
    function revokeGuardianWithThreshold(address _prevGuardian, address _guardian, uint256 _threshold) external onlyWhenModuleIsEnabled() {
        GuardianStorageEntry storage entry = entries[msg.sender];

        // Validate guardian address: cannot be zero or the sentinel.
        if (_guardian == address(0) || _guardian == SENTINEL_GUARDIANS) {
            revert InvalidGuardian("GS: invalid guardian");
        }
        // Validate that _prevGuardian actually points to _guardian in the linked list.
        if (entry.guardians[_prevGuardian] != _guardian) {
            revert InvalidPreviousGuardian("GS: invalid previous guardian");
        }
        // Validate that the new threshold is not greater than the remaining guardians count.
        if (entry.count - 1 < _threshold) {
            revert InvalidThreshold("GS: invalid threshold");
        }
        
        // Remove the guardian using the internal helper.
        _removeGuardian(msg.sender, _prevGuardian, _guardian, _threshold);
    }

    /**
     * @dev Allows an authorised module to update the number of required confirmations (threshold) by guardians.
     * @param _threshold New threshold.
     */
    function changeThreshold(uint256 _threshold) external onlyWhenModuleIsEnabled() {
        _changeThreshold(msg.sender, _threshold);
    }

    /**
     * @dev Internal function to update the wallet's threshold.
     * @param _wallet The wallet address.
     * @param _threshold The new threshold value.
     */
    function _changeThreshold(address _wallet, uint256 _threshold) internal {
        GuardianStorageEntry storage entry = entries[_wallet];

        // Ensure the new threshold is not greater than the total number of guardians.
        if (_threshold > entry.count) {
            revert ThresholdExceedsGuardianCount("GS: threshold must be lower or equal to guardians count");
        }

        // If the wallet has guardians, the threshold must be non-zero.
        if (entry.count > 0) {
            if (_threshold == 0) {
                revert ZeroThreshold("GS: threshold cannot be 0");
            }
        }
        entry.threshold = _threshold;
        emit ChangedThreshold(_wallet, _threshold);
    }

    /**
     * @dev Checks if an account is a guardian for a given wallet.
     * @param _wallet The target wallet.
     * @param _guardian The account to check.
     * @return true if the account is a registered guardian.
     */
    function isGuardian(address _wallet, address _guardian) public view returns (bool) {
        return (_guardian != SENTINEL_GUARDIANS && entries[_wallet].guardians[_guardian] != address(0));
    }

    /**
     * @dev Returns the number of guardians for a given wallet.
     * @param _wallet The target wallet.
     * @return The number of registered guardians.
     */
    function guardiansCount(address _wallet) public view returns (uint256) {
        return entries[_wallet].count;
    }

    /**
     * @dev Retrieves the current threshold for a given wallet.
     * @param _wallet The target wallet.
     * @return The required number of guardian confirmations.
     */
    function threshold(address _wallet) public view returns (uint256) {
        return entries[_wallet].threshold;
    }

    /**
     * @dev Gets the list of guardians for a given wallet by traversing the linked list.
     * @param _wallet The target wallet.
     * @return An array containing all guardian addresses.
     */
    function getGuardians(address _wallet) public view returns (address[] memory) {
        GuardianStorageEntry storage entry = entries[_wallet];

        // If no guardians are registered, return an empty array.
        if (entry.count == 0) {
            return new address[](0);
        }
        // Initialize the array with the count of guardians.
        address[] memory array = new address[](entry.count);
        uint256 index = 0;
        // Start from the first guardian referenced by the sentinel.
        address currentGuardian = entry.guardians[SENTINEL_GUARDIANS];

        // Traverse the linked list until we circle back to the sentinel.
        while (currentGuardian != SENTINEL_GUARDIANS) {
            array[index] = currentGuardian;
            currentGuardian = entry.guardians[currentGuardian];
            index++;
        }
        return array;
    }

    /**
     * @dev Allows a guardian to remove itself from a wallet.
     * If after removal the current threshold is above the remaining number of guardians,
     * the threshold is automatically adjusted.
     * @param _wallet The target wallet from which the guardian is removing itself.
     */
    function removeSelfGuardian(address _wallet) external onlyWhenModuleIsEnabled() {
        GuardianStorageEntry storage entry = entries[_wallet];

        // Ensure the caller is indeed a guardian.
        if (!isGuardian(_wallet, msg.sender)) {
            revert CallerNotGuardian("GS: caller is not a guardian");
        }

        // Safely find the previous guardian in the linked list by iterating at most 'entry.count' times.
        address prevGuardian = SENTINEL_GUARDIANS;
        uint256 originalCount = entry.count;
        bool found = false;
        for (uint256 i = 0; i < originalCount; i++) {
            if (entry.guardians[prevGuardian] == msg.sender) {
                found = true;
                break;
            }
            prevGuardian = entry.guardians[prevGuardian];
        }
        if (!found) {
            revert GuardianNotFound("GS: guardian not found");
        }
        
        // Compute the new threshold based on the reduced guardian count.
        uint256 newCount = entry.count - 1;
        uint256 newThreshold = entry.threshold;
        // Adjust threshold if it exceeds the new number of guardians.
        if (newThreshold > newCount) {
            newThreshold = newCount;
        }
        
        // Remove the guardian using the internal helper.
        _removeGuardian(_wallet, prevGuardian, msg.sender, newThreshold);
    }

    /**
     * @dev Internal helper to remove a guardian from the linked list.
     * It adjusts the linked list, decreases the guardian count, and updates the threshold if needed.
     * @param _wallet The wallet address.
     * @param _prevGuardian The previous guardian pointer in the linked list.
     * @param _guardian The guardian to be removed.
     * @param _threshold The new threshold value to set.
     */
    function _removeGuardian(address _wallet, address _prevGuardian, address _guardian, uint256 _threshold) internal {
        GuardianStorageEntry storage entry = entries[_wallet];
        // Bypass the _guardian node in the linked list.
        entry.guardians[_prevGuardian] = entry.guardians[_guardian];
        // Clear the removed guardian's link.
        entry.guardians[_guardian] = address(0);
        // Decrement the number of guardians.
        entry.count--;
        emit GuardianRevoked(_wallet, _guardian);
        // If the threshold has changed, update it accordingly.
        if (entry.threshold != _threshold) {
            _changeThreshold(_wallet, _threshold);
        }
    }
}