// SPDX-License-Identifier: GPL-3.0
pragma solidity >=0.8.12 <0.9.0;

import {GuardianStorage} from "./storage/GuardianStorage.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {ISafe, IOwnerManager, Enum} from "./../../interfaces/ISafe.sol";

// @dev Thrown when the caller is not a registered guardian.
error SenderNotGuardian(string message);
// @dev Thrown when the array of new owners provided is empty.
error OwnersEmpty(string message);
// @dev Thrown when the new threshold is invalid (i.e. zero or greater than the number of new owners).
error InvalidNewThreshold(string message);
// @dev Thrown when the number of guardian confirmations is less than the required threshold.
error NotEnoughApprovals(string message);
// @dev Thrown when the wallet's recovery period is set to 0.
error InvalidRecoveryPeriod(string message);
// @dev Thrown when the wallet's recovery period has not been set.
error RecoveryPeriodNotSet(string message);
// @dev Thrown when attempting to finalize the recovery before the recovery period has elapsed.
error RecoveryPeriodStillPending(string message);
// @dev Thrown when the safe fails to remove an owner during the recovery process.
error OwnerRemovalFailed(string message);
// @dev Thrown when the safe fails to replace an owner during the recovery process.
error OwnerReplacementFailed(string message);
// @dev Thrown when the safe fails to add a new owner during the recovery process.
error OwnerAdditionFailed(string message);
// @dev Thrown when duplicate signatures or an invalid ordering of guardian signatures is detected.
error DuplicateSignersOrInvalidOrdering(string message);
// @dev Thrown when an empty signatures array is provided where one is expected.
error EmptySignatures(string message);
// @dev Thrown when a null signature is provided and the caller does not match the expected signer.
error InvalidNullSignatureSigner(string message);
// @dev Thrown when a guardian's signature is invalid.
error InvalidGuardianSignature(string message);
// @dev Thrown when a caller is not the wallet (safe) itself.
error UnauthorizedWallet(string message);

/// @title Social Recovery Module
/// @notice Module implementing social recovery with guardian confirmations.
/// @dev Uses a wallet-specific, one-time set recovery period.
/// @author CANDIDE Labs
contract SocialRecoveryModule is GuardianStorage {
    string public constant NAME = "Social Recovery Module";
    string public constant VERSION = "0.0.2";

    // keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
    bytes32 private constant DOMAIN_SEPARATOR_TYPEHASH = 0x8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f;

    // keccak256("ExecuteRecovery(address wallet,address[] newOwners,uint256 newThreshold,uint256 nonce)")
    bytes32 private constant EXECUTE_RECOVERY_TYPEHASH = 0x124b64921a7c7e677c6cc3b132eaaa57130bc6fc05ab157f35fe5264a7c198d5;

    // Sentinel value used when interacting with a linked list of safe owners.
    address internal constant SENTINEL_OWNERS = address(0x1);

    struct SignatureData {
        address signer;
        bytes signature;
    }

    struct RecoveryRequest {
        uint256 guardiansApprovalCount;
        uint256 newThreshold;
        uint64 executeAfter;
        address[] newOwners;
    }

    mapping(address => RecoveryRequest) internal recoveryRequests;
    mapping(bytes32 => mapping(address => bool)) internal confirmedHashes;
    mapping(address => uint256) internal walletsNonces;

    // Mapping for wallet-specific recovery periods.
    // Once set through setRecoveryPeriod(), it cannot be changed.
    mapping(address => uint256) internal recoveryPeriods;

    event RecoveryPeriodSet(address indexed wallet, uint256 recoveryPeriod);
    event RecoveryExecuted(
        address indexed wallet,
        address[] indexed newOwners,
        uint256 newThreshold,
        uint256 nonce,
        uint64 executeAfter,
        uint256 guardiansApprovalCount
    );
    event RecoveryFinalized(address indexed wallet, address[] indexed newOwners, uint256 newThreshold, uint256 nonce);
    event RecoveryCanceled(address indexed wallet, uint256 nonce);
    event NonceInvalidated(address indexed wallet, uint256 nonce);

    /// @notice Modifier reverting if there is no ongoing recovery request.
    modifier whenRecovery(address _wallet) {
        if (recoveryRequests[_wallet].executeAfter == 0) {
            // Note: This error could also be used when the wallet's recovery period is unset.
            revert RecoveryPeriodNotSet("SM: no ongoing recovery");
        }
        _;
    }

    // NOTE: The global immutable recoveryPeriod is removed. The constructor is now empty.
    constructor() {}

    /// @dev Retrieves the chain id used by this contract.
    function getChainId() public view returns (uint256) {
        uint256 id;
        // solhint-disable-next-line no-inline-assembly
        assembly {
            id := chainid()
        }
        return id;
    }

    /// @dev Computes the EIP-712 domain separator.
    function domainSeparator() public view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    DOMAIN_SEPARATOR_TYPEHASH,
                    keccak256(abi.encodePacked(NAME)),
                    keccak256(abi.encodePacked(VERSION)),
                    getChainId(),
                    this
                )
            );
    }

    /// @dev Returns the bytes to be signed by guardians for recovery, as specified by EIP-712.
    function encodeRecoveryData(
        address _wallet,
        address[] calldata _newOwners,
        uint256 _newThreshold,
        uint256 _nonce
    ) public view returns (bytes memory) {
        bytes32 recoveryHash = keccak256(
            abi.encode(EXECUTE_RECOVERY_TYPEHASH, _wallet, keccak256(abi.encodePacked(_newOwners)), _newThreshold, _nonce)
        );
        return abi.encodePacked(bytes1(0x19), bytes1(0x01), domainSeparator(), recoveryHash);
    }

    /// @dev Generates the recovery hash that should be used for guardian signatures.
    function getRecoveryHash(
        address _wallet,
        address[] calldata _newOwners,
        uint256 _newThreshold,
        uint256 _nonce
    ) public view returns (bytes32) {
        return keccak256(encodeRecoveryData(_wallet, _newOwners, _newThreshold, _nonce));
    }

    /// @dev Validates that the provided signature is from a guardian and is valid.
    function validateGuardianSignature(address _wallet, bytes32 _signHash, address _signer, bytes memory _signature) public view {
        if (!isGuardian(_wallet, _signer)) {
            revert SenderNotGuardian("SM: Signer not a guardian");
        }
        if (!SignatureChecker.isValidSignatureNow(_signer, _signHash, _signature)) {
            revert InvalidGuardianSignature("SM: Invalid guardian signature");
        }
    }

    /// @notice Sets the wallet's recovery period (in seconds).
    /// @dev Can only be set once and only via an enabled module.
    /// @param _wallet The target wallet address.
    /// @param _recoveryPeriod The recovery period in seconds.
    function setRecoveryPeriod(address _wallet, uint256 _recoveryPeriod) external onlyWhenModuleIsEnabled {
        if (_recoveryPeriod == 0) {
            revert InvalidRecoveryPeriod("SM: recovery period cannot be 0");
        }
        if (recoveryPeriods[_wallet] != 0) {
            revert RecoveryPeriodAlreadySet("SM: recovery period already set");
        }
        // Ensure that only the wallet itself can set its recovery period.
        if (msg.sender != _wallet) {
            revert UnauthorizedWallet("SM: caller must be the wallet");
        }

        recoveryPeriods[_wallet] = _recoveryPeriod;
        emit RecoveryPeriodSet(_wallet, _recoveryPeriod);
    }

    /// @notice Returns the recovery period for a given wallet.
    /// @param _wallet The target wallet address.
    /// @return _recoveryPeriod recovery period in seconds.
    function getRecoveryPeriod(address _wallet) external view returns (uint256 _recoveryPeriod) {
        return recoveryPeriods[_wallet];
    }

    /// @notice Lets a single guardian confirm a recovery request.
    /// @param _wallet The target wallet.
    /// @param _newOwners The new owners' addresses.
    /// @param _newThreshold The new threshold for the safe.
    /// @param _execute Whether to auto-trigger recovery execution.
    function confirmRecovery(address _wallet, address[] calldata _newOwners, uint256 _newThreshold, bool _execute) external {
        if (!isGuardian(_wallet, msg.sender)) {
            revert SenderNotGuardian("SM: sender not a guardian");
        }
        if (_newOwners.length == 0) {
            revert OwnersEmpty("SM: owners cannot be empty");
        }
        if (_newThreshold == 0 || _newOwners.length < _newThreshold) {
            revert InvalidNewThreshold("SM: invalid new threshold");
        }
        uint256 _nonce = nonce(_wallet);
        bytes32 recoveryHash = getRecoveryHash(_wallet, _newOwners, _newThreshold, _nonce);
        confirmedHashes[recoveryHash][msg.sender] = true;
        if (!_execute) return;
        uint256 guardiansThreshold = threshold(_wallet);
        uint256 _approvalCount = getRecoveryApprovals(_wallet, _newOwners, _newThreshold);
        if (_approvalCount < guardiansThreshold) {
            revert NotEnoughApprovals("SM: confirmed signatures less than threshold");
        }
        _executeRecovery(_wallet, _newOwners, _newThreshold, _approvalCount);
    }

    /// @notice Lets multiple guardians confirm a recovery request.
    /// @param _wallet The target wallet.
    /// @param _newOwners The new owners' addresses.
    /// @param _newThreshold The new threshold for the safe.
    /// @param _signatures The set of guardian signatures.
    /// @param _execute Whether to auto-trigger recovery execution.
    function multiConfirmRecovery(
        address _wallet,
        address[] calldata _newOwners,
        uint256 _newThreshold,
        SignatureData[] memory _signatures,
        bool _execute
    ) external {
        if (_newOwners.length == 0) {
            revert OwnersEmpty("SM: owners cannot be empty");
        }
        if (_newThreshold == 0 || _newOwners.length < _newThreshold) {
            revert InvalidNewThreshold("SM: invalid new threshold");
        }
        if (_signatures.length == 0) {
            revert EmptySignatures("SM: empty signatures");
        }
        uint256 guardiansThreshold = threshold(_wallet);
        if (guardiansThreshold == 0) {
            revert NotEnoughApprovals("SM: empty guardians");
        }
        uint256 _nonce = nonce(_wallet);
        bytes32 recoveryHash = getRecoveryHash(_wallet, _newOwners, _newThreshold, _nonce);
        address lastSigner = address(0);
        for (uint256 i = 0; i < _signatures.length; i++) {
            SignatureData memory value = _signatures[i];
            if (value.signature.length == 0) {
                if (!isGuardian(_wallet, msg.sender)) {
                    revert SenderNotGuardian("SM: sender not a guardian");
                }
                if (msg.sender != value.signer) {
                    revert InvalidNullSignatureSigner("SM: null signature should have the signer as the sender");
                }
            } else {
                validateGuardianSignature(_wallet, recoveryHash, value.signer, value.signature);
            }
            if (value.signer <= lastSigner) {
                revert DuplicateSignersOrInvalidOrdering("SM: duplicate signers/invalid ordering");
            }
            confirmedHashes[recoveryHash][value.signer] = true;
            lastSigner = value.signer;
        }
        if (!_execute) return;
        uint256 _approvalCount = getRecoveryApprovals(_wallet, _newOwners, _newThreshold);
        if (_approvalCount < guardiansThreshold) {
            revert NotEnoughApprovals("SM: confirmed signatures less than threshold");
        }
        _executeRecovery(_wallet, _newOwners, _newThreshold, _approvalCount);
    }

    /// @notice Initiates the recovery process once sufficient approvals have been collected.
    /// @param _wallet The target wallet.
    /// @param _newOwners The new owners' addresses.
    /// @param _newThreshold The new threshold for the safe.
    /// @param _approvalCount The number of guardian approvals.
    function _executeRecovery(address _wallet, address[] calldata _newOwners, uint256 _newThreshold, uint256 _approvalCount) internal {
        uint256 _nonce = nonce(_wallet);
        // If an ongoing recovery exists, allow replacement only if more approvals are collected.
        RecoveryRequest storage request = recoveryRequests[_wallet];
        if (request.executeAfter > 0) {
            if (_approvalCount <= request.guardiansApprovalCount) {
                revert NotEnoughApprovals("SM: not enough approvals for replacement");
            }
            delete recoveryRequests[_wallet];
            emit RecoveryCanceled(_wallet, _nonce - 1);
        }
        // Use the wallet-specific recovery period.
        uint256 walletRecoveryPeriod = recoveryPeriods[_wallet];
        if (walletRecoveryPeriod == 0) {
            revert RecoveryPeriodNotSet("SM: recovery period not set");
        }
        uint64 executeAfter = uint64(block.timestamp + walletRecoveryPeriod);
        recoveryRequests[_wallet] = RecoveryRequest(_approvalCount, _newThreshold, executeAfter, _newOwners);
        walletsNonces[_wallet]++;
        emit RecoveryExecuted(_wallet, _newOwners, _newThreshold, _nonce, executeAfter, _approvalCount);
    }

    /// @notice Finalizes an ongoing recovery request if the recovery period has elapsed.
    /// @param _wallet The target wallet.
    function finalizeRecovery(address _wallet) external whenRecovery(_wallet) {
        RecoveryRequest storage request = recoveryRequests[_wallet];
        if (uint64(block.timestamp) < request.executeAfter) {
            revert RecoveryPeriodStillPending("SM: recovery period still pending");
        }
        address[] memory newOwners = request.newOwners;
        uint256 newThreshold = request.newThreshold;
        delete recoveryRequests[_wallet];

        ISafe safe = ISafe(payable(_wallet));
        address[] memory owners = safe.getOwners();

        for (uint256 i = (owners.length - 1); i > 0; --i) {
            bool success = safe.execTransactionFromModule({
                to: _wallet,
                value: 0,
                data: abi.encodeCall(IOwnerManager.removeOwner, (owners[i - 1], owners[i], 1)),
                operation: Enum.Operation.Call
            });
            if (!success) {
                revert OwnerRemovalFailed("SM: owner removal failed");
            }
        }

        for (uint256 i = 0; i < newOwners.length; i++) {
            if (isGuardian(_wallet, newOwners[i])) {
                revert SenderNotGuardian("SM: new owner cannot be guardian");
            }
            bool success;
            if (i == 0) {
                if (newOwners[i] == owners[i]) continue;
                success = safe.execTransactionFromModule({
                    to: _wallet,
                    value: 0,
                    data: abi.encodeCall(IOwnerManager.swapOwner, (SENTINEL_OWNERS, owners[i], newOwners[i])),
                    operation: Enum.Operation.Call
                });
                if (!success) {
                    revert OwnerReplacementFailed("SM: owner replacement failed");
                }
                continue;
            }
            success = safe.execTransactionFromModule({
                to: _wallet,
                value: 0,
                data: abi.encodeCall(IOwnerManager.addOwnerWithThreshold, (newOwners[i], 1)),
                operation: Enum.Operation.Call
            });
            if (!success) {
                revert OwnerAdditionFailed("SM: owner addition failed");
            }
        }

        if (newThreshold > 1) {
            bool success = safe.execTransactionFromModule({
                to: _wallet,
                value: 0,
                data: abi.encodeCall(IOwnerManager.changeThreshold, (newThreshold)),
                operation: Enum.Operation.Call
            });
            if (!success) {
                revert ThresholdChangeFailed("SM: change threshold failed");
           }
        }

        emit RecoveryFinalized(_wallet, newOwners, newThreshold, walletsNonces[_wallet] - 1);
    }

    /// @notice Allows the wallet owner to cancel an ongoing recovery request.
    function cancelRecovery() external whenRecovery(msg.sender) {
        delete recoveryRequests[msg.sender];
        emit RecoveryCanceled(msg.sender, walletsNonces[msg.sender] - 1);
    }

    /// @notice Invalidates the wallet's current nonce.
    /// @dev This invalidates existing recovery confirmations and can be used during configuration changes.
    function invalidateNonce() external {
        walletsNonces[msg.sender]++;
        emit NonceInvalidated(msg.sender, walletsNonces[msg.sender] - 1);
    }

    /// @notice Retrieves the current recovery request for a given wallet.
    /// @param _wallet The target wallet.
    /// @return request The recovery request details.
    function getRecoveryRequest(address _wallet) public view returns (RecoveryRequest memory request) {
        return recoveryRequests[_wallet];
    }

    /// @notice Returns the guardian approval count for a recovery request at the current nonce.
    /// @param _wallet The target wallet.
    /// @param _newOwners The new owners' addresses.
    /// @param _newThreshold The new threshold.
    /// @return approvalCount The number of approvals collected.
    function getRecoveryApprovals(
        address _wallet,
        address[] calldata _newOwners,
        uint256 _newThreshold
    ) public view returns (uint256 approvalCount) {
        uint256 _nonce = nonce(_wallet);
        bytes32 recoveryHash = getRecoveryHash(_wallet, _newOwners, _newThreshold, _nonce);
        address[] memory guardians = getGuardians(_wallet);
        for (uint256 i = 0; i < guardians.length; i++) {
            if (confirmedHashes[recoveryHash][guardians[i]]) {
                approvalCount++;
            }
        }
    }

    /// @notice Checks whether a specific guardian has approved the current recovery request.
    /// @param _wallet The target wallet.
    /// @param _guardian The guardian to check.
    /// @param _newOwners The new owners' addresses.
    /// @param _newThreshold The new threshold.
    /// @return True if the guardian approved, false otherwise.
    function hasGuardianApproved(
        address _wallet,
        address _guardian,
        address[] calldata _newOwners,
        uint256 _newThreshold
    ) public view returns (bool) {
        uint256 _nonce = nonce(_wallet);
        bytes32 recoveryHash = getRecoveryHash(_wallet, _newOwners, _newThreshold, _nonce);
        return confirmedHashes[recoveryHash][_guardian];
    }

    /// @notice Returns the current module nonce for a wallet.
    /// @param _wallet The target wallet.
    /// @return _nonce The nonce.
    function nonce(address _wallet) public view returns (uint256 _nonce) {
        return walletsNonces[_wallet];
    }
}
