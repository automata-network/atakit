// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

/// @title EmulatorDcapAttestation
/// @notice Stateless Intel TDX DCAP V2 mock for local Atakit emulation (`anvil_setCode`).
/// @dev Strictly validates TDQUOTE V4/V5 framing and emits canonical OutputV2 (format 2.1)
///      bound to `keccak256(rawQuote)` and `keccak256(quoteBody)` without checking Intel
///      hardware signatures or PCCS collateral. Contains zero storage or immutables.
contract EmulatorDcapAttestation {
    uint256 private constant QUOTE_HEADER_SIZE = 48;
    uint256 private constant V5_BODY_HEADER_SIZE = 6;
    uint256 private constant TD10_BODY_SIZE = 584;
    uint256 private constant TD15_BODY_SIZE = 648;

    uint16 private constant QUOTE_BODY_TYPE_TD10 = 2;
    uint16 private constant QUOTE_BODY_TYPE_TD15 = 3;
    uint32 private constant INTEL_TDX_TEE_TYPE = 0x81;

    error InvalidQuote();
    error UnsupportedInEmulator();

    /// @notice DCAP V2 on-chain verification entrypoint called by `TeeVerifier`.
    /// @dev Selector: `0xcaf3ffa9`.
    function verifyAndAttestOnChainV2(
        bytes calldata rawQuote,
        uint32,
        bool
    ) external payable returns (bool success, bytes memory output, bytes memory quoteBody) {
        uint16 quoteVersion;
        uint16 quoteBodyType;
        (quoteVersion, quoteBodyType, quoteBody) = _parseTdxQuote(rawQuote);

        bytes32[6] memory collateralHashes;
        bytes32 fullQuoteHash = keccak256(rawQuote);
        bytes32 quoteBodyHash = keccak256(quoteBody);

        // Canonical OutputV2 wire format 2.1 (317 bytes when advisoryIDs is empty):
        //   [0..2)     uint16  formatMajorVersion = 2
        //   [2..4)     uint16  formatMinorVersion = 1
        //   [4..5)     uint8   collateralCount    = 6
        //   [5..7)     uint16  quoteVersion       (4 or 5)
        //   [7..9)     uint16  quoteBodyType      (2 = TD10, 3 = TD15)
        //   [9..10)    uint8   tcbStatus          = 0 (OK)
        //   [10..16)   bytes6  fmspc              = 0
        //   [16..32)   bytes16 ppid               = 0
        //   [32..48)   bytes16 piid               = 0
        //   [48..49)   bool    piidPresent        = false
        //   [49..51)   uint16  advisoryOffset     = 0
        //   [51..53)   uint16  advisoryLength     = 0
        //   [53..61)   uint64  timestamp          = 0
        //   [61..253)  bytes32[6] collateralHashes
        //   [253..285) bytes32 fullQuoteHash
        //   [285..317) bytes32 quoteBodyHash
        output = bytes.concat(
            abi.encodePacked(
                uint16(2),
                uint16(1),
                uint8(6),
                quoteVersion,
                quoteBodyType,
                uint8(0),
                bytes6(0),
                bytes16(0),
                bytes16(0),
                false
            ),
            abi.encodePacked(
                uint16(0),
                uint16(0),
                uint64(0),
                collateralHashes,
                fullQuoteHash,
                quoteBodyHash
            )
        );
        return (true, output, quoteBody);
    }

    /// @notice Legacy DCAP V1 entrypoint retained for compatibility with older forks.
    function verifyAndAttestOnChain(bytes calldata rawQuote)
        external
        payable
        returns (bool success, bytes memory output)
    {
        (uint16 quoteVersion, uint16 quoteBodyType, bytes memory quoteBody) = _parseTdxQuote(rawQuote);
        output = abi.encodePacked(quoteVersion, quoteBodyType, uint8(0), bytes6(0), quoteBody);
        return (true, output);
    }

    function verifyAndAttestWithZKProof(bytes calldata, uint8, bytes calldata, bytes32, uint32)
        external
        payable
        returns (bool, bytes memory)
    {
        revert UnsupportedInEmulator();
    }

    function verifyAndAttestWithZKProofV2(bytes calldata, uint8, bytes calldata, bytes32, uint32, bool)
        external
        payable
        returns (bool, bytes memory)
    {
        revert UnsupportedInEmulator();
    }

    function getBp() external pure returns (uint16) {
        return 0;
    }

    function programModeV2(uint8, bytes32) external pure returns (bool registered, bool minCheck) {
        return (false, false);
    }

    function zkV2Paused() external pure returns (bool) {
        return false;
    }

    function zkVerifierV2(uint8, bytes4) external pure returns (address) {
        return address(0);
    }

    function _parseTdxQuote(bytes calldata rawQuote)
        private
        pure
        returns (uint16 quoteVersion, uint16 quoteBodyType, bytes memory quoteBody)
    {
        if (rawQuote.length < QUOTE_HEADER_SIZE) revert InvalidQuote();

        quoteVersion = _readLeUint16(rawQuote, 0);
        uint32 teeType = _readLeUint32(rawQuote, 4);
        if (teeType != INTEL_TDX_TEE_TYPE) revert InvalidQuote();

        uint256 bodyOffset;
        uint256 bodySize;

        if (quoteVersion == 4) {
            quoteBodyType = QUOTE_BODY_TYPE_TD10;
            bodyOffset = QUOTE_HEADER_SIZE;
            bodySize = TD10_BODY_SIZE;
        } else if (quoteVersion == 5) {
            if (rawQuote.length < QUOTE_HEADER_SIZE + V5_BODY_HEADER_SIZE) revert InvalidQuote();
            quoteBodyType = _readLeUint16(rawQuote, QUOTE_HEADER_SIZE);
            uint32 declaredSize = _readLeUint32(rawQuote, QUOTE_HEADER_SIZE + 2);
            if (quoteBodyType == QUOTE_BODY_TYPE_TD10) {
                bodySize = TD10_BODY_SIZE;
            } else if (quoteBodyType == QUOTE_BODY_TYPE_TD15) {
                bodySize = TD15_BODY_SIZE;
            } else {
                revert InvalidQuote();
            }
            if (declaredSize != bodySize) revert InvalidQuote();
            bodyOffset = QUOTE_HEADER_SIZE + V5_BODY_HEADER_SIZE;
        } else {
            revert InvalidQuote();
        }

        uint256 bodyEnd = bodyOffset + bodySize;
        if (rawQuote.length < bodyEnd + 4) revert InvalidQuote();
        uint32 signatureLength = _readLeUint32(rawQuote, bodyEnd);
        if (rawQuote.length != bodyEnd + 4 + uint256(signatureLength)) revert InvalidQuote();

        quoteBody = rawQuote[bodyOffset:bodyEnd];
    }

    function _readLeUint16(bytes calldata data, uint256 offset) private pure returns (uint16) {
        return uint16(uint8(data[offset])) | (uint16(uint8(data[offset + 1])) << 8);
    }

    function _readLeUint32(bytes calldata data, uint256 offset) private pure returns (uint32) {
        return uint32(uint8(data[offset]))
            | (uint32(uint8(data[offset + 1])) << 8)
            | (uint32(uint8(data[offset + 2])) << 16)
            | (uint32(uint8(data[offset + 3])) << 24);
    }
}
