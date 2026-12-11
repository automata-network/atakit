// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

/// @title EmulatorTpmAttestation
/// @notice Stateless TPM attestation mock for local Atakit emulation (`anvil_setCode`).
/// @dev Matches the `ITpmAttestation` and `ICertChainRegistry` ABI called by `TpmVerifier`
///      and `AkCollateralVerifier`. Parses real TPMS_ATTEST, TPMT_PUBLIC, and X.509 DER
///      structures while skipping hardware TPM/CA signature verification. Contains zero
///      storage or immutables.
contract EmulatorTpmAttestation {
    struct CertPubkey {
        uint16 algo;
        uint16 params;
        bytes data;
    }

    struct PcrValue {
        uint8 pcrIndex;
        bytes32 value;
        bytes32[] eventLogHashes;
    }

    event TpmSignatureVerified(bytes32 indexed tpmQuoteHash);
    event TpmMeasurementChecked(bytes32 indexed tpmQuoteHash, bytes32 pcrDigest, bytes userData);

    uint32 private constant TPM_MAGIC = 0xff544347;
    uint16 private constant TPM_ST_ATTEST_CERTIFY = 0x8017;
    uint16 private constant TPM_ALG_RSA = 0x0001;
    uint16 private constant TPM_ALG_SHA256 = 0x000b;
    uint16 private constant TPM_ALG_NULL = 0x0010;
    uint16 private constant TPM_ALG_ECC = 0x0023;
    uint16 private constant TPM_ECC_NIST_P256 = 0x0003;

    error InvalidTpmMagic();
    error InvalidTpmAttest();
    error InvalidTpmtPublic();
    error MissingRequiredKeyAttributes(uint32 actual, uint32 required);
    error CertifiedNameMismatch();
    error InvalidX509Certificate();
    error UnsupportedPublicKeyAlgorithm();
    error UnsupportedEcCurve();

    // ═══════════════════════════════════════════════════════════════════════════════════════
    // ITpmAttestation
    // ═══════════════════════════════════════════════════════════════════════════════════════

    function verifyTpmQuote(bytes calldata tpmQuote, bytes calldata, bytes[] calldata akCertchain)
        external
        pure
        returns (bool success, bytes memory akPubkey, bytes memory extraData)
    {
        extraData = _extractExtraData(tpmQuote, 0);
        CertPubkey memory leafPubkey;
        if (akCertchain.length > 0) {
            leafPubkey = _extractX509Pubkey(akCertchain[0]);
        }
        return (true, abi.encode(leafPubkey), extraData);
    }

    function verifyTpmQuoteWithTrustedAkPub(bytes calldata tpmQuote, bytes calldata, CertPubkey calldata)
        external
        returns (bool success, bytes memory extraData)
    {
        extraData = _extractExtraData(tpmQuote, 0);
        emit TpmSignatureVerified(keccak256(tpmQuote));
        return (true, extraData);
    }

    function verifyTpmKeyCertification(
        bytes calldata certifyInfo,
        bytes calldata,
        bytes calldata tpmtPublic,
        CertPubkey calldata,
        uint32 tpmaObjectBitMask
    ) external pure returns (CertPubkey memory certifiedPubkey, bytes memory extraData) {
        bytes memory certifiedName;
        (extraData, certifiedName) = _parseCertifyInfo(certifyInfo);
        if (tpmtPublic.length < 10) revert InvalidTpmtPublic();
        uint16 nameAlg = uint16(bytes2(tpmtPublic[2:4]));
        if (nameAlg == TPM_ALG_SHA256) {
            bytes memory expectedName = abi.encodePacked(nameAlg, sha256(tpmtPublic));
            if (keccak256(certifiedName) != keccak256(expectedName)) revert CertifiedNameMismatch();
        }
        uint32 attributes = uint32(bytes4(tpmtPublic[4:8]));
        if ((attributes & tpmaObjectBitMask) != tpmaObjectBitMask) {
            revert MissingRequiredKeyAttributes(attributes, tpmaObjectBitMask);
        }
        certifiedPubkey = _extractCertPubkey(tpmtPublic);
    }

    function extractExtraData(bytes calldata tpmQuote) external pure returns (bool success, bytes memory extraData) {
        return (true, _extractExtraData(tpmQuote, 0));
    }

    function checkPcrMeasurements(bytes calldata tpmQuote, PcrValue[] calldata)
        external
        returns (bool success, bytes memory extraData)
    {
        extraData = _extractExtraData(tpmQuote, 0);
        emit TpmMeasurementChecked(keccak256(tpmQuote), bytes32(0), extraData);
        return (true, extraData);
    }

    // ═══════════════════════════════════════════════════════════════════════════════════════
    // ICertChainRegistry
    // ═══════════════════════════════════════════════════════════════════════════════════════

    function p256() external pure returns (address) {
        return address(0x100);
    }

    function addCA(bytes calldata) external {}

    function removeCA(bytes calldata) external {}

    function isCertificateRevoked(bytes[] calldata) external pure returns (bool) {
        return false;
    }

    function removeIntermediateCerts(bytes32[] calldata) external {}

    function updateCRL(bytes calldata, bytes[] calldata) external {}

    function verifyCertSignature(bytes calldata, CertPubkey memory) external pure returns (bool) {
        return true;
    }

    function verifyCertChain(bytes[] calldata certs) external pure returns (CertPubkey memory) {
        if (certs.length > 0) {
            return _extractX509Pubkey(certs[0]);
        }
        return CertPubkey({algo: 0, params: 0, data: ""});
    }

    function verifiedCA(bytes32) external pure returns (bool) {
        return true;
    }

    // ═══════════════════════════════════════════════════════════════════════════════════════
    // Internal - TPM Parsing
    // ═══════════════════════════════════════════════════════════════════════════════════════

    function _extractExtraData(bytes calldata attest, uint16 expectedType) private pure returns (bytes memory) {
        (,, bytes memory extraData) = _parseAttestHeader(attest, expectedType);
        return extraData;
    }

    function _parseAttestHeader(bytes calldata attest, uint16 expectedType)
        private
        pure
        returns (uint16 qualifiedSignerLen, uint16 extraDataLen, bytes memory extraData)
    {
        if (attest.length < 10) revert InvalidTpmAttest();
        if (uint32(bytes4(attest[0:4])) != TPM_MAGIC) revert InvalidTpmMagic();
        if (expectedType != 0 && uint16(bytes2(attest[4:6])) != expectedType) {
            revert InvalidTpmAttest();
        }

        qualifiedSignerLen = uint16(bytes2(attest[6:8]));
        if (attest.length < 10 + uint256(qualifiedSignerLen)) revert InvalidTpmAttest();

        uint256 extraLenOffset = 8 + uint256(qualifiedSignerLen);
        extraDataLen = uint16(bytes2(attest[extraLenOffset:extraLenOffset + 2]));
        uint256 extraStart = extraLenOffset + 2;
        if (attest.length < extraStart + uint256(extraDataLen) + 25) revert InvalidTpmAttest();

        extraData = attest[extraStart:extraStart + uint256(extraDataLen)];
    }

    function _parseCertifyInfo(bytes calldata certifyInfo)
        private
        pure
        returns (bytes memory extraData, bytes memory certifiedName)
    {
        uint16 qualifiedSignerLen;
        uint16 extraDataLen;
        (qualifiedSignerLen, extraDataLen, extraData) = _parseAttestHeader(certifyInfo, TPM_ST_ATTEST_CERTIFY);

        uint256 offset = 35 + uint256(qualifiedSignerLen) + uint256(extraDataLen);
        if (offset + 2 > certifyInfo.length) revert InvalidTpmAttest();
        uint16 nameLen = uint16(bytes2(certifyInfo[offset:offset + 2]));
        offset += 2;
        if (offset + uint256(nameLen) > certifyInfo.length) revert InvalidTpmAttest();
        certifiedName = certifyInfo[offset:offset + uint256(nameLen)];
    }

    function _extractCertPubkey(bytes calldata tpmtPublic) private pure returns (CertPubkey memory) {
        if (tpmtPublic.length < 10) revert InvalidTpmtPublic();
        uint16 keyType = uint16(bytes2(tpmtPublic[0:2]));
        uint256 offset = 8;

        uint16 authPolicyLen = uint16(bytes2(tpmtPublic[offset:offset + 2]));
        offset += 2 + uint256(authPolicyLen);
        if (offset > tpmtPublic.length) revert InvalidTpmtPublic();

        if (keyType == TPM_ALG_ECC) {
            return _parseEccPublic(tpmtPublic, offset);
        }
        if (keyType == TPM_ALG_RSA) {
            return _parseRsaPublic(tpmtPublic, offset);
        }
        revert InvalidTpmtPublic();
    }

    function _parseEccPublic(bytes calldata tpmtPublic, uint256 offset) private pure returns (CertPubkey memory) {
        if (offset + 2 > tpmtPublic.length) revert InvalidTpmtPublic();
        uint16 symmetricAlgo = uint16(bytes2(tpmtPublic[offset:offset + 2]));
        offset += 2;
        if (symmetricAlgo != TPM_ALG_NULL) offset += 4;

        if (offset + 2 > tpmtPublic.length) revert InvalidTpmtPublic();
        uint16 scheme = uint16(bytes2(tpmtPublic[offset:offset + 2]));
        offset += 2;
        if (scheme != TPM_ALG_NULL) offset += 2;

        if (offset + 2 > tpmtPublic.length) revert InvalidTpmtPublic();
        uint16 curveId = uint16(bytes2(tpmtPublic[offset:offset + 2]));
        offset += 2;

        if (offset + 2 > tpmtPublic.length) revert InvalidTpmtPublic();
        uint16 kdfScheme = uint16(bytes2(tpmtPublic[offset:offset + 2]));
        offset += 2;
        if (kdfScheme != TPM_ALG_NULL) offset += 2;

        if (offset + 2 > tpmtPublic.length) revert InvalidTpmtPublic();
        uint16 xLen = uint16(bytes2(tpmtPublic[offset:offset + 2]));
        offset += 2;
        if (xLen != 32 || offset + 32 > tpmtPublic.length) revert InvalidTpmtPublic();
        bytes calldata xBytes = tpmtPublic[offset:offset + 32];
        offset += 32;

        if (offset + 2 > tpmtPublic.length) revert InvalidTpmtPublic();
        uint16 yLen = uint16(bytes2(tpmtPublic[offset:offset + 2]));
        offset += 2;
        if (yLen != 32 || offset + 32 > tpmtPublic.length) revert InvalidTpmtPublic();
        bytes calldata yBytes = tpmtPublic[offset:offset + 32];

        return CertPubkey({
            algo: TPM_ALG_ECC,
            params: curveId,
            data: abi.encodePacked(uint8(0x04), xBytes, yBytes)
        });
    }

    function _parseRsaPublic(bytes calldata tpmtPublic, uint256 offset) private pure returns (CertPubkey memory) {
        if (offset + 2 > tpmtPublic.length) revert InvalidTpmtPublic();
        uint16 symmetricAlgo = uint16(bytes2(tpmtPublic[offset:offset + 2]));
        offset += 2;
        if (symmetricAlgo != TPM_ALG_NULL) offset += 4;

        if (offset + 2 > tpmtPublic.length) revert InvalidTpmtPublic();
        uint16 scheme = uint16(bytes2(tpmtPublic[offset:offset + 2]));
        offset += 2;
        if (scheme != TPM_ALG_NULL) offset += 2;

        // Skip keyBits (2 bytes) + read exponent (4 bytes)
        if (offset + 6 > tpmtPublic.length) revert InvalidTpmtPublic();
        offset += 2;
        uint32 exponentValue = uint32(bytes4(tpmtPublic[offset:offset + 4]));
        offset += 4;
        if (exponentValue == 0) exponentValue = 65537;

        bytes memory e = exponentValue == 65537 ? bytes(hex"010001") : _uint32ToMinimalBytes(exponentValue);

        if (offset + 2 > tpmtPublic.length) revert InvalidTpmtPublic();
        uint16 nLen = uint16(bytes2(tpmtPublic[offset:offset + 2]));
        offset += 2;
        if (nLen < 256 || nLen > 512 || offset + uint256(nLen) > tpmtPublic.length) revert InvalidTpmtPublic();
        bytes calldata n = tpmtPublic[offset:offset + uint256(nLen)];

        uint256 nDerLen = uint8(n[0]) < 0x80 ? n.length : n.length + 1;
        uint256 eDerLen = uint8(e[0]) < 0x80 ? e.length : e.length + 1;
        bytes memory der = abi.encodePacked(uint8(0x30), uint8(0x82), uint16(4 + nDerLen + 2 + eDerLen));
        if (uint8(n[0]) >= 0x80) {
            der = abi.encodePacked(der, uint16(0x0282), uint16(nDerLen), uint8(0x00), n);
        } else {
            der = abi.encodePacked(der, uint16(0x0282), uint16(nDerLen), n);
        }
        if (uint8(e[0]) >= 0x80) {
            der = abi.encodePacked(der, uint8(0x02), uint8(eDerLen), uint8(0x00), e);
        } else {
            der = abi.encodePacked(der, uint8(0x02), uint8(eDerLen), e);
        }

        return CertPubkey({algo: TPM_ALG_RSA, params: 0, data: der});
    }

    function _uint32ToMinimalBytes(uint32 value) private pure returns (bytes memory out) {
        uint256 len;
        uint32 tmp = value;
        while (tmp > 0) {
            len++;
            tmp >>= 8;
        }
        out = new bytes(len);
        for (uint256 i; i < len; i++) {
            out[len - 1 - i] = bytes1(uint8(value >> (i * 8)));
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════════════════
    // Internal - Minimal X.509 DER SubjectPublicKeyInfo Extraction
    // ═══════════════════════════════════════════════════════════════════════════════════════

    function _extractX509Pubkey(bytes calldata der) private pure returns (CertPubkey memory pubkey) {
        // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
        (uint8 rootTag, uint256 certContentStart, uint256 certEnd) = _readDerNode(der, 0, der.length);
        if (rootTag != 0x30) revert InvalidX509Certificate();

        // TBSCertificate ::= SEQUENCE { [0] version?, serialNumber, signature, issuer, validity, subject, spki, ... }
        (uint8 tbsTag, uint256 pos, uint256 tbsEnd) = _readDerNode(der, certContentStart, certEnd);
        if (tbsTag != 0x30) revert InvalidX509Certificate();

        // Optional version [0] EXPLICIT (tag 0xA0)
        if (pos >= tbsEnd) revert InvalidX509Certificate();
        if (uint8(der[pos]) == 0xa0) {
            pos = _skipDerNode(der, pos, tbsEnd);
        }

        // Skip: serialNumber, signature, issuer, validity, subject (5 elements)
        for (uint256 i; i < 5; i++) {
            pos = _skipDerNode(der, pos, tbsEnd);
        }

        // SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
        (uint8 spkiTag, uint256 spkiPos, uint256 spkiEnd) = _readDerNode(der, pos, tbsEnd);
        if (spkiTag != 0x30) revert InvalidX509Certificate();
        return _parseSpki(der, spkiPos, spkiEnd);
    }

    function _parseSpki(bytes calldata der, uint256 spkiPos, uint256 spkiEnd)
        private
        pure
        returns (CertPubkey memory pubkey)
    {
        // AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }
        (uint8 algTag, uint256 algPos, uint256 algEnd) = _readDerNode(der, spkiPos, spkiEnd);
        if (algTag != 0x30) revert InvalidX509Certificate();

        pubkey.data = _readDerBitString(der, algEnd, spkiEnd);

        (uint8 oidTag, uint256 oidStart, uint256 oidEnd) = _readDerNode(der, algPos, algEnd);
        if (oidTag != 0x06) revert InvalidX509Certificate();
        bytes32 algOidHash = keccak256(der[oidStart:oidEnd]);

        if (algOidHash == keccak256(hex"2a864886f70d010101")) {
            // rsaEncryption (1.2.840.113549.1.1.1)
            pubkey.algo = TPM_ALG_RSA;
            pubkey.params = 0;
        } else if (algOidHash == keccak256(hex"2a8648ce3d0201")) {
            // ecPublicKey (1.2.840.10045.2.1)
            pubkey.algo = TPM_ALG_ECC;
            pubkey.params = _readP256CurveOid(der, oidEnd, algEnd);
        } else {
            revert UnsupportedPublicKeyAlgorithm();
        }
    }

    function _readDerBitString(bytes calldata der, uint256 offset, uint256 limit)
        private
        pure
        returns (bytes calldata)
    {
        (uint8 bitTag, uint256 bitStart, uint256 bitEnd) = _readDerNode(der, offset, limit);
        if (bitTag != 0x03 || bitStart >= bitEnd || der[bitStart] != 0x00) {
            revert InvalidX509Certificate();
        }
        return der[bitStart + 1:bitEnd];
    }

    function _readP256CurveOid(bytes calldata der, uint256 offset, uint256 limit) private pure returns (uint16) {
        (uint8 curveTag, uint256 curveStart, uint256 curveEnd) = _readDerNode(der, offset, limit);
        if (curveTag != 0x06) revert InvalidX509Certificate();
        if (keccak256(der[curveStart:curveEnd]) != keccak256(hex"2a8648ce3d030107")) {
            // prime256v1 (1.2.840.10045.3.1.7)
            revert UnsupportedEcCurve();
        }
        return TPM_ECC_NIST_P256;
    }

    function _readDerNode(bytes calldata der, uint256 offset, uint256 limit)
        private
        pure
        returns (uint8 tag, uint256 contentStart, uint256 nodeEnd)
    {
        if (offset + 2 > limit) revert InvalidX509Certificate();
        tag = uint8(der[offset]);
        uint8 lenByte = uint8(der[offset + 1]);
        uint256 len;
        if ((lenByte & 0x80) == 0) {
            len = uint256(lenByte);
            contentStart = offset + 2;
        } else {
            uint256 numBytes = uint256(lenByte & 0x7f);
            if (numBytes == 0 || numBytes > 4 || offset + 2 + numBytes > limit) {
                revert InvalidX509Certificate();
            }
            for (uint256 i; i < numBytes; i++) {
                len = (len << 8) | uint256(uint8(der[offset + 2 + i]));
            }
            contentStart = offset + 2 + numBytes;
        }
        nodeEnd = contentStart + len;
        if (nodeEnd > limit) revert InvalidX509Certificate();
    }

    function _skipDerNode(bytes calldata der, uint256 offset, uint256 limit) private pure returns (uint256) {
        (,, uint256 nodeEnd) = _readDerNode(der, offset, limit);
        return nodeEnd;
    }
}
