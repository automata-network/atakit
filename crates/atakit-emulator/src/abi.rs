//! Contract bindings from the pinned TeeWorkloadMeasurement artifacts.

pub use automata_tee_workload_measurement::stubs::{
    BaseImageRegistry, SessionRegistry, TeeVerifier, TpmVerifier, WorkloadRegistry,
};
pub use BaseImageRegistry::{
    getMeasurementVariantCall, getMeasurementVariantIdsCall, getPlatformProfileCall,
    getPlatformProfileIdsCall, getSignedVariantCall, isBaseImageRevokedCall,
};
pub use SessionRegistry::{
    akCollateralVerifierCall, baseImageRegistryCall, getNonceCall, getPcrPolicyCall,
    getSessionCall, getSessionOwnerCall, isSessionActiveCall, registerSessionCall,
    revokeSessionCall, rotateKeyCall, signatureVerifierCall, teeSecurityPolicyVerifierCall,
    teeVerifierCall, tpmVerifierCall, verifySessionSignatureCall, workloadRegistryCall,
};
pub use TeeVerifier::dcapAttestationCall;
pub use TpmVerifier::tpmAttestationCall;
pub use WorkloadRegistry::{
    addToWhitelistCall, getSignedWorkloadCall, getWorkloadCall, getWorkloadOwnerCall,
    isWhitelistedCall, isWorkloadRevokedCall, ownerCall, pausedCall, registerWorkloadCall,
    registerWorkloadV2Call, AttributeRequirement, PcrPolicyBlock, PcrSpec256, PcrSpec384,
    PublicIdentity, WorkloadSpec,
};

pub fn encode_workload_spec(spec: &WorkloadSpec) -> Vec<u8> {
    alloy_sol_types::SolValue::abi_encode(spec)
}
