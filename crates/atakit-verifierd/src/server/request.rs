//! Strict, route-specific JSON types. No untagged fallback between trust sources.
use super::trust::{ChainInput, PackInput, Packs, Trust};
use super::{
    decode_expected_challenge, ApiError, ChallengeBoundSessionEvidence, NvidiaCollateral,
    PortalEndpoint,
};
use serde::{Deserialize, Deserializer};

pub(super) enum Evidence {
    Portal(PortalEndpoint),
    Bundle(Box<ChallengeBoundSessionEvidence>, [u8; 32]),
}

pub(super) struct RequestInput {
    pub evidence: Evidence,
    pub trust: Trust,
    pub base_image: String,
    pub workload: String,
    pub expected_gcp_instance: Option<atakit_attestation::GcpInstanceIdentity>,
    pub require_gpu: bool,
    pub nvidia_collateral: Option<NvidiaCollateral>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetPortal {
    host: String,
    port: u16,
}

// Serde also accepts positional arrays for derived structs. Force a JSON map
// while streaming fields so duplicate names and raw evidence remain visible.
pub(super) struct Object<T>(pub T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Visitor<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                map: M,
            ) -> Result<Self::Value, M::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(map)).map(Object)
            }
        }
        d.deserialize_map(Visitor(std::marker::PhantomData))
    }
}

// Optional request fields can be absent, but an explicit null is an error.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Object::deserialize(d).map(|value| Some(value.0))
}

fn live(Object(target): Object<TargetPortal>) -> Result<Evidence, ApiError> {
    PortalEndpoint::parse(&target.host, target.port)
        .map(Evidence::Portal)
        .map_err(|e| ApiError::bad_request(e.to_string()))
}

fn supplied(
    evidence: Box<ChallengeBoundSessionEvidence>,
    challenge: String,
) -> Result<Evidence, ApiError> {
    Ok(Evidence::Bundle(
        evidence,
        decode_expected_challenge(&challenge)?,
    ))
}

// Generate ordinary structs so serde checks duplicates and unknown fields
// at the top level, including fields that belong to a different route.
macro_rules! request {
    ($name: ident, $trust: ident: $ty: ty, $parse: ident($($field: ident: $t: ty),+) $(, $offline:ident)?) => {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        pub(super) struct $name {
            $trust: Object<$ty>,
            $(#[serde(default)] $offline: bool,)?
            $($field: $t,)+
            base_image: String,
            workload: String,
            #[serde(default)]
            require_gpu: bool,
            #[serde(default, deserialize_with = "present")]
            nvidia_collateral: Option<NvidiaCollateral>,
            #[serde(default, deserialize_with = "present")]
            expected_gcp_instance: Option<atakit_attestation::GcpInstanceIdentity>,
        }

        impl TryFrom<$name> for RequestInput {
            type Error = ApiError;

            fn try_from(req: $name) -> Result<Self, ApiError> {
                Ok(Self {
                    evidence: $parse($(req.$field),+)?,
                    trust: (req.$trust.0 $(, req.$offline)?).into(),
                    base_image: req.base_image,
                    workload: req.workload,
                    expected_gcp_instance: req.expected_gcp_instance,
                    require_gpu: req.require_gpu,
                    nvidia_collateral: req.nvidia_collateral,
                })
            }
        }
    };
}

request!(
    PortalChain,
    chain: ChainInput,
    live(target_portal: Object<TargetPortal>)
);
request!(
    PortalPacks,
    trust_packs: Packs<Object<PackInput>>,
    live(target_portal: Object<TargetPortal>)
);
request!(
    BundleChain,
    chain: ChainInput,
    supplied(session_evidence: Box<ChallengeBoundSessionEvidence>, expected_challenge: String)
);
request!(
    BundlePacks,
    trust_packs: Packs<Object<PackInput>>,
    supplied(session_evidence: Box<ChallengeBoundSessionEvidence>, expected_challenge: String),
    offline
);
