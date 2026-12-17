//! Google-certified VM identity for plain-SEV TLS and session evidence.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_cert::der::asn1::{AnyRef, ContextSpecific, ObjectIdentifier, Utf8StringRef};
use x509_cert::der::{Decode, Reader, Tag, TagNumber, Tagged};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcpInstanceIdentity {
    pub project: String,
    pub zone: String,
    pub instance_id: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedGcpInstance {
    pub instance: GcpInstanceIdentity,
    pub ak_leaf_sha256: [u8; 32],
}

/// Called on the leaf used by the GCP certificate and AK verification path.
pub(super) fn match_instance(
    leaf: &[u8],
    expected: &GcpInstanceIdentity,
) -> Result<VerifiedGcpInstance, String> {
    let certified = certified_instance(leaf)?;
    if &certified.instance != expected {
        return Err(format!(
            "certified Google instance {:?} differs from expected {expected:?}",
            certified.instance
        ));
    }
    Ok(certified)
}

/// Decode the production VM identity in the already verified Google AK certificate.
pub(super) fn certified_instance(leaf: &[u8]) -> Result<VerifiedGcpInstance, String> {
    let cert = x509_cert::Certificate::from_der(leaf).map_err(|e| e.to_string())?;
    const OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11129.2.1.21");
    let mut extensions = cert
        .tbs_certificate
        .extensions
        .iter()
        .flatten()
        .filter(|e| e.extn_id == OID);
    let ext = extensions
        .next()
        .ok_or("missing Google instance identity")?;
    if extensions.next().is_some() {
        return Err("duplicate Google instance identity".into());
    }
    let extension = AnyRef::from_der(ext.extn_value.as_bytes()).map_err(|e| e.to_string())?;
    let (instance, properties) = extension
        .sequence(|reader| {
            let zone = reader.decode::<Utf8StringRef>()?.as_str().to_owned();
            let _project_number = reader.decode::<u64>()?;
            let project = reader.decode::<Utf8StringRef>()?.as_str().to_owned();
            let instance_id = reader.decode::<u64>()?;
            let _name = reader.decode::<Utf8StringRef>()?;
            let properties = reader.decode::<ContextSpecific<Vec<AnyRef>>>()?;
            Ok((
                GcpInstanceIdentity {
                    project,
                    zone,
                    instance_id,
                },
                properties,
            ))
        })
        .map_err(|e| e.to_string())?;
    if properties.tag_number != TagNumber::N0 {
        return Err("invalid Google instance properties".into());
    }
    let flag = Tag::ContextSpecific {
        constructed: true,
        number: TagNumber::N1,
    };
    let mut flags = properties.value.iter().filter(|v| v.tag() == flag);
    let production = flags.next().ok_or("missing Google IsProduction")?;
    if flags.next().is_some() || bool::from_der(production.value()) != Ok(true) {
        return Err("invalid Google IsProduction flag".into());
    }
    Ok(VerifiedGcpInstance {
        instance,
        ak_leaf_sha256: Sha256::digest(leaf).into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // DER for zone "z", project number 1, project "p", unsigned 2^63, and name "n".
    fn test_leaf(properties: &[u8]) -> Vec<u8> {
        let fields = hex::decode("0c017a0201010c017002090080000000000000000c016e").unwrap();
        let mut ext = vec![0x30, (fields.len() + properties.len() + 4) as u8];
        ext.extend(fields);
        ext.extend([
            0xa0,
            (properties.len() + 2) as u8,
            0x30,
            properties.len() as u8,
        ]);
        ext.extend(properties);
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 21],
                ext,
            ));
        params
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap()
            .der()
            .to_vec()
    }

    #[test]
    fn matches_full_unsigned_id_and_requires_production() {
        let expected = GcpInstanceIdentity {
            project: "p".into(),
            zone: "z".into(),
            instance_id: 1 << 63,
        };
        let is_production = [0xa1, 3, 1, 1, 0xff];
        let leaf = test_leaf(&is_production);
        assert!(match_instance(&leaf, &expected).is_ok());
        for target in [
            GcpInstanceIdentity {
                project: "wrong".into(),
                ..expected.clone()
            },
            GcpInstanceIdentity {
                zone: "wrong".into(),
                ..expected.clone()
            },
            GcpInstanceIdentity {
                instance_id: 1,
                ..expected.clone()
            },
        ] {
            assert!(match_instance(&leaf, &target).is_err());
        }
        for flags in [
            vec![],
            vec![0xa1, 3, 1, 1, 0],
            vec![0xa2, 3, 1, 1, 0xff],
            is_production.repeat(2),
        ] {
            assert!(match_instance(&test_leaf(&flags), &expected).is_err());
        }
    }
}
