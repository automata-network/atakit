//! Startup settings only. Verification authority is selected by each request.
use crate::destination::PortalDestinationPolicy;
use atakit_attestation_client::{tdx_dcap_collateral_config, IntelTdxDcapCollateralConfig};
use ipnet::IpNet;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listener {
    Tcp(SocketAddr),
    #[cfg(unix)]
    Unix(PathBuf),
}

#[derive(Debug)]
pub struct VerifierdConfig {
    pub listen: Listener,
    pub portal_destination_policy: PortalDestinationPolicy,
    pub tdx_dcap_collateral: IntelTdxDcapCollateralConfig,
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ConfigError(String);

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct Settings {
    listen: Option<String>,
    pccs_url: Option<String>,
    portal: PortalSettings,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct PortalSettings {
    allowed_ports: Option<Vec<u16>>,
    allowed_cidrs: Option<Vec<IpNet>>,
}

pub fn load(
    env: &BTreeMap<String, String>,
    path: Option<&Path>,
) -> Result<VerifierdConfig, ConfigError> {
    let mut settings = Settings::default();
    for (name, value) in env.iter().filter(|(key, _)| key.starts_with("VERIFIERD_")) {
        if path.is_some() {
            return Err(ConfigError(format!("cannot combine --config with {name}")));
        }
        let invalid = |_| ConfigError(format!("invalid JSON array in {name}"));
        match name.as_str() {
            "VERIFIERD_LISTEN" => settings.listen = Some(value.clone()),
            "VERIFIERD_PCCS_URL" => settings.pccs_url = Some(value.clone()),
            "VERIFIERD_PORTAL_ALLOWED_PORTS" => {
                settings.portal.allowed_ports = Some(serde_json::from_str(value).map_err(invalid)?)
            }
            "VERIFIERD_PORTAL_ALLOWED_CIDRS" => {
                settings.portal.allowed_cidrs = Some(serde_json::from_str(value).map_err(invalid)?)
            }
            _ => return Err(ConfigError(format!("unknown variable {name}"))),
        }
    }
    if let Some(path) = path {
        let file = std::fs::read_to_string(path)
            .map_err(|e| ConfigError(format!("read --config: {e}")))?;
        settings = toml::from_str(&file).map_err(|e| {
            let pos = e
                .span()
                .map(|span| format!(" at byte {}", span.start))
                .unwrap_or_default();
            ConfigError(format!("invalid verifierd TOML{pos}"))
        })?;
    }
    let listen = match settings.listen.as_deref().unwrap_or("0.0.0.0:9100") {
        #[cfg(unix)]
        value if value.starts_with("unix:") => {
            let path = PathBuf::from(&value[5..]);
            if !path.is_absolute() || path.file_name().is_none() || value.ends_with('/') {
                return Err(ConfigError(
                    "listen requires an absolute Unix socket path".into(),
                ));
            }
            Listener::Unix(path)
        }
        value => Listener::Tcp(
            value
                .parse()
                .map_err(|_| ConfigError("invalid listen address".into()))?,
        ),
    };
    if settings
        .pccs_url
        .as_deref()
        .is_some_and(|url| !http_url(url))
    {
        return Err(ConfigError(
            "pccs-url must be an HTTP or HTTPS URL with a host".into(),
        ));
    }
    let tdx_dcap_collateral = tdx_dcap_collateral_config(None, settings.pccs_url, None, None)
        .map_err(|_| ConfigError("invalid Intel collateral source".into()))?;
    let portal_destination_policy = PortalDestinationPolicy::new(
        settings
            .portal
            .allowed_ports
            .unwrap_or_else(|| vec![2024])
            .into_iter()
            .collect(),
        settings.portal.allowed_cidrs,
    )
    .map_err(|err| ConfigError(err.to_string()))?;
    Ok(VerifierdConfig {
        listen,
        tdx_dcap_collateral,
        portal_destination_policy,
    })
}

pub(crate) fn http_url(value: &str) -> bool {
    value.parse::<axum::http::Uri>().is_ok_and(|u| {
        matches!(u.scheme_str(), Some("http" | "https")) && u.host().is_some_and(|h| !h.is_empty())
    }) && url::Url::parse(value).is_ok_and(|u| u.has_host() && u.fragment().is_none())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn file(text: &str) -> tempfile::NamedTempFile {
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), text).unwrap();
        f
    }
    #[test]
    fn defaults_and_equivalent_sources() {
        let d = load(&BTreeMap::new(), None).unwrap();
        assert_eq!(d.listen, Listener::Tcp("0.0.0.0:9100".parse().unwrap()));
        assert!(d.portal_destination_policy.allowed_cidrs().is_none());
        assert_eq!(d.portal_destination_policy.allowed_ports().len(), 1);
        assert!(d.portal_destination_policy.allowed_ports().contains(&2024));
        let f = file(
            r#"listen="127.0.0.1:9000"
pccs-url="https://pccs.example"
[portal]
allowed-ports=[2024,12024]
allowed-cidrs=["10.0.0.0/8","2001:db8::/32"]"#,
        );
        let env = BTreeMap::from([
            ("VERIFIERD_LISTEN".into(), "127.0.0.1:9000".into()),
            ("VERIFIERD_PCCS_URL".into(), "https://pccs.example".into()),
            (
                "VERIFIERD_PORTAL_ALLOWED_PORTS".into(),
                "[2024,12024]".into(),
            ),
            (
                "VERIFIERD_PORTAL_ALLOWED_CIDRS".into(),
                r#"["10.0.0.0/8","2001:db8::/32"]"#.into(),
            ),
        ]);
        let a = load(&env, None).unwrap();
        let b = load(&BTreeMap::new(), Some(f.path())).unwrap();
        assert_eq!(a.listen, b.listen);
        assert_eq!(
            a.portal_destination_policy.allowed_ports(),
            b.portal_destination_policy.allowed_ports()
        );
        assert_eq!(
            a.portal_destination_policy.allowed_cidrs(),
            b.portal_destination_policy.allowed_cidrs()
        );
        assert!(
            matches!(b.tdx_dcap_collateral.source,atakit_attestation_client::IntelTdxDcapCollateralSource::HttpPccs{url} if url=="https://pccs.example")
        );
        assert!(load(&env, Some(f.path())).is_err());
    }

    #[test]
    fn invalid_settings_fail_before_binding() {
        for s in [
            "[",
            "listen='unix:relative'",
            "listen=''",
            "pccs-url='file:///x'",
            "[chain]",
            "[portal]\nfoo=1",
            "[portal]\nallowed-ports=[]",
            "[portal]\nallowed-cidrs=['bad']",
        ] {
            assert!(load(&BTreeMap::new(), Some(file(s).path())).is_err(), "{s}");
        }
        for (k, v) in [
            ("TRUST_MODE", "chain"),
            ("UNKNOWN", "x"),
            ("RPC_URL", "https://rpc.example"),
            ("PCCS_URL", ""),
            ("LISTEN", ""),
            ("PORTAL_ALLOWED_PORTS", "[0]"),
            ("PORTAL_ALLOWED_CIDRS", "[]"),
        ] {
            assert!(
                load(
                    &BTreeMap::from([(format!("VERIFIERD_{k}"), v.into())]),
                    None
                )
                .is_err(),
                "{k}"
            );
        }
        assert!(load(
            &BTreeMap::new(),
            Some(Path::new("/nonexistent/verifierd.toml"))
        )
        .is_err());
    }
}
