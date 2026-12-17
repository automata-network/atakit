use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::PathBuf};

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum RegistrationMode {
    #[default]
    Off,
    Required,
}

impl RegistrationMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Required => "required",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EndpointInfo {
    pub environment_id: String,
    #[serde(default)]
    pub registration: RegistrationMode,
    /// Actual Anvil hardfork. Local and older runtimes omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardfork: Option<String>,
    #[serde(default)]
    pub upstream_rpc_url: String,
    #[serde(default)]
    pub anchor_number: u64,
    #[serde(default)]
    pub anchor_hash: String,
    #[serde(default)]
    pub rpc_url: String,
    #[serde(default)]
    pub chain_id: u64,
    #[serde(default)]
    pub session_registry: String,
    #[serde(default)]
    pub workload_registry: String,
    #[serde(default)]
    pub base_image_registry: String,
    pub state: String,
    pub workloads: BTreeMap<String, WorkloadEndpoint>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkloadEndpoint {
    /// Workload version captured when the emulator starts. Older runtimes omit it.
    #[serde(default)]
    pub version: Option<String>,
    pub config_file: PathBuf,
    pub workload_dir: PathBuf,
    pub portal_socket: PathBuf,
    /// Per-service Portal Unix sockets (service name -> host socket path).
    #[serde(default)]
    pub service_sockets: BTreeMap<String, PathBuf>,
    /// Staged `manifest.json` path when launched from a `.atawl` archive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_manifest: Option<PathBuf>,
    /// Extracted archive root directory when launched from a `.atawl` archive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_root: Option<PathBuf>,
    /// Loaded container image tags for `.atawl` archive runs (service -> local tag).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub loaded_images: BTreeMap<String, String>,
    pub owner_fingerprint: Option<String>,
    pub publisher_fingerprint: String,
    pub workload_id: Option<String>,
    pub session_id: Option<String>,
    pub state: String,
    pub error: Option<String>,
    pub env: BTreeMap<String, String>,
}

impl EndpointInfo {
    pub fn select(&self, name: Option<&str>) -> Result<(&String, &WorkloadEndpoint)> {
        if let Some(name) = name {
            return self
                .workloads
                .get_key_value(name)
                .ok_or_else(|| anyhow::anyhow!("unknown workload `{name}`"));
        }
        if self.workloads.len() != 1 {
            bail!("--workload is required for a multi-instance environment");
        }
        Ok(self.workloads.iter().next().unwrap())
    }

    /// Return a sanitized public view suitable for `atakit emulator status`:
    /// omits application environment values and redacts RPC URL paths/credentials.
    pub fn public_status_value(&self) -> Value {
        let workloads: BTreeMap<String, Value> = self
            .workloads
            .iter()
            .map(|(name, w)| {
                (
                    name.clone(),
                    json!({
                        "version": w.version,
                        "config_file": w.config_file,
                        "workload_dir": w.workload_dir,
                        "portal_socket": w.portal_socket,
                        "service_sockets": w.service_sockets,
                        "owner_fingerprint": w.owner_fingerprint,
                        "publisher_fingerprint": w.publisher_fingerprint,
                        "workload_id": w.workload_id,
                        "session_id": w.session_id,
                        "state": w.state,
                        "error": w.error,
                    }),
                )
            })
            .collect();
        let upstream = if self.upstream_rpc_url.is_empty() {
            String::new()
        } else {
            redact_origin(&self.upstream_rpc_url)
        };
        let rpc = if self.rpc_url.is_empty() {
            String::new()
        } else {
            redact_origin(&self.rpc_url)
        };
        let mut status = json!({
            "environment_id": self.environment_id,
            "registration": self.registration,
            "upstream_rpc_url": upstream,
            "anchor_number": self.anchor_number,
            "anchor_hash": self.anchor_hash,
            "rpc_url": rpc,
            "chain_id": self.chain_id,
            "session_registry": self.session_registry,
            "workload_registry": self.workload_registry,
            "base_image_registry": self.base_image_registry,
            "state": self.state,
            "workloads": workloads,
        });
        if let Some(name) = &self.hardfork {
            status["hardfork"] = json!(name);
        }
        status
    }
}

/// Strip userinfo, query, and fragment from a URL while preserving path (for
/// error messages where local paths are non-secret).
pub fn redact_url(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut u) => {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.set_query(None);
            u.set_fragment(None);
            u.to_string()
        }
        Err(_) => "<invalid URL>".into(),
    }
}

/// Strip userinfo, path, query, and fragment, returning only `scheme://host[:port]`
/// so RPC provider API keys embedded in URL paths are never exposed in status output.
pub fn redact_origin(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(u) => match u.host_str() {
            Some(host) => match u.port() {
                Some(port) => format!("{}://{host}:{port}", u.scheme()),
                None => format!("{}://{host}", u.scheme()),
            },
            None => format!("{}://<redacted>", u.scheme()),
        },
        Err(_) => "<invalid URL>".into(),
    }
}

pub fn dotenv(env: &BTreeMap<String, String>) -> String {
    env.iter()
        .map(|(k, v)| format!("{k}='{}'\n", v.replace('\'', "'\\''")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_endpoints_without_version_remain_readable() {
        let old = serde_json::json!({
            "config_file":"app.toml", "workload_dir":".", "portal_socket":"portal.sock",
            "owner_fingerprint":null, "publisher_fingerprint":"publisher",
            "workload_id":null, "session_id":null, "state":"ready", "error":null, "env":{}
        });
        let endpoint: WorkloadEndpoint = serde_json::from_value(old).unwrap();
        assert_eq!(endpoint.version, None);
        assert!(endpoint.service_sockets.is_empty());
    }

    #[test]
    fn redact_origin_strips_api_key_paths_and_credentials() {
        assert_eq!(
            redact_origin("https://user:pass@eth-hoodi.g.alchemy.com:8443/v2/secret-key?foo=bar"),
            "https://eth-hoodi.g.alchemy.com:8443"
        );
        assert_eq!(
            redact_origin("http://127.0.0.1:8545/secret"),
            "http://127.0.0.1:8545"
        );
    }

    #[test]
    fn public_status_omits_application_env_values() {
        let info = EndpointInfo {
            environment_id: "e1".into(),
            registration: RegistrationMode::Off,
            hardfork: None,
            upstream_rpc_url: "https://rpc.example.com/v2/secret-key".into(),
            anchor_number: 0,
            anchor_hash: String::new(),
            rpc_url: String::new(),
            chain_id: 0,
            session_registry: String::new(),
            workload_registry: String::new(),
            base_image_registry: String::new(),
            state: "ready".into(),
            workloads: BTreeMap::from([(
                "app".into(),
                WorkloadEndpoint {
                    version: Some("v1".into()),
                    config_file: "a.toml".into(),
                    workload_dir: ".".into(),
                    portal_socket: "portal.sock".into(),
                    service_sockets: BTreeMap::new(),
                    staged_manifest: None,
                    archive_root: None,
                    loaded_images: BTreeMap::new(),
                    owner_fingerprint: None,
                    publisher_fingerprint: "0x00".into(),
                    workload_id: None,
                    session_id: None,
                    state: "ready".into(),
                    error: None,
                    env: BTreeMap::from([("SECRET_TOKEN".into(), "super-secret".into())]),
                },
            )]),
        };
        let public = info.public_status_value();
        assert!(public.get("hardfork").is_none());
        let mut chain = info.clone();
        chain.registration = RegistrationMode::Required;
        chain.hardfork = Some("bpo2".into());
        assert_eq!(chain.public_status_value()["hardfork"], "bpo2");
        let text = public.to_string();
        assert!(!text.contains("super-secret"));
        assert!(!text.contains("secret-key"));
        assert!(public["workloads"]["app"].get("env").is_none());
        assert_eq!(public["upstream_rpc_url"], "https://rpc.example.com");
    }
}
