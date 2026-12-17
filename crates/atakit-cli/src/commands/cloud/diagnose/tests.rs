use super::*;
use atakit_cloud::{DeployStatus, NewDeployParams, PersistedInitEnv, PlatformKind, PortalPorts};
use serde_json::json;

fn state() -> DeployState {
    let mut state = DeployState::new(NewDeployParams {
        instance_name: "vm".into(),
        target_name: "target".into(),
        provider_name: "provider".into(),
        platform: PlatformKind::Azure,
        workload_publisher: format!("0x{}", "11".repeat(32)),
        workload_name: "workload".into(),
        workload_version: "v1".into(),
        image_ref: "image:v1".into(),
        base_image_ref: Some("image:v1".into()),
        archive_path: "private-archive".into(),
        archive_hash: String::new(),
        init_env: PersistedInitEnv::default(),
        portal_ports: PortalPorts::default(),
        total_steps: 1,
    });
    state.status = DeployStatus::Deployed {
        ip: "192.0.2.1".into(),
    };
    state
}

#[test]
fn read_only_load_accepts_failed_and_image_only_records_without_changing_them() {
    let root = tempfile::tempdir().unwrap();
    let mut state = state();
    state.status = DeployStatus::Failed {
        step: "init".into(),
        message: "failed".into(),
    };
    state.workload_name.clear();
    state.workload_version.clear();
    state.save(root.path()).unwrap();
    let path = root.path().join("cloud/deployments/target/vm.state.json");
    let before = std::fs::read(&path).unwrap();
    let loaded = DeployState::load_for_diagnose(root.path(), "vm", None).unwrap();
    assert!(matches!(loaded.status, DeployStatus::Failed { .. }));
    assert!(loaded.workload_name.is_empty());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(
        std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
        1
    );
}

#[test]
fn missing_records_do_not_create_directories_and_ambiguous_names_fail() {
    let root = tempfile::tempdir().unwrap();
    assert!(DeployState::load_for_diagnose(root.path(), "vm", None).is_err());
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    let mut state = state();
    state.save(root.path()).unwrap();
    state.target_name = "another".into();
    state.save(root.path()).unwrap();
    assert!(DeployState::load_for_diagnose(root.path(), "vm", None).is_err());
    assert!(DeployState::load_for_diagnose(root.path(), "target/vm", Some("another")).is_err());
    assert!(DeployState::load_for_diagnose(root.path(), "../vm", None).is_err());
    assert_eq!(
        DeployState::load_for_diagnose(root.path(), "target/vm", None)
            .unwrap()
            .target_name,
        "target"
    );
}

#[test]
fn vm_identity_mismatch_blocks_portal_checks() {
    assert_eq!(compare_vm_id(Some("old"), "new"), Outcome::Fail);
    assert_eq!(compare_vm_id(Some("same"), "same"), Outcome::Pass);
    assert_eq!(compare_vm_id(None, "new"), Outcome::NotChecked);
    let mut report = Report::default();
    report.skip_portal("VM identity mismatch");
    assert_eq!(report.checks.len(), 6);
    assert!(report
        .checks
        .iter()
        .all(|c| c.outcome == Outcome::NotChecked));
}

#[test]
fn portal_claims_do_not_become_saved_expectations() {
    let mut state = state();
    state.base_image_ref = None;
    let config = Config::default();
    let status = json!({"base_image_ref":"untrusted/image:v1","chain":{"chain_id":31337,"registry_address":"0xdeadbeef"}});
    let mut report = Report::default();
    compare_claims(&mut report, &state, &config, None, false, &status);
    assert!(report
        .checks
        .iter()
        .all(|c| c.outcome == Outcome::NotChecked));
    assert!(claims(&status, false).starts_with("UNVERIFIED"));
    assert!(claims(&status, false).contains("31337"));
    assert!(config.chains.is_empty());
}

fn compare_with_saved_chain(
    recorded: Option<&str>,
    target_registration: Option<&str>,
    status: &Value,
) -> Report {
    let mut config = Config::load_from_str(
        r#"
        [chains.test]
        rpc_url = "https://rpc.test"
        chain_id = 31337
        session_registry = "0x1111111111111111111111111111111111111111"

        [cloud.targets.target]
        provider = "gcp"
        vmtype = "c3-standard-4"
        "#,
    )
    .unwrap();
    let mut state = state();
    state.init_env.chain = "test".into();
    let target = config.cloud.targets.get_mut(&state.target_name).unwrap();
    target.registration = target_registration.map(str::to_owned);
    let registration = effective_registration(recorded, Some(target));
    let mut report = Report::default();
    compare_claims(
        &mut report,
        &state,
        &config,
        recorded,
        super::super::registration_is_off(registration.as_deref()),
        status,
    );
    report
}

fn outcome<'a>(report: &'a Report, name: &str) -> &'a Outcome {
    &report
        .checks
        .iter()
        .find(|c| c.name == name)
        .unwrap()
        .outcome
}

#[test]
fn registration_off_uses_local_session_coordinates_even_with_a_verification_chain() {
    let status = json!({
        "base_image_ref": "image:v1",
        "chain": {"registration": "off", "chain_id": 0, "registry_address": null}
    });
    // The target can supply the effective mode without a saved registration.
    for (recorded, target, saved) in [
        (Some("off"), "required", Outcome::Pass),
        (None, "off", Outcome::NotChecked),
    ] {
        let report = compare_with_saved_chain(recorded, Some(target), &status);
        assert!(!report.failed(), "{report:?}");
        assert_eq!(outcome(&report, "Saved image"), &Outcome::Pass);
        assert_eq!(outcome(&report, "Saved chain ID"), &Outcome::Pass);
        assert_eq!(outcome(&report, "Saved registry"), &Outcome::NotChecked);
        assert_eq!(outcome(&report, "Saved registration"), &saved);
    }
}

#[test]
fn registration_off_distinguishes_missing_claims_from_mismatches() {
    let check =
        |chain: Value| compare_with_saved_chain(Some("off"), None, &json!({"chain": chain}));
    let pending = check(json!({"registration":"off","chain_id":null,"registry_address":null}));
    assert!(!pending.failed());
    assert_eq!(outcome(&pending, "Saved chain ID"), &Outcome::NotChecked);
    for (claim, name) in [
        (json!({"chain_id":31337}), "Saved chain ID"),
        (
            json!({"registry_address":"0x1111111111111111111111111111111111111111"}),
            "Saved registry",
        ),
        (json!({"registration":"required"}), "Saved registration"),
    ] {
        assert_eq!(outcome(&check(claim), name), &Outcome::Fail);
    }
}

#[test]
fn portal_claims_cannot_disable_saved_chain_checks() {
    for recorded in [Some("required"), Some("optional"), None] {
        let mut status = json!({"chain": {
            "registration": recorded,
            "chain_id": 31337,
            "registry_address": "0x1111111111111111111111111111111111111111"
        }});
        let target = recorded.map(|_| "off");
        let check = |s: &Value| compare_with_saved_chain(recorded, target, s);
        assert!(!check(&status).failed());
        status["chain"]["registry_address"] = json!("0x2222222222222222222222222222222222222222");
        assert_eq!(outcome(&check(&status), "Saved registry"), &Outcome::Fail);
        status["chain"]["chain_id"] = json!(0);
        status["chain"]["registration"] = json!("off");
        assert_eq!(outcome(&check(&status), "Saved chain ID"), &Outcome::Fail);
    }
}

#[test]
fn optional_registration_failure_still_fails_after_local_fallback() {
    let status = json!({"state":"Running", "chain": {
        "registration": "optional",
        "status": "failed",
        "chain_id": 0,
        "registry_address": "0x1111111111111111111111111111111111111111"
    }});
    let mut report = compare_with_saved_chain(Some("optional"), None, &status);
    inspect_status(&mut report, &state(), &status, "cert");
    assert_eq!(outcome(&report, "Saved chain ID"), &Outcome::Fail);
    assert_eq!(outcome(&report, "Registration"), &Outcome::Fail);
}

#[test]
fn claimed_image_and_registry_mismatches_fail_but_absence_is_not_checked() {
    let mut report = Report::default();
    compare_value(
        &mut report,
        "image",
        Some("image:v1"),
        Some("image:v2"),
        false,
    );
    compare_value(
        &mut report,
        "registry",
        Some("0xAbCd"),
        Some("0xabcd"),
        true,
    );
    compare_value(&mut report, "chain", Some("1"), None, false);
    assert_eq!(report.checks[0].outcome, Outcome::Fail);
    assert_eq!(report.checks[1].outcome, Outcome::Pass);
    assert_eq!(report.checks[2].outcome, Outcome::NotChecked);
}

#[test]
fn disk_unlock_is_reported_without_exposing_private_status_fields() {
    let mut report = Report::default();
    let status = json!({"state":"AwaitingDiskUnlock", "disks":{"data":{"state":"awaiting_passphrase", "passphrase":"SECRET"}}, "chain":{"status":"pending"}});
    inspect_status(&mut report, &state(), &status, "cert");
    assert!(!report.failed());
    assert_eq!(
        report.next,
        vec!["atakit cloud disk unlock vm --target target --disk data"]
    );
    assert!(!format!("{report:?}").contains("SECRET"));
    assert!(report
        .checks
        .iter()
        .any(|c| c.name == "Initialization" && c.outcome == Outcome::NotChecked));
}

#[test]
fn failed_registration_and_terminal_or_unknown_portal_states_are_failures() {
    for status in [
        json!({"state":"Running","chain":{"status":"failed","detail":"transaction reverted"}}),
        json!({"state":"Failed","detail":"prover failed"}),
        json!({"state":"CleanHalt"}),
        json!({"state":"new-state"}),
    ] {
        let mut report = Report::default();
        inspect_status(&mut report, &state(), &status, "cert");
        assert!(report.failed());
    }
}

#[test]
fn mismatched_initialization_identity_blocks_recovery_suggestions() {
    let mut state = state();
    state.initialization = Some(resume::Initialization {
        transfer_id: "transfer".into(),
        phase: resume::InitializationPhase::MayHaveBeenSent,
        bootstrap: None,
        inputs_sha256: String::new(),
        tls_sha256: Some("cert".into()),
        submitted_config_sha256: None,
    });
    let mut report = Report::default();
    inspect_status(
        &mut report,
        &state,
        &json!({"state":"AwaitingDiskUnlock", "disks":{"data":{"state":"awaiting_passphrase"}}}),
        "cert",
    );
    assert!(report.failed());
    assert!(report.next.is_empty());
}

#[tokio::test]
async fn diagnostic_timeout_is_bounded() {
    let result = bounded(0, std::future::pending::<Result<()>>()).await;
    assert!(result.unwrap_err().to_string().contains("timed out"));
}

#[test]
fn restored_running_workload_without_init_identity_allows_session_diagnosis() {
    let mut state = state();
    state.initialization = Some(resume::Initialization {
        transfer_id: "old-transfer".into(),
        phase: resume::InitializationPhase::MayHaveBeenSent,
        bootstrap: None,
        inputs_sha256: String::new(),
        tls_sha256: Some("same-cert".into()),
        submitted_config_sha256: None,
    });
    for status in [
        json!({"state":"Running","disks":{},"chain":{"status":"verified"}}),
        json!({"state":"Running","init_auth":null,"disks":{},"chain":{"status":"verified"}}),
    ] {
        let mut report = Report::default();
        inspect_status(&mut report, &state, &status, "same-cert");
        assert!(!report.failed());
        assert!(report
            .checks
            .iter()
            .any(|c| c.name == "Initialization" && c.outcome == Outcome::NotChecked));
        assert!(report.next.is_empty());
    }
    // A reported identity must still be checked, even for a running workload.
    let mut report = Report::default();
    inspect_status(
        &mut report,
        &state,
        &json!({"state":"Running","init_auth":{"deployment_id":"different"}}),
        "same-cert",
    );
    assert!(report.failed());
    assert!(report.next.is_empty());
}

#[test]
fn changed_boot_certificate_does_not_block_current_session_diagnosis() {
    let mut state = state();
    state.initialization = Some(resume::Initialization {
        transfer_id: "old-transfer".into(),
        phase: resume::InitializationPhase::VerifiedComplete,
        bootstrap: None,
        inputs_sha256: String::new(),
        tls_sha256: Some("old-cert".into()),
        submitted_config_sha256: None,
    });
    let mut report = Report::default();
    inspect_status(
        &mut report,
        &state,
        &json!({"state":"Running","init_auth":{"deployment_id":"old-boot"},"disks":{},"chain":{"status":"verified"}}),
        "new-cert",
    );
    assert!(!report.failed());
    assert!(report
        .checks
        .iter()
        .any(|c| c.name == "Initialization" && c.outcome == Outcome::NotChecked));
    assert!(report.next.is_empty());
}

#[test]
fn display_bounds_text_and_omits_credential_bearing_urls() {
    let value = display_text("error https://user:secret@example.test?key=SECRET \x1b[31mfailed");
    assert!(!value.contains("SECRET"));
    assert!(!value.contains("secret"));
    assert!(!value.contains('\x1b'));
    assert!(display_text(&"x".repeat(4096)).len() <= 1024);
}
