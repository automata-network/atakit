use std::{fs, process::Command};

#[test]
fn local_up_ignores_only_anvil_options_on_repeat() {
    // Keep the path short enough for the Portal Unix socket on macOS.
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let root = temp.path().canonicalize().unwrap();
    fs::write(root.join("config.toml"), "").unwrap();
    fs::write(
        root.join("atakit-workload.toml"),
        "format = 18\n[workload]\nname = 'app'\nversion = 'v1'\nbase-image-mode = 'blacklist'\nimage = 'app:latest'\natakit-portal = true\n",
    )
    .unwrap();

    let run = |command: &str, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_atakit"))
            .env_clear()
            .env("HOME", &root)
            .env("PATH", root.join("no-tools"))
            .env("ATAKIT_CONFIG_DIR", &root)
            .env("ATAKIT_DATA_DIR", root.join("data"))
            .env("ATAKIT_CACHE_DIR", root.join("cache"))
            .current_dir(&root)
            .args(["emulator", command, "--runtime-dir", "rt"])
            .args(args)
            .output()
            .unwrap()
    };

    // Start with the default local mode and repeat with all four options changed.
    let first = run("up", &["--workload", "."]);
    let repeated = run(
        "up",
        &[
            "--registration",
            "off",
            "--workload",
            ".",
            "--fork-url",
            "http://127.0.0.1:1",
            "--fork-block",
            "100",
            "--anvil-port",
            "19872",
            "--hardfork",
            "prague",
        ],
    );
    let changed_chain = run("up", &["--workload", ".", "--chain", "hoodi"]);
    let changed_owner = run("up", &["--workload", ".", "--owner-key", "dummy"]);
    let down = run("down", &[]);

    for output in [&first, &repeated, &down] {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let before: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    let after: serde_json::Value = serde_json::from_slice(&repeated.stdout).unwrap();
    assert_eq!(before["registration"], "off");
    assert!(before["workloads"]["app"]["session_id"].is_string());
    assert_eq!(after["environment_id"], before["environment_id"]);
    assert_eq!(
        after["workloads"]["app"]["session_id"],
        before["workloads"]["app"]["session_id"]
    );
    for output in [changed_chain, changed_owner] {
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("different launch description"));
    }
}
