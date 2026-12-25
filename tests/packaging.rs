//! Guard tests for packaging metadata and repository workflow invariants.

use std::fs;
use std::path::Path;

use emconr::model::Manifest;

#[test]
fn aur_packaging_matches_cargo_version_and_license() {
    let version = env!("CARGO_PKG_VERSION");
    let pkgbuild = fs::read_to_string("packaging/aur/PKGBUILD").expect("read PKGBUILD");
    let srcinfo = fs::read_to_string("packaging/aur/.SRCINFO").expect("read .SRCINFO");

    assert!(pkgbuild.contains(&format!("pkgver={version}")));
    assert!(pkgbuild.contains("license=('Apache-2.0')"));
    assert!(pkgbuild.contains("--frozen --release --locked"));
    assert!(srcinfo.contains(&format!("pkgver = {version}")));
    assert!(srcinfo.contains("license = Apache-2.0"));
}

#[test]
fn all_workflows_use_self_hosted_runners_and_never_cancel_in_progress() {
    let wf_dir = Path::new(".github/workflows");
    let mut count = 0usize;
    for entry in fs::read_dir(wf_dir).expect("read .github/workflows") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("yml") {
            continue;
        }
        count += 1;
        let text = fs::read_to_string(&path).expect("read workflow");
        assert!(
            !text.contains("cancel-in-progress: true"),
            "{} must never set cancel-in-progress: true",
            path.display()
        );
        for hosted in ["ubuntu-latest", "macos-latest", "windows-latest"] {
            assert!(
                !text.contains(hosted),
                "{} must not use hosted runner {hosted}",
                path.display()
            );
        }
        assert!(
            text.contains("self-hosted"),
            "{} must run on self-hosted runners",
            path.display()
        );
    }
    assert!(
        count >= 3,
        "expected ci, reusable-check, and release workflows"
    );

    let reusable = fs::read_to_string(wf_dir.join("reusable-check.yml")).expect("read reusable");
    for key in [
        "arch:",
        "intoto:",
        "sarif_output:",
        "strict_unused:",
        "lint:",
        "jobs:",
        "fail_fast:",
        "junit_output:",
    ] {
        assert!(
            reusable.contains(key),
            "reusable-check.yml missing input {key}"
        );
    }

    let ci_wf = fs::read_to_string(wf_dir.join("ci.yml")).expect("read ci.yml");
    assert!(
        ci_wf.contains("x86_64-unknown-linux-musl") && ci_wf.contains("aarch64-unknown-linux-musl"),
        "ci.yml must ensure musl targets on both x64 and arm64 runners"
    );
}

#[test]
fn bundled_manifests_validate_strictly() {
    for path in ["EGRESS.toml", "schemas/examples/valid-egress.toml"] {
        let (m, _) = Manifest::from_file(Path::new(path)).expect("parse manifest");
        m.validate(true).expect("strict validation must pass");
    }
}
