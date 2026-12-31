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
fn all_workflows_use_hosted_runners_and_never_cancel_in_progress() {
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
        assert!(
            !text.contains("self-hosted"),
            "{} must never use self-hosted runners on a public repository",
            path.display()
        );
        assert!(
            text.contains("ubuntu-24.04"),
            "{} must use GitHub-hosted ubuntu-24.04 runners",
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
        "release_tag:",
        "release_sha256:",
        "doctor:",
        "verify_receipts:",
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
    assert!(
        reusable.contains("sha256sum -c -")
            && reusable.contains("emconr-${INPUT_RELEASE_TAG}-${TARGET}")
            && reusable.contains("verify .emconr-receipts --manifest"),
        "reusable-check.yml must enforce digest-pinned release archives matching release.yml and verify receipts"
    );

    let release_wf = fs::read_to_string(wf_dir.join("release.yml")).expect("read release.yml");
    assert!(
        release_wf.contains("PKG=\"emconr-${TAG}-${{ matrix.target }}\""),
        "release.yml archive layout changed; update reusable-check.yml and docs/ci-adoption.md"
    );

    let adoption_doc = fs::read_to_string("docs/ci-adoption.md").expect("read docs/ci-adoption.md");
    assert!(
        adoption_doc.contains("PKG=\"emconr-${TAG}-${TARGET}\"")
            && adoption_doc.contains("release_sha256:")
            && adoption_doc.contains("emconr verify"),
        "docs/ci-adoption.md must match release.yml archive naming and document digest-pinned adoption"
    );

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

#[test]
fn dependabot_config_tracks_cargo_and_github_actions_daily() {
    let path = Path::new(".github/dependabot.yml");
    let text = fs::read_to_string(path).expect("read .github/dependabot.yml");
    assert!(
        text.contains("version: 2"),
        ".github/dependabot.yml must declare version: 2"
    );
    assert!(
        text.contains("package-ecosystem: \"cargo\""),
        ".github/dependabot.yml must configure cargo updates"
    );
    assert!(
        text.contains("package-ecosystem: \"github-actions\""),
        ".github/dependabot.yml must configure github-actions updates"
    );
    assert_eq!(
        text.matches("directory: \"/\"").count(),
        2,
        ".github/dependabot.yml must set directory: \"/\" for both ecosystems"
    );
    assert_eq!(
        text.matches("interval: \"daily\"").count(),
        2,
        ".github/dependabot.yml must schedule daily updates for both ecosystems"
    );
}
