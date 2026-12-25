//! The author tool from the command line.

use std::path::Path;
use std::process::Command;

const VENDOR: &str = "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1";
const CLASS: &str = "c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2";

fn tool(dir: &Path, args: &str) -> Result<String, String> {
    let o = Command::new(env!("CARGO_BIN_EXE_courier-suit-tool"))
        .current_dir(dir)
        .args(args.split_whitespace())
        .output()
        .unwrap();
    let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
    if o.status.success() {
        Ok(text(o.stdout))
    } else {
        Err(text(o.stderr))
    }
}

#[test]
fn release_and_verify() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("suit-tool");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &str| tool(&dir, args);
    let image: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(dir.join("image.bin"), &image).unwrap();

    let public = run("keygen --key a.pem").unwrap();
    let public = public.trim();
    let other = run("keygen --key b.pem").unwrap();
    let other = other.trim();
    assert_eq!(run("public --key a.pem").unwrap().trim(), public);
    assert_eq!((public.len(), &public[..2]), (130, "04"));
    assert!(run("keygen --key a.pem").is_err(), "no overwrite");

    let product = format!("--vendor {VENDOR} --class {CLASS}");
    let release = format!("release --key a.pem --image image.bin --sequence 5 {product}");
    run(&format!("{release} --out enc")).unwrap();
    run(&format!(
        "{release} --out plain --plain yes --invoke yes --kid 0102"
    ))
    .unwrap();
    assert!(
        run(&format!("{release} --out enc")).is_err(),
        "no overwrite"
    );
    assert_ne!(std::fs::read(dir.join("enc/payload.bin")).unwrap(), image);
    assert_eq!(std::fs::read(dir.join("plain/payload.bin")).unwrap(), image);
    assert_eq!(std::fs::read(dir.join("enc/cek.bin")).unwrap().len(), 16);
    assert!(!dir.join("plain/cek.bin").exists());
    #[cfg(unix)]
    for secret in ["a.pem", "enc/cek.bin"] {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join(secret))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    for (out, encrypted) in [("enc", "true"), ("plain", "false")] {
        let verify = format!("verify --envelope {out}/manifest.suit {product}");
        let text = run(&format!(
            "{verify} --public {other},{public} --image image.bin"
        ))
        .unwrap();
        let has =
            |name: &str, value: &str| text.lines().any(|l| l.split_whitespace().eq([name, value]));
        assert!(has("sequence", "5") && has("author-key", "1") && has("image", "ok"));
        assert!(has("encrypted", encrypted) && has("image-size", "10000"));
        let e = run(&format!("{verify} --public {other}")).unwrap_err();
        assert!(e.contains("Signature (code -24)"), "{e}");
        assert!(run(&format!("{verify} --public {public} --image a.pem")).is_err());
    }
    for bad in [
        "",
        "release",
        "sign --key a.pem",
        "public",
        "public --key",
        "public --kex a",
    ] {
        assert!(run(bad).is_err(), "{bad}");
    }
}
