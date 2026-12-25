//! Author tool for test releases: creates keys, builds, signs and verifies SUIT envelopes.
//!
//! Experimental. The private key is a PEM file on the disk. For production use a tool that keeps
//! the key in a hardware module; `courier_suit::author::Unsigned` gives the bytes to sign.

use courier_suit::author::{author_key, sign, ContentKey, Payload};
use courier_suit::{unverified_sequence, verify, AuthorKey, ImageCheck, Trust};
use p256::ecdsa::SigningKey;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rand_core::OsRng;
use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

const USAGE: &str = "\
usage: courier-suit-tool <command> [--option value]...

keygen  --key FILE                     create a P-256 key (PKCS #8 PEM, mode 0600)
public  --key FILE                     print the public key for a key slot, hexadecimal
release --key FILE --image FILE --sequence N --vendor UUID --class UUID --out DIR
        [--plain yes] [--invoke yes] [--kid HEX]
        write manifest.suit, payload.bin, payload.map and, if encrypted, cek.bin (secret)
verify  --envelope FILE --public HEX[,HEX] --vendor UUID --class UUID [--image FILE]
        print the content of the manifest; with --image, compare the plaintext image

No command overwrites a file.";

type Result<T> = std::result::Result<T, Box<dyn Error>>;

struct Options(BTreeMap<String, String>);

impl Options {
    fn parse(args: &[String], allowed: &[&str]) -> Result<Self> {
        let mut map = BTreeMap::new();
        for pair in args.chunks(2) {
            let [name, value] = pair else {
                return Err(format!("{} has no value", pair[0]).into());
            };
            let name = name
                .strip_prefix("--")
                .filter(|n| allowed.contains(n))
                .ok_or_else(|| format!("unknown option {name}"))?;
            if map.insert(name.into(), value.clone()).is_some() {
                return Err(format!("--{name} occurs twice").into());
            }
        }
        Ok(Options(map))
    }
    fn get(&self, name: &str) -> Result<&str> {
        self.optional(name)
            .ok_or_else(|| format!("--{name} is missing").into())
    }
    fn optional(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }
    fn flag(&self, name: &str) -> Result<bool> {
        match self.optional(name) {
            None | Some("no") => Ok(false),
            Some("yes") => Ok(true),
            Some(_) => Err(format!("--{name} is yes or no").into()),
        }
    }
    fn uuid(&self, name: &str) -> Result<[u8; 16]> {
        let mut id = [0; 16];
        hex::decode_to_slice(self.get(name)?.replace('-', ""), &mut id)
            .map_err(|_| format!("--{name} is no UUID"))?;
        Ok(id)
    }
    fn key(&self) -> Result<SigningKey> {
        let pem = fs::read_to_string(self.get("key")?)?;
        Ok(SigningKey::from_pkcs8_pem(&pem).map_err(|_| "the key file is no P-256 key in PEM")?)
    }
}

/// Creates a file and fails if it exists. `secret` gives access to the owner only.
fn create(path: &Path, data: &[u8], secret: bool) -> Result<()> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    }
    #[cfg(not(unix))]
    let _ = secret;
    let mut f = o
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

fn public(key: &SigningKey) -> String {
    hex::encode(author_key(key.verifying_key()).0)
}

fn release(o: &Options) -> Result<()> {
    let key = o.key()?;
    let image = fs::read(o.get("image")?)?;
    let content_key = (!o.flag("plain")?).then(|| ContentKey::generate(&mut OsRng));
    let payload = Payload::new(&image, content_key.as_ref())?;
    let sequence = o.get("sequence")?.parse()?;
    let mut r = payload.release(sequence, o.uuid("vendor")?, o.uuid("class")?);
    r.invoke = o.flag("invoke")?;
    let kid = o.optional("kid").map(hex::decode).transpose()?;
    let envelope = sign(&r, &key, kid.as_deref())?;

    let out = Path::new(o.get("out")?);
    fs::create_dir_all(out)?;
    create(&out.join("manifest.suit"), &envelope, false)?;
    create(&out.join("payload.bin"), &payload.blob, false)?;
    create(&out.join("payload.map"), &payload.map, false)?;
    if let Some(k) = &content_key {
        create(&out.join("cek.bin"), &k.cek, true)?;
    }
    println!("envelope {} bytes", envelope.len());
    println!("blob-id  {}", hex::encode(payload.fetch.blob_id));
    println!("image    {} bytes", payload.image_size);
    Ok(())
}

fn check(o: &Options) -> Result<()> {
    let envelope = fs::read(o.get("envelope")?)?;
    let keys = o
        .get("public")?
        .split(',')
        .map(|k| {
            let mut b = [0; 65];
            hex::decode_to_slice(k, &mut b).map_err(|_| "--public needs 65 bytes per key")?;
            Ok(AuthorKey(b))
        })
        .collect::<Result<Vec<_>>>()?;
    let trust = Trust {
        author_keys: &keys,
        vendor_id: o.uuid("vendor")?,
        class_id: o.uuid("class")?,
    };
    let m = verify(&envelope, &trust).map_err(|e| {
        let n = unverified_sequence(&envelope);
        format!(
            "rejected: {e:?} (code {}), claimed sequence number {n:?}",
            e.code()
        )
    })?;
    println!("sequence     {}", m.sequence);
    println!("digest       {}", hex::encode(m.digest));
    println!("image-digest {}", hex::encode(m.image_digest));
    println!("image-size   {}", m.image_size);
    println!("blob-id      {}", hex::encode(m.fetch.blob_id));
    println!("encrypted    {}", m.fetch.counter.is_some());
    println!("author-key   {}", m.author_key);
    if let Some(path) = o.optional("image") {
        let mut c = ImageCheck::new(m.image_size, &m.image_digest);
        c.update(&fs::read(path)?);
        if !c.finish() {
            return Err("the image does not match the manifest".into());
        }
        println!("image        ok");
    }
    Ok(())
}

fn run(args: &[String]) -> Result<()> {
    let (command, rest) = args.split_first().ok_or(USAGE)?;
    match command.as_str() {
        "keygen" => {
            let o = Options::parse(rest, &["key"])?;
            let key = SigningKey::random(&mut OsRng);
            let pem = key
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|_| "the key cannot be encoded")?;
            create(Path::new(o.get("key")?), pem.as_bytes(), true)?;
            println!("{}", public(&key));
            Ok(())
        }
        "public" => {
            println!("{}", public(&Options::parse(rest, &["key"])?.key()?));
            Ok(())
        }
        "release" => release(&Options::parse(
            rest,
            &[
                "key", "image", "sequence", "vendor", "class", "out", "plain", "invoke", "kid",
            ],
        )?),
        "verify" => check(&Options::parse(
            rest,
            &["envelope", "public", "vendor", "class", "image"],
        )?),
        _ => Err(USAGE.into()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args) {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
