//! Keys and certificates of the demo in one directory.

use crate::Error;
use courier_core::cbor::{HomeRecord, ServerName};
use courier_core::consts::KID_I_LEN;
use courier_device::Identity;
use courier_security::cred::{StaticKey, CRED_MAX};
use rand_core::{OsRng, RngCore};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const CA: &str = "ca.pem";
const NAME: &str = "server.name";
const CHAIN: &str = "server.pem";
const TLS_KEY: &str = "server.tls.key";
const SERVER_KEY: &str = "server.edhoc.key";
const SERVER_CRED: &str = "server.cred";
const DEVICE_KEY: &str = "device.edhoc.key";
const DEVICE_CRED: &str = "device.cred";

/// Writes a new file. Only the owner can read it.
fn write(dir: &Path, name: &str, data: &[u8]) -> Result<(), Error> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let path = dir.join(name);
    let mut f = o
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(f.write_all(data)?)
}

fn read(dir: &Path, name: &str) -> Result<Vec<u8>, Error> {
    let path = dir.join(name);
    std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()).into())
}

fn key(dir: &Path, name: &str) -> Result<StaticKey, Error> {
    let b: [u8; 32] = read(dir, name)?
        .try_into()
        .map_err(|_| format!("{name}: wrong length"))?;
    StaticKey::from_private(&b).map_err(|_| format!("{name}: no valid key").into())
}

/// Creates the files. It does not replace existing files.
///
/// The private CA signs one certificate for `name`. Its key is not stored.
pub fn create(dir: &Path, name: &str) -> Result<(), Error> {
    let name = ServerName::new(name).map_err(|_| "no valid server name")?;
    std::fs::create_dir_all(dir)?;

    let mut ca = rcgen::CertificateParams::new(Vec::new())?;
    ca.distinguished_name = rcgen::DistinguishedName::new();
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "Courier demo CA");
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    let ca_key = rcgen::KeyPair::generate()?;
    let ca_pem = ca.self_signed(&ca_key)?.pem();
    let issuer = rcgen::Issuer::new(ca, ca_key);
    let tls_key = rcgen::KeyPair::generate()?;
    let params = rcgen::CertificateParams::new(vec![name.as_str().to_string()])?;
    let cert = params.signed_by(&tls_key, &issuer)?;

    let mut kid = [0; KID_I_LEN];
    OsRng.fill_bytes(&mut kid);
    let (server, device) = (
        StaticKey::generate(&mut OsRng),
        StaticKey::generate(&mut OsRng),
    );
    let credential = |k: &StaticKey, subject: &str, kid: &[u8]| {
        let mut out = vec![0; CRED_MAX];
        let n = k.ccs(subject, kid, &mut out).map_err(|_| "credential")?;
        out.truncate(n);
        Ok::<_, Error>(out)
    };
    write(dir, NAME, name.as_str().as_bytes())?;
    write(dir, CA, ca_pem.as_bytes())?;
    write(dir, CHAIN, cert.pem().as_bytes())?;
    write(dir, TLS_KEY, tls_key.serialize_pem().as_bytes())?;
    write(dir, SERVER_KEY, &server.private_bytes()[..])?;
    write(dir, SERVER_CRED, &credential(&server, name.as_str(), &[1])?)?;
    write(dir, DEVICE_KEY, &device.private_bytes()[..])?;
    write(dir, DEVICE_CRED, &credential(&device, "device", &kid)?)
}

/// What the server needs.
pub struct ServerFiles {
    pub name: ServerName,
    pub identity: courier_server::Identity,
    pub chain: Vec<u8>,
    pub tls_key: Vec<u8>,
    /// Credential of the device that the server knows.
    pub cred_i: Vec<u8>,
}

fn name(dir: &Path) -> Result<ServerName, Error> {
    let text = String::from_utf8(read(dir, NAME)?)?;
    ServerName::new(text.trim()).map_err(|_| "no valid server name".into())
}

pub fn server(dir: &Path) -> Result<ServerFiles, Error> {
    Ok(ServerFiles {
        name: name(dir)?,
        identity: courier_server::Identity {
            static_key: key(dir, SERVER_KEY)?,
            cred_r: read(dir, SERVER_CRED)?,
        },
        chain: read(dir, CHAIN)?,
        tls_key: read(dir, TLS_KEY)?,
        cred_i: read(dir, DEVICE_CRED)?,
    })
}

/// Identity and home record of the device.
pub fn device(dir: &Path) -> Result<(Identity, HomeRecord), Error> {
    let small = |b: Vec<u8>| heapless::Vec::from_slice(&b).map_err(|_| "credential too long");
    let identity = Identity {
        static_key: key(dir, DEVICE_KEY)?,
        cred_i: small(read(dir, DEVICE_CRED)?)?,
        claim_code_hash: [0; 32],
        claim_permission: false,
    };
    let mut cred_r = heapless::Vec::new();
    let _ = cred_r.push(small(read(dir, SERVER_CRED)?)?);
    let home = HomeRecord {
        version: 1,
        name: name(dir)?,
        cred_r,
    };
    Ok((identity, home))
}

/// The value of `--dir`, with the default `target/demo`, which git ignores.
pub fn dir(args: &mut crate::args::Args) -> Result<PathBuf, Error> {
    Ok(args
        .value("--dir")?
        .unwrap_or_else(|| "target/demo".into())
        .into())
}
