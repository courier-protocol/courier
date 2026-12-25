//! Keys and messages of the content seal.
use courier_seal::{open, Direction, KeyPair, Place, PublicKey};
use rand_core::OsRng;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;

const USAGE: &str = "courier-seal-tool keygen <new private key file>
courier-seal-tool public <private key file>
courier-seal-tool open <private key file> <public key of the device, hex> <device, hex> <path>
    reads the sealed message from the standard input and writes the content";

fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

fn load(file: &str) -> Result<KeyPair, Box<dyn std::error::Error>> {
    Ok(KeyPair::from_private(&hex::decode(
        std::fs::read_to_string(file)?.trim(),
    )?)?)
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["keygen", file] => {
            let k = KeyPair::generate(&mut OsRng);
            // Never replaces a key: with the old key the old messages are lost.
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(file)?;
            writeln!(f, "{}", hex::encode(&k.private_bytes()[..]))?;
            f.sync_all()?;
            println!("{}", hex::encode(k.public().to_bytes()));
        }
        ["public", file] => println!("{}", hex::encode(load(file)?.public().to_bytes())),
        ["open", file, sender, device, path] => {
            let device: [u8; 8] = hex::decode(device)?
                .try_into()
                .map_err(|_| "the device has 16 hex digits")?;
            let mut sealed = Vec::new();
            std::io::stdin().take(1 << 20).read_to_end(&mut sealed)?;
            let mut out = vec![0; sealed.len()];
            let place = Place {
                direction: Direction::FromDevice,
                device,
                path,
            };
            let sender = PublicKey::from_bytes(&hex::decode(sender)?)?;
            let (n, number) = open(&load(file)?, &sender, &place, &sealed, &mut out)?;
            std::io::stdout().write_all(&out[..n])?;
            eprintln!("message number {number}");
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
