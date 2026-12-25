//! Creates keys and certificates for the demo.
//!
//! `courier-setup [--dir target/demo] [--name iot.example.com]`

use courier_demo::{args::Args, files, Error};

fn main() -> Result<(), Error> {
    let mut args = Args::from_env();
    let dir = files::dir(&mut args)?;
    let name = args.value("--name")?;
    args.end()?;
    let name = name.unwrap_or_else(|| "iot.example.com".into());
    files::create(&dir, &name)?;
    println!("keys and certificates for {name}: {}", dir.display());
    Ok(())
}
