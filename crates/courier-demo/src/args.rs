//! Options of the form `--name value` and `--switch`.

use crate::Error;

pub struct Args(Vec<String>);

impl Args {
    pub fn from_env() -> Self {
        Args(std::env::args().skip(1).collect())
    }

    pub fn new(args: &[&str]) -> Self {
        Args(args.iter().map(|a| a.to_string()).collect())
    }

    pub fn switch(&mut self, name: &str) -> bool {
        let at = self.0.iter().position(|a| a == name);
        at.map(|i| self.0.remove(i)).is_some()
    }

    pub fn value(&mut self, name: &str) -> Result<Option<String>, Error> {
        let Some(i) = self.0.iter().position(|a| a == name) else {
            return Ok(None);
        };
        self.0.remove(i);
        if i >= self.0.len() || self.0[i].starts_with("--") {
            return Err(format!("{name} needs a value").into());
        }
        Ok(Some(self.0.remove(i)))
    }

    /// Fails if an unknown argument is left.
    pub fn end(self) -> Result<(), Error> {
        match self.0.first() {
            Some(a) => Err(format!("unknown argument {a}").into()),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options() {
        let mut a = Args::new(&["--x", "1", "--flag", "--y"]);
        assert_eq!(a.value("--x").unwrap().as_deref(), Some("1"));
        assert!(a.switch("--flag") && !a.switch("--flag"));
        assert_eq!(a.value("--z").unwrap(), None);
        assert!(a.value("--y").is_err());
        assert!(Args::new(&["--unknown"]).end().is_err());
    }
}
