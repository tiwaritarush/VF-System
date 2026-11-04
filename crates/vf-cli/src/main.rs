//! `vf`: validate spec files, run the gates on an EvidenceSet, sign and verify scopes, verify ledgers.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};
use vf_core::dsl::TestFile;
use vf_core::evidence::EvidenceSet;
use vf_core::pcf::Manifest;
use vf_core::scope::ScopeFile;
use vf_core::validate::LoadError;
use vf_policy::signing;

#[derive(Parser)]
#[command(name = "vf", version, about = "vf: a model-building verifier for authorized testing")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Validate a spec file. Reports every problem with its field path.
    #[command(subcommand)]
    Validate(Validate),
    /// Run gates G1–G11 on an EvidenceSet and print the outcome as JSON.
    Gates {
        evidence: PathBuf,
        #[arg(long)]
        scope: PathBuf,
    },
    /// Scope signing.
    #[command(subcommand)]
    Scope(ScopeCmd),
    /// Ledger tools.
    #[command(subcommand)]
    Ledger(LedgerCmd),
}

#[derive(Subcommand)]
enum Validate {
    Scope {
        file: PathBuf,
    },
    /// A `.vft.toml` or `.json` test; with --scope, also checks principals and doors exist there.
    Test {
        file: PathBuf,
        #[arg(long)]
        scope: Option<PathBuf>,
    },
    Evidence {
        file: PathBuf,
    },
    PcfManifest {
        file: PathBuf,
    },
}

#[derive(Subcommand)]
enum ScopeCmd {
    /// Create a signing key file (0600) and print its public key. Phase 1 moves keys into the OS keychain.
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Write `<file>.sig`: an Ed25519 signature over the file's exact bytes.
    Sign {
        file: PathBuf,
        #[arg(long)]
        key: PathBuf,
    },
    /// Check `<file>.sig` against a trust file, then validate the scope.
    Verify {
        file: PathBuf,
        #[arg(long)]
        trusted: PathBuf,
        /// Also check authorization.sha256 against the local authorization document.
        #[arg(long)]
        check_authorization: bool,
    },
}

#[derive(Subcommand)]
enum LedgerCmd {
    Verify { file: PathBuf },
}

/// A failure: message plus exit code (1 = invalid input, 2 = usage or I/O).
struct Fail(String, u8);

fn io<T>(r: std::io::Result<T>, path: &Path) -> Result<T, Fail> {
    r.map_err(|e| Fail(format!("{}: {e}", path.display()), 2))
}

fn read(path: &Path) -> Result<String, Fail> {
    io(std::fs::read_to_string(path), path)
}

fn invalid(path: &Path, e: LoadError) -> Fail {
    Fail(format!("{} is invalid:\n{e}", path.display()), 1)
}

fn load_scope(path: &Path) -> Result<ScopeFile, Fail> {
    ScopeFile::load(&read(path)?).map_err(|e| invalid(path, e))
}

fn sig_path(file: &Path) -> PathBuf {
    let mut p = file.as_os_str().to_owned();
    p.push(".sig");
    PathBuf::from(p)
}

fn run(cli: Cli) -> Result<String, Fail> {
    match cli.cmd {
        Cmd::Validate(v) => match v {
            Validate::Scope { file } => {
                let s = load_scope(&file)?;
                Ok(format!(
                    "ok: scope \"{}\" ({:?}), {} principals, {} doors",
                    s.scope.id,
                    s.scope.environment,
                    s.principal.len(),
                    s.door.len()
                ))
            }
            Validate::Test { file, scope } => {
                let text = read(&file)?;
                let is_json = file.extension().is_some_and(|e| e == "json");
                let t = if is_json { TestFile::load_json(&text) } else { TestFile::load_toml(&text) }
                    .map_err(|e| invalid(&file, e))?;
                if let Some(sp) = scope {
                    let s = load_scope(&sp)?;
                    t.validate_against(&s).map_err(|e| invalid(&file, LoadError::Invalid(e)))?;
                }
                Ok(format!("ok: {:?} \"{}\", {} steps", t.test.kind, t.test.id, t.step.len()))
            }
            Validate::Evidence { file } => {
                let ev = EvidenceSet::load(&read(&file)?).map_err(|e| invalid(&file, e))?;
                Ok(format!("ok: evidence for \"{}\"", ev.candidate.id))
            }
            Validate::PcfManifest { file } => {
                let m = Manifest::load(&read(&file)?).map_err(|e| invalid(&file, e))?;
                Ok(format!("ok: PCF manifest for \"{}\"", m.finding_id))
            }
        },
        Cmd::Gates { evidence, scope } => {
            let ev = EvidenceSet::load(&read(&evidence)?).map_err(|e| invalid(&evidence, e))?;
            let ctx = vf_verify::GateContext::from_scope(&load_scope(&scope)?);
            let outcome = vf_verify::run(&ev, &ctx);
            let mut json = serde_json::to_value(&outcome).expect("outcome serializes");
            if let vf_verify::Outcome::Finding(f) = &outcome {
                json["cvss4_vector"] = f.rating().vector().into();
                json["caveat_text"] = f.rating().caveats.iter().map(|c| c.to_string()).collect::<Vec<_>>().into();
            }
            Ok(serde_json::to_string_pretty(&json).expect("json"))
        }
        Cmd::Scope(s) => match s {
            ScopeCmd::Keygen { out } => {
                if out.exists() {
                    return Err(Fail(format!("{} already exists; not overwriting a key", out.display()), 2));
                }
                let (secret, public) = signing::keygen().map_err(|e| Fail(e.to_string(), 2))?;
                write_secret(&out, &secret)?;
                Ok(format!("wrote {}\npublic key (add it to your trust file): {public}", out.display()))
            }
            ScopeCmd::Sign { file, key } => {
                let bytes = io(std::fs::read(&file), &file)?;
                load_scope(&file)?;
                let sig = signing::sign(&bytes, &read(&key)?).map_err(|e| Fail(e.to_string(), 1))?;
                let sp = sig_path(&file);
                io(std::fs::write(&sp, format!("{sig}\n")), &sp)?;
                Ok(format!("wrote {}", sp.display()))
            }
            ScopeCmd::Verify { file, trusted, check_authorization } => {
                let bytes = io(std::fs::read(&file), &file)?;
                let sig = read(&sig_path(&file))?;
                let keys = signing::parse_trusted(&read(&trusted)?);
                let signer = signing::verify(&bytes, &sig, &keys).map_err(|e| Fail(e.to_string(), 1))?;
                let s = load_scope(&file)?;
                if check_authorization {
                    let doc = file.parent().unwrap_or(Path::new(".")).join(&s.scope.authorization.document);
                    let got = hex::encode(Sha256::digest(io(std::fs::read(&doc), &doc)?));
                    if got != s.scope.authorization.sha256 {
                        return Err(Fail(
                            format!("authorization document hash mismatch: {} has {got}", doc.display()),
                            1,
                        ));
                    }
                }
                Ok(format!("ok: signed by {signer}; scope \"{}\" is valid", s.scope.id))
            }
        },
        Cmd::Ledger(LedgerCmd::Verify { file }) => {
            let v = vf_ledger::verify_file(&file).map_err(|e| Fail(format!("{}: {e}", file.display()), 1))?;
            Ok(format!("ok: {} entries, root {}", v.entries, v.root))
        }
    }
}

#[cfg(unix)]
fn write_secret(path: &Path, secret: &str) -> Result<(), Fail> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = io(std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path), path)?;
    io(f.write_all(secret.as_bytes()), path)
}

#[cfg(not(unix))]
fn write_secret(path: &Path, secret: &str) -> Result<(), Fail> {
    io(std::fs::write(path, secret), path)
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(Fail(msg, code)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}
