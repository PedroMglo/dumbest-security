//! Prepare and select the corrected SQLCipher source for the pinned native build.
#![forbid(unsafe_code)]
#[path = "sqlcipher-build-inputs.rs"]
mod inputs;

use std::{
    env,
    fs::{self, File},
    io::{self, Write},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn require_digest(path: &Path, digest: &str) -> Result<()> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err("expected a regular SQLCipher source file".into());
    }
    let output = Command::new("/usr/bin/sha256sum")
        .stdin(File::open(path)?)
        .stderr(Stdio::null())
        .output()?;
    if !output.status.success() || output.stdout != format!("{digest}  -\n").as_bytes() {
        return Err("SQLCipher source digest mismatch".into());
    }
    Ok(())
}

fn prepare(source: &Path, destination: &Path) -> Result<()> {
    if !source.is_absolute()
        || !source
            .canonicalize()?
            .ends_with(Path::new(inputs::PACKAGE).join("sqlcipher"))
        || !destination.is_absolute()
        || !fs::symlink_metadata(destination)?.is_dir()
    {
        return Err("expected the pinned SQLCipher source and a private build directory".into());
    }
    for (name, digest) in [
        ("sqlite3.c", inputs::UPSTREAM_C),
        ("sqlite3.h", inputs::HEADER),
    ] {
        let source = source.join(name);
        require_digest(&source, digest)?;
        let target = destination.join(name);
        io::copy(&mut File::open(source)?, &mut File::create_new(&target)?)?;
        require_digest(&target, digest)?;
    }
    let mut patch = Command::new("/usr/bin/patch")
        .args([
            "--batch",
            "--forward",
            "--fuzz=0",
            "--strip=1",
            "--no-backup-if-mismatch",
        ])
        .current_dir(destination)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let sent = patch
        .stdin
        .take()
        .ok_or("missing patch input")?
        .write_all(inputs::PATCH);
    if !patch.wait()?.success() || sent.is_err() {
        return Err("could not apply the pinned SQLCipher correction".into());
    }
    require_digest(&destination.join("sqlite3.c"), inputs::CORRECTED_C)?;
    println!("{}", inputs::MARKER);
    Ok(())
}

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1).peekable();
    if args.peek().is_some_and(|argument| argument == "--prepare") {
        args.next();
        let source = args
            .next()
            .ok_or("missing original SQLCipher source directory")?;
        let destination = args
            .next()
            .ok_or("missing prepared SQLCipher source directory")?;
        if args.next().is_some() {
            return Err("unexpected SQLCipher preparation argument".into());
        }
        return prepare(Path::new(&source), Path::new(&destination));
    }
    let compiler = env::var_os("DS_SQLCIPHER_NATIVE_CC").unwrap_or_else(|| "/usr/bin/gcc".into());
    let mut command = Command::new(compiler);
    for argument in args {
        if Path::new(&argument).ends_with("sqlcipher/sqlite3.c") {
            let original = fs::canonicalize(&argument)?;
            if !original.ends_with(Path::new(inputs::PACKAGE).join("sqlcipher/sqlite3.c")) {
                return Err("unsupported SQLCipher source version".into());
            }
            let patched = env::var_os("DS_PATCHED_SQLCIPHER_SOURCE")
                .ok_or("prepared SQLCipher source is required")?;
            let patched = PathBuf::from(patched);
            if !patched.is_absolute() || !patched.ends_with("sqlite3.c") {
                return Err("invalid prepared SQLCipher source".into());
            }
            require_digest(&original, inputs::UPSTREAM_C)?;
            require_digest(&patched, inputs::CORRECTED_C)?;
            require_digest(&patched.with_extension("h"), inputs::HEADER)?;
            let directory = patched
                .parent()
                .ok_or("missing prepared source directory")?;
            let mut remap = std::ffi::OsString::from("-ffile-prefix-map=");
            remap.push(directory);
            remap.push(format!("=/build/cargo/{}/sqlcipher", inputs::PACKAGE));
            command.arg(remap);
            command.arg(patched);
        } else {
            command.arg(argument);
        }
    }
    Err(command.exec().into())
}
