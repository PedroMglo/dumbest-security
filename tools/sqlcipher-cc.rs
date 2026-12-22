//! Verify and select the pinned upstream SQLCipher source for the native build.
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
            .ends_with(Path::new(inputs::SOURCE_PACKAGE).join("sqlcipher"))
        || !destination.is_absolute()
        || !fs::symlink_metadata(destination)?.is_dir()
    {
        return Err("expected the pinned SQLCipher source and a private build directory".into());
    }
    for (name, digest) in [
        (inputs::AMALGAMATION, inputs::UPSTREAM_C),
        ("sqlite3.h", inputs::HEADER),
    ] {
        let source = source.join(name);
        require_digest(&source, digest)?;
        let target = destination.join(name);
        io::copy(&mut File::open(source)?, &mut File::create_new(&target)?)?;
        require_digest(&target, digest)?;
    }
    File::create_new(destination.join("sqlcipher-build-inputs.rs"))?.write_all(inputs::PROFILE)?;
    println!(
        "{} {} · {}",
        inputs::SOURCE_NAME,
        inputs::SOURCE_VERSION,
        inputs::SOURCE_ID
    );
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
            return Err("legacy SQLCipher sources are unsupported by this profile".into());
        }
        if Path::new(&argument).ends_with(Path::new("sqlcipher").join(inputs::AMALGAMATION)) {
            let original = fs::canonicalize(&argument)?;
            if !original.ends_with(
                Path::new(inputs::SOURCE_PACKAGE)
                    .join("sqlcipher")
                    .join(inputs::AMALGAMATION),
            ) {
                return Err("unsupported SQLCipher source version".into());
            }
            let prepared = env::var_os("DS_VERIFIED_SQLCIPHER_SOURCE")
                .ok_or("verified SQLCipher source is required")?;
            let prepared = PathBuf::from(prepared);
            if !prepared.is_absolute() || !prepared.ends_with(inputs::AMALGAMATION) {
                return Err("invalid prepared SQLCipher source".into());
            }
            require_digest(&original, inputs::UPSTREAM_C)?;
            require_digest(&prepared, inputs::UPSTREAM_C)?;
            require_digest(&prepared.with_file_name("sqlite3.h"), inputs::HEADER)?;
            let directory = prepared
                .parent()
                .ok_or("missing prepared source directory")?;
            let mut remap = std::ffi::OsString::from("-ffile-prefix-map=");
            remap.push(directory);
            remap.push(format!(
                "=/build/cargo/{}/sqlcipher",
                inputs::SOURCE_PACKAGE
            ));
            command.arg(remap);
            command.arg(prepared);
        } else {
            command.arg(argument);
        }
    }
    Err(command.exec().into())
}
