#![forbid(unsafe_code)]
//! Create the local preview's build and runtime inventory from locked Cargo evidence.
mod inputs;
mod native;
#[path = "../../../tools/sqlcipher-build-inputs.rs"]
mod sqlcipher;

use inputs::{read_input, Build, Lockfile, Metadata, Package};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fs::{self, File},
    io::{self, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const BINARIES: [(&str, &str); 3] = [
    ("dumbest-security", "dumbest-security"),
    ("dumbest-security-desktop", "ds-desktop"),
    ("ds-pg-store", "ds-pg-store"),
];
const PREVIEW: &str = "dumbest-security:local-preview";
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

#[derive(Serialize)]
struct DependencyList {
    #[serde(rename = "ref")]
    component: String,
    #[serde(rename = "dependsOn")]
    depends_on: BTreeSet<String>,
}

#[derive(Serialize)]
struct Property {
    name: &'static str,
    value: String,
}

#[derive(Serialize)]
struct Component {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(rename = "bom-ref")]
    reference: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    purl: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    licenses: Vec<Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    hashes: Vec<Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    properties: Vec<Property>,
}

impl Component {
    fn new(kind: &'static str, reference: impl Into<String>, name: &str) -> Self {
        Self {
            kind,
            reference: reference.into(),
            name: name.into(),
            version: None,
            purl: None,
            licenses: Vec::new(),
            hashes: Vec::new(),
            properties: Vec::new(),
        }
    }

    fn property(&mut self, name: &'static str, value: impl Into<String>) {
        self.properties.push(Property {
            name,
            value: value.into(),
        });
    }
}

fn regular_file(path: &Path) -> Result<File> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err("expected a regular file in the trusted build or stage".into());
    }
    Ok(File::open(path)?)
}

fn file_hash(path: &Path) -> Result<String> {
    let file = regular_file(path)?;
    let mut sha = Sha256::new();
    io::copy(&mut BufReader::new(file), &mut sha)?;
    Ok(format!("{:x}", sha.finalize()))
}

fn registry_purl(name: &str, version: &str) -> String {
    let encoded = version.replace('+', "%2B");
    format!("pkg:cargo/{name}@{encoded}")
}

fn package_component(
    package: &Package,
    compiled: &inputs::Compiled,
    locked: &inputs::LockedPackage,
) -> Result<Component> {
    let name = &package.name;
    let version = &package.version;
    // Cargo already checks the name and version; keep the emitted identifiers canonical.
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        || version.is_empty()
        || !version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'+'))
    {
        return Err("invalid Cargo package identity".into());
    }
    let reference = match package.source.as_deref() {
        Some(CRATES_IO) => registry_purl(name, version),
        None => format!("workspace:{name}@{version}"),
        _ => return Err("unsupported Cargo package source in the preview".into()),
    };
    let mut component = Component::new("library", &reference, name);
    component.version = Some(version.clone());
    if package.source.is_some() {
        let checksum = locked
            .checksum
            .as_ref()
            .filter(|value| {
                value.len() == 64
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            })
            .ok_or("compiled registry package has no pinned SHA-256")?;
        component.purl = Some(reference);
        component
            .hashes
            .push(json!({"alg":"SHA-256","content":checksum}));
        component.property("dumbest-security:hash-subject", "registry archive");
    }
    if let Some(license) = package.license.as_deref() {
        component
            .licenses
            .push(json!({"license":{"name":license,"acknowledgement":"declared"}}));
    }
    component.property(
        "dumbest-security:cargo-target-kinds",
        items(&compiled.targets),
    );
    if !compiled.features.is_empty() {
        component.property("dumbest-security:cargo-features", items(&compiled.features));
    }
    Ok(component)
}

fn items(set: &BTreeSet<String>) -> String {
    set.iter().map(String::as_str).collect::<Vec<_>>().join(",")
}

struct CargoComponents {
    references: BTreeMap<String, String>,
    components: BTreeMap<String, Component>,
    dependencies: BTreeMap<String, BTreeSet<String>>,
    versions: BTreeMap<String, String>,
}

fn cargo_components(
    metadata: Metadata,
    lockfile: &Lockfile,
    build: &Build,
) -> Result<CargoComponents> {
    let packages: BTreeMap<_, _> = metadata
        .packages
        .iter()
        .map(|package| (&package.id, package))
        .collect();
    let locked: BTreeMap<_, _> = lockfile
        .package
        .iter()
        .map(|package| {
            (
                (
                    package.name.as_str(),
                    package.version.as_str(),
                    package.source.as_deref(),
                ),
                package,
            )
        })
        .collect();
    let nodes: BTreeMap<_, _> = metadata
        .resolve
        .nodes
        .iter()
        .map(|node| (&node.id, node))
        .collect();
    if packages.len() != metadata.packages.len()
        || nodes.len() != metadata.resolve.nodes.len()
        || locked.len() != lockfile.package.len()
    {
        return Err("duplicate package in Cargo evidence".into());
    }
    let mut components = BTreeMap::new();
    let mut references = BTreeMap::new();
    let mut versions = BTreeMap::new();
    for (id, compiled) in &build.packages {
        let package = packages
            .get(id)
            .ok_or("compiled package is absent from Cargo metadata")?;
        let key = (
            package.name.as_str(),
            package.version.as_str(),
            package.source.as_deref(),
        );
        let locked = locked
            .get(&key)
            .ok_or("compiled package is absent from Cargo.lock")?;
        let component = package_component(package, compiled, locked)?;
        references.insert(id.clone(), component.reference.clone());
        versions.insert(id.clone(), package.version.clone());
        if components
            .insert(component.reference.clone(), component)
            .is_some()
        {
            return Err("duplicate compiled component identity".into());
        }
    }
    let mut dependencies = BTreeMap::new();
    for (id, reference) in &references {
        let node = nodes
            .get(id)
            .ok_or("compiled package missing from Cargo resolution graph")?;
        // Metadata can contain workspace dev-dependencies and platform variants.
        // Only non-dev edges between packages observed in this build enter the inventory.
        let children = node
            .deps
            .iter()
            .filter(|dependency| {
                dependency
                    .dep_kinds
                    .iter()
                    .any(|kind| kind.kind.as_deref() != Some("dev"))
            })
            .filter_map(|dependency| references.get(&dependency.pkg).cloned())
            .collect();
        dependencies.insert(reference.clone(), children);
    }
    for (executable, expected) in BINARIES {
        let id = &build.binaries[executable].package;
        let package = packages
            .get(id)
            .ok_or("preview executable is absent from Cargo metadata")?;
        if package.name != expected || package.source.is_some() {
            return Err("preview executable came from an unexpected Cargo package".into());
        }
    }
    let mut pending = build
        .binaries
        .values()
        .map(|binary| &references[&binary.package])
        .collect::<Vec<_>>();
    let mut reached = BTreeSet::new();
    while let Some(reference) = pending.pop() {
        if reached.insert(reference) {
            pending.extend(&dependencies[reference]);
        }
    }
    if reached.len() != build.packages.len() {
        return Err(
            "compiler artifacts include packages outside the three preview executables".into(),
        );
    }
    Ok(CargoComponents {
        references,
        components,
        dependencies,
        versions,
    })
}

fn bom(
    metadata: Metadata,
    lock: &Lockfile,
    build: &Build,
    release: &Path,
    prefix: &Path,
) -> Result<Value> {
    let mut cargo = cargo_components(metadata, lock, build)?;
    let profile = "share/dumbest-security/sqlcipher-build-inputs.rs";
    let profile_digest = format!("{:x}", Sha256::digest(sqlcipher::PROFILE));
    if file_hash(&prefix.join(profile))? != profile_digest {
        return Err("staged SQLCipher profile differs from the reviewed inputs".into());
    }
    let native_sqlcipher = cargo
        .components
        .get_mut(&registry_purl(
            sqlcipher::SOURCE_NAME,
            sqlcipher::SOURCE_VERSION,
        ))
        .ok_or("the pinned SQLCipher package is absent from the preview build")?;
    native_sqlcipher.property(
        "dumbest-security:sqlcipher-upstream-amalgamation-sha256",
        sqlcipher::UPSTREAM_C,
    );
    native_sqlcipher.property(
        "dumbest-security:sqlcipher-header-sha256",
        sqlcipher::HEADER,
    );
    native_sqlcipher.property(
        "dumbest-security:sqlcipher-native-source-package",
        sqlcipher::SOURCE_PACKAGE,
    );
    native_sqlcipher.property(
        "dumbest-security:sqlcipher-amalgamation-file",
        sqlcipher::AMALGAMATION,
    );
    native_sqlcipher.property("dumbest-security:sqlcipher-source-id", sqlcipher::SOURCE_ID);
    native_sqlcipher.property(
        "dumbest-security:sqlcipher-build-inputs-sha256",
        profile_digest,
    );
    native_sqlcipher.property(
        "dumbest-security:sqlcipher-build-inputs-archive-path",
        profile,
    );
    native_sqlcipher.property("dumbest-security:sqlcipher-wal-policy", "compiled-out");
    let release = release.canonicalize()?;
    let mut preview_dependencies = BTreeSet::new();
    let version = cargo.versions[&build.binaries["dumbest-security"].package].clone();
    for (name, _) in BINARIES {
        let binary = &build.binaries[name];
        let compiled_path = release.join(name);
        let path = prefix.join("bin").join(name);
        let hash = file_hash(&path)?;
        if binary.executable.canonicalize()? != compiled_path || hash != file_hash(&compiled_path)?
        {
            return Err(format!("staged {name} differs from the compiler artifact").into());
        }
        let binary_version = &cargo.versions[&binary.package];
        if *binary_version != version {
            return Err("preview executables have different release versions".into());
        }
        let reference = format!("binary:{name}");
        let mut component = Component::new("application", &reference, name);
        component.version = Some(binary_version.clone());
        component
            .hashes
            .push(json!({"alg":"SHA-256","content":hash}));
        component.property("dumbest-security:archive-path", format!("bin/{name}"));
        if name == "dumbest-security" {
            native::require_sqlcipher_profile(&path)?;
            component.property("dumbest-security:sqlcipher-source-id", sqlcipher::SOURCE_ID);
        }
        let mut direct = BTreeSet::from([cargo.references[&binary.package].clone()]);
        let mut libraries = native::needed(&path)?;
        if name == "dumbest-security-desktop" {
            if !build.packages[&binary.package]
                .features
                .contains("native-window")
                || !cargo
                    .components
                    .values()
                    .any(|item| item.name == "xkbcommon-dl" && item.purl.is_some())
            {
                return Err("desktop build is missing the reviewed Wayland runtime".into());
            }
            libraries.insert("libxkbcommon.so.0".into());
        }
        for soname in libraries {
            let library_ref = format!("linux:soname:{soname}");
            cargo
                .components
                .entry(library_ref.clone())
                .or_insert_with(|| {
                    let mut library = Component::new("library", &library_ref, &soname);
                    if soname == "libxkbcommon.so.0" {
                        library.property(
                            "dumbest-security:runtime-evidence",
                            "Wayland keyboard library opened by xkbcommon-dl",
                        );
                    } else {
                        library.property("dumbest-security:runtime-evidence", "ELF DT_NEEDED");
                    }
                    library
                });
            direct.insert(library_ref);
        }
        cargo.dependencies.insert(reference.clone(), direct);
        preview_dependencies.insert(reference.clone());
        cargo.components.insert(reference, component);
    }
    cargo
        .dependencies
        .insert(PREVIEW.into(), preview_dependencies);
    let dependencies = cargo
        .dependencies
        .into_iter()
        .map(|(component, depends_on)| DependencyList {
            component,
            depends_on,
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {"type":"application","bom-ref":PREVIEW,"name":"dumbest-security local preview","version":version},
            "lifecycles": [{"phase":"build"}]
        },
        "components": cargo.components.into_values().collect::<Vec<_>>(),
        "dependencies": dependencies
    }))
}

fn run() -> Result<()> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let [metadata_path, build_path, release, prefix] = args.as_slice() else {
        return Err(
            "usage: ds-preview-sbom METADATA_JSON BUILD_JSONL RELEASE_DIRECTORY PREVIEW_PREFIX"
                .into(),
        );
    };
    let metadata =
        serde_json::from_reader(BufReader::new(read_input(metadata_path, 16 * 1024 * 1024)?))?;
    let build = Build::read(build_path)?;
    let mut lock = String::new();
    read_input(
        &prefix.join("share/dumbest-security/Cargo.lock"),
        2 * 1024 * 1024,
    )?
    .read_to_string(&mut lock)?;
    let lockfile = toml::from_str(&lock)?;
    let output = bom(metadata, &lockfile, &build, release, prefix)?;
    // Compute and validate the entire inventory before emitting a document.
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &output)?;
    writeln!(stdout)?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
