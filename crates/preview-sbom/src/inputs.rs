use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
};

use super::{regular_file, Result, BINARIES};

#[derive(Deserialize)]
pub(super) struct Metadata {
    pub packages: Vec<Package>,
    pub resolve: Resolve,
}

#[derive(Deserialize)]
pub(super) struct Package {
    pub id: String,
    pub name: String,
    pub version: String,
    pub source: Option<String>,
    pub license: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct Resolve {
    pub nodes: Vec<Node>,
}

#[derive(Deserialize)]
pub(super) struct Node {
    pub id: String,
    pub deps: Vec<Dependency>,
}

#[derive(Deserialize)]
pub(super) struct Dependency {
    pub pkg: String,
    pub dep_kinds: Vec<DependencyKind>,
}

#[derive(Deserialize)]
pub(super) struct DependencyKind {
    pub kind: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct Lockfile {
    pub package: Vec<LockedPackage>,
}

#[derive(Deserialize)]
pub(super) struct LockedPackage {
    pub name: String,
    pub version: String,
    pub source: Option<String>,
    pub checksum: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "reason", rename_all = "kebab-case")]
enum Message {
    CompilerArtifact {
        package_id: String,
        target: Target,
        features: BTreeSet<String>,
        executable: Option<PathBuf>,
    },
    BuildFinished {
        success: bool,
    },
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
struct Target {
    name: String,
    kind: Vec<String>,
}

#[derive(Default)]
pub(super) struct Build {
    pub packages: BTreeMap<String, Compiled>,
    pub binaries: BTreeMap<String, Binary>,
}

#[derive(Default)]
pub(super) struct Compiled {
    pub features: BTreeSet<String>,
    pub targets: BTreeSet<String>,
}

pub(super) struct Binary {
    pub package: String,
    pub executable: PathBuf,
}

pub(super) fn read_input(path: &Path, max_bytes: u64) -> Result<File> {
    let file = regular_file(path)?;
    if file.metadata()?.len() > max_bytes {
        return Err("build input exceeds its size limit".into());
    }
    Ok(file)
}

impl Build {
    pub fn read(path: &Path) -> Result<Self> {
        Self::from_messages(BufReader::new(read_input(path, 64 * 1024 * 1024)?))
    }

    pub fn from_messages(input: impl BufRead) -> Result<Self> {
        let mut build = Self::default();
        let mut finished = false;
        for line in input.lines() {
            let line = line?;
            if finished {
                return Err("messages follow the build result".into());
            }
            match serde_json::from_str::<Message>(&line)? {
                Message::CompilerArtifact {
                    package_id,
                    target,
                    features,
                    executable,
                } => {
                    if target.kind.iter().any(|kind| kind == "bin") {
                        if !BINARIES.iter().any(|(name, _)| *name == target.name) {
                            return Err("unexpected executable in the preview build".into());
                        }
                        let executable =
                            executable.ok_or("executable missing from compiler artifact")?;
                        let binary = Binary {
                            package: package_id.clone(),
                            executable,
                        };
                        if build.binaries.insert(target.name, binary).is_some() {
                            return Err("duplicate executable in the preview build".into());
                        }
                    }
                    let compiled = build.packages.entry(package_id).or_default();
                    compiled.features.extend(features);
                    compiled.targets.extend(target.kind);
                }
                Message::BuildFinished { success: true } => finished = true,
                Message::BuildFinished { success: false } => {
                    return Err("preview build failed".into())
                }
                Message::Other => {}
            }
        }
        if !finished || build.binaries.len() != BINARIES.len() {
            return Err("preview build is incomplete".into());
        }
        Ok(build)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn preview_messages() -> String {
        BINARIES
            .iter()
            .map(|(name, package)| {
                json!({
                    "reason":"compiler-artifact",
                    "package_id":package,
                    "target":{"name":name,"kind":["bin"]},
                    "features":[],
                    "executable":format!("/synthetic/build/release/{name}")
                })
                .to_string()
                    + "\n"
            })
            .collect()
    }

    #[test]
    fn requires_a_complete_successful_build_of_the_three_executables() {
        let artifacts = preview_messages();
        let complete = format!("{artifacts}{{\"reason\":\"build-finished\",\"success\":true}}\n");
        let build = Build::from_messages(complete.as_bytes()).unwrap();
        assert_eq!(build.binaries.len(), 3);
        assert_eq!(build.packages.len(), 3);
        for invalid in [
            artifacts.clone(),
            format!("{artifacts}{{\"reason\":\"build-finished\",\"success\":false}}\n"),
            format!("{artifacts}{complete}"),
            format!("{complete}{artifacts}"),
        ] {
            assert!(Build::from_messages(invalid.as_bytes()).is_err());
        }
    }
}
