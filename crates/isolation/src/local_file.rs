//! Local inputs within an explicit scope in a disposable, offline worker.
use super::{
    allocate_read_buffer, landlock, linux, read_bounded_stdin, read_window, require_stdin_pipe,
    DescriptorReader, GuardError, MountPolicy, OfflineGuard,
};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io,
    marker::PhantomData,
    os::fd::{AsRawFd, IntoRawFd},
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

const MAX_FILES: usize = 64;
const DEFAULT_TREE_ENTRIES: u16 = 256;
const MAX_TREE_ENTRIES: u16 = 1024;
const MAX_TREE_DEPTH: usize = 16;

/// A sealed worker's only readable descriptor. Consuming it closes the input
/// before any bytes are returned to a parser.
pub struct LocalFileGuard<'a> {
    inputs: LocalFilesGuard<'a>,
}

/// Checked regular files and anonymous stdin in one descriptor-scoped worker.
pub struct LocalFilesAndPipeGuard<'a, const N: usize> {
    files: [Input; N],
    mounts: Option<MountReadChecks>,
    _guard: PhantomData<&'a OfflineGuard>,
}

pub type LocalFileAndPipeGuard<'a> = LocalFilesAndPipeGuard<'a, 1>;

/// Keep borrowed sample bytes armed until the entire selection is accepted.
struct PendingReads<'a>(Vec<&'a mut [u8]>);

impl<'a> PendingReads<'a> {
    fn new(count: usize) -> Option<Self> {
        let mut buffers = Vec::new();
        buffers.try_reserve_exact(count).ok()?;
        Some(Self(buffers))
    }

    fn read(&mut self, input: &mut Input, bytes: &'a mut [u8]) -> Option<usize> {
        let length = input.read_into(bytes)?;
        self.0.push(&mut bytes[..length]);
        Some(length)
    }

    fn accept(mut self) {
        self.0.clear();
    }
}

impl Drop for PendingReads<'_> {
    fn drop(&mut self) {
        for bytes in &mut self.0 {
            bytes.zeroize();
        }
    }
}

const FILE_VERSION_BYTES: usize = 104;

/// Ephemeral kernel observation for the private local file reader protocol.
#[derive(PartialEq, Eq)]
pub struct FileVersion {
    boot: [u8; 36],
    mount: u64,
    device: u64,
    inode: u64,
    size: u64,
    born: (i64, u32),
    modified: (i64, u32),
    changed: (i64, u32),
}

impl FileVersion {
    pub fn boot(&self) -> &[u8; 36] {
        &self.boot
    }
    pub fn mount(&self) -> u64 {
        self.mount
    }
    pub fn device(&self) -> u64 {
        self.device
    }
    pub fn inode(&self) -> u64 {
        self.inode
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn born(&self) -> (i64, u32) {
        self.born
    }
    pub fn modified(&self) -> (i64, u32) {
        self.modified
    }
    pub fn changed(&self) -> (i64, u32) {
        self.changed
    }

    /// Send through the child's private input pipe and close the writer.
    pub fn write_to(&self, pipe: std::process::ChildStdin) -> io::Result<()> {
        Self::write_selection_to(std::slice::from_ref(self), pipe)
    }

    /// Send exact version frames in selection order, then close the writer.
    pub fn write_selection_to(versions: &[Self], pipe: std::process::ChildStdin) -> io::Result<()> {
        Self::write_selection_with_context(versions, &[], pipe)
    }

    /// Send exact version frames followed by the worker's bounded context.
    pub fn write_selection_with_context(
        versions: &[Self],
        context: &[u8],
        mut pipe: std::process::ChildStdin,
    ) -> io::Result<()> {
        use io::Write;
        if !(1..=MAX_FILES).contains(&versions.len()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        for version in versions {
            pipe.write_all(&version.wire_bytes())?;
        }
        pipe.write_all(context)
    }

    fn wire_bytes(&self) -> [u8; FILE_VERSION_BYTES] {
        let mut bytes = [0; FILE_VERSION_BYTES];
        let mut rest = bytes.as_mut_slice();
        let fields: [&[u8]; 11] = [
            &self.boot,
            &self.mount.to_be_bytes(),
            &self.device.to_be_bytes(),
            &self.inode.to_be_bytes(),
            &self.size.to_be_bytes(),
            &self.born.0.to_be_bytes(),
            &self.born.1.to_be_bytes(),
            &self.modified.0.to_be_bytes(),
            &self.modified.1.to_be_bytes(),
            &self.changed.0.to_be_bytes(),
            &self.changed.1.to_be_bytes(),
        ];
        for field in fields {
            let (prefix, tail) = rest.split_at_mut(field.len());
            prefix.copy_from_slice(field);
            rest = tail;
        }
        bytes
    }
}

pub struct VersionedLocalFileGuard<'a>(VersionedLocalFilesGuard<'a>);

pub struct VersionedLocalFilesGuard<'a> {
    inputs: LocalFilesGuard<'a>,
    versions: Vec<FileVersion>,
}

impl VersionedLocalFileGuard<'_> {
    /// Allow a content read only after the parent supplies the exact version.
    /// The descriptor closes before returning the bytes to the parser.
    pub fn read_into(self, file: &mut [u8]) -> Option<usize> {
        self.0.read_into(std::iter::once(file))?.into_iter().next()
    }
}

impl VersionedLocalFilesGuard<'_> {
    pub fn file_count(&self) -> usize {
        self.versions.len()
    }

    pub fn file_sizes(&self) -> impl ExactSizeIterator<Item = u64> + '_ {
        self.versions.iter().map(FileVersion::size)
    }

    /// Sizes for caller-owned buffers in selection order.
    pub fn sample_buffer_sizes(&self) -> impl ExactSizeIterator<Item = Option<usize>> + '_ {
        self.inputs.sample_buffer_sizes()
    }

    /// Check the entire approval frame before any content is read. Return
    /// sizes only after all selected files are checked again and closed.
    pub fn read_into<'b>(
        self,
        buffers: impl ExactSizeIterator<Item = &'b mut [u8]>,
    ) -> Option<Vec<usize>> {
        if self
            .inputs
            .files
            .iter()
            .any(|input| input.prefix_limit.is_some())
        {
            return None;
        }
        Some(
            self.read_samples_into(buffers)?
                .into_iter()
                .map(|(bytes_read, _)| bytes_read)
                .collect(),
        )
    }

    /// Return the number of bytes and whether the read covered only a prefix.
    /// Approval and post-read checks always cover the full file versions.
    /// A refusal clears the source bytes already written to the buffers.
    pub fn read_samples_into<'b>(
        self,
        buffers: impl ExactSizeIterator<Item = &'b mut [u8]>,
    ) -> Option<Vec<(usize, bool)>> {
        if buffers.len() != self.file_count() {
            return None;
        }
        self.read_approval(&mut [0; 1])?;
        self.read_approved_samples(buffers)
    }

    /// Receive policy or other caller-supplied context on the private approval
    /// pipe. Reserve one byte in `context` past the accepted payload limit.
    /// No source bytes are read until both the versions and the frame fit.
    /// A refusal clears any context or source bytes read during the attempt.
    pub fn read_into_with_context<'b>(
        self,
        buffers: impl ExactSizeIterator<Item = &'b mut [u8]>,
        context: &mut [u8],
    ) -> Option<(Vec<usize>, usize)> {
        if buffers.len() != self.file_count()
            || self
                .inputs
                .files
                .iter()
                .any(|input| input.prefix_limit.is_some())
        {
            return None;
        }
        let context_len = self.read_approval(context)?;
        if context_len == 0 {
            return None;
        }
        let Some(samples) = self.read_approved_samples(buffers) else {
            context[..context_len].zeroize();
            return None;
        };
        let sizes = samples.into_iter().map(|(size, _)| size).collect();
        Some((sizes, context_len))
    }

    fn read_approval(&self, context: &mut [u8]) -> Option<usize> {
        let frame_len = self.file_count() * FILE_VERSION_BYTES;
        let mut approval = Zeroizing::new(vec![0; frame_len]);
        let mut stdin = DescriptorReader::stdin();
        let count = read_window(&mut stdin, &mut approval)?;
        if count != frame_len
            || !approval
                .chunks_exact(FILE_VERSION_BYTES)
                .zip(&self.versions)
                .all(|(expected, version)| expected == version.wire_bytes())
        {
            return None;
        }
        let context_len = read_window(stdin, context)?;
        if context_len >= context.len()
            || !self.inputs.files.iter().all(Input::unchanged)
            || !self.inputs.selection_unchanged_before_read()
        {
            context[..context_len].zeroize();
            return None;
        }
        Some(context_len)
    }

    fn read_approved_samples<'b>(
        mut self,
        buffers: impl ExactSizeIterator<Item = &'b mut [u8]>,
    ) -> Option<Vec<(usize, bool)>> {
        let mut pending = PendingReads::new(self.file_count())?;
        let sizes = self
            .inputs
            .files
            .iter_mut()
            .zip(buffers)
            .map(|(input, buffer)| {
                Some((pending.read(input, buffer)?, input.prefix_limit.is_some()))
            })
            .collect::<Option<Vec<_>>>()?;
        if sizes.len() != self.file_count() {
            return None;
        }
        let unchanged = self.inputs.unchanged();
        let mut closed = true;
        for input in self.inputs.files {
            let fd = libc::c_long::from(input.file.into_raw_fd());
            // SAFETY: ownership of each admitted descriptor is transferred
            // once. The filter compares the full-width syscall argument.
            closed &= unsafe { libc::syscall(libc::SYS_close, fd) } == 0;
        }
        if !unchanged || !closed {
            return None;
        }
        pending.accept();
        Some(sizes)
    }
}

impl<const N: usize> LocalFilesAndPipeGuard<'_, N> {
    /// Read whole pinned files into fallibly allocated, zeroizing buffers.
    /// Retain the spare growth-check byte until the full selection is checked.
    pub fn read_owned_files(
        self,
        limits: [usize; N],
        pipe: &mut [u8],
    ) -> Option<([Zeroizing<Vec<u8>>; N], usize)> {
        let mut buffers: [Zeroizing<Vec<u8>>; N] =
            std::array::from_fn(|_| Zeroizing::new(Vec::new()));
        for ((file, limit), buffer) in self.files.iter().zip(limits).zip(&mut buffers) {
            let (size, span) = file.read_span()?;
            if size > limit || file.prefix_limit.is_some() {
                return None;
            }
            *buffer = Zeroizing::new(allocate_read_buffer(span)?);
        }
        let (lengths, pipe_length) =
            self.read_files_into(buffers.each_mut().map(|buffer| buffer.as_mut_slice()), pipe)?;
        for (buffer, length) in buffers.iter_mut().zip(lengths) {
            buffer.truncate(length);
        }
        Some((buffers, pipe_length))
    }

    /// Validate and close every file in selection order before reading stdin.
    /// A full pipe buffer does not establish EOF. The caller owns the buffers.
    /// A failed read clears previously received file and pipe bytes.
    pub fn read_files_into(
        self,
        files: [&mut [u8]; N],
        pipe: &mut [u8],
    ) -> Option<([usize; N], usize)> {
        self.read_files_then(files, || read_window(DescriptorReader::stdin(), pipe))
    }

    /// Validate and close every file, then read one bounded message to EOF.
    /// A failed pipe read or excess input also clears the borrowed file bytes.
    pub fn read_files_and_bounded_pipe(
        self,
        files: [&mut [u8]; N],
        limit: usize,
    ) -> Option<([usize; N], Zeroizing<Vec<u8>>)> {
        self.read_files_then(files, || read_bounded_stdin(limit).map(Zeroizing::new))
    }

    fn read_files_then<T>(
        self,
        files: [&mut [u8]; N],
        read_pipe: impl FnOnce() -> Option<T>,
    ) -> Option<([usize; N], T)> {
        let Self {
            files: mut inputs,
            mounts,
            ..
        } = self;
        if !mounts.as_ref().is_none_or(MountReadChecks::before_read) {
            return None;
        }
        let mut lengths = [0; N];
        let mut pending = PendingReads::new(N)?;
        for ((input, buffer), length) in inputs.iter_mut().zip(files).zip(&mut lengths) {
            *length = pending.read(input, buffer)?;
        }
        if !inputs.iter().all(Input::unchanged)
            || !mounts.as_ref().is_none_or(MountReadChecks::after_read)
        {
            return None;
        }
        drop(inputs);
        drop(mounts);
        let pipe = read_pipe()?;
        pending.accept();
        Some((lengths, pipe))
    }
}

impl LocalFileAndPipeGuard<'_> {
    /// Return the checked file size and the number of bytes read from stdin.
    pub fn read_into(self, file: &mut [u8], pipe: &mut [u8]) -> Option<[usize; 2]> {
        let ([size], pipe_size) = self.read_files_into([file], pipe)?;
        Some([size, pipe_size])
    }
}

/// A sealed worker's bounded set of readable regular-file descriptors.
pub struct LocalFilesGuard<'a> {
    files: Vec<Input>,
    tree: Option<TreeSelection>,
    mounts: Option<MountReadChecks>,
    _guard: PhantomData<&'a OfflineGuard>,
}

#[derive(Clone, Copy, Default)]
pub struct LocalTreeCoverage {
    pub entries_visited: u16,
    pub skipped_oversized: u16,
    pub skipped_sample_limit: u16,
    pub after_sample: Option<u16>,
    pub skipped_entries: Option<LocalTreeSkips>,
}

#[derive(Clone, Copy, Default)]
pub struct LocalTreeOptions {
    pub include_prefixes: bool,
    pub after_sample: Option<u16>,
    pub skip_unsupported: bool,
    /// Bounds the entire walk, including omitted and preceding entries.
    pub max_entries: Option<u16>,
}

#[derive(Clone, Copy, Default)]
pub struct LocalTreeSkips {
    pub symlinks: u16,
    pub special: u16,
    pub hard_links: u16,
}

pub struct LocatedSample {
    pub path: PathBuf,
    pub bytes_read: usize,
    pub prefix_only: bool,
}

impl LocalFileGuard<'_> {
    pub fn read(self) -> Option<Vec<u8>> {
        self.inputs.files.into_iter().next()?.read()
    }

    /// Read a checked sample into caller-owned memory and close the descriptor.
    /// Whole-file mode requires one spare byte to check for unexpected growth.
    pub fn read_into(self, bytes: &mut [u8]) -> Option<usize> {
        self.inputs.files.into_iter().next()?.read_into(bytes)
    }
}

impl LocalFilesGuard<'_> {
    /// Selection counts are returned only for the directory walker.
    pub fn tree_coverage(&self) -> Option<LocalTreeCoverage> {
        self.tree.as_ref().map(|tree| tree.coverage)
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    /// Required buffer sizes for the pinned selection. Whole files need a
    /// spare byte for the growth check. Prefix reads use their exact length.
    pub fn sample_buffer_sizes(&self) -> impl ExactSizeIterator<Item = Option<usize>> + '_ {
        self.files
            .iter()
            .map(|input| input.read_span().map(|(_, limit)| limit))
    }

    /// Validate every bounded sample and close all input descriptors before
    /// returning bytes to the caller. A refused file invalidates the batch.
    pub fn read(mut self) -> Option<Vec<Vec<u8>>> {
        if !self.selection_unchanged_before_read() {
            return None;
        }
        let mut bytes = Zeroizing::new(Vec::new());
        bytes.try_reserve_exact(self.files.len()).ok()?;
        for input in &mut self.files {
            bytes.push(input.read()?);
        }
        self.unchanged().then(|| std::mem::take(&mut *bytes))
    }

    /// Read all selected files in selection order into caller-owned buffers.
    /// Each returned path identifies the pinned selection that filled its buffer.
    /// A refusal clears the bytes already read and closes all selected descriptors.
    pub fn read_located_into<'b>(
        self,
        buffers: impl ExactSizeIterator<Item = &'b mut [u8]>,
    ) -> Option<Vec<(PathBuf, usize)>> {
        Some(
            self.read_samples_into(buffers)?
                .into_iter()
                .map(|sample| (sample.path, sample.bytes_read))
                .collect(),
        )
    }

    /// Also records which selected file reads stopped at a prefix limit.
    pub fn read_samples_into<'b>(
        mut self,
        buffers: impl ExactSizeIterator<Item = &'b mut [u8]>,
    ) -> Option<Vec<LocatedSample>> {
        if self.files.len() != buffers.len() || !self.selection_unchanged_before_read() {
            return None;
        }
        let mut pending = PendingReads::new(self.file_count())?;
        let samples = self
            .files
            .iter_mut()
            .zip(buffers)
            .map(|(input, buffer)| {
                let path = std::mem::take(&mut input.path);
                let prefix_only = input
                    .prefix_limit
                    .is_some_and(|limit| input.before.size > limit);
                let bytes_read = pending.read(input, buffer)?;
                Some(LocatedSample {
                    path,
                    bytes_read,
                    prefix_only,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        if samples.len() != self.file_count() || !self.unchanged() {
            return None;
        }
        pending.accept();
        Some(samples)
    }

    /// Read exactly two checked files in selection order into caller-owned
    /// buffers. A refusal clears the bytes already read and closes both descriptors.
    pub fn read_pair_into(mut self, bytes: [&mut [u8]; 2]) -> Option<[usize; 2]> {
        if !self.selection_unchanged_before_read() {
            return None;
        }
        let [first, second] = self.files.as_mut_slice() else {
            return None;
        };
        let [first_bytes, second_bytes] = bytes;
        let mut pending = PendingReads::new(2)?;
        let sizes = [
            pending.read(first, first_bytes)?,
            pending.read(second, second_bytes)?,
        ];
        if !self.unchanged() {
            return None;
        }
        pending.accept();
        Some(sizes)
    }

    fn selection_unchanged_before_read(&self) -> bool {
        self.tree.as_ref().is_none_or(TreeSelection::unchanged)
            && self
                .mounts
                .as_ref()
                .is_none_or(MountReadChecks::before_read)
    }

    fn unchanged(&self) -> bool {
        self.files.iter().all(Input::unchanged)
            && self.tree.as_ref().is_none_or(TreeSelection::unchanged)
            && self.mounts.as_ref().is_none_or(MountReadChecks::after_read)
    }
}

impl OfflineGuard {
    /// Validate the exact private approval frame while opening only metadata.
    pub fn require_version_selection(&self, versions: &[FileVersion]) -> Result<(), GuardError> {
        if !(1..=MAX_FILES).contains(&versions.len()) {
            return Err(GuardError::MountPolicy);
        }
        let length = versions.len() * FILE_VERSION_BYTES;
        let bytes = self
            .read_local_selection(length)
            .ok_or(GuardError::MountPolicy)?;
        if bytes.len() != length
            || !bytes
                .chunks_exact(FILE_VERSION_BYTES)
                .zip(versions)
                .all(|(expected, version)| expected == version.wire_bytes())
        {
            return Err(GuardError::MountPolicy);
        }
        Ok(())
    }

    /// Observe metadata on one pinned O_PATH handle without opening its data.
    pub fn inspect_local_file_version(
        &self,
        path: &Path,
        limit: usize,
    ) -> Result<FileVersion, GuardError> {
        let input = self.pin_local_input(path, limit)?;
        self.checked_file_version(&input)
    }

    /// Restrict the child to one file and its parent's anonymous approval pipe.
    pub fn restrict_to_versioned_local_file(
        &self,
        path: &Path,
        limit: usize,
    ) -> Result<VersionedLocalFileGuard<'_>, GuardError> {
        self.restrict_to_versioned_local_files(&[path], limit)
            .map(VersionedLocalFileGuard)
    }

    /// Restrict one worker to an explicit selection and its parent's approval pipe.
    pub fn restrict_to_versioned_local_files(
        &self,
        paths: &[impl AsRef<Path>],
        limit: usize,
    ) -> Result<VersionedLocalFilesGuard<'_>, GuardError> {
        self.restrict_to_versioned_local_samples(paths, limit, false)
    }

    /// Pin a full-file selection for the parent's approval, with a bound for each position.
    pub fn restrict_to_versioned_local_files_with_limits(
        &self,
        paths: &[impl AsRef<Path>],
        limit: impl Fn(usize) -> usize,
    ) -> Result<VersionedLocalFilesGuard<'_>, GuardError> {
        self.restrict_to_versioned_samples_with_limits(paths, limit, false)
    }

    /// Pin an approved selection, optionally reading only a bounded prefix
    /// from files whose full size exceeds the sample limit.
    pub fn restrict_to_versioned_local_samples(
        &self,
        paths: &[impl AsRef<Path>],
        limit: usize,
        include_prefixes: bool,
    ) -> Result<VersionedLocalFilesGuard<'_>, GuardError> {
        if include_prefixes && limit == 0 {
            return Err(GuardError::MountPolicy);
        }
        self.restrict_to_versioned_samples_with_limits(paths, |_| limit, include_prefixes)
    }

    /// Pin the full versions and apply a caller-supplied read bound to each sample.
    pub fn restrict_to_versioned_samples_with_limits(
        &self,
        paths: &[impl AsRef<Path>],
        limit: impl Fn(usize) -> usize,
        include_prefixes: bool,
    ) -> Result<VersionedLocalFilesGuard<'_>, GuardError> {
        if !(1..=MAX_FILES).contains(&paths.len()) {
            return Err(GuardError::MountPolicy);
        }
        require_stdin_pipe()?;
        linux::bound_worker()?;
        let mounts = MountReadChecks::new(paths.iter().map(AsRef::as_ref))?;
        let pinned = paths
            .iter()
            .enumerate()
            .map(|(position, path)| {
                let limit = limit(position);
                if include_prefixes && limit == 0 {
                    return Err(GuardError::MountPolicy);
                }
                let pin_limit = if include_prefixes { usize::MAX } else { limit };
                let mut input = self.pin_local_input(path.as_ref(), pin_limit)?;
                input.prefix_limit = (input.before.size > limit).then_some(limit);
                Ok(input)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let versions = pinned
            .iter()
            .map(|input| self.checked_file_version(input))
            .collect::<Result<Vec<_>, _>>()?;
        let inputs = self.seal_local_inputs(pinned, None, Some(mounts), true)?;
        Ok(VersionedLocalFilesGuard { inputs, versions })
    }

    fn checked_file_version(&self, input: &Input) -> Result<FileVersion, GuardError> {
        let refused = GuardError::MountPolicy;
        let boot = self.file_object_boot_id().ok_or(refused)?;
        let attributes = self
            .file_object_attributes(&input.file)
            .map_err(|_| refused)?;
        let sample = input.before;
        let born = (attributes.stx_btime.tv_sec, attributes.stx_btime.tv_nsec);
        let changed = (attributes.stx_ctime.tv_sec, attributes.stx_ctime.tv_nsec);
        let modified = (
            sample.modified.0,
            u32::try_from(sample.modified.1).map_err(|_| refused)?,
        );
        if attributes.stx_ino != sample.inode
            || libc::makedev(attributes.stx_dev_major, attributes.stx_dev_minor) != sample.device
            || attributes.stx_size != sample.size as u64
            || attributes.stx_nlink != 1
            || attributes.stx_mode & libc::S_IFMT as u16 != libc::S_IFREG as u16
            || (changed.0, i64::from(changed.1)) != sample.changed
            || attributes.stx_mnt_id == 0
            || born == (0, 0)
            || born > changed
            || [born.1, changed.1, modified.1]
                .iter()
                .any(|&nanos| nanos >= 1_000_000_000)
        {
            return Err(refused);
        }
        Ok(FileVersion {
            boot,
            mount: attributes.stx_mnt_id,
            device: sample.device,
            inode: sample.inode,
            size: sample.size as u64,
            born,
            modified,
            changed,
        })
    }

    /// Pin exactly one regular file before opening it. The caller must exit on
    /// any failure. A successful worker can read the pinned file and emit its
    /// redacted result to stdout/stderr. Call only during single-threaded startup.
    pub fn restrict_to_local_file(
        &self,
        path: &Path,
        limit: usize,
    ) -> Result<LocalFileGuard<'_>, GuardError> {
        self.restrict_to_local_files(&[path], limit)
            .map(|inputs| LocalFileGuard { inputs })
    }

    /// Seal one pinned file for a bounded prefix read, regardless of total size.
    /// Consuming the guard verifies the file version and closes the descriptor.
    pub fn restrict_to_local_prefix(
        &self,
        path: &Path,
        limit: usize,
    ) -> Result<LocalFileGuard<'_>, GuardError> {
        if limit == 0 {
            return Err(GuardError::MountPolicy);
        }
        let mut guard = self.restrict_to_local_file(path, usize::MAX)?;
        guard.inputs.files[0].prefix_limit = Some(limit);
        Ok(guard)
    }

    /// Restrict reads to one checked file and an already inherited anonymous pipe.
    pub fn restrict_to_local_file_and_pipe(
        &self,
        path: &Path,
        limit: usize,
    ) -> Result<LocalFileAndPipeGuard<'_>, GuardError> {
        self.restrict_to_local_files_and_pipe([(path, limit)])
    }

    /// Seal distinct checked files with per-file limits and anonymous stdin.
    pub fn restrict_to_local_files_and_pipe<const N: usize>(
        &self,
        files: [(&Path, usize); N],
    ) -> Result<LocalFilesAndPipeGuard<'_, N>, GuardError> {
        self.seal_files_and_pipe(files.map(|(path, limit)| (path, limit, None)))
    }

    /// Keep the inherited input pipe and seal only the exact approved file versions.
    pub fn restrict_to_approved_files_and_pipe<const N: usize>(
        &self,
        files: [(&Path, usize, &FileVersion); N],
    ) -> Result<LocalFilesAndPipeGuard<'_, N>, GuardError> {
        self.seal_files_and_pipe(files.map(|(path, limit, version)| (path, limit, Some(version))))
    }

    fn seal_files_and_pipe<const N: usize>(
        &self,
        files: [(&Path, usize, Option<&FileVersion>); N],
    ) -> Result<LocalFilesAndPipeGuard<'_, N>, GuardError> {
        if !(1..=MAX_FILES).contains(&N) {
            return Err(GuardError::MountPolicy);
        }
        require_stdin_pipe()?;
        linux::bound_worker()?;
        let mounts = files
            .iter()
            .any(|entry| entry.2.is_some())
            .then(|| MountReadChecks::new(files.iter().map(|&(path, _, _)| path)))
            .transpose()?;
        let pinned = files
            .into_iter()
            .map(|(path, limit, expected)| {
                let input = self.pin_local_input(path, limit)?;
                if let Some(expected) = expected {
                    if self.checked_file_version(&input)? != *expected {
                        return Err(GuardError::MountPolicy);
                    }
                }
                Ok(input)
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.seal_local_inputs_and_pipe(pinned, mounts)
    }

    /// Read a named credential bundle from one pinned private directory and
    /// accept metadata on anonymous stdin. Each file must be owned by the
    /// worker's user, regular, single-linked and readable only by the owner.
    pub fn restrict_to_private_files_and_pipe<const N: usize>(
        &self,
        directory: &Path,
        files: [(&str, usize); N],
    ) -> Result<LocalFilesAndPipeGuard<'_, N>, GuardError> {
        let refused = GuardError::MountPolicy;
        if !(1..=MAX_FILES).contains(&N) || !allowed_path(directory) {
            return Err(refused);
        }
        require_stdin_pipe()?;
        linux::bound_worker()?;
        let dir = self.target(directory).map_err(|_| refused)?;
        let version = DirectoryVersion::inspect(&dir).ok_or(refused)?;
        let directory_mount = mount_id(&dir)?;
        // SAFETY: geteuid has no arguments or side effects.
        let uid = unsafe { libc::geteuid() };
        if version.owner != uid || !matches!(version.mode & 0o7777, 0o500 | 0o700) {
            return Err(refused);
        }
        let pinned = files
            .into_iter()
            .map(|(name, limit)| {
                if name.is_empty() || name.contains('/') || matches!(name, "." | "..") {
                    return Err(refused);
                }
                let path = directory.join(name);
                let file = self.child(&dir, &path).map_err(|_| refused)?;
                let input = Input::pin(file, path, limit)?;
                if input.before.owner != uid || !matches!(input.before.mode & 0o7777, 0o400 | 0o600)
                {
                    return Err(refused);
                }
                Ok(input)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if DirectoryVersion::inspect(&dir) != Some(version) || mount_id(&dir)? != directory_mount {
            return Err(refused);
        }
        drop(dir);
        self.seal_local_inputs_and_pipe(pinned, None)
    }

    fn seal_local_inputs_and_pipe<const N: usize>(
        &self,
        pinned: Vec<Input>,
        mounts: Option<MountReadChecks>,
    ) -> Result<LocalFilesAndPipeGuard<'_, N>, GuardError> {
        let inputs = self.seal_local_inputs(pinned, None, mounts, true)?;
        let files = inputs
            .files
            .try_into()
            .map_err(|_| GuardError::MountPolicy)?;
        Ok(LocalFilesAndPipeGuard {
            files,
            mounts: inputs.mounts,
            _guard: PhantomData,
        })
    }

    /// Pin up to 64 distinct regular files and bound each read by `limit`.
    /// The caller must exit on failure. Call during single-threaded startup.
    pub fn restrict_to_local_files(
        &self,
        paths: &[impl AsRef<Path>],
        limit: usize,
    ) -> Result<LocalFilesGuard<'_>, GuardError> {
        self.restrict_to_local_files_with_limits(paths, |_| limit)
    }

    /// Pin and check each regular file against its own read bound before opening the selection.
    pub fn restrict_to_local_files_with_limits(
        &self,
        paths: &[impl AsRef<Path>],
        limit: impl Fn(usize) -> usize,
    ) -> Result<LocalFilesGuard<'_>, GuardError> {
        if !(1..=MAX_FILES).contains(&paths.len()) {
            return Err(GuardError::MountPolicy);
        }
        linux::bound_worker()?;
        let pinned = paths
            .iter()
            .enumerate()
            .map(|(position, path)| self.pin_local_input(path.as_ref(), limit(position)))
            .collect::<Result<Vec<_>, _>>()?;
        self.seal_local_inputs(pinned, None, None, false)
    }

    /// Discover a bounded batch beneath one checked local directory. Only the
    /// metadata walk runs with the tree-scoped read rule. File opens and reads
    /// require the narrower rules installed by `seal_local_inputs`.
    pub fn restrict_to_local_tree(
        &self,
        path: &Path,
        limit: usize,
    ) -> Result<LocalFilesGuard<'_>, GuardError> {
        self.restrict_to_local_tree_with_options(path, limit, LocalTreeOptions::default())
    }

    /// Select bounded prefixes of oversized files in the same checked walk.
    pub fn restrict_to_local_tree_with_prefixes(
        &self,
        path: &Path,
        limit: usize,
    ) -> Result<LocalFilesGuard<'_>, GuardError> {
        self.restrict_to_local_tree_with_options(
            path,
            limit,
            LocalTreeOptions {
                include_prefixes: true,
                ..Default::default()
            },
        )
    }

    /// Skip a bounded number of eligible files in this traversal. Cursor
    /// positions are meaningful only within the observed ordering of the tree.
    pub fn restrict_to_local_tree_window(
        &self,
        path: &Path,
        limit: usize,
        include_prefixes: bool,
        after_sample: u16,
    ) -> Result<LocalFilesGuard<'_>, GuardError> {
        self.restrict_to_local_tree_with_options(
            path,
            limit,
            LocalTreeOptions {
                include_prefixes,
                after_sample: Some(after_sample),
                ..Default::default()
            },
        )
    }

    /// Omit only unsupported entries that can be pinned and checked safely.
    /// Mount crossings, inaccessible entries and unstable metadata still fail.
    pub fn restrict_to_local_tree_with_options(
        &self,
        path: &Path,
        limit: usize,
        options: LocalTreeOptions,
    ) -> Result<LocalFilesGuard<'_>, GuardError> {
        let LocalTreeOptions {
            include_prefixes,
            after_sample,
            skip_unsupported,
            max_entries,
        } = options;
        let max_entries = max_entries.unwrap_or(DEFAULT_TREE_ENTRIES);
        if !allowed_path(path)
            || (include_prefixes && limit == 0)
            || !(1..=MAX_TREE_ENTRIES).contains(&max_entries)
            || after_sample.is_some_and(|offset| offset > max_entries)
        {
            return Err(GuardError::MountPolicy);
        }
        linux::bound_worker()?;
        let mounts = MountReadChecks::new(std::iter::once(path))?;
        let root = self.target(path).map_err(|_| GuardError::MountPolicy)?;
        if !root.metadata().is_ok_and(|meta| meta.is_dir()) {
            return Err(GuardError::MountPolicy);
        }
        landlock::allow_tree_reads(&root)?;
        let mut tree = TreeInputs {
            guard: self,
            limit,
            max_entries,
            include_prefixes,
            selection: TreeSelection {
                coverage: LocalTreeCoverage {
                    after_sample,
                    skipped_entries: skip_unsupported.then(LocalTreeSkips::default),
                    ..LocalTreeCoverage::default()
                },
                directories: Vec::new(),
                skipped: Vec::new(),
            },
            before_window: after_sample.unwrap_or(0),
            inodes: BTreeSet::new(),
            pinned: Vec::new(),
        };
        tree.walk(root, path, 0)?;
        tree.check_selection()?;
        self.seal_local_inputs(tree.pinned, Some(tree.selection), Some(mounts), false)
    }

    fn seal_local_inputs(
        &self,
        pinned: Vec<Input>,
        tree: Option<TreeSelection>,
        mounts: Option<MountReadChecks>,
        stdin_pipe: bool,
    ) -> Result<LocalFilesGuard<'_>, GuardError> {
        let mut inodes = BTreeSet::new();
        if !pinned
            .iter()
            .all(|input| inodes.insert((input.before.device, input.before.inode)))
        {
            return Err(GuardError::MountPolicy);
        }
        if !pinned.is_empty() {
            landlock::allow_file_reads(pinned.iter().map(|input| &input.file))?;
        }
        let files = pinned
            .into_iter()
            .map(Input::reopen)
            .collect::<Result<Vec<_>, _>>()?;
        landlock::deny_filesystem()?;
        let _seed = std::collections::hash_map::RandomState::new();
        let descriptor = |file: &File| {
            u64::try_from(file.as_raw_fd())
                .ok()
                .filter(|n| *n > 2)
                .ok_or(GuardError::StartupDescriptors)
        };
        let fds = files
            .iter()
            .map(|input| &input.file)
            .chain(
                mounts
                    .iter()
                    .flat_map(|mounts| [&mounts.before, &mounts.after]),
            )
            .map(descriptor)
            .collect::<Result<Vec<_>, _>>()?;
        let metadata_fds = tree
            .iter()
            .flat_map(TreeSelection::handles)
            .map(descriptor)
            .collect::<Result<Vec<_>, _>>()?;
        linux::input_only(&fds, &metadata_fds, stdin_pipe)?;
        Ok(LocalFilesGuard {
            files,
            tree,
            mounts,
            _guard: PhantomData,
        })
    }

    fn pin_local_input(&self, path: &Path, limit: usize) -> Result<Input, GuardError> {
        let refused = GuardError::MountPolicy;
        let parent = path.parent().ok_or(refused)?;
        if !allowed_path(path) {
            return Err(refused);
        }
        let pinned = if parent == Path::new("/") {
            self.target(path)
        } else {
            self.target(parent).and_then(|dir| self.child(&dir, path))
        }
        .map_err(|_| refused)?;
        let input = Input::pin(pinned, path.to_owned(), limit)?;
        // Even a mount listed at startup cannot supply the selected file. The
        // explicit parent directory, in contrast, can be a checked local mount.
        self.mounts
            .check_mount_id(input.mount_id, parent)
            .map_err(|_| refused)?;
        Ok(input)
    }
}

fn allowed_path(path: &Path) -> bool {
    path.is_absolute()
        && !["/proc", "/sys", "/dev"]
            .iter()
            .any(|p| path.starts_with(p))
}

fn mount_id(file: &File) -> Result<u64, GuardError> {
    MountPolicy::descriptor_info(file.as_raw_fd())
        .map(|info| info.stx_mnt_id)
        .map_err(|_| GuardError::MountPolicy)
}

struct TreeInputs<'a> {
    guard: &'a OfflineGuard,
    limit: usize,
    max_entries: u16,
    include_prefixes: bool,
    selection: TreeSelection,
    before_window: u16,
    inodes: BTreeSet<(libc::dev_t, libc::ino_t)>,
    pinned: Vec<Input>,
}

struct MountReadChecks {
    paths: Vec<PathBuf>,
    selected: MountPolicy,
    before: File,
    after: File,
}

impl MountReadChecks {
    fn new<'a>(paths: impl Iterator<Item = &'a Path>) -> Result<Self, GuardError> {
        Ok(Self {
            paths: paths.map(Path::to_owned).collect(),
            selected: MountPolicy::current()?,
            // Separate read-once handles keep seeks unavailable after sealing.
            before: MountPolicy::open_table()?,
            after: MountPolicy::open_table()?,
        })
    }

    fn before_read(&self) -> bool {
        self.unchanged(&self.before)
    }

    fn after_read(&self) -> bool {
        self.unchanged(&self.after)
    }

    fn unchanged(&self, mounts: &File) -> bool {
        MountPolicy::read_table(mounts).is_ok_and(|current| {
            let changes = current.changes_since(&self.selected);
            self.paths.iter().all(|path| !changes.affects(path))
        })
    }
}

/// Directories and skipped files stay pinned as O_PATH handles. Only their
/// descriptor metadata is available after the final filter, even for an empty batch.
struct TreeSelection {
    coverage: LocalTreeCoverage,
    directories: Vec<DirectoryInput>,
    skipped: Vec<(File, Sample)>,
}

impl TreeSelection {
    fn handles(&self) -> impl Iterator<Item = &File> {
        self.directories
            .iter()
            .map(|directory| &directory.file)
            .chain(self.skipped.iter().map(|(file, _)| file))
    }

    fn unchanged(&self) -> bool {
        self.directories
            .iter()
            .all(|directory| DirectoryVersion::inspect(&directory.file) == Some(directory.before))
            && self
                .skipped
                .iter()
                .all(|(file, before)| Sample::inspect_metadata(file) == Some(*before))
    }
}

impl TreeInputs<'_> {
    fn walk(&mut self, dir: File, path: &Path, depth: usize) -> Result<(), GuardError> {
        let refused = GuardError::MountPolicy;
        if depth > MAX_TREE_DEPTH {
            return Err(refused);
        }
        let before = DirectoryVersion::inspect(&dir).ok_or(refused)?;
        let directory_mount = mount_id(&dir)?;
        let remaining = usize::from(self.max_entries - self.selection.coverage.entries_visited);
        let mut names = fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))
            .map_err(|_| refused)?
            .take(remaining + 1)
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| refused)?;
        if names.len() > remaining {
            return Err(refused);
        }
        self.selection.coverage.entries_visited +=
            u16::try_from(names.len()).map_err(|_| refused)?;
        names.sort_unstable();
        for name in names {
            let path = path.join(name);
            let child = self.guard.child(&dir, &path).map_err(|_| refused)?;
            let stat = descriptor_stat(&child).ok_or(refused)?;
            if stat.st_dev != before.device {
                return Err(refused);
            }
            if stat.st_mode & libc::S_IFMT == libc::S_IFDIR {
                self.walk(child, &path, depth + 1)?;
            } else {
                let sample = Sample::from_stat(&stat).ok_or(refused)?;
                self.select_file(child, path, sample)?;
            }
        }
        self.selection.directories.push(DirectoryInput {
            file: dir,
            path: path.to_owned(),
            before,
            mount_id: directory_mount,
        });
        Ok(())
    }

    fn check_selection(&self) -> Result<(), GuardError> {
        let refused = GuardError::MountPolicy;
        if self.before_window != 0 {
            return Err(refused);
        }
        // Check the names once more before the final metadata-only phase.
        for directory in &self.selection.directories {
            let current = self.guard.target(&directory.path).map_err(|_| refused)?;
            if mount_id(&current)? != directory.mount_id
                || DirectoryVersion::inspect(&current) != Some(directory.before)
            {
                return Err(refused);
            }
        }
        Ok(())
    }

    fn select_file(&mut self, file: File, path: PathBuf, before: Sample) -> Result<(), GuardError> {
        if !before.single_regular() {
            let skipped = self
                .selection
                .coverage
                .skipped_entries
                .as_mut()
                .ok_or(GuardError::MountPolicy)?;
            match before.mode & libc::S_IFMT {
                libc::S_IFLNK => skipped.symlinks += 1,
                libc::S_IFREG if before.links > 1 => skipped.hard_links += 1,
                libc::S_IFREG => return Err(GuardError::MountPolicy),
                _ => skipped.special += 1,
            }
            self.selection.skipped.push((file, before));
            return Ok(());
        }
        if !self.inodes.insert((before.device, before.inode)) {
            return Err(GuardError::MountPolicy);
        }
        let oversized = before.size > self.limit;
        if oversized && !self.include_prefixes {
            self.selection.coverage.skipped_oversized += 1;
        } else if self.before_window > 0 {
            self.before_window -= 1;
        } else if self.pinned.len() == MAX_FILES {
            self.selection.coverage.skipped_sample_limit += 1;
        } else {
            self.pinned.push(Input {
                mount_id: mount_id(&file)?,
                file,
                path,
                before,
                prefix_limit: oversized.then_some(self.limit),
            });
            return Ok(());
        }
        self.selection.skipped.push((file, before));
        Ok(())
    }
}

struct DirectoryInput {
    file: File,
    path: PathBuf,
    before: DirectoryVersion,
    mount_id: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct DirectoryVersion {
    device: u64,
    inode: u64,
    owner: u32,
    mode: u32,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl DirectoryVersion {
    fn inspect(file: &File) -> Option<Self> {
        let stat = descriptor_stat(file)?;
        (stat.st_mode & libc::S_IFMT == libc::S_IFDIR).then_some(Self {
            device: stat.st_dev,
            inode: stat.st_ino,
            owner: stat.st_uid,
            mode: stat.st_mode,
            modified: (stat.st_mtime, stat.st_mtime_nsec),
            changed: (stat.st_ctime, stat.st_ctime_nsec),
        })
    }
}

struct Input {
    file: File,
    path: PathBuf,
    before: Sample,
    mount_id: u64,
    prefix_limit: Option<usize>,
}

impl Input {
    fn pin(file: File, path: PathBuf, limit: usize) -> Result<Self, GuardError> {
        Ok(Self {
            before: Sample::inspect(&file, limit).ok_or(GuardError::MountPolicy)?,
            mount_id: mount_id(&file)?,
            file,
            path,
            prefix_limit: None,
        })
    }

    fn reopen(self) -> Result<Self, GuardError> {
        let refused = GuardError::MountPolicy;
        let file =
            File::open(format!("/proc/self/fd/{}", self.file.as_raw_fd())).map_err(|error| {
                if error.kind() == io::ErrorKind::PermissionDenied {
                    GuardError::LocalReadDenied
                } else {
                    refused
                }
            })?;
        if self.mount_id != mount_id(&file)?
            || Sample::inspect(&file, self.before.size) != Some(self.before)
        {
            return Err(refused);
        }
        Ok(Self { file, ..self })
    }

    fn unchanged(&self) -> bool {
        Sample::inspect(&self.file, self.before.size) == Some(self.before)
    }

    fn read(&mut self) -> Option<Vec<u8>> {
        let (_, limit) = self.read_span()?;
        let mut bytes = allocate_read_buffer(limit)?;
        let length = self.read_into(&mut bytes)?;
        bytes.truncate(length);
        Some(bytes)
    }

    fn read_span(&self) -> Option<(usize, usize)> {
        let size = self.before.size;
        if let Some(prefix) = self.prefix_limit {
            let size = size.min(prefix);
            Some((size, size))
        } else {
            Some((size, size.checked_add(1)?))
        }
    }

    fn read_into(&mut self, bytes: &mut [u8]) -> Option<usize> {
        if !self.unchanged() {
            return None;
        }
        let (size, limit) = self.read_span()?;
        let read = read_window(
            DescriptorReader(self.file.as_raw_fd()),
            bytes.get_mut(..limit)?,
        )?;
        if read != size || !self.unchanged() {
            bytes[..read].zeroize();
            return None;
        }
        Some(read)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Sample {
    device: libc::dev_t,
    inode: libc::ino_t,
    owner: libc::uid_t,
    mode: libc::mode_t,
    links: libc::nlink_t,
    size: usize,
    modified: (libc::time_t, i64),
    changed: (libc::time_t, i64),
}

impl Sample {
    fn inspect(file: &File, limit: usize) -> Option<Self> {
        let sample = Self::inspect_metadata(file)?;
        (sample.single_regular() && sample.size <= limit).then_some(sample)
    }

    fn single_regular(self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFREG && self.links == 1
    }

    fn inspect_metadata(file: &File) -> Option<Self> {
        Self::from_stat(&descriptor_stat(file)?)
    }

    fn from_stat(stat: &libc::stat) -> Option<Self> {
        Some(Self {
            device: stat.st_dev,
            inode: stat.st_ino,
            owner: stat.st_uid,
            mode: stat.st_mode,
            links: stat.st_nlink,
            size: usize::try_from(stat.st_size).ok()?,
            modified: (stat.st_mtime, stat.st_mtime_nsec),
            changed: (stat.st_ctime, stat.st_ctime_nsec),
        })
    }
}

fn descriptor_stat(file: &File) -> Option<libc::stat> {
    // SAFETY: initialized output for the Linux x86_64 fstat ABI. The raw
    // syscall gives the final filter one exact descriptor and operation.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let fd = libc::c_long::from(file.as_raw_fd());
    (unsafe { libc::syscall(libc::SYS_fstat, fd, &mut stat) } == 0).then_some(stat)
}
