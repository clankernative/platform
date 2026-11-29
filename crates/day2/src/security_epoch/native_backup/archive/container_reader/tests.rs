//! Pure container/file DATA controls. No admitted native recipient is fabricated.
use super::*;
use crate::backup_archive::{Manifest, NativeArchiveMember};
use std::{
    collections::BTreeMap,
    io::{Seek, SeekFrom},
};

// Test-only convenience for mechanics; production never consumes a File into
// a fallible constructor. Native attempts preinstall capture_data first.
fn beginning(file: File, expected: Digest) -> Result<ReceivedContainerData> {
    let mut received = ReceivedContainerData::capture_data(file);
    received.begin_data(expected)?;
    Ok(received)
}

// Mechanical byte-engine fixture only; no admitted or sealed native owner.
struct ByteFixture {
    parser: PendingContainerData,
    file: File,
}
impl std::ops::Deref for ByteFixture {
    type Target = PendingContainerData;
    fn deref(&self) -> &Self::Target {
        &self.parser
    }
}
impl std::ops::DerefMut for ByteFixture {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.parser
    }
}
impl ByteFixture {
    fn advance(&mut self) -> Result<bool> {
        self.parser.advance(&self.file)
    }
    fn step_data(&mut self) -> Result<bool> {
        self.parser.step_data(&self.file)
    }
    fn check_complete_data(&self) -> Result<()> {
        self.parser.check_complete_data(&self.file)
    }
}

fn fixture() -> Result<(ByteFixture, usize)> {
    let artifact = Digest::new(b"readonly reader controlled artifact");
    let root = format!("artifacts/{}", day2_assets::hash_part(artifact.as_str())?);
    let manifest: Manifest = serde_json::from_value(serde_json::json!({
        "format":3,"scope":"installation/environment/app","artifact":artifact,
        "database":Digest::new(b"controlled database"),"rollout_artifacts":null,
        "companion_state":{},"app":"app","authority":{"epoch":"historical-only","revision":1},
        "instance":{"installation":"installation","environment":"environment","apps":{
            "app":{"artifact":root,"readers":[],"writers":[]}
        }}
    }))?;
    let files = BTreeMap::from([
        ("a.b".to_owned(), vec![11; CHUNK + 7]),
        ("a/c".to_owned(), vec![22; CHUNK + 9]),
        ("app.sqlite".to_owned(), b"controlled database".to_vec()),
        (format!("{root}/worker"), b"controlled worker".to_vec()),
        (
            "backup.json".to_owned(),
            serde_json::to_vec_pretty(&manifest)?,
        ),
    ]);
    let mut inventory = BTreeMap::from([
        ("".into(), NativeArchiveMember::Directory { mode: 0o700 }),
        ("a".into(), NativeArchiveMember::Directory { mode: 0o700 }),
        (
            "artifacts".into(),
            NativeArchiveMember::Directory { mode: 0o700 },
        ),
        (root, NativeArchiveMember::Directory { mode: 0o700 }),
    ]);
    for (name, bytes) in &files {
        inventory.insert(
            name.clone(),
            NativeArchiveMember::File {
                bytes: bytes.len() as u64,
                sha256: Digest::new(bytes),
                mode: if name.ends_with("/worker") {
                    0o700
                } else {
                    0o600
                },
            },
        );
    }
    let index = super::super::container::encode_index_data(&manifest, &inventory)?;
    let file = tempfile::tempfile()?;
    file.write_all_at(&index.frame, 0)?;
    let mut offset = index.frame.len() as u64;
    for bytes in files.values() {
        file.write_all_at(bytes, offset)?;
        offset += bytes.len() as u64;
    }
    assert_eq!(offset, index.container_bytes);
    let frame_bytes = index.frame.len();
    let reader = PendingContainerData {
        identity: Identity::of(&file.metadata()?),
        bytes: index.container_bytes,
        expected: index.commitment,
        stage: ReadStage::Header,
        index_bytes: 0,
        frame: Zeroizing::new(Vec::new()),
        pending: VecDeque::new(),
        current: None,
        offset: 0,
        steps: 0,
        refused: false,
    };
    // Only the private mechanical byte engine below uses this ordinary file.
    // begin_data and complete validation must independently reject it as unsealed.
    Ok((
        ByteFixture {
            parser: reader,
            file,
        },
        frame_bytes,
    ))
}

fn run_bytes(reader: &mut ByteFixture) -> Result<()> {
    let mut alias = reader.file.try_clone()?;
    for _ in 0..STEP_LIMIT {
        alias.seek(SeekFrom::Start(987_654))?;
        let before = reader.offset;
        let done = reader.advance()?;
        assert!(reader.offset >= before && reader.offset - before <= CHUNK as u64);
        if done {
            return Ok(());
        }
    }
    anyhow::bail!("controlled reader work overflow")
}

#[test]
fn actual_byte_engine_checks_all_members_and_ignores_shared_ofd_offsets_twice() -> Result<()> {
    for _ in 0..2 {
        let (mut reader, _) = fixture()?;
        run_bytes(&mut reader)?;
        assert_eq!(reader.offset, reader.bytes);
        assert!(reader.pending.is_empty() && reader.current.is_none());
        // Successful byte comparison cannot waive the genuine immutable-file
        // profile or become ACK/native/upload authority.
        assert!(reader.check_complete_data().is_err());
    }
    Ok(())
}

#[test]
fn same_length_corruption_wrong_commitment_truncation_and_trailing_bytes_refuse() -> Result<()> {
    for cut in 0..5 {
        let (mut reader, frame_bytes) = fixture()?;
        match cut {
            0 => {
                reader.file.write_all_at(&[99], frame_bytes as u64)?;
            }
            1 => {
                reader.expected = Digest::new(b"different admitted archive DATA");
            }
            2 => {
                reader.file.set_len(reader.bytes - 1)?;
                reader.bytes -= 1;
            }
            3 => {
                reader.file.write_all_at(&[0], reader.bytes)?;
                reader.bytes += 1;
            }
            4 => {
                // Swap distinct first file bytes while preserving every length.
                reader.file.write_all_at(&[22], frame_bytes as u64)?;
            }
            _ => unreachable!(),
        }
        assert!(run_bytes(&mut reader).is_err(), "cut{cut}");
    }
    Ok(())
}

#[test]
fn no_unsealed_file_partial_validation_or_error_can_construct_completed_data() -> Result<()> {
    let (mut reader, _) = fixture()?;
    assert!(beginning(reader.file.try_clone()?, reader.expected.clone()).is_err());
    let error = reader.step_data().unwrap_err();
    let original = error.to_string();
    assert!(reader.refused);
    assert!(reader.step_data().is_err());
    assert!(reader.check_complete_data().is_err());
    assert!(matches!(
        original.as_str(),
        "backup_container_linux_profile_required" | "backup_container_readonly_required"
    ));
    let (mut partial, _) = fixture()?;
    assert!(!partial.advance()?);
    assert!(partial.check_complete_data().is_err());
    let (mut complete, _) = fixture()?;
    run_bytes(&mut complete)?;
    assert!(complete.step_data().is_err());
    assert!(
        complete.refused,
        "terminal reuse must permanently refuse before finish"
    );
    assert!(complete.check_complete_data().is_err());
    Ok(())
}

#[test]
fn header_arithmetic_never_selects_an_overbound_allocation_or_hidden_payload() -> Result<()> {
    let (reader, frame_bytes) = fixture()?;
    let mut header = [0; HEADER_BYTES];
    reader.file.read_exact_at(&mut header, 0)?;
    assert_eq!(
        super::super::container::index_frame_bytes_data(&header, reader.bytes)?,
        frame_bytes
    );
    for index in [0, 7, u64::MAX, FRAMING_BYTES as u64] {
        let mut bad = header;
        bad[16..24].copy_from_slice(&index.to_be_bytes());
        assert!(super::super::container::index_frame_bytes_data(&bad, reader.bytes).is_err());
    }
    assert!(super::super::container::index_frame_bytes_data(&header[..23], reader.bytes).is_err());
    Ok(())
}

#[test]
fn actual_settlement_preserves_primary_identity_and_never_replaces_it_with_later_post_failure() {
    let primary = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
    let address = primary.downcast_ref::<std::io::Error>().unwrap() as *const _ as usize;
    let observed = settle_read_data::<()>(Ok(Err(primary)), Err(Box::new(42_u8))).unwrap_err();
    assert_eq!(
        observed.downcast_ref::<std::io::Error>().unwrap() as *const _ as usize,
        address
    );
    assert!(
        settle_read_data(
            Ok(Ok(())),
            Ok(Err(anyhow::anyhow!("controlled post refusal")))
        )
        .is_err()
    );
    let raised = std::panic::catch_unwind(|| {
        settle_read_data::<()>(Err(Box::new(41_u8)), Err(Box::new(42_u8)))
    });
    assert_eq!(*raised.unwrap_err().downcast::<u8>().unwrap(), 41);
    let post_panic =
        std::panic::catch_unwind(|| settle_read_data(Ok(Ok(())), Err(Box::new(42_u8))));
    assert_eq!(*post_panic.unwrap_err().downcast::<u8>().unwrap(), 42);
    assert_eq!(settle_read_data(Ok(Ok(37_u8)), Ok(Ok(()))).unwrap(), 37);
}

#[test]
fn actual_reader_step_runs_independent_post_and_only_unpoisons_success() -> Result<()> {
    use quote::ToTokens;
    let guarded = |source: &str| -> Result<bool> {
        let file = syn::parse_file(source)?;
        let body = file
            .items
            .iter()
            .find_map(|item| {
                let syn::Item::Impl(implementation) = item else {
                    return None;
                };
                let syn::Type::Path(ty) = &*implementation.self_ty else {
                    return None;
                };
                if !ty.path.is_ident("PendingContainerData") {
                    return None;
                }
                implementation.items.iter().find_map(|item| match item {
                    syn::ImplItem::Fn(method) if method.sig.ident == "step_data" => {
                        Some(&method.block)
                    }
                    _ => None,
                })
            })
            .context("actual reader step")?;
        let normalized = |source: &str| -> Result<String> {
            Ok(syn::parse_str::<syn::Expr>(source)?
                .to_token_stream()
                .to_string())
        };
        let tokens = body.to_token_stream().to_string();
        let latch = normalized("self.refused = true")?;
        let post = normalized(
            "std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.check_file(file)))",
        )?;
        let settle = normalized("settle_read_data(requested, checked)")?;
        let good = normalized("if result.is_ok() { self.refused = false; }")?;
        let Some(latch_at) = tokens.find(&latch) else {
            return Ok(false);
        };
        let Some(post_at) = tokens.find(&post) else {
            return Ok(false);
        };
        let Some(settle_at) = tokens.find(&settle) else {
            return Ok(false);
        };
        // Require the post as an unconditional top-level local, not nested
        // under success. The actual byte engine remains in the earlier work.
        let post_binding = body.stmts.iter().any(|statement| {
            let syn::Stmt::Local(local) = statement else {
                return false;
            };
            let syn::Pat::Ident(name) = &local.pat else {
                return false;
            };
            name.ident == "checked"
                && local
                    .init
                    .as_ref()
                    .is_some_and(|init| init.expr.to_token_stream().to_string() == post)
        });
        Ok(post_binding
            && latch_at < post_at
            && post_at < settle_at
            && tokens.matches(&post).count() == 1
            && tokens.matches(&settle).count() == 1
            && tokens.contains(&good)
            && tokens.matches("refused = false").count() == 1)
    };
    let source = include_str!("../container_reader.rs");
    assert!(guarded(source)?);
    for mutation in 0..5 {
        let mut file = syn::parse_file(source)?;
        let mut changed = 0;
        for item in &mut file.items {
            let syn::Item::Impl(implementation) = item else {
                continue;
            };
            let syn::Type::Path(ty) = &*implementation.self_ty else {
                continue;
            };
            if !ty.path.is_ident("PendingContainerData") {
                continue;
            }
            for item in &mut implementation.items {
                let syn::ImplItem::Fn(method) = item else {
                    continue;
                };
                if method.sig.ident != "step_data" {
                    continue;
                }
                for statement in &mut method.block.stmts {
                    match statement {
                        syn::Stmt::Local(local) => {
                            let syn::Pat::Ident(name) = &local.pat else {
                                continue;
                            };
                            let Some(init) = &mut local.init else {
                                continue;
                            };
                            if name.ident == "checked" && mutation < 2 {
                                *init.expr = if mutation == 0 {
                                    syn::parse_quote!(Ok(Ok(())))
                                } else {
                                    syn::parse_quote!(if requested.is_ok() {
                                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                                            || self.check_file(file),
                                        ))
                                    } else {
                                        Ok(Ok(()))
                                    })
                                };
                                changed += 1;
                            } else if name.ident == "result" && mutation == 2 {
                                *init.expr =
                                    syn::parse_quote!(settle_read_data(requested, Ok(Ok(()))));
                                changed += 1;
                            }
                        }
                        syn::Stmt::Expr(syn::Expr::If(branch), _) if mutation == 3 => {
                            *branch.cond = syn::parse_quote!(true);
                            changed += 1;
                        }
                        syn::Stmt::Expr(syn::Expr::Assign(assign), _)
                            if mutation == 4
                                && assign.left.to_token_stream().to_string()
                                    == "self . refused" =>
                        {
                            *assign.right = syn::parse_quote!(false);
                            changed += 1;
                        }
                        _ => {}
                    }
                }
            }
        }
        assert_eq!(changed, 1);
        assert!(!guarded(&file.to_token_stream().to_string())?);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn kernel_file(source: &ByteFixture, seals: rustix::fs::SealFlags, readonly: bool) -> Result<File> {
    use rustix::fs::{MemfdFlags, Mode, OFlags};
    use std::os::fd::AsRawFd;
    let file = File::from(rustix::fs::memfd_create(
        "day2-controlled-container-reader",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?);
    let mut at = 0;
    while at < source.bytes {
        let count = usize::try_from((source.bytes - at).min(CHUNK as u64))?;
        let mut bytes = Zeroizing::new([0; CHUNK]);
        assert_eq!(source.file.read_at(&mut bytes[..count], at)?, count);
        assert_eq!(file.write_at(&bytes[..count], at)?, count);
        at += count as u64;
    }
    rustix::fs::fcntl_add_seals(&file, seals)?;
    if !readonly {
        return Ok(file);
    }
    let path = format!("/proc/self/fd/{}", file.as_raw_fd());
    let received = File::from(rustix::fs::open(
        path.as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    assert!(Identity::of(&received.metadata()?) == Identity::of(&file.metadata()?));
    Ok(received)
}

#[cfg(target_os = "linux")]
fn full_seals() -> rustix::fs::SealFlags {
    use rustix::fs::SealFlags;
    SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL
}

#[cfg(target_os = "linux")]
#[test]
fn actual_kernel_readonly_image_validates_all_bytes_but_remains_only_data() -> Result<()> {
    use std::os::fd::AsRawFd;
    for _ in 0..2 {
        let (source, _) = fixture()?;
        let input = kernel_file(&source, full_seals(), true)?;
        let mut reader = beginning(input, source.expected.clone())?;
        let held = reader.file.as_raw_fd();
        let parser = std::ptr::from_ref(&**reader.reading.as_ref().unwrap()) as usize;
        let mut alias = reader.file.try_clone()?;
        for _ in 0..STEP_LIMIT {
            alias.seek(SeekFrom::Start(123_456))?;
            if reader.step_data()? {
                break;
            }
        }
        reader.validate_complete_data()?;
        let data = reader
            .into_validated_data()
            .map_err(|_| anyhow::anyhow!("controlled validated owner refused"))?;
        assert_eq!(
            data.owner.reading.as_ref().unwrap().expected,
            source.expected
        );
        assert_eq!(data.owner.reading.as_ref().unwrap().bytes, source.bytes);
        assert!(
            Identity::of(&data.owner.file.metadata()?)
                == data.owner.reading.as_ref().unwrap().identity
        );
        assert_eq!(data.owner.file.as_raw_fd(), held);
        assert_eq!(
            std::ptr::from_ref(&**data.owner.reading.as_ref().unwrap()) as usize,
            parser
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn actual_kernel_writable_missing_seals_wrong_image_or_replaced_file_never_recovers() -> Result<()>
{
    use rustix::fs::SealFlags;
    let (source, _) = fixture()?;
    assert!(
        beginning(
            kernel_file(&source, full_seals(), false)?,
            source.expected.clone()
        )
        .is_err()
    );
    for missing in [
        SealFlags::WRITE,
        SealFlags::GROW,
        SealFlags::SHRINK,
        SealFlags::SEAL,
    ] {
        assert!(
            beginning(
                kernel_file(&source, full_seals() & !missing, true)?,
                source.expected.clone()
            )
            .is_err()
        );
    }
    let mut wrong = beginning(
        kernel_file(&source, full_seals(), true)?,
        Digest::new(b"foreign image"),
    )?;
    assert!(
        (0..STEP_LIMIT)
            .try_for_each(|_| wrong.step_data().map(|_| ()))
            .is_err()
    );
    assert!(wrong.refused && wrong.step_data().is_err());
    assert!(wrong.validate_complete_data().is_err());

    let mut reader = beginning(
        kernel_file(&source, full_seals(), true)?,
        source.expected.clone(),
    )?;
    let replacement = kernel_file(&source, full_seals(), true)?;
    // Equal bytes and complete seals do not replace the exact retained handle.
    let original = std::mem::replace(&mut reader.file, replacement);
    assert_eq!(
        reader.step_data().unwrap_err().to_string(),
        "backup_container_identity"
    );
    reader.file = original;
    assert!(reader.step_data().is_err());
    assert!(reader.validate_complete_data().is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn actual_kernel_valid_profile_cannot_mask_partial_corrupt_or_reused_completion() -> Result<()> {
    use std::os::fd::AsRawFd;
    let (source, _) = fixture()?;
    let mut partial = beginning(
        kernel_file(&source, full_seals(), true)?,
        source.expected.clone(),
    )?;
    assert!(!partial.step_data()?);
    let held = partial.file.as_raw_fd();
    let parser = std::ptr::from_ref(&**partial.reading.as_ref().unwrap()) as usize;
    let buffered = partial.reading.as_ref().unwrap().frame.len();
    assert_eq!(
        partial
            .validate_complete_data()
            .err()
            .context("partial DATA accepted")?
            .to_string(),
        "backup_container_read_incomplete"
    );
    let failed = match partial.into_validated_data() {
        Err(failed) => failed,
        Ok(_) => anyhow::bail!("partial owner completed"),
    };
    assert_eq!(failed.file.as_raw_fd(), held);
    assert_eq!(
        std::ptr::from_ref(&**failed.reading.as_ref().unwrap()) as usize,
        parser
    );
    assert_eq!(failed.reading.as_ref().unwrap().frame.len(), buffered);

    let (corrupt, frame_bytes) = fixture()?;
    corrupt.file.write_all_at(&[99], frame_bytes as u64)?;
    let mut reader = beginning(
        kernel_file(&corrupt, full_seals(), true)?,
        corrupt.expected.clone(),
    )?;
    let mut failure = None;
    for _ in 0..STEP_LIMIT {
        match reader.step_data() {
            Ok(false) => {}
            Ok(true) => anyhow::bail!("corrupt member accepted"),
            Err(error) => {
                failure = Some(error);
                break;
            }
        }
    }
    assert_eq!(
        failure.context("missing member refusal")?.to_string(),
        "backup_container_payload_digest"
    );
    assert_eq!(
        reader.step_data().unwrap_err().to_string(),
        "backup_container_read_refused"
    );
    assert_eq!(
        reader
            .validate_complete_data()
            .err()
            .context("refused DATA accepted")?
            .to_string(),
        "backup_container_read_incomplete"
    );

    let mut complete = beginning(
        kernel_file(&source, full_seals(), true)?,
        source.expected.clone(),
    )?;
    for _ in 0..STEP_LIMIT {
        if complete.step_data()? {
            break;
        }
    }
    assert_eq!(
        complete.step_data().unwrap_err().to_string(),
        "backup_container_read_spent"
    );
    assert!(complete.refused);
    assert_eq!(
        complete
            .validate_complete_data()
            .err()
            .context("reused DATA accepted")?
            .to_string(),
        "backup_container_read_incomplete"
    );
    Ok(())
}

#[test]
fn preinstalled_receive_keeps_the_exact_file_across_profile_refusal_and_parent_unwind() -> Result<()>
{
    assert!(std::mem::size_of::<Result<ValidatedContainerData, ReceivedContainerData>>() <= 128);
    use std::os::fd::AsRawFd;
    let file = tempfile::tempfile()?;
    let identity = Identity::of(&file.metadata()?);
    let descriptor = file.as_raw_fd();
    let mut received = ReceivedContainerData::capture_data(file);
    let first = received
        .begin_data(Digest::new(b"controlled expected archive"))
        .unwrap_err();
    assert!(received.refused && received.attempted);
    assert!(matches!(
        first.to_string().as_str(),
        "backup_container_linux_profile_required" | "backup_container_readonly_required"
    ));
    let actual = &received.file;
    assert_eq!(actual.as_raw_fd(), descriptor);
    assert!(Identity::of(&actual.metadata()?) == identity);
    // Mechanical parent-post cut only; no genuine native owner is fabricated.
    let raised = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert!(Identity::of(&received.file.metadata().unwrap()) == identity);
        std::panic::panic_any(37_u8);
    }));
    assert_eq!(*raised.unwrap_err().downcast::<u8>().unwrap(), 37);
    let mut failed = match received.into_validated_data() {
        Err(failed) => failed,
        Ok(_) => anyhow::bail!("unvalidated resource became complete DATA"),
    };
    assert_eq!(failed.file.as_raw_fd(), descriptor);
    assert!(
        failed
            .begin_data(Digest::new(b"different expected value"))
            .is_err()
    );
    assert!(failed.step_data().is_err());
    assert!(failed.validate_complete_data().is_err());
    assert!(Identity::of(&failed.file.metadata()?) == identity);
    assert!(failed.into_validated_data().is_err());
    Ok(())
}

fn installed_receiver_guard(source: &str) -> Result<bool> {
    use quote::ToTokens;
    let syntax = syn::parse_file(source)?;
    let implementation=syntax.items.iter().find_map(|i|match i {syn::Item::Impl(i) if matches!(&*i.self_ty,syn::Type::Path(p) if p.path.is_ident("ReceivedContainerData"))=>Some(i),_=>None}).context("actual received owner")?;
    let select = |name: &str| -> Result<&syn::ImplItemFn> {
        implementation
            .items
            .iter()
            .find_map(|i| match i {
                syn::ImplItem::Fn(f) if f.sig.ident == name => Some(f),
                _ => None,
            })
            .context("actual received method")
    };
    let capture = select("capture_data")?;
    let begin = select("begin_data")?;
    let step = select("step_data")?;
    let complete = select("validate_complete_data")?;
    let extraction = select("into_validated_data")?;
    let refusal = select("refuse_data")?;
    let pure_extraction: syn::Block = syn::parse_str(
        "{ if !self.refused && self.validated && self.reading.is_some() { return Ok(ValidatedContainerData { owner: self }); } self.refuse_data(); Err(self) }",
    )?;
    let pure_refusal: syn::Block = syn::parse_str(
        "{ self.refused = true; if let Some(reader) = &mut self.reading { reader.refused = true; } }",
    )?;
    let code = begin.block.to_token_stream().to_string();
    let extraction_code = extraction.block.to_token_stream().to_string();
    let at = |needle: &str| code.find(needle);
    let order = match (
        at("replace (& mut self . attempted , true)"),
        at("let file = & self . file"),
        at("require_readonly (file)"),
        at("self . reading = Some (Box :: new (PendingContainerData"),
        at(". check_file (& self . file)"),
    ) {
        (Some(spent), Some(held), Some(profile), Some(install), Some(post)) => {
            spent < held && held < profile && profile < install && install < post
        }
        _ => false,
    };
    let borrowed = |f: &syn::ImplItemFn| matches!(f.sig.inputs.first(),Some(syn::FnArg::Receiver(r)) if r.reference.is_some()&&r.mutability.is_some());
    let inert = match capture.block.stmts.as_slice() {
        [syn::Stmt::Expr(syn::Expr::Struct(v), None)]
            if v.path.is_ident("Self") && v.rest.is_none() =>
        {
            v.fields
                .iter()
                .map(|f| {
                    (
                        f.member.to_token_stream().to_string(),
                        f.expr.to_token_stream().to_string(),
                    )
                })
                .collect::<Vec<_>>()
                == [
                    ("file", "file"),
                    ("reading", "None"),
                    ("attempted", "false"),
                    ("refused", "false"),
                    ("validated", "false"),
                ]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect::<Vec<_>>()
        }
        _ => false,
    };
    let receiver = syntax
        .items
        .iter()
        .find_map(|i| match i {
            syn::Item::Struct(s) if s.ident == "ReceivedContainerData" => Some(s),
            _ => None,
        })
        .context("actual resource fields")?;
    let field = |name: &str| {
        receiver
            .fields
            .iter()
            .find(|f| f.ident.as_ref().is_some_and(|i| i == name))
            .map(|f| f.ty.to_token_stream().to_string())
    };
    let parser = syntax
        .items
        .iter()
        .find_map(|i| match i {
            syn::Item::Struct(s) if s.ident == "PendingContainerData" => Some(s),
            _ => None,
        })
        .context("actual fileless parser")?;
    Ok(extraction.block.to_token_stream().to_string()
        == pure_extraction.to_token_stream().to_string()
        && refusal.block.to_token_stream().to_string()
            == pure_refusal.to_token_stream().to_string()
        && inert
        && borrowed(begin)
        && borrowed(step)
        && borrowed(complete)
        && order
        && field("file").as_deref() == Some("File")
        && field("reading").as_deref() == Some("Option < Box < PendingContainerData > >")
        && !parser
            .fields
            .iter()
            .any(|f| f.ident.as_ref().is_some_and(|i| i == "file"))
        && code.matches("Box :: new").count() == 1
        && step
            .block
            .to_token_stream()
            .to_string()
            .matches(". step_data (& self . file)")
            .count()
            == 1
        && complete
            .block
            .to_token_stream()
            .to_string()
            .matches(". check_complete_data (& self . file)")
            .count()
            == 1
        && extraction_code.contains("ValidatedContainerData { owner : self }")
        && extraction_code.contains("Err (self)")
        && [
            code,
            step.block.to_token_stream().to_string(),
            complete.block.to_token_stream().to_string(),
            extraction_code,
        ]
        .iter()
        .all(|s| {
            ![". take (", "close (", "drop (", "clone (", "dispose ("]
                .iter()
                .any(|forbidden| s.contains(forbidden))
        }))
}

#[test]
fn actual_received_constructor_and_completion_cannot_drop_a_file_before_independent_posts()
-> Result<()> {
    use quote::ToTokens;
    let source = include_str!("../container_reader.rs");
    assert!(installed_receiver_guard(source)?);
    let normal = syn::parse_file(source)?.to_token_stream().to_string();
    for (old, new) in [
        (
            "Self { file , reading : None",
            "Self { file : foreign , reading : None",
        ),
        ("let file = & self . file", "let file = & foreign"),
        (
            "self . reading = Some (Box :: new (PendingContainerData",
            "drop (Box :: new (PendingContainerData",
        ),
        (". check_file (& self . file)", ". check_file (& foreign)"),
        (". step_data (& self . file)", ". step_data (& foreign)"),
        (
            ". check_complete_data (& self . file)",
            ". check_complete_data (& foreign)",
        ),
        (
            "ValidatedContainerData { owner : self }",
            "ValidatedContainerData { owner : other }",
        ),
        ("Err (self)", "panic ! ()"),
    ] {
        assert_eq!(normal.matches(old).count(), 1, "actual target {old}");
        assert!(
            !installed_receiver_guard(&normal.replacen(old, new, 1))?,
            "mutant {old}"
        );
    }
    let parsed = syn::parse_file(source)?;
    let extraction=parsed.items.iter().filter_map(|i|match i {syn::Item::Impl(i) if matches!(&*i.self_ty,syn::Type::Path(p) if p.path.is_ident("ReceivedContainerData"))=>Some(i),_=>None}).flat_map(|i|i.items.iter()).find_map(|i|match i{syn::ImplItem::Fn(f) if f.sig.ident=="into_validated_data"=>Some(f),_=>None}).context("actual owning extraction")?;
    let target = extraction.block.to_token_stream().to_string();
    assert_eq!(normal.matches(&target).count(), 1);
    for extra in [
        "let _extra=Box::new(0_u8);",
        "let _extra=self.file.metadata()?;",
    ] {
        let mut changed = extraction.block.clone();
        changed.stmts.insert(0, syn::parse_str(extra)?);
        assert!(!installed_receiver_guard(&normal.replacen(
            &target,
            &changed.to_token_stream().to_string(),
            1
        ))?);
    }
    Ok(())
}
