//! Kernelcache layers on synthetic collections whose bytes are written by
//! `kernel_fixture.rs`. Every expected value comes from the fixture's own
//! layout constants (the public formats), not from zword output.

mod kernel_fixture;

use std::fs;
use std::path::{Path, PathBuf};

use kernel_fixture::*;
use zword::kernel_query::{self, QueryOptions, View};
use zword::kernel_symbols::{self, Confidence, NameSource};
use zword::kernelcache::{Kernelcache, Layout, PointerProvenance, Status};
use zword::store;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "zword-kernelcache-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    fn store(&self) -> PathBuf {
        self.0.join("store")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn names_at<'a>(analysis: &'a kernel_symbols::KernelAnalysis, address: u64) -> Vec<&'a str> {
    analysis
        .names_in(address, address + 1)
        .map(|name| name.name.as_str())
        .collect()
}

fn open(path: &Path) -> Kernelcache {
    Kernelcache::open(path).expect("synthetic kernelcache opens")
}

#[cfg(unix)]
#[test]
fn pinned_kernelcache_select_uses_admitted_bytes_after_path_swap() {
    use std::os::unix::fs::symlink;

    let scratch = Scratch::new("pinned-select-swap");
    let imports = scratch.0.join("imports");
    fs::create_dir(&imports).unwrap();
    let original = prelinked_kernelcache();
    let source = imports.join("kc");
    fs::write(&source, &original).unwrap();
    let outside = scratch.write("outside-kc", &fileset_kernelcache());
    let canonical = source.canonicalize().unwrap();
    let root = imports.canonicalize().unwrap();
    let pinned = store::pin_input_under_root(&canonical, &root, &scratch.store(), 1 << 20).unwrap();
    fs::rename(&source, imports.join("saved-kc")).unwrap();
    symlink(&outside, &source).unwrap();
    let (id, _) = kernel_query::kext_binary_id_from_pinned_path(
        &scratch.store(),
        pinned.path(),
        &canonical,
        OLD_KEXT_ID,
        1 << 20,
    )
    .unwrap();
    assert_eq!(
        fs::read(store::open_snapshot(&scratch.store(), &id).unwrap()).unwrap(),
        original
    );
}

#[test]
fn fileset_layout_kexts_and_chained_pointers() {
    let scratch = Scratch::new("fileset");
    let path = scratch.write("kc", &fileset_kernelcache());
    let cache = open(&path);
    assert_eq!(cache.layout, Layout::Fileset);
    assert_eq!(cache.architecture(), "arm64e");
    assert_eq!(cache.status, Status::Complete, "{:?}", cache.warnings);
    let ids: Vec<&str> = cache
        .images
        .iter()
        .map(|image| image.bundle_id.as_str())
        .collect();
    assert_eq!(ids, ["com.apple.kernel", KEXT_ID]);
    let kext = cache.image_by_bundle(KEXT_ID).unwrap();
    assert_eq!(kext.load_address, Some(va(KEXT_HEADER)));
    assert_eq!(kext.version.as_deref(), Some("1.0"));
    assert_eq!(kext.kmod_info, Some(va(KMOD_INFO)));
    assert_eq!(kext.fileset_ordinal, Some(1));
    // The image that owns kext code is the kext, not the enclosing segment.
    assert_eq!(cache.image_for(va(KEXT_INIT)).unwrap().bundle_id, KEXT_ID);
    assert_eq!(
        cache.image_for(va(KERNEL_INIT)).unwrap().bundle_id,
        "com.apple.kernel"
    );
    // A plain kernel-cache pointer: offset from the collection base.
    let read = cache.read_pointer(va(SYSENT)).unwrap();
    assert_eq!(read.provenance, PointerProvenance::ChainedFixup);
    assert_eq!(read.target, Some(va(SYSCALL_HANDLERS)));
    assert!(read.auth.is_none());
    // An authenticated vtable entry keeps key, diversity and addrDiv.
    let read = cache
        .read_pointer(va(VTABLE_IOSERVICE + 16 + 3 * 8))
        .unwrap();
    assert_eq!(read.target, Some(va(F_START_IOSERVICE)));
    let auth = read.auth.unwrap();
    assert_eq!(
        (auth.key, auth.diversity, auth.address_diversity),
        (0, discriminator(MANGLED_START), true)
    );
    // Data that is not on a chain is not a pointer.
    let read = cache.read_pointer(va(SYSENT + 16)).unwrap();
    assert_eq!(read.provenance, PointerProvenance::NotAFixup);
    assert_eq!(read.target, None);
}

/// The kernel slot index and the general loader-fixup decoder of
/// `macho_fixups` (an independent implementation of fixup-chains.h) agree
/// on every slot of the collection: location, target and authentication.
#[test]
fn kernel_fixups_agree_with_the_loader_fixup_decoder() {
    let scratch = Scratch::new("fixups-agree");
    let bytes = fileset_kernelcache();
    let path = scratch.write("kc", &bytes);
    let cache = open(&path);
    let table = zword::macho_fixups::decode_bytes(&bytes);
    assert_eq!(table.pointer_formats, [8]);
    assert_eq!(Some(table.fixups.len()), cache.fixup_slot_count());
    for fixup in &table.fixups {
        let read = cache.read_pointer(fixup.location).unwrap();
        assert_eq!(read.provenance, PointerProvenance::ChainedFixup);
        assert_eq!(
            read.target,
            fixup.static_value(),
            "slot 0x{:x}",
            fixup.location
        );
        assert_eq!(
            read.auth,
            fixup.auth.map(zword::thread_starts::AuthInfo::from),
            "slot 0x{:x}",
            fixup.location
        );
    }
}

#[test]
fn sysent_mach_traps_mig_and_kmod_are_named() {
    let scratch = Scratch::new("tables");
    let path = scratch.write("kc", &fileset_kernelcache());
    let cache = open(&path);
    let analysis = kernel_symbols::analyze(&cache);

    let sysent = analysis.syscalls.as_ref().expect("sysent located");
    assert_eq!(sysent.address, va(SYSENT));
    assert_eq!(sysent.entry_size, 24);
    assert_eq!(sysent.count, SYSCALL_COUNT);
    assert_eq!(sysent.reserved_handler, Some(va(ENOSYS)));
    assert_eq!(sysent.entries[3].arg_count, 3);
    // syscalls.master: 3 read, 59 execve, 197 mmap.
    assert_eq!(names_at(&analysis, va(SYSCALL_HANDLERS + 3 * 4)), ["_read"]);
    assert_eq!(
        names_at(&analysis, va(SYSCALL_HANDLERS + 59 * 4)),
        ["_execve"]
    );
    assert_eq!(
        names_at(&analysis, va(SYSCALL_HANDLERS + 197 * 4)),
        ["_mmap"]
    );
    assert_eq!(names_at(&analysis, va(ENOSYS)), ["_enosys"]);
    let read = analysis.name_at(va(SYSCALL_HANDLERS + 3 * 4)).unwrap();
    assert_eq!(read.source, NameSource::Sysent);
    assert_eq!(read.confidence, Confidence::InferredHigh);

    let traps = analysis
        .mach_traps
        .as_ref()
        .expect("mach_trap_table located");
    assert_eq!(traps.address, va(MACH_TRAPS));
    assert_eq!(traps.count, 128);
    assert_eq!(traps.invalid_handler, va(KERN_INVALID));
    // syscall_sw.c: 31 mach_msg_trap, 100 iokit_user_client_trap.
    assert_eq!(
        names_at(&analysis, va(TRAP_HANDLERS + 31 * 4)),
        ["_mach_msg_trap"]
    );
    assert_eq!(
        names_at(&analysis, va(TRAP_HANDLERS + 100 * 4)),
        ["_iokit_user_client_trap"]
    );

    assert_eq!(analysis.mig.len(), 2);
    let vm = analysis.mig.iter().find(|mig| mig.start == 4800).unwrap();
    assert_eq!(vm.address, va(MIG_VM_SUBSYSTEM));
    assert_eq!(vm.name.as_deref(), Some("mach_vm"));
    assert_eq!(vm.layout, "compact");
    assert_eq!(vm.routines.len(), MIG_VM_ROUTINES as usize);
    assert_eq!(vm.routines[2].stub, None);
    // mach_vm.defs: routine 11 is mach_vm_map.
    assert_eq!(
        names_at(&analysis, va(MIG_VM_STUBS + 11 * 4)),
        ["__Xmach_vm_map"]
    );
    let mig = analysis.mig.iter().find(|mig| mig.start == 3200).unwrap();
    assert_eq!(mig.address, va(MIG_SUBSYSTEM));
    assert_eq!((mig.start, mig.end), (3200, 3200 + MIG_ROUTINES));
    assert_eq!(mig.name.as_deref(), Some("mach_port"));
    assert_eq!(mig.layout, "classic");
    // mach_port.defs: routine 4 is mach_port_allocate.
    assert_eq!(
        names_at(&analysis, va(MIG_STUBS + 4 * 4)),
        ["__Xmach_port_allocate"]
    );
    assert_eq!(names_at(&analysis, va(MIG_SERVER)), ["_mach_port_server"]);

    let kmod = analysis
        .kexts
        .iter()
        .find(|entry| entry.bundle_id == KEXT_ID)
        .unwrap();
    assert_eq!(kmod.start, Some(va(KMOD_START)));
    assert_eq!(kmod.stop, Some(va(KMOD_STOP)));
    assert_eq!(kmod.name.as_deref(), Some(KEXT_ID));
    let start = analysis.name_at(va(KMOD_START)).unwrap();
    assert_eq!(start.name, format!("{KEXT_ID}::kmod_start"));
    assert_eq!(start.confidence, Confidence::Observed);
    assert_eq!(start.image.as_deref(), Some(KEXT_ID));
}

/// syscalls.master binds number 0 to `nosys`: its handler is named `_nosys`,
/// never `_syscall`, and a handler shared by two numbers (a configured-out
/// call) takes neither number's name.
#[test]
fn sysent_entry_zero_is_nosys_and_shared_handlers_stay_unnamed() {
    let scratch = Scratch::new("nosys");
    let mut bytes = fileset_kernelcache();
    // Point sysent[216] (open_dprotected_np) at sysent[0]'s handler: in a
    // DYLD_CHAINED_PTR_64_KERNEL_CACHE slot the target is bits 0..=29, an
    // offset from the collection base (== file offset in this fixture).
    let at = (SYSENT + 216 * 24) as usize;
    let raw = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let patched = (raw & !0x3fff_ffff) | SYSCALL_HANDLERS;
    bytes[at..at + 8].copy_from_slice(&patched.to_le_bytes());
    let path = scratch.write("kc", &bytes);
    let cache = open(&path);
    let analysis = kernel_symbols::analyze(&cache);
    let sysent = analysis.syscalls.as_ref().expect("sysent located");
    assert_eq!(sysent.entries[216].handler, va(SYSCALL_HANDLERS));
    assert_eq!(names_at(&analysis, va(SYSCALL_HANDLERS)), ["_nosys"]);
    // The unpatched fixture also names entry 0's own handler `_nosys`.
    let plain = scratch.write("kc-plain", &fileset_kernelcache());
    let analysis = kernel_symbols::analyze(&open(&plain));
    assert_eq!(names_at(&analysis, va(SYSCALL_HANDLERS)), ["_nosys"]);
    assert_eq!(
        names_at(&analysis, va(SYSCALL_HANDLERS + 216 * 4)),
        ["_open_dprotected_np"]
    );
}

#[test]
fn iokit_classes_vtables_and_cross_kext_stub() {
    let scratch = Scratch::new("iokit");
    let path = scratch.write("kc", &fileset_kernelcache());
    let cache = open(&path);
    let analysis = kernel_symbols::analyze(&cache);
    assert_eq!(analysis.metaclass_constructor, Some(va(METACLASS_CTOR)));
    let class = |name: &str| {
        analysis
            .classes
            .iter()
            .find(|class| class.name == name)
            .unwrap_or_else(|| panic!("class {name} found"))
    };
    let osobject = class("OSObject");
    assert_eq!(osobject.metaclass, va(META_OSOBJECT));
    assert_eq!(osobject.superclass, None);
    assert_eq!(osobject.size, 0x10);
    let ioservice = class("IOService");
    assert_eq!(ioservice.superclass.as_deref(), Some("OSObject"));
    assert_eq!(ioservice.size, 0x88);
    assert_eq!(ioservice.get_meta_class, Some(va(GETMETA_IOSERVICE)));
    assert_eq!(ioservice.vtable, Some(va(VTABLE_IOSERVICE + 16)));
    // The kext's class reaches the constructor through its stub and gets
    // its superclass metaclass through a GOT slot.
    let driver = class("MyDriver");
    assert_eq!(driver.superclass.as_deref(), Some("IOService"));
    assert_eq!(driver.size, 0x100);
    assert_eq!(driver.image.as_deref(), Some(KEXT_ID));
    assert_eq!(driver.vtable, Some(va(VTABLE_DRIVER + 16)));
    let driver_index = analysis
        .classes
        .iter()
        .position(|class| class.name == "MyDriver")
        .unwrap();
    let methods = analysis.vtable_methods(driver_index, 64);
    assert_eq!(driver.slot_count, 4);
    // Only the introduced or overridden slots are stored.
    assert_eq!(driver.methods.len(), 2);
    let slots: Vec<(&str, bool)> = methods
        .iter()
        .map(|method| (method.name.as_str(), method.inherited))
        .collect();
    assert_eq!(
        slots,
        [
            ("free", true),
            ("getMetaClass", false),
            ("init", true),
            ("start", false)
        ]
    );
    assert_eq!(
        methods[3].discriminator_match.as_deref(),
        Some(MANGLED_START)
    );
    // Each function is named once, by the class that introduces it.
    assert_eq!(names_at(&analysis, va(F_FREE)), ["OSObject::free"]);
    assert_eq!(
        names_at(&analysis, va(F_START_IOSERVICE)),
        ["IOService::start"]
    );
    assert_eq!(names_at(&analysis, va(F_START_DRIVER)), ["MyDriver::start"]);
    assert_eq!(
        names_at(&analysis, va(GETMETA_DRIVER)),
        ["MyDriver::getMetaClass"]
    );
    assert_eq!(
        analysis.name_at(va(META_DRIVER)).unwrap().name,
        "MyDriver::gMetaClass"
    );
    // The kext's stub reads as its kernel target.
    assert_eq!(
        names_at(&analysis, va(KEXT_STUB)),
        ["com.apple.kernel!__ZN11OSMetaClassC2EPKcPKS_j"]
    );
    // The panic format names its function, at low confidence only.
    let panic_name = analysis.name_at(va(PANIC_SITE)).unwrap();
    assert_eq!(panic_name.name, "vm_object_lock_fail");
    assert_eq!(panic_name.confidence, Confidence::InferredLow);
    assert_eq!(panic_name.source, NameSource::PanicString);

    // Callers of the constructor: two direct kernel calls and one kext call
    // through its stub.
    let callers = kernel_symbols::callers(&cache, va(METACLASS_CTOR), 64);
    let via_stub: Vec<_> = callers.iter().filter(|row| row.2.is_some()).collect();
    assert_eq!(callers.len(), 3, "{callers:x?}");
    assert_eq!(via_stub.len(), 1);
    assert_eq!(via_stub[0].2, Some(va(KEXT_STUB)));
    assert_eq!(cache.image_for(via_stub[0].0).unwrap().bundle_id, KEXT_ID);
}

#[test]
fn prelinked_threaded_kernel_resolves_rebases_and_kexts() {
    let scratch = Scratch::new("prelinked");
    let path = scratch.write("kc", &prelinked_kernelcache());
    let cache = open(&path);
    assert_eq!(cache.layout, Layout::Prelinked);
    let ids: Vec<&str> = cache
        .images
        .iter()
        .map(|image| image.bundle_id.as_str())
        .collect();
    // The codeless kext has no executable and is not an image.
    assert_eq!(ids, ["com.apple.kernel", OLD_KEXT_ID]);
    let kext = cache.image_by_bundle(OLD_KEXT_ID).unwrap();
    assert_eq!(kext.version.as_deref(), Some("2.5"));
    assert_eq!(kext.load_address, Some(OLD_BASE + OLD_PRELINK_TEXT));
    assert_eq!(kext.prelink_executable_size, Some(0x2000));
    // Plain threaded rebase: the unslid target.
    let read = cache.read_pointer(OLD_BASE + OLD_DATA).unwrap();
    assert_eq!(read.provenance, PointerProvenance::ThreadedRebase);
    assert_eq!(read.target, Some(OLD_BASE + OLD_CODE));
    // Authenticated: header + offset, key IA, diversity 0x1001, addrDiv.
    let read = cache.read_pointer(OLD_BASE + OLD_DATA + 24).unwrap();
    assert_eq!(read.target, Some(OLD_BASE + OLD_CODE + 4));
    let auth = read.auth.unwrap();
    assert_eq!(
        (auth.key, auth.diversity, auth.address_diversity),
        (0, 0x1001, true)
    );
    let analysis = kernel_symbols::analyze(&cache);
    let sysent = analysis.syscalls.as_ref().unwrap();
    assert_eq!(sysent.address, OLD_BASE + OLD_DATA);
    assert_eq!(sysent.count, SYSCALL_COUNT);
    assert_eq!(names_at(&analysis, OLD_BASE + OLD_CODE + 4 * 4), ["_write"]);
    let kmod = &analysis.kexts[0];
    assert_eq!(kmod.start, Some(OLD_BASE + OLD_PRELINK_TEXT + 0x1000));
}

#[test]
fn im4p_lzfse_and_complzss_open_the_same_collection() {
    let scratch = Scratch::new("im4p");
    let plain = fileset_kernelcache();
    let mut lzfse = Vec::new();
    lzfse_rust::encode_bytes(&plain, &mut lzfse).unwrap();
    let wrapped_lzfse = scratch.write("kc.lzfse.im4p", &im4p(&lzfse, Some(plain.len())));
    let wrapped_lzss = scratch.write("kc.lzss.im4p", &im4p(&complzss(&plain), None));
    let store = scratch.store();
    for path in [&wrapped_lzfse, &wrapped_lzss] {
        let opened = kernel_query::open(&store, path).unwrap();
        assert!(opened.img4.is_some());
        assert_eq!(fs::read(&opened.raw_path).unwrap(), plain);
        assert_eq!(opened.cache.images.len(), 2);
    }
    // A second open reuses the decoded child.
    let again = kernel_query::open(&store, &wrapped_lzfse).unwrap();
    assert_eq!(again.img4.unwrap()["reused"], true);
}

#[test]
fn im4p_decode_record_does_not_alias_a_changed_middle() -> anyhow::Result<()> {
    let scratch = Scratch::new("im4p-decode-middle");
    let mut plain = fileset_kernelcache();
    plain.resize(3 * 1024 * 1024, 0xa5);
    let wrapper = im4p(&complzss(&plain), None);
    assert!(wrapper.len() > 2 * 1024 * 1024 + 1);
    let input = scratch.write("large-kernel.im4p", &wrapper);
    let store = scratch.store();
    let first = kernel_query::open(&store, &input)?;
    assert_eq!(fs::read(&first.raw_path)?, plain);

    let mut changed = wrapper.clone();
    changed[wrapper.len() / 2] ^= 1;
    assert_eq!(&changed[..1 << 20], &wrapper[..1 << 20]);
    assert_eq!(
        &changed[changed.len() - (1 << 20)..],
        &wrapper[wrapper.len() - (1 << 20)..]
    );
    fs::write(&input, changed)?;
    // The changed compressed payload may fail its checksum. It must never
    // return the earlier decoded kernel with `reused: true`.
    if let Ok(second) = kernel_query::open(&store, &input) {
        assert_eq!(second.img4.unwrap()["reused"], false);
    }
    Ok(())
}

#[test]
fn im4p_legacy_record_without_a_verified_child_is_redecoded() -> anyhow::Result<()> {
    let scratch = Scratch::new("im4p-legacy-record");
    let plain = fileset_kernelcache();
    let input = scratch.write("kernel.im4p", &im4p(&complzss(&plain), None));
    let store = scratch.store();
    let first = kernel_query::open(&store, &input)?;
    assert_eq!(fs::read(&first.raw_path)?, plain);

    let record_path = store
        .join("kernel-inputs")
        .join(format!("{}.json", store::hash_file(&input)?));
    let mut record: serde_json::Value = serde_json::from_slice(&fs::read(&record_path)?)?;
    record.as_object_mut().unwrap().remove("snapshot_id");
    let wrong = scratch.write("wrong-decoded", &vec![0xff; plain.len()]);
    record["raw_path"] = serde_json::json!(wrong.display().to_string());
    fs::write(&record_path, serde_json::to_vec(&record)?)?;

    let second = kernel_query::open(&store, &input)?;
    assert_eq!(second.img4.unwrap()["reused"], false);
    assert_eq!(fs::read(&second.raw_path)?, plain);
    Ok(())
}

#[test]
fn queries_page_and_filter_by_kext() {
    let scratch = Scratch::new("query");
    let path = scratch.write("kc", &fileset_kernelcache());
    let store = scratch.store();
    let options = |kext: Option<&str>, query: Option<&str>| QueryOptions {
        kext: kext.map(str::to_owned),
        query: query.map(str::to_owned),
        address: None,
        offset: 0,
        limit: Some(8),
    };
    let result = kernel_query::query(&store, &path, View::Syscalls, &options(None, None)).unwrap();
    assert_eq!(result["result"]["count"], SYSCALL_COUNT);
    assert_eq!(result["result"]["page"]["returned"], 8);
    assert_eq!(result["result"]["page"]["next_offset"], 8);
    let result =
        kernel_query::query(&store, &path, View::Classes, &options(Some(KEXT_ID), None)).unwrap();
    let rows = result["result"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["name"], "MyDriver");
    // The second query reads the saved analysis.
    assert_eq!(result["analysis_reused"], true);
    let result = kernel_query::query(
        &store,
        &path,
        View::Find,
        &options(None, Some("_mach_msg_trap")),
    )
    .unwrap();
    assert_eq!(result["result"]["exact"], true);
    assert_eq!(
        result["result"]["page"]["rows"][0]["address"],
        format!("0x{:x}", va(TRAP_HANDLERS + 31 * 4))
    );
    let result = kernel_query::query(
        &store,
        &path,
        View::Callers,
        &options(Some(KEXT_ID), Some(&format!("0x{:x}", va(METACLASS_CTOR)))),
    )
    .unwrap();
    let rows = result["result"]["page"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["via_stub"], format!("0x{:x}", va(KEXT_STUB)));
    assert!(
        kernel_query::query(&store, &path, View::Kexts, &options(Some("no.such"), None)).is_err()
    );
}

#[test]
fn kext_selection_feeds_one_call_analysis() {
    let scratch = Scratch::new("onecall");
    let path = scratch.write("kc", &fileset_kernelcache());
    let store = scratch.store();
    let (binary_id, view) = kernel_query::kext_binary_id(&store, &path, KEXT_ID, 1 << 30).unwrap();
    assert_eq!(binary_id.len(), 64);
    assert_eq!(view["fileset_view"]["ordinal"], 1);
    // The kext's sweep is durable and resumable through the generic sweep.
    let mut events = Vec::new();
    let options = kernel_query::SweepOptions {
        kexts: vec![KEXT_ID.to_owned()],
        workers: Some(1),
        max_input_bytes: 1 << 30,
        ..Default::default()
    };
    let result = kernel_query::sweep_all(&store, &path, &options, &mut |row| {
        events.push(row.status.clone())
    })
    .unwrap();
    assert_eq!(result["images"], 1);
    assert_eq!(result["kexts"][0]["bundle_id"], KEXT_ID);
    assert!(result["candidates"].as_u64().unwrap() >= 1);
    assert_eq!(result["pending"], 0);
    // Running again only reads the saved state back.
    let again = kernel_query::sweep_all(&store, &path, &options, &mut |_| {}).unwrap();
    assert_eq!(again["complete"], result["complete"]);
}

#[test]
fn wrapped_kext_reuses_the_verified_decoded_snapshot() -> anyhow::Result<()> {
    let scratch = Scratch::new("direct-im4p");
    let raw = fileset_kernelcache();
    let mut compressed = Vec::new();
    lzfse_rust::encode_bytes(&raw, &mut compressed)?;
    let input = scratch.write("kernel.im4p", &im4p(&compressed, Some(raw.len())));
    let raw_input = scratch.write("raw-kernel", &raw);
    let max = raw.len() as u64;

    let expected = kernel_query::kext_binary_id(&scratch.0.join("raw"), &raw_input, KEXT_ID, max)?;
    let store = scratch.store();
    let decoded = kernel_query::kext_binary_id(&store, &input, KEXT_ID, max)?;
    assert_eq!(expected.0, decoded.0);
    let parent = decoded.1["collection_binary_id"].as_str().unwrap();
    let saved = zword::store::open_snapshot(&store, parent)?;
    assert_eq!(fs::read(&saved)?, raw);
    assert!(!store.join("objects").join(parent).is_file());
    let opened = kernel_query::open(&store, &input)?;
    assert_eq!(opened.raw_path.canonicalize()?, saved.canonicalize()?);
    assert_eq!(opened.img4.unwrap()["reused"], true);
    let reopened = kernel_query::kext_binary_id(&store, &input, KEXT_ID, max)?;
    assert_eq!(reopened.0, decoded.0);
    assert!(kernel_query::kext_binary_id(&store, &input, KEXT_ID, max - 1).is_err());

    let legacy = scratch.0.join("legacy");
    let prior = kernel_query::open(&legacy, &input)?;
    assert!(prior.raw_path.is_file());
    assert_eq!(
        kernel_query::kext_binary_id(&legacy, &input, KEXT_ID, max)?.0,
        decoded.0
    );
    Ok(())
}

/// The kernel member opens although its LC_UNIXTHREAD pc lies outside the
/// collection, and its function index carries the kernelcache names with
/// their confidence and source.
#[test]
fn kernel_member_index_carries_inferred_names() {
    let scratch = Scratch::new("kernel-index");
    let path = scratch.write("kc", &fileset_kernelcache());
    let store = scratch.store();
    let (binary_id, _) =
        kernel_query::kext_binary_id(&store, &path, "com.apple.kernel", 1 << 30).unwrap();
    let snapshot = zword::store::open_snapshot(&store, &binary_id).unwrap();
    let zword::lookup::OpenedImage::Image(image) = zword::lookup::open_image(&snapshot, |path| {
        zword::native_view::ImageSource::resolve_in_store(&store, path)
    })
    .unwrap() else {
        panic!("kernel member is a native image");
    };
    assert_eq!(image.info.entry, None);
    let index = zword::function_index::build(&store, &binary_id, &snapshot, &image).unwrap();
    let names = index.names_exact("_mach_msg_trap");
    assert_eq!(names.len(), 1);
    let name = index.name(names.start);
    assert_eq!(name.address, va(TRAP_HANDLERS + 31 * 4));
    // Confidence and source are kept apart from the detail (demangled
    // text), which name queries match.
    assert_eq!(name.detail, None);
    assert_eq!(name.inferred_from, Some("inferred_high; mach_trap_table"));
    for (contains, text) in [
        (false, "inferred_high; mach_trap_table"),
        (true, "; mach_trap_table"),
        (true, "inferred_high"),
    ] {
        let query = zword::function_index::NameQuery {
            text: text.to_owned(),
            contains,
            ignore_case: false,
        };
        assert!(
            index.search(&query).is_empty(),
            "{text:?} matches a name's provenance"
        );
    }
    assert!(index.at_entry(va(TRAP_HANDLERS + 31 * 4)).is_some());
    // Names of the kext are not in the kernel's index.
    assert!(index.names_exact("MyDriver::start").is_empty());
}

#[test]
fn hostile_kernelcache_mutations_fail_explicitly() {
    let scratch = Scratch::new("hostile");
    let good = fileset_kernelcache();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..96 {
        let mut bytes = good.clone();
        match round % 4 {
            // Truncation anywhere.
            0 => bytes.truncate((next() % bytes.len() as u64) as usize),
            // Corrupt load commands.
            1 => {
                for _ in 0..8 {
                    let at = 32 + (next() % 0x600) as usize;
                    bytes[at] = next() as u8;
                }
            }
            // Corrupt the fixup chains and their starts.
            2 => {
                for _ in 0..16 {
                    let at = (LINKEDIT + next() % 0x80) as usize;
                    bytes[at] = next() as u8;
                    let at = (DATA_CONST + next() % 0x10000) as usize;
                    bytes[at] = next() as u8;
                }
            }
            // Corrupt the plist.
            _ => {
                for _ in 0..16 {
                    let at = (PRELINK_INFO + next() % 0x300) as usize;
                    bytes[at] = next() as u8;
                }
            }
        }
        let path = scratch.write("mutated", &bytes);
        if let Ok(cache) = Kernelcache::open(&path) {
            let analysis = kernel_symbols::analyze(&cache);
            assert!(analysis.names.len() < 1 << 20);
        }
    }
}

#[test]
fn a_panic_name_printed_by_two_functions_names_neither() {
    // A copy of the panic-site function 0x40 bytes later, in the same page
    // (so its ADRP/ADD pairs still address the same strings) with its BL
    // re-encoded: two functions now print `vm_object_lock_fail`, as an
    // inlined helper's panic does in each function it was inlined into.
    // The name says which helper panicked, not which function holds the
    // call, so neither function is named from it.
    const COPY: u64 = PANIC_SITE + 0x40;
    let mut bytes = fileset_kernelcache();
    let site = PANIC_SITE as usize;
    let words: Vec<u32> = bytes[site..site + 8 * 4]
        .chunks_exact(4)
        .map(|word| u32::from_le_bytes(word.try_into().unwrap()))
        .collect();
    assert_eq!(words[7], RETAB, "the panic-site function is eight words");
    assert!(
        bytes[COPY as usize..COPY as usize + 0x20]
            .iter()
            .all(|&byte| byte == 0)
    );
    for (index, word) in words.iter().enumerate() {
        let pc = COPY + index as u64 * 4;
        let word = if index == 6 {
            bl(va(pc), va(PANIC))
        } else {
            *word
        };
        bytes[pc as usize..pc as usize + 4].copy_from_slice(&word.to_le_bytes());
    }
    let scratch = Scratch::new("shared-panic");
    let path = scratch.write("kc", &bytes);
    let analysis = kernel_symbols::analyze(&open(&path));
    for function in [PANIC_SITE, COPY] {
        assert!(
            !names_at(&analysis, va(function)).contains(&"vm_object_lock_fail"),
            "{function:#x}: {:?}",
            names_at(&analysis, va(function))
        );
    }
    assert!(
        !analysis
            .names
            .iter()
            .any(|name| name.source == NameSource::PanicString),
        "no panic-string name is given"
    );
    let part = analysis
        .parts
        .iter()
        .find(|part| part.name == "panic_strings")
        .unwrap();
    assert_eq!(
        part.detail.as_deref(),
        Some("0 low-confidence names; 1 names left out because several functions print them")
    );
}

/// Security review H4: `__PRELINK_TEXT` declaring 2^62 bytes and no prelink
/// plist. The header scan stepped 4 KiB at a time over the declared size
/// (2^50 steps), every address counted as file-backed and read errors were
/// ignored, so `open` never returned. The mapping is now clamped to the
/// file and the scan stops at the first address the file does not hold.
#[test]
fn prelink_text_declaring_more_than_the_file_is_scanned_to_the_file_end() {
    let scratch = Scratch::new("huge-prelink-text");
    let mut bytes = mach_header(
        2,
        &[segment_command(
            "__PRELINK_TEXT",
            BASE,
            1 << 62,
            0,
            1 << 62,
            5,
            &[],
        )],
    );
    bytes.resize(0x8000, 0);
    let path = scratch.write("kc", &bytes);
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let opened = Kernelcache::open(&path).map(|cache| {
            (
                cache.status,
                cache.images.len(),
                cache.file_offset(BASE + 0x7ff0),
                cache.file_offset(BASE + 0x8000),
            )
        });
        let _ = sender.send(opened.map_err(|error| format!("{error:#}")));
    });
    let opened = receiver
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the header scan ends with the file, not with the declared size");
    let (status, images, inside, outside) = opened.expect("opens");
    assert_eq!(status, Status::Partial);
    assert_eq!(images, 1, "only the kernel itself");
    assert_eq!(inside, Some(0x7ff0));
    assert_eq!(outside, None, "an address past the file is not file-backed");
}

/// Security review H9: fileset entries that all name one embedded Mach-O
/// with large load commands. Each image is bounded on its own (16 MiB of
/// commands); the collection had no total, so 16,384 entries retained that
/// many copies of the parsed segments. 48 entries of about 1 MiB here: the
/// images inside the 32 MiB budget are read, the others are listed as
/// failed with the reason, and the collection is partial.
#[test]
fn fileset_entries_sharing_one_large_header_stop_at_the_command_budget() {
    let scratch = Scratch::new("shared-header");
    let embedded_at = 0x10000u64;
    let entries = 48usize;
    let sections: Vec<(&str, u64, u64)> = vec![("__s", BASE, 0); 4096];
    let big_segment = segment_command("__BIG", BASE, 0x1000, 0, 0x1000, 1, &sections);
    let embedded = mach_header(
        0xb,
        &[big_segment.clone(), big_segment.clone(), big_segment],
    );
    let embedded_commands = embedded.len() as u64 - 32;
    assert!(embedded_commands > 900_000);

    let mut commands = vec![segment_command(
        "__TEXT",
        BASE,
        0x200000,
        0,
        0x200000,
        1,
        &[],
    )];
    for index in 0..entries {
        commands.push(fileset_entry(
            &format!("com.example.kext{index}"),
            BASE + embedded_at,
            embedded_at,
        ));
    }
    let mut bytes = mach_header(0xc, &commands);
    assert!(bytes.len() < embedded_at as usize);
    bytes.resize(embedded_at as usize, 0);
    bytes.extend(embedded);
    bytes.resize(0x200000, 0);
    let path = scratch.write("kc", &bytes);

    let cache = open(&path);
    assert_eq!(cache.images.len(), entries, "every entry is listed");
    let read = cache
        .images
        .iter()
        .filter(|image| image.status == Status::Complete)
        .count();
    let expected = ((32u64 << 20) / embedded_commands) as usize;
    assert_eq!(read, expected, "images read inside the 32 MiB budget");
    assert!(read < entries);
    let refused = &cache.images[entries - 1];
    assert_eq!(refused.status, Status::Failed);
    assert!(refused.segments.is_empty());
    assert!(
        refused.warnings.iter().any(|w| w.contains("budget")),
        "{:?}",
        refused.warnings
    );
    assert_eq!(cache.status, Status::Partial);
    assert!(
        cache
            .warnings
            .iter()
            .any(|w| w.contains("load commands in total")),
        "{:?}",
        cache.warnings
    );
}
