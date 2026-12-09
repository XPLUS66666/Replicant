//! Objective-C and Swift metadata of a dyld shared cache image, parsed by
//! [`crate::objc`] and [`crate::swift`] over slid cache memory.
//!
//! A cache image's data pointers are slide-info encodings, not loader
//! fixups, so [`DyldPointers`] answers the parsers' pointer reads through
//! the cache's slide info (observed encodings, decoded targets at slide
//! zero, with arm64e authentication fields). Cache method lists with direct
//! selectors name their selectors from the cache's relative method selector
//! base, so the view carries that base and a copy of the selector strings it
//! points into, which live outside the image.

use crate::{
    dyld_reader::DyldFiles,
    dyld_slide::PointerKind,
    image::Image,
    macho_meta::{MAX_SECTION_BYTES, MachoMeta, MetaSection, PointerSource, PtrAuth, PtrRead},
    macho_meta_query::ImageMetadata,
    objc, swift,
};

/// Bytes of the shared selector strings copied when no section names them.
const SELECTOR_WINDOW: u64 = 16 << 20;
/// Largest load command area read.
const MAX_COMMAND_BYTES: usize = 1 << 20;

/// Pointer reads of a cache image through the cache's slide info.
pub struct DyldPointers<'a> {
    pub files: &'a DyldFiles,
}

impl PointerSource for DyldPointers<'_> {
    fn read_ptr(&self, address: u64) -> PtrRead {
        let read = match self.files.pointer_at(address) {
            Ok(read) => read,
            Err(error) => {
                return PtrRead::Failed {
                    reason: format!("{error:#}"),
                };
            }
        };
        if let Some(issue) = &read.issue
            && read.target.is_none()
        {
            return PtrRead::Failed {
                reason: format!("slide info page is not decoded: {issue}"),
            };
        }
        let target = read.target.unwrap_or(read.raw);
        if target == 0 {
            return PtrRead::Null;
        }
        let auth = match read.kind {
            Some(PointerKind::Auth {
                key,
                diversity,
                address_diversity,
            }) => Some(PtrAuth {
                key: match key {
                    "ia" => 0,
                    "ib" => 1,
                    "da" => 2,
                    _ => 3,
                },
                diversity,
                address_diversity,
            }),
            _ => None,
        };
        PtrRead::Target {
            address: target,
            auth,
        }
    }

    fn describe(&self) -> &'static str {
        "dyld shared cache slide info"
    }
}

/// The metadata of a cache-aware dyld view, or `None` for other images.
pub fn read_image(image: &Image) -> Option<Result<Option<ImageMetadata>, String>> {
    let view = image.dyld_cache_view()?;
    Some(read(&view.files, &view.layout).map(Some))
}

/// Parse the ObjC and Swift metadata of one cache image.
pub fn read(
    files: &DyldFiles,
    layout: &crate::dyld_macho::ImageLayout,
) -> Result<ImageMetadata, String> {
    let error = |error: anyhow::Error| format!("{error:#}");
    let first = files.read_vm_vec(layout.address, 32).map_err(error)?;
    let commands = u32::from_le_bytes(first[20..24].try_into().unwrap_or([0; 4])) as usize;
    if commands > MAX_COMMAND_BYTES {
        return Err("Mach-O load commands exceed the metadata limit".into());
    }
    let header = files
        .read_vm_vec(layout.address, 32 + commands)
        .map_err(error)?;
    let mut reader = |address: u64, length: usize| files.read_vm_vec(address, length).ok();
    let mut meta = MachoMeta::parse(&header, &mut reader)?;
    if let Ok(Some(optimization)) = files.objc_optimization()
        && let Some(base) = optimization.relative_method_selector_base
    {
        meta.relative_selector_base = Some(base);
        if meta.section_at(base).is_none()
            && let Some(section) = selector_strings(files, base)
        {
            meta.sections.push(section);
        }
    }
    let pointers = DyldPointers { files };
    let objc = objc::parse(&meta, &pointers);
    let swift = swift::parse(&meta, &pointers);
    Ok(ImageMetadata { meta, objc, swift })
}

/// A copy of the shared selector strings at `base`: the section of the
/// image holding them, or a bounded window of their mapping.
fn selector_strings(files: &DyldFiles, base: u64) -> Option<MetaSection> {
    let (segment, name, start, end) = match files
        .image_for_address(base)
        .ok()
        .flatten()
        .and_then(|index| files.layout(index).ok())
        .and_then(|layout| layout.section_at(base).cloned())
    {
        Some(section) if section.size <= MAX_SECTION_BYTES => (
            section.segment,
            section.name,
            section.address,
            section.address + section.size,
        ),
        _ => {
            let (_, mapping) = files.mapping(base)?;
            let end = (mapping.address + mapping.size).min(base + SELECTOR_WINDOW);
            (
                "__CACHE".to_owned(),
                "__objc_methname".to_owned(),
                base,
                end,
            )
        }
    };
    let data = files.read_vm_vec(start, (end - start) as usize).ok()?;
    Some(MetaSection {
        segment,
        name,
        address: start,
        size: end - start,
        flags: 0x2,
        data: Some(data),
    })
}
