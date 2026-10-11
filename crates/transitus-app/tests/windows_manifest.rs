//! `transitus.exe` embeds exactly one application manifest that declares Windows 10/11 support
//! (Windows 11 only offers Snap Layouts on the custom title bar's maximize button for such apps)
//! and runs as the invoking user. The manifest is read back from the built exe's `RT_MANIFEST`
//! resource, so a resource that never made it into the image fails here.

#![cfg(windows)]

const GUI: &str = env!("CARGO_BIN_EXE_transitus");

/// `supportedOS` id for Windows 10 and Windows 11.
const WINDOWS_10_AND_11: &str = "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}";
const RT_MANIFEST: u32 = 24;

fn u16_at(image: &[u8], offset: usize) -> usize {
    let bytes = image.get(offset..offset + 2).expect("u16 inside the image");
    usize::from(u16::from_le_bytes(bytes.try_into().expect("2 bytes")))
}

fn u32_at(image: &[u8], offset: usize) -> usize {
    let bytes = image.get(offset..offset + 4).expect("u32 inside the image");
    u32::from_le_bytes(bytes.try_into().expect("4 bytes")) as usize
}

/// Reads PE resources: maps a relative virtual address to a file offset through the section
/// table and walks the `type -> name -> language` resource directory tree.
struct Resources<'a> {
    image: &'a [u8],
    sections: Vec<(usize, usize, usize)>,
    root: usize,
}

impl<'a> Resources<'a> {
    fn new(image: &'a [u8]) -> Self {
        let pe = u32_at(image, 0x3c);
        assert_eq!(&image[pe..pe + 4], b"PE\0\0", "not a PE image");
        let file_header = pe + 4;
        let section_count = u16_at(image, file_header + 2);
        let optional_size = u16_at(image, file_header + 16);
        let optional = file_header + 20;
        // PE32+ keeps the data directories 16 bytes further into the optional header.
        let directories = optional
            + if u16_at(image, optional) == 0x20b {
                112
            } else {
                96
            };
        let resource_rva = u32_at(image, directories + 2 * 8);

        let sections = (0..section_count)
            .map(|index| {
                let header = optional + optional_size + index * 40;
                // virtual size, virtual address, pointer to raw data
                (
                    u32_at(image, header + 8),
                    u32_at(image, header + 12),
                    u32_at(image, header + 20),
                )
            })
            .collect();
        let mut resources = Self {
            image,
            sections,
            root: 0,
        };
        resources.root = resources.file_offset(resource_rva);
        resources
    }

    fn file_offset(&self, rva: usize) -> usize {
        let (_, address, raw) = self
            .sections
            .iter()
            .copied()
            .find(|(size, address, _)| (*address..*address + size).contains(&rva))
            .expect("an rva inside a section");
        raw + rva - address
    }

    /// The `(id, offset)` pairs of a directory; the offset is relative to the resource root and
    /// has the high bit set for a subdirectory.
    fn entries(&self, directory: usize) -> Vec<(u32, usize)> {
        let at = self.root + directory;
        let count = u16_at(self.image, at + 12) + u16_at(self.image, at + 14);
        (0..count)
            .map(|index| {
                let entry = at + 16 + index * 8;
                (
                    u32_at(self.image, entry) as u32,
                    u32_at(self.image, entry + 4),
                )
            })
            .collect()
    }

    /// Every `RT_MANIFEST` resource as text, one per name and language.
    fn manifests(&self) -> Vec<String> {
        let subdirectory = |offset: usize| offset & 0x7fff_ffff;
        let mut found = Vec::new();
        for (kind, offset) in self.entries(0) {
            if kind != RT_MANIFEST {
                continue;
            }
            for (_, by_name) in self.entries(subdirectory(offset)) {
                for (_, by_language) in self.entries(subdirectory(by_name)) {
                    let data = self.root + by_language;
                    let rva = u32_at(self.image, data);
                    let size = u32_at(self.image, data + 4);
                    let start = self.file_offset(rva);
                    let bytes = self.image.get(start..start + size).expect("manifest bytes");
                    found.push(String::from_utf8_lossy(bytes).into_owned());
                }
            }
        }
        found
    }
}

fn embedded_manifest() -> String {
    let image = std::fs::read(GUI).expect("the built binary");
    let mut manifests = Resources::new(&image).manifests();
    assert_eq!(
        manifests.len(),
        1,
        "exactly one RT_MANIFEST resource (a second one means the linker also added a manifest)"
    );
    manifests.remove(0)
}

#[test]
fn the_binary_embeds_one_manifest_declaring_windows_10_and_11_support() {
    let manifest = embedded_manifest();

    assert!(
        manifest.contains(&format!("<supportedOS Id=\"{WINDOWS_10_AND_11}\"/>")),
        "{manifest}"
    );
}

#[test]
fn the_manifest_runs_as_the_invoking_user_and_leaves_dpi_awareness_to_winit() {
    let manifest = embedded_manifest();

    assert!(
        manifest.contains("requestedExecutionLevel level=\"asInvoker\""),
        "{manifest}"
    );
    assert!(!manifest.to_lowercase().contains("dpiaware"), "{manifest}");
}
