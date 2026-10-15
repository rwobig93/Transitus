//! Reads resources back out of a built Windows executable; shared by the tests of `transitus.exe`
//! and `transitus-cli.exe` (the cli test includes this file with `#[path]`), so a resource that
//! never made it into the image fails there.

pub const RT_VERSION: u32 = 16;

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
pub struct Resources<'a> {
    image: &'a [u8],
    sections: Vec<(usize, usize, usize)>,
    root: usize,
}

impl<'a> Resources<'a> {
    pub fn new(image: &'a [u8]) -> Self {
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

    /// The bytes of every resource of a type, one per name and language.
    pub fn data(&self, resource_type: u32) -> Vec<&'a [u8]> {
        let subdirectory = |offset: usize| offset & 0x7fff_ffff;
        let mut found = Vec::new();
        for (kind, offset) in self.entries(0) {
            if kind != resource_type {
                continue;
            }
            for (_, by_name) in self.entries(subdirectory(offset)) {
                for (_, by_language) in self.entries(subdirectory(by_name)) {
                    let data = self.root + by_language;
                    let rva = u32_at(self.image, data);
                    let size = u32_at(self.image, data + 4);
                    let start = self.file_offset(rva);
                    found.push(self.image.get(start..start + size).expect("resource bytes"));
                }
            }
        }
        found
    }
}

/// The `VS_VERSIONINFO` resource of an executable.
pub struct VersionResource<'a>(&'a [u8]);

impl<'a> VersionResource<'a> {
    /// The only version resource of the image.
    pub fn of(resources: &Resources<'a>) -> Self {
        let mut versions = resources.data(RT_VERSION);
        assert_eq!(versions.len(), 1, "exactly one RT_VERSION resource");
        Self(versions.remove(0))
    }

    /// The fixed file info: `(FILEVERSION, PRODUCTVERSION)` as `MAJOR << 48 | MINOR << 32 |
    /// PATCH << 16 | BUILD`.
    pub fn fixed_versions(&self) -> (u64, u64) {
        let signature = 0xfeef_04bd_u32.to_le_bytes();
        let start = self
            .0
            .windows(4)
            .position(|window| window == signature)
            .expect("a VS_FIXEDFILEINFO");
        let pair = |offset: usize| {
            let most = u32_at(self.0, start + offset) as u64;
            let least = u32_at(self.0, start + offset + 4) as u64;
            most << 32 | least
        };
        (pair(8), pair(16))
    }

    /// The value of a string table entry such as `ProductVersion`.
    pub fn string(&self, key: &str) -> String {
        let key_units: Vec<u8> = key
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        let key_start = self
            .0
            .windows(key_units.len())
            .position(|window| window == key_units)
            .unwrap_or_else(|| panic!("no `{key}` string in the version resource"));
        // A string's value starts on the next 4-byte boundary after its key.
        let mut offset = (key_start + key_units.len()).next_multiple_of(4);
        let mut units = Vec::new();
        while u16_at(self.0, offset) != 0 {
            units.push(u16_at(self.0, offset) as u16);
            offset += 2;
        }
        String::from_utf16(&units).expect("a UTF-16 value")
    }
}

impl VersionResource<'_> {
    /// Asserts the resource carries the release version transitus-core stamped, as numbers
    /// (the build word is 0) and as the full text.
    pub fn assert_stamped(&self) {
        let version = transitus_core::build_info::release_version();
        let expected = version.major << 48 | version.minor << 32 | version.patch << 16;
        assert_eq!(self.fixed_versions(), (expected, expected));
        let text = transitus_core::build_info::RELEASE_VERSION_TEXT;
        assert_eq!(self.string("FileVersion"), text);
        assert_eq!(self.string("ProductVersion"), text);
    }
}
