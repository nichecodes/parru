use crate::{ErrorCode, Result, VfsError};

/// A normalized relative path whose components are arbitrary non-NUL bytes.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub struct BytePath(Vec<Vec<u8>>);

impl BytePath {
    pub fn root() -> Self {
        Self::default()
    }

    pub fn parse(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<Self> {
        if bytes.len() > max_bytes {
            return Err(VfsError::new(ErrorCode::QuotaExceeded, "path is too long"));
        }
        if bytes.contains(&0) {
            return Err(VfsError::new(ErrorCode::InvalidInput, "path contains NUL"));
        }

        let mut components = Vec::new();
        for component in bytes.split(|byte| *byte == b'/') {
            if component.is_empty() || component == b"." {
                continue;
            }
            if component == b".." {
                if components.pop().is_none() {
                    return Err(VfsError::new(
                        ErrorCode::AccessDenied,
                        "parent traversal escapes a rooted capability",
                    ));
                }
                continue;
            }
            components.push(component.to_vec());
            if components.len() > max_depth {
                return Err(VfsError::new(
                    ErrorCode::QuotaExceeded,
                    "path has too many components",
                ));
            }
        }
        Ok(Self(components))
    }

    pub fn from_components(components: Vec<Vec<u8>>) -> Result<Self> {
        if components.iter().any(|part| {
            part.is_empty()
                || part == b"."
                || part == b".."
                || part.contains(&0)
                || part.contains(&b'/')
        }) {
            return Err(VfsError::new(
                ErrorCode::InvalidInput,
                "invalid byte-path component",
            ));
        }
        Ok(Self(components))
    }

    pub fn components(&self) -> impl Iterator<Item = &[u8]> {
        self.0.iter().map(Vec::as_slice)
    }

    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn parts(&self) -> &[Vec<u8>] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_relative_parent_components_normalize_without_escape() {
        let path = BytePath::parse(b"alpha/beta/../gamma", 128, 8).expect("normalize path");
        assert_eq!(
            path.components().collect::<Vec<_>>(),
            vec![b"alpha".as_slice(), b"gamma".as_slice()]
        );
        assert_eq!(
            BytePath::parse(b"alpha/../../escape", 128, 8)
                .expect_err("root escape")
                .code(),
            ErrorCode::AccessDenied
        );
    }

    #[test]
    fn parse_rejects_nul_bytes_anywhere_with_invalid_input() {
        for raw in [
            b"\0".as_slice(),
            b"\0abc",
            b"abc\0",
            b"a/b\0c/d",
            b"a/\0/b",
            b"/a/b/c/\0",
        ] {
            assert_eq!(
                BytePath::parse(raw, 256, 16)
                    .expect_err("nul rejected")
                    .code(),
                ErrorCode::InvalidInput,
                "expected InvalidInput for {raw:?}"
            );
        }
    }

    #[test]
    fn parse_rejects_all_root_escape_patterns_with_access_denied() {
        for raw in [
            b"..".as_slice(),
            b"/..",
            b"./..",
            b"///..",
            b"a/../..",
            b"a/b/../../../c",
            b"a/../b/../../x",
            b"../a/b",
        ] {
            assert_eq!(
                BytePath::parse(raw, 256, 16)
                    .expect_err("escape denied")
                    .code(),
                ErrorCode::AccessDenied,
                "expected AccessDenied for {raw:?}"
            );
        }
    }

    #[test]
    fn parse_enforces_exact_max_bytes_and_max_depth_quotas() {
        // Exact byte length limit succeeds; +1 fails QuotaExceeded.
        assert!(BytePath::parse(b"abcd", 4, 8).is_ok());
        assert_eq!(
            BytePath::parse(b"abcde", 4, 8)
                .expect_err("oversize")
                .code(),
            ErrorCode::QuotaExceeded
        );
        // Leading/redundant slashes still count toward raw byte length quota.
        assert_eq!(
            BytePath::parse(b"/////a", 5, 8)
                .expect_err("slash oversize")
                .code(),
            ErrorCode::QuotaExceeded
        );

        // Exact depth limit succeeds; +1 fails QuotaExceeded.
        let p3 = BytePath::parse(b"a/b/c", 64, 3).expect("depth 3");
        assert_eq!(p3.components().count(), 3);
        assert_eq!(
            BytePath::parse(b"a/b/c/d", 64, 3)
                .expect_err("depth 4")
                .code(),
            ErrorCode::QuotaExceeded
        );
        // Intermediate peak depth exceeding max_depth before `..` still fails closed.
        assert_eq!(
            BytePath::parse(b"a/b/..", 64, 1)
                .expect_err("peak depth 2 > 1")
                .code(),
            ErrorCode::QuotaExceeded
        );
        // Dots do not consume depth budget.
        assert_eq!(
            BytePath::parse(b"./a/./b/.", 64, 2)
                .expect("dots ignored")
                .components()
                .collect::<Vec<_>>(),
            vec![b"a".as_slice(), b"b".as_slice()]
        );
    }

    #[test]
    fn parse_normalizes_slashes_dots_and_preserves_non_utf8_binary_bytes() {
        assert!(BytePath::parse(b"", 64, 8).unwrap().is_root());
        assert!(BytePath::parse(b"/", 64, 8).unwrap().is_root());
        assert!(BytePath::parse(b"///././/.", 64, 8).unwrap().is_root());
        assert!(BytePath::parse(b"a/..", 64, 8).unwrap().is_root());

        let bin = BytePath::parse(b"//raw/\xff\xfe/./skip/../blob\x80.bin/", 128, 8)
            .expect("binary path");
        assert!(!bin.is_root());
        assert_eq!(
            bin.components().collect::<Vec<_>>(),
            vec![
                b"raw".as_slice(),
                b"\xff\xfe".as_slice(),
                b"blob\x80.bin".as_slice()
            ]
        );
    }

    #[test]
    fn from_components_rejects_invalid_parts_and_accepts_edge_valid_names() {
        for bad in [
            vec![b"".to_vec()],
            vec![b".".to_vec()],
            vec![b"..".to_vec()],
            vec![b"ok".to_vec(), b"has/slash".to_vec()],
            vec![b"ok".to_vec(), b"has\0nul".to_vec()],
        ] {
            assert_eq!(
                BytePath::from_components(bad)
                    .expect_err("invalid component")
                    .code(),
                ErrorCode::InvalidInput
            );
        }

        // Triple dots, dot-prefixed hidden files, and embedded `..` in filenames are valid.
        let valid =
            BytePath::from_components(vec![b"...".to_vec(), b".hidden".to_vec(), b"a..b".to_vec()])
                .expect("valid edge names");
        assert_eq!(
            valid.components().collect::<Vec<_>>(),
            vec![b"...".as_slice(), b".hidden".as_slice(), b"a..b".as_slice()]
        );
    }

    #[test]
    fn canonical_render_parse_and_decode_idempotence_property() {
        use crate::patchfs::{decode_byte_path, encode_byte_path};

        let mut seed: u64 = 0xB47E_9A74_C0AF;
        let mut next_u64 = || {
            seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        // Root roundtrips cleanly.
        let root = BytePath::root();
        assert_eq!(encode_byte_path(&root), b"");
        assert_eq!(decode_byte_path(&[]).unwrap(), root);
        assert_eq!(
            BytePath::parse(&encode_byte_path(&root), 64, 8).unwrap(),
            root
        );

        for _ in 0..200 {
            let depth = (next_u64() % 6) as usize;
            let mut comps = Vec::with_capacity(depth);
            for _ in 0..depth {
                let len = ((next_u64() % 8) + 1) as usize;
                let mut part = Vec::with_capacity(len);
                for _ in 0..len {
                    let mut b = (next_u64() & 0xFF) as u8;
                    if b == 0 || b == b'/' {
                        b = b'_';
                    }
                    part.push(b);
                }
                if part == b"." || part == b".." {
                    part.push(b'x');
                }
                comps.push(part);
            }
            let path = BytePath::from_components(comps).expect("generated path");
            let rendered = encode_byte_path(&path);
            let parsed = BytePath::parse(&rendered, 4096, 64).expect("re-parse");
            let decoded = decode_byte_path(&rendered).expect("decode");
            assert_eq!(parsed, path);
            assert_eq!(decoded, path);
            // Second render is bit-identical (strict idempotence).
            assert_eq!(encode_byte_path(&parsed), rendered);
        }
    }

    #[test]
    fn prefix_matching_has_zero_sibling_prefix_confusion() {
        use crate::patchfs::path_matches_prefix;

        let root = BytePath::root();
        let foo = BytePath::parse(b"foo", 64, 8).unwrap();
        let foo_bar = BytePath::parse(b"foo/bar", 64, 8).unwrap();
        let foo_bar_baz = BytePath::parse(b"foo/bar/baz", 64, 8).unwrap();
        let foo2 = BytePath::parse(b"foo2", 64, 8).unwrap();
        let foo2_bar = BytePath::parse(b"foo2/bar", 64, 8).unwrap();
        let foo_bar2 = BytePath::parse(b"foo/bar2", 64, 8).unwrap();

        assert!(path_matches_prefix(&root, &root));
        assert!(path_matches_prefix(&foo, &root));
        assert!(path_matches_prefix(&foo_bar, &root));
        assert!(path_matches_prefix(&foo, &foo));
        assert!(path_matches_prefix(&foo_bar, &foo));
        assert!(path_matches_prefix(&foo_bar_baz, &foo));
        assert!(path_matches_prefix(&foo_bar_baz, &foo_bar));

        // Zero sibling-prefix confusion!
        assert!(!path_matches_prefix(&foo2, &foo));
        assert!(!path_matches_prefix(&foo2_bar, &foo));
        assert!(!path_matches_prefix(&foo_bar2, &foo_bar));
        assert!(!path_matches_prefix(&foo, &foo_bar));
        assert!(!path_matches_prefix(&root, &foo));
    }

    #[test]
    fn mount_confinement_and_safe_rebase_roundtrip() {
        use crate::patchfs::{PatchErrorCode, path_matches_prefix, rebase_byte_path};

        let mount = BytePath::parse(b"mnt/tenant_a", 128, 8).unwrap();
        let new_mount = BytePath::parse(b"archive/2026/tenant_a", 128, 8).unwrap();
        let file = BytePath::parse(b"mnt/tenant_a/data/model.bin", 128, 8).unwrap();
        let sibling = BytePath::parse(b"mnt/tenant_a2/data/model.bin", 128, 8).unwrap();

        // Rebase inside mount -> confined inside new_mount.
        let rebased = rebase_byte_path(&file, &mount, &new_mount).expect("rebase");
        assert!(path_matches_prefix(&rebased, &new_mount));
        assert_eq!(
            rebased,
            BytePath::parse(b"archive/2026/tenant_a/data/model.bin", 128, 8).unwrap()
        );
        // Inverse rebase recovers original path identically.
        assert_eq!(
            rebase_byte_path(&rebased, &new_mount, &mount).unwrap(),
            file
        );

        // Rebasing mount root itself yields exact new_mount; rebasing to root strips mount prefix.
        assert_eq!(
            rebase_byte_path(&mount, &mount, &new_mount).unwrap(),
            new_mount
        );
        assert_eq!(
            rebase_byte_path(&file, &mount, &BytePath::root()).unwrap(),
            BytePath::parse(b"data/model.bin", 128, 8).unwrap()
        );

        // Sibling outside mount fails closed with InvalidInput.
        assert_eq!(
            rebase_byte_path(&sibling, &mount, &new_mount)
                .expect_err("sibling outside mount")
                .code(),
            PatchErrorCode::InvalidInput
        );
    }

    #[test]
    fn parent_byte_path_converges_to_root_monotonically() {
        use crate::patchfs::parent_byte_path;

        let mut cur = BytePath::parse(b"a/b/c/d", 64, 8).unwrap();
        assert_eq!(cur.components().count(), 4);
        for expected_depth in [3usize, 2, 1, 0, 0] {
            cur = parent_byte_path(&cur);
            assert_eq!(cur.components().count(), expected_depth);
        }
        assert!(cur.is_root());
    }
}
