// SPDX-License-Identifier: GPL-2.0-only
//! Minimal vmlinux BTF reader: extracts private kernel struct offsets used by
//! the zero-width path guard. `struct nameidata` and `struct dentry` carry
//! `__randomize_layout`, so hardcoded offsets cannot be trusted on randomized
//! kernels; the kernel only uses the natural layout when RANDSTRUCT is off.
use std::fs;
use std::io;

pub const BTF_PATH: &str = "/sys/kernel/btf/vmlinux";
pub const LAYOUT_VERSION: u32 = 2;

const BTF_MAGIC: u16 = 0xeb9f;
const BTF_KIND_STRUCT: u32 = 4;
const BTF_KIND_UNION: u32 = 5;
const BTF_KIND_TYPEDEF: u32 = 8;
const BTF_KIND_VOLATILE: u32 = 9;
const BTF_KIND_CONST: u32 = 10;
const BTF_KIND_RESTRICT: u32 = 11;
const BTF_KIND_TYPE_TAG: u32 = 18;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub version: u32,
    pub nameidata_dentry_off: u32,
    pub nameidata_flags_off: u32,
    pub dentry_parent_off: u32,
    pub nameidata_path_off: u32,
}

struct PathRec {
    id: u32,
    dentry_off: Option<u32>,
}

struct NameidataRec {
    path_type: Option<u32>,
    path_off: Option<u32>,
    flags_off: Option<u32>,
}

struct DentryRec {
    parent_off: Option<u32>,
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn u16_at(data: &[u8], off: usize) -> Option<u16> {
    let bytes = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_ne_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], off: usize) -> Option<u32> {
    let bytes = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn name_eq(strings: &[u8], off: u32, expected: &[u8]) -> bool {
    let off = off as usize;
    if off >= strings.len() {
        return false;
    }
    let rest = &strings[off..];
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    &rest[..end] == expected
}

pub fn load_layout() -> io::Result<Layout> {
    let data = fs::read(BTF_PATH)?;
    parse_layout(&data)
}

/// Parse a vmlinux BTF blob into the field offsets consumed by the kernel.
pub fn parse_layout(data: &[u8]) -> io::Result<Layout> {
    if u16_at(data, 0).ok_or_else(|| invalid("btf header truncated"))? != BTF_MAGIC {
        return Err(invalid("btf magic mismatch"));
    }
    let hdr_len = u32_at(data, 4).ok_or_else(|| invalid("btf header truncated"))? as usize;
    let type_off = u32_at(data, 8).ok_or_else(|| invalid("btf header truncated"))? as usize;
    let type_len = u32_at(data, 12).ok_or_else(|| invalid("btf header truncated"))? as usize;
    let str_off = u32_at(data, 16).ok_or_else(|| invalid("btf header truncated"))? as usize;
    let str_len = u32_at(data, 20).ok_or_else(|| invalid("btf header truncated"))? as usize;
    if hdr_len < 24 {
        return Err(invalid("btf header too small"));
    }
    let types_start = hdr_len
        .checked_add(type_off)
        .ok_or_else(|| invalid("btf type offset overflow"))?;
    let types_end = types_start
        .checked_add(type_len)
        .ok_or_else(|| invalid("btf type length overflow"))?;
    let strings_start = hdr_len
        .checked_add(str_off)
        .ok_or_else(|| invalid("btf string offset overflow"))?;
    let strings_end = strings_start
        .checked_add(str_len)
        .ok_or_else(|| invalid("btf string length overflow"))?;
    if types_end > data.len() || strings_end > data.len() {
        return Err(invalid("btf section out of bounds"));
    }
    let strings = &data[strings_start..strings_end];

    let mut paths: Vec<PathRec> = Vec::new();
    let mut nameidata: Vec<NameidataRec> = Vec::new();
    let mut dentries: Vec<DentryRec> = Vec::new();
    // Index 0 is reserved for the implicit void type id.
    let mut modifiers: Vec<u32> = vec![0];
    let mut pos = types_start;

    while pos < types_end {
        let rec_end = pos
            .checked_add(12)
            .ok_or_else(|| invalid("btf type overflow"))?;
        if rec_end > types_end {
            return Err(invalid("btf type record truncated"));
        }
        let name_off = u32_at(data, pos).unwrap();
        let info = u32_at(data, pos + 4).unwrap();
        let size_type = u32_at(data, pos + 8).unwrap();
        let kind = (info >> 24) & 0x1f;
        let vlen = (info & 0xffff) as usize;
        let kflag = (info >> 31) != 0;
        let payload = rec_end;

        let extra = match kind {
            1 => 4,  // INT
            2 => 0,  // PTR
            3 => 12, // ARRAY
            4 | 5 => 12usize
                .checked_mul(vlen)
                .ok_or_else(|| invalid("btf vlen overflow"))?,
            6 => 8usize
                .checked_mul(vlen)
                .ok_or_else(|| invalid("btf vlen overflow"))?,
            7 => 0, // FWD
            BTF_KIND_TYPEDEF | BTF_KIND_VOLATILE | BTF_KIND_CONST | BTF_KIND_RESTRICT
            | BTF_KIND_TYPE_TAG | 12 => 0, // modifiers, FUNC
            13 => 8usize
                .checked_mul(vlen)
                .ok_or_else(|| invalid("btf vlen overflow"))?,
            14 => 4, // VAR
            15 => 12usize
                .checked_mul(vlen)
                .ok_or_else(|| invalid("btf vlen overflow"))?,
            16 => 0, // FLOAT
            17 => 4, // DECL_TAG
            19 => 12usize
                .checked_mul(vlen)
                .ok_or_else(|| invalid("btf vlen overflow"))?,
            _ => return Err(invalid("unknown btf kind")),
        };
        let next = payload
            .checked_add(extra)
            .ok_or_else(|| invalid("btf payload overflow"))?;
        if next > types_end {
            return Err(invalid("btf payload out of bounds"));
        }

        let type_id = modifiers.len() as u32;
        let mod_ref = if kind == BTF_KIND_TYPEDEF
            || kind == BTF_KIND_VOLATILE
            || kind == BTF_KIND_CONST
            || kind == BTF_KIND_RESTRICT
            || kind == BTF_KIND_TYPE_TAG
        {
            size_type
        } else {
            0
        };
        modifiers.push(mod_ref);

        if kind == BTF_KIND_STRUCT || kind == BTF_KIND_UNION {
            let mut path = PathRec {
                id: type_id,
                dentry_off: None,
            };
            let mut nd = NameidataRec {
                path_type: None,
                path_off: None,
                flags_off: None,
            };
            let mut dentry = DentryRec { parent_off: None };
            let is_path = name_eq(strings, name_off, b"path");
            let is_nameidata = name_eq(strings, name_off, b"nameidata");
            let is_dentry = name_eq(strings, name_off, b"dentry");
            if is_path || is_nameidata || is_dentry {
                for i in 0..vlen {
                    let m = payload + i * 12;
                    let m_name = u32_at(data, m).unwrap();
                    let m_type = u32_at(data, m + 4).unwrap();
                    let m_off = u32_at(data, m + 8).unwrap();
                    let bit_off = if kflag { m_off & 0x00ff_ffff } else { m_off };
                    let byte_off = bit_off / 8;
                    if is_path && name_eq(strings, m_name, b"dentry") {
                        path.dentry_off = Some(byte_off);
                    } else if is_nameidata && name_eq(strings, m_name, b"path") {
                        nd.path_type = Some(m_type);
                        nd.path_off = Some(byte_off);
                    } else if is_nameidata && name_eq(strings, m_name, b"flags") {
                        nd.flags_off = Some(byte_off);
                    } else if is_dentry && name_eq(strings, m_name, b"d_parent") {
                        dentry.parent_off = Some(byte_off);
                    }
                }
                if is_path {
                    paths.push(path);
                } else if is_nameidata {
                    nameidata.push(nd);
                } else {
                    dentries.push(dentry);
                }
            }
        }
        pos = next;
    }

    let resolve_struct = |mut id: u32| -> u32 {
        for _ in 0..16 {
            match modifiers.get(id as usize).copied() {
                Some(0) => break,
                Some(next) => id = next,
                None => break,
            }
        }
        id
    };

    let nd = nameidata
        .iter()
        .find(|n| n.path_type.is_some() && n.path_off.is_some() && n.flags_off.is_some())
        .ok_or_else(|| invalid("struct nameidata fields not found in btf"))?;
    let path_type = resolve_struct(nd.path_type.unwrap());
    let path = paths
        .iter()
        .find(|p| p.id == path_type && p.dentry_off.is_some())
        .or_else(|| {
            let mut with_dentry = paths.iter().filter(|p| p.dentry_off.is_some());
            let first = with_dentry.next()?;
            if with_dentry.next().is_none() {
                Some(first)
            } else {
                None
            }
        })
        .ok_or_else(|| invalid("struct path.dentry not found in btf"))?;
    let dentry = dentries
        .iter()
        .find(|d| d.parent_off.is_some())
        .ok_or_else(|| invalid("struct dentry.d_parent not found in btf"))?;

    let nd_dentry_off = nd
        .path_off
        .unwrap()
        .checked_add(path.dentry_off.unwrap())
        .ok_or_else(|| invalid("nameidata dentry offset overflow"))?;
    Ok(Layout {
        version: LAYOUT_VERSION,
        nameidata_dentry_off: nd_dentry_off,
        nameidata_flags_off: nd.flags_off.unwrap(),
        dentry_parent_off: dentry.parent_off.unwrap(),
        nameidata_path_off: nd.path_off.unwrap(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn add_str(strings: &mut Vec<u8>, s: &str) -> u32 {
        let off = strings.len() as u32;
        strings.extend_from_slice(s.as_bytes());
        strings.push(0);
        off
    }

    fn struct_rec(name: u32, members: &[(u32, u32, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        let info = (BTF_KIND_STRUCT << 24) | members.len() as u32;
        out.extend_from_slice(&name.to_ne_bytes());
        out.extend_from_slice(&info.to_ne_bytes());
        out.extend_from_slice(&64u32.to_ne_bytes());
        for &(m_name, m_type, bit_off) in members {
            out.extend_from_slice(&m_name.to_ne_bytes());
            out.extend_from_slice(&m_type.to_ne_bytes());
            out.extend_from_slice(&bit_off.to_ne_bytes());
        }
        out
    }

    fn modifier_rec(kind: u32, name: u32, target: u32) -> Vec<u8> {
        let mut out = Vec::new();
        let info = kind << 24;
        out.extend_from_slice(&name.to_ne_bytes());
        out.extend_from_slice(&info.to_ne_bytes());
        out.extend_from_slice(&target.to_ne_bytes());
        out
    }

    fn synth(include_dentry: bool) -> Vec<u8> {
        let mut strings = vec![0u8];
        let s_path = add_str(&mut strings, "path");
        let s_dentry = add_str(&mut strings, "dentry");
        let s_nd = add_str(&mut strings, "nameidata");
        let s_flags = add_str(&mut strings, "flags");
        let s_parent = add_str(&mut strings, "d_parent");
        let s_alias = add_str(&mut strings, "alias_path");
        let mut types = Vec::new();
        // type 1: struct path
        types.extend_from_slice(&struct_rec(s_path, &[(0, 2, 0), (s_dentry, 3, 8 * 8)]));
        // type 2: typedef nameidata_path -> struct path (resolved via modifiers)
        types.extend_from_slice(&modifier_rec(BTF_KIND_TYPEDEF, s_alias, 1));
        // type 3: struct nameidata { path at 0x10; flags at 0x38 }
        types.extend_from_slice(&struct_rec(
            s_nd,
            &[(s_path, 2, 0x10 * 8), (s_flags, 0, 0x38 * 8)],
        ));
        // type 4: struct dentry { d_parent at 0x20 }
        if include_dentry {
            types.extend_from_slice(&struct_rec(s_dentry, &[(s_parent, 0, 0x20 * 8)]));
        }
        let mut out = Vec::new();
        let mut header = Vec::new();
        header.extend_from_slice(&BTF_MAGIC.to_ne_bytes());
        header.push(1);
        header.push(0);
        header.extend_from_slice(&24u32.to_ne_bytes());
        header.extend_from_slice(&0u32.to_ne_bytes());
        header.extend_from_slice(&(types.len() as u32).to_ne_bytes());
        header.extend_from_slice(&(types.len() as u32).to_ne_bytes());
        header.extend_from_slice(&(strings.len() as u32).to_ne_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(&types);
        out.extend_from_slice(&strings);
        out
    }

    #[test]
    fn parses_nameidata_path_and_flags_offsets() {
        let layout = parse_layout(&synth(true)).unwrap();
        assert_eq!(
            layout,
            Layout {
                version: LAYOUT_VERSION,
                nameidata_dentry_off: 0x10 + 8,
                nameidata_flags_off: 0x38,
                dentry_parent_off: 0x20,
                nameidata_path_off: 0x10,
            }
        );
    }

    #[test]
    fn rejects_missing_dentry_struct() {
        let err = parse_layout(&synth(false)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn rejects_bad_magic_and_truncated_data() {
        assert!(parse_layout(b"short").is_err());
        let mut data = synth(true);
        data[0] ^= 0xff;
        assert!(parse_layout(&data).is_err());
    }
}
