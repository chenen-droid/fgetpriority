// SPDX-License-Identifier: GPL-2.0-only
//! Minimal vmlinux BTF reader: extracts private kernel struct offsets used by
//! the zero-width path guard and the runtime task/cred/mm/signal ABI used by
//! the kernel hooks. `struct nameidata` and `struct dentry` carry
//! `__randomize_layout`, so hardcoded offsets cannot be trusted on randomized
//! kernels; the kernel only uses the natural layout when RANDSTRUCT is off.
use std::fs;
use std::io;

pub const BTF_PATH: &str = "/sys/kernel/btf/vmlinux";
pub const LAYOUT_VERSION: u32 = 2;
pub const ABI_VERSION: u32 = 1;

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

/// Read the vmlinux BTF blob once; `parse_layout_and_abi` extracts both the
/// zero-width layout and the runtime ABI offsets in one pass over the types.
pub fn load_blob() -> io::Result<Vec<u8>> {
    fs::read(BTF_PATH)
}

/// Runtime task/cred/mm/signal field offsets consumed by the kernel hooks
/// (wire layout shared with kernel/fgp_policy_uapi.h `struct fgp_abi`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Abi {
    pub version: u32,
    pub task_cred_off: u32,
    pub cred_uid_off: u32,
    pub cred_fsuid_off: u32,
    pub task_real_parent_off: u32,
    pub task_mm_off: u32,
    pub mm_arg_start_off: u32,
    pub mm_arg_end_off: u32,
    pub task_tasks_off: u32,
    pub task_thread_node_off: u32,
    pub task_signal_off: u32,
    pub signal_thread_head_off: u32,
    pub task_flags_off: u32,
    pub task_pid_off: u32,
    pub task_tgid_off: u32,
    pub task_comm_off: u32,
    pub task_size: u32,
    pub cred_size: u32,
    pub mm_size: u32,
    pub signal_size: u32,
}

struct StructRec {
    id: u32,
    name_off: u32,
    size: u32,
    fields: Vec<(u32, u32, u32)>, // name_off, type id, byte offset
}

fn resolve_type_id(modifiers: &[u32], mut id: u32) -> u32 {
    for _ in 0..16 {
        match modifiers.get(id as usize).copied() {
            Some(0) | None => break,
            Some(next) => id = next,
        }
    }
    id
}

fn same_name(strings: &[u8], a: u32, b: u32) -> bool {
    if a == b {
        return true;
    }
    let tail = |off: u32| -> Option<&[u8]> {
        let rest = strings.get(off as usize..)?;
        let end = rest.iter().position(|&c| c == 0)?;
        Some(&rest[..end])
    };
    matches!((tail(a), tail(b)), (Some(x), Some(y)) if x == y)
}

fn find_struct<'a>(
    structs: &'a [StructRec],
    strings: &[u8],
    name: &[u8],
) -> io::Result<&'a StructRec> {
    let mut found = structs
        .iter()
        .filter(|rec| rec.size > 0 && !rec.fields.is_empty())
        .filter(|rec| name_eq(strings, rec.name_off, name));
    let first = found
        .next()
        .ok_or_else(|| invalid("required btf struct not found"))?;
    for other in found {
        let same = other.size == first.size
            && other.fields.len() == first.fields.len()
            && first.fields.iter().zip(other.fields.iter()).all(|(a, b)| {
                a.2 == b.2 && same_name(strings, a.0, b.0)
            });
        if !same {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "required btf struct {} has conflicting definitions",
                    String::from_utf8_lossy(name)
                ),
            ));
        }
    }
    Ok(first)
}

fn empty_name(strings: &[u8], off: u32) -> bool {
    strings.get(off as usize) == Some(&0)
}

fn field_lookup(
    structs: &[StructRec],
    strings: &[u8],
    modifiers: &[u32],
    rec: &StructRec,
    name: &[u8],
    depth: u32,
) -> Option<(u32, u32)> {
    if depth > 8 {
        return None;
    }
    if let Some((m_type, m_off)) = rec
        .fields
        .iter()
        .find(|(m_name, _, _)| name_eq(strings, *m_name, name))
        .map(|(_, m_type, m_off)| (*m_type, *m_off))
    {
        return Some((m_type, m_off));
    }
    // Fields can be nested in anonymous structs/unions (e.g. mm_struct's
    // leading anonymous block); flatten them while adding member offsets.
    for (m_name, m_type, m_off) in &rec.fields {
        if !empty_name(strings, *m_name) {
            continue;
        }
        let target = resolve_type_id(modifiers, *m_type);
        let Some(child) = structs.iter().find(|rec| rec.id == target) else {
            continue;
        };
        if let Some((child_type, child_off)) =
            field_lookup(structs, strings, modifiers, child, name, depth + 1)
        {
            return Some((child_type, m_off.checked_add(child_off)?));
        }
    }
    None
}

fn struct_field(
    structs: &[StructRec],
    strings: &[u8],
    modifiers: &[u32],
    rec: &StructRec,
    name: &[u8],
) -> io::Result<(u32, u32)> {
    field_lookup(structs, strings, modifiers, rec, name, 0).ok_or_else(|| {
        let struct_name = strings
            .get(rec.name_off as usize..)
            .and_then(|rest| rest.iter().position(|&c| c == 0).map(|end| &rest[..end]))
            .map(String::from_utf8_lossy)
            .unwrap_or_default();
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "required btf field {}.{} not found",
                struct_name,
                String::from_utf8_lossy(name)
            ),
        )
    })
}

fn struct_off(
    structs: &[StructRec],
    strings: &[u8],
    modifiers: &[u32],
    rec: &StructRec,
    name: &[u8],
) -> io::Result<u32> {
    struct_field(structs, strings, modifiers, rec, name).map(|(_, m_off)| m_off)
}

fn nested_off(
    structs: &[StructRec],
    strings: &[u8],
    modifiers: &[u32],
    parent: &StructRec,
    member: &[u8],
    child_field: &[u8],
) -> io::Result<u32> {
    let (m_type, m_off) = struct_field(structs, strings, modifiers, parent, member)?;
    let target = resolve_type_id(modifiers, m_type);
    let rec = structs
        .iter()
        .find(|rec| rec.id == target)
        .ok_or_else(|| invalid("nested btf struct not found"))?;
    let child_off = struct_off(structs, strings, modifiers, rec, child_field)?;
    m_off
        .checked_add(child_off)
        .ok_or_else(|| invalid("btf offset overflow"))
}

struct BtfView<'a> {
    types_start: usize,
    types_end: usize,
    strings: &'a [u8],
}

fn btf_view(data: &[u8]) -> io::Result<BtfView<'_>> {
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
    Ok(BtfView {
        types_start,
        types_end,
        strings: &data[strings_start..strings_end],
    })
}

struct Collected {
    structs: Vec<StructRec>,
    paths: Vec<PathRec>,
    nameidata: Vec<NameidataRec>,
    dentries: Vec<DentryRec>,
    modifiers: Vec<u32>,
}

/// Walk the BTF type table once, collecting every struct definition plus the
/// path/nameidata/dentry shapes needed by both consumers.
fn scan_btf(data: &[u8]) -> io::Result<(BtfView<'_>, Collected)> {
    let view = btf_view(data)?;
    let mut structs: Vec<StructRec> = Vec::new();
    let mut paths: Vec<PathRec> = Vec::new();
    let mut nameidata: Vec<NameidataRec> = Vec::new();
    let mut dentries: Vec<DentryRec> = Vec::new();
    // Index 0 is reserved for the implicit void type id.
    let mut modifiers: Vec<u32> = vec![0];
    let mut pos = view.types_start;

    while pos < view.types_end {
        let rec_end = pos
            .checked_add(12)
            .ok_or_else(|| invalid("btf type overflow"))?;
        if rec_end > view.types_end {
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
        if next > view.types_end {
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
            let is_path = name_eq(view.strings, name_off, b"path");
            let is_nameidata = name_eq(view.strings, name_off, b"nameidata");
            let is_dentry = name_eq(view.strings, name_off, b"dentry");
            let mut fields = Vec::with_capacity(vlen);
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
            for i in 0..vlen {
                let m = payload + i * 12;
                let m_name = u32_at(data, m).unwrap();
                let m_type = u32_at(data, m + 4).unwrap();
                let m_off = u32_at(data, m + 8).unwrap();
                let bit_off = if kflag { m_off & 0x00ff_ffff } else { m_off };
                let byte_off = bit_off / 8;
                fields.push((m_name, m_type, byte_off));
                if is_path && name_eq(view.strings, m_name, b"dentry") {
                    path.dentry_off = Some(byte_off);
                } else if is_nameidata && name_eq(view.strings, m_name, b"path") {
                    nd.path_type = Some(m_type);
                    nd.path_off = Some(byte_off);
                } else if is_nameidata && name_eq(view.strings, m_name, b"flags") {
                    nd.flags_off = Some(byte_off);
                } else if is_dentry && name_eq(view.strings, m_name, b"d_parent") {
                    dentry.parent_off = Some(byte_off);
                }
            }
            if vlen > 0 {
                structs.push(StructRec {
                    id: type_id,
                    name_off,
                    size: size_type,
                    fields,
                });
            }
            if is_path {
                paths.push(path);
            } else if is_nameidata {
                nameidata.push(nd);
            } else if is_dentry {
                dentries.push(dentry);
            }
        }
        pos = next;
    }

    Ok((
        view,
        Collected {
            structs,
            paths,
            nameidata,
            dentries,
            modifiers,
        },
    ))
}

fn extract_abi(view: &BtfView<'_>, c: &Collected) -> io::Result<Abi> {
    let strings = view.strings;
    let structs = &c.structs;
    let modifiers = &c.modifiers;
    let task = find_struct(structs, strings, b"task_struct")?;
    let cred = find_struct(structs, strings, b"cred")?;
    let mm = find_struct(structs, strings, b"mm_struct")?;
    let signal = find_struct(structs, strings, b"signal_struct")?;

    Ok(Abi {
        version: ABI_VERSION,
        task_cred_off: struct_off(structs, strings, modifiers, task, b"cred")?,
        cred_uid_off: struct_off(structs, strings, modifiers, cred, b"uid")?,
        cred_fsuid_off: struct_off(structs, strings, modifiers, cred, b"fsuid")?,
        task_real_parent_off: struct_off(structs, strings, modifiers, task, b"real_parent")?,
        task_mm_off: struct_off(structs, strings, modifiers, task, b"mm")?,
        mm_arg_start_off: struct_off(structs, strings, modifiers, mm, b"arg_start")?,
        mm_arg_end_off: struct_off(structs, strings, modifiers, mm, b"arg_end")?,
        task_tasks_off: struct_off(structs, strings, modifiers, task, b"tasks")?,
        task_thread_node_off: struct_off(structs, strings, modifiers, task, b"thread_node")?,
        task_signal_off: struct_off(structs, strings, modifiers, task, b"signal")?,
        signal_thread_head_off: struct_off(structs, strings, modifiers, signal, b"thread_head")?,
        task_flags_off: nested_off(
            structs,
            strings,
            modifiers,
            task,
            b"thread_info",
            b"flags",
        )?,
        task_pid_off: struct_off(structs, strings, modifiers, task, b"pid")?,
        task_tgid_off: struct_off(structs, strings, modifiers, task, b"tgid")?,
        task_comm_off: struct_off(structs, strings, modifiers, task, b"comm")?,
        task_size: task.size,
        cred_size: cred.size,
        mm_size: mm.size,
        signal_size: signal.size,
    })
}

fn extract_layout(c: &Collected) -> io::Result<Layout> {
    let resolve_struct = |mut id: u32| -> u32 {
        for _ in 0..16 {
            match c.modifiers.get(id as usize).copied() {
                Some(0) => break,
                Some(next) => id = next,
                None => break,
            }
        }
        id
    };

    let nd = c
        .nameidata
        .iter()
        .find(|n| n.path_type.is_some() && n.path_off.is_some() && n.flags_off.is_some())
        .ok_or_else(|| invalid("struct nameidata fields not found in btf"))?;
    let path_type = resolve_struct(nd.path_type.unwrap());
    let path = c
        .paths
        .iter()
        .find(|p| p.id == path_type && p.dentry_off.is_some())
        .or_else(|| {
            let mut with_dentry = c.paths.iter().filter(|p| p.dentry_off.is_some());
            let first = with_dentry.next()?;
            if with_dentry.next().is_none() {
                Some(first)
            } else {
                None
            }
        })
        .ok_or_else(|| invalid("struct path.dentry not found in btf"))?;
    let dentry = c
        .dentries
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

fn parse_both(data: &[u8]) -> io::Result<(io::Result<Layout>, io::Result<Abi>)> {
    let (view, collected) = scan_btf(data)?;
    let layout = extract_layout(&collected);
    let abi = extract_abi(&view, &collected);
    Ok((layout, abi))
}

/// Parse the zero-width layout and runtime ABI offsets from one BTF scan.
/// A failure in either consumer does not discard the other's result.
pub fn parse_layout_and_abi(data: &[u8]) -> (Option<Layout>, Option<Abi>) {
    match parse_both(data) {
        Ok((layout, abi)) => (layout.ok(), abi.ok()),
        Err(_) => (None, None),
    }
}

/// Parse the runtime ABI field offsets from a vmlinux BTF blob.
pub fn parse_abi(data: &[u8]) -> io::Result<Abi> {
    parse_both(data)?.1
}

/// Parse a vmlinux BTF blob into the field offsets consumed by the kernel.
pub fn parse_layout(data: &[u8]) -> io::Result<Layout> {
    parse_both(data)?.0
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

    fn struct_rec_sized(name: u32, size: u32, members: &[(u32, u32, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        let info = (BTF_KIND_STRUCT << 24) | members.len() as u32;
        out.extend_from_slice(&name.to_ne_bytes());
        out.extend_from_slice(&info.to_ne_bytes());
        out.extend_from_slice(&size.to_ne_bytes());
        for &(m_name, m_type, bit_off) in members {
            out.extend_from_slice(&m_name.to_ne_bytes());
            out.extend_from_slice(&m_type.to_ne_bytes());
            out.extend_from_slice(&bit_off.to_ne_bytes());
        }
        out
    }

    fn wrap_btf(types: &[u8], strings: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&BTF_MAGIC.to_ne_bytes());
        out.push(1);
        out.push(0);
        out.extend_from_slice(&24u32.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&(types.len() as u32).to_ne_bytes());
        out.extend_from_slice(&(types.len() as u32).to_ne_bytes());
        out.extend_from_slice(&(strings.len() as u32).to_ne_bytes());
        out.extend_from_slice(types);
        out.extend_from_slice(strings);
        out
    }

    fn synth_abi(break_field: Option<&str>) -> Vec<u8> {
        let mut s = vec![0u8];
        let names = [
            "cred",
            "uid",
            "fsuid",
            "mm_struct",
            "arg_start",
            "arg_end",
            "signal_struct",
            "thread_head",
            "thread_info",
            "flags",
            "ti_alias",
            "task_struct",
            "real_parent",
            "mm",
            "tasks",
            "thread_node",
            "signal",
            "pid",
            "tgid",
            "comm",
        ];
        let mut off = std::collections::HashMap::new();
        for name in names {
            off.insert(name, add_str(&mut s, name));
        }
        let keep = |name: &str| break_field != Some(name);
        let mut task_fields = Vec::new();
        task_fields.push((off["thread_info"], 5, 0x0 * 8));
        task_fields.push((off["real_parent"], 0, 0x8 * 8));
        task_fields.push((off["mm"], 0, 0x10 * 8));
        task_fields.push((off["tasks"], 0, 0x20 * 8));
        task_fields.push((off["thread_node"], 0, 0x30 * 8));
        task_fields.push((off["signal"], 0, 0x38 * 8));
        task_fields.push((off["pid"], 0, 0x40 * 8));
        task_fields.push((off["tgid"], 0, 0x44 * 8));
        if keep("comm") {
            task_fields.push((off["comm"], 0, 0x48 * 8));
        }
        if keep("cred") {
            task_fields.push((off["cred"], 0, 0xa00 * 8));
        }
        let mut types = Vec::new();
        // type 1: struct cred
        types.extend_from_slice(&struct_rec_sized(
            off["cred"],
            0x58,
            &[(off["uid"], 0, 0x20 * 8), (off["fsuid"], 0, 0x24 * 8)],
        ));
        // type 2: struct mm_struct
        types.extend_from_slice(&struct_rec_sized(
            off["mm_struct"],
            0x1a0,
            &[
                (off["arg_start"], 0, 0x90 * 8),
                (off["arg_end"], 0, 0x98 * 8),
            ],
        ));
        // type 3: struct signal_struct
        types.extend_from_slice(&struct_rec_sized(
            off["signal_struct"],
            0x260,
            &[(off["thread_head"], 0, 0x40 * 8)],
        ));
        // type 4: struct thread_info
        types.extend_from_slice(&struct_rec_sized(
            off["thread_info"],
            0x20,
            &[(off["flags"], 0, 0)],
        ));
        // type 5: typedef ti_alias -> thread_info (tests modifier resolution)
        types.extend_from_slice(&modifier_rec(BTF_KIND_TYPEDEF, off["ti_alias"], 4));
        // type 6: struct task_struct
        types.extend_from_slice(&struct_rec_sized(
            off["task_struct"],
            0x2400,
            &task_fields,
        ));
        wrap_btf(&types, &s)
    }

    #[test]
    fn parses_runtime_abi_offsets_including_nested_structs() {
        let abi = parse_abi(&synth_abi(None)).unwrap();
        assert_eq!(abi.version, ABI_VERSION);
        assert_eq!(abi.task_cred_off, 0xa00);
        assert_eq!(abi.cred_uid_off, 0x20);
        assert_eq!(abi.cred_fsuid_off, 0x24);
        assert_eq!(abi.task_real_parent_off, 0x8);
        assert_eq!(abi.task_mm_off, 0x10);
        assert_eq!(abi.mm_arg_start_off, 0x90);
        assert_eq!(abi.mm_arg_end_off, 0x98);
        assert_eq!(abi.task_tasks_off, 0x20);
        assert_eq!(abi.task_thread_node_off, 0x30);
        assert_eq!(abi.task_signal_off, 0x38);
        assert_eq!(abi.signal_thread_head_off, 0x40);
        assert_eq!(abi.task_flags_off, 0x0);
        assert_eq!(abi.task_pid_off, 0x40);
        assert_eq!(abi.task_tgid_off, 0x44);
        assert_eq!(abi.task_comm_off, 0x48);
        assert_eq!(abi.task_size, 0x2400);
        assert_eq!(abi.cred_size, 0x58);
        assert_eq!(abi.mm_size, 0x1a0);
        assert_eq!(abi.signal_size, 0x260);
    }

    #[test]
    fn rejects_abi_with_missing_fields() {
        for field in ["comm", "cred"] {
            let err = parse_abi(&synth_abi(Some(field))).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
    }

    fn synth_combined() -> Vec<u8> {
        let mut s = vec![0u8];
        let names = [
            "path",
            "dentry",
            "nameidata",
            "d_parent",
            "cred",
            "uid",
            "fsuid",
            "mm_struct",
            "arg_start",
            "arg_end",
            "signal_struct",
            "thread_head",
            "thread_info",
            "flags",
            "task_struct",
            "real_parent",
            "mm",
            "tasks",
            "thread_node",
            "signal",
            "pid",
            "tgid",
            "comm",
        ];
        let mut off = std::collections::HashMap::new();
        for name in names {
            off.insert(name, add_str(&mut s, name));
        }
        let mut types = Vec::new();
        // type 1: struct path
        types.extend_from_slice(&struct_rec_sized(
            off["path"],
            16,
            &[(0, 0, 0), (off["dentry"], 0, 8 * 8)],
        ));
        // type 2: struct nameidata { path at 0x10; flags at 0x38 }
        types.extend_from_slice(&struct_rec_sized(
            off["nameidata"],
            0x40,
            &[(off["path"], 1, 0x10 * 8), (off["flags"], 0, 0x38 * 8)],
        ));
        // type 3: struct dentry { d_parent at 0x20 }
        types.extend_from_slice(&struct_rec_sized(
            off["dentry"],
            0x40,
            &[(off["d_parent"], 0, 0x20 * 8)],
        ));
        // type 4: struct cred
        types.extend_from_slice(&struct_rec_sized(
            off["cred"],
            0x58,
            &[(off["uid"], 0, 0x20 * 8), (off["fsuid"], 0, 0x24 * 8)],
        ));
        // type 5: struct mm_struct
        types.extend_from_slice(&struct_rec_sized(
            off["mm_struct"],
            0x1a0,
            &[
                (off["arg_start"], 0, 0x90 * 8),
                (off["arg_end"], 0, 0x98 * 8),
            ],
        ));
        // type 6: struct signal_struct
        types.extend_from_slice(&struct_rec_sized(
            off["signal_struct"],
            0x260,
            &[(off["thread_head"], 0, 0x40 * 8)],
        ));
        // type 7: struct thread_info
        types.extend_from_slice(&struct_rec_sized(
            off["thread_info"],
            0x20,
            &[(off["flags"], 0, 0)],
        ));
        // type 8: struct task_struct
        types.extend_from_slice(&struct_rec_sized(
            off["task_struct"],
            0x2400,
            &[
                (off["thread_info"], 7, 0),
                (off["real_parent"], 0, 0x8 * 8),
                (off["mm"], 0, 0x10 * 8),
                (off["tasks"], 0, 0x20 * 8),
                (off["thread_node"], 0, 0x30 * 8),
                (off["signal"], 0, 0x38 * 8),
                (off["pid"], 0, 0x40 * 8),
                (off["tgid"], 0, 0x44 * 8),
                (off["comm"], 0, 0x48 * 8),
                (off["cred"], 0, 0xa00 * 8),
            ],
        ));
        wrap_btf(&types, &s)
    }

    #[test]
    fn combined_parse_matches_separate_results() {
        let layout_only = synth(true);
        assert_eq!(
            parse_layout_and_abi(&layout_only),
            (Some(parse_layout(&layout_only).unwrap()), None)
        );
        let abi_only = synth_abi(None);
        assert_eq!(
            parse_layout_and_abi(&abi_only),
            (None, Some(parse_abi(&abi_only).unwrap()))
        );
        let both = synth_combined();
        let (layout, abi) = parse_layout_and_abi(&both);
        assert_eq!(layout, Some(parse_layout(&both).unwrap()));
        assert_eq!(abi, Some(parse_abi(&both).unwrap()));
        let layout = layout.unwrap();
        let abi = abi.unwrap();
        assert_eq!(layout.nameidata_dentry_off, 0x18);
        assert_eq!(layout.nameidata_flags_off, 0x38);
        assert_eq!(layout.dentry_parent_off, 0x20);
        assert_eq!(layout.nameidata_path_off, 0x10);
        assert_eq!(abi.task_cred_off, 0xa00);
        assert_eq!(abi.task_comm_off, 0x48);
        assert_eq!(abi.cred_size, 0x58);
    }

    #[test]
    fn field_lookup_flattens_anonymous_members() {
        let mut strings = vec![0u8];
        let s_flags = add_str(&mut strings, "flags");
        let child = StructRec {
            id: 2,
            name_off: 0,
            size: 16,
            fields: vec![(s_flags, 0, 8)],
        };
        let parent = StructRec {
            id: 1,
            name_off: 0,
            size: 32,
            fields: vec![(0, 2, 16)],
        };
        let structs = vec![parent, child];
        let modifiers = vec![0, 0, 0];
        assert_eq!(
            field_lookup(&structs, &strings, &modifiers, &structs[0], b"flags", 0),
            Some((0, 24))
        );
    }

    #[test]
    fn duplicate_struct_definitions_must_agree() {
        let mut strings = vec![0u8];
        let name = add_str(&mut strings, "cred");
        let field = add_str(&mut strings, "uid");
        let mk = |id, size| StructRec {
            id,
            name_off: name,
            size,
            fields: vec![(field, 0, 0)],
        };
        let same = [mk(1, 8), mk(2, 8)];
        assert!(find_struct(&same, &strings, b"cred").is_ok());
        let conflict = [mk(1, 8), mk(3, 16)];
        assert!(find_struct(&conflict, &strings, b"cred").is_err());
    }
}
