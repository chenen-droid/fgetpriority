// SPDX-License-Identifier: GPL-2.0-only
//! Generic netlink upload of the kernel policy table (wire format in
//! kernel/fgp_policy_uapi.h).
use crate::btf::{Abi, Layout};
use crate::policy::Pair;

pub const APP_UID_MIN: u32 = 10000;
pub const APP_UID_MAX: u32 = 19999;
pub const MAX_PAIRS: usize = 262144;
pub const MAX_BYTES: usize = MAX_PAIRS * 8;
const MAX_NAME_BYTES: usize = 32768;
pub const MAX_NAME_LEN: usize = 255;

const GENL_FAMILY_NAME: &str = "fgp";
const GENL_VERSION: u8 = 1;
const FGP_ATTR_BLOB: u16 = 1;
const FGP_ATTR_STATE: u16 = 2;
const FGP_ATTR_LAYOUT: u16 = 3;
const FGP_ATTR_ABI: u16 = 4;
const FGP_CMD_RESET: u8 = 1;
const FGP_CMD_CHUNK: u8 = 2;
const FGP_CMD_COMMIT: u8 = 3;
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
const FGP_CMD_GET_STATE: u8 = 4;
const FGP_CMD_SET_NAMES: u8 = 5;
const FGP_CMD_SET_LAYOUT: u8 = 6;
const FGP_CMD_SET_ABI: u8 = 7;
const STATE_LEN_LEGACY: usize = 16;
const STATE_LEN: usize = 24;
const ZWC_LAYOUT_READY: u32 = 1;
const ZWC_MODE_SHIFT: u32 = 1;
const ZWC_MODE_OFF: u32 = 1;
const ZWC_MODE_RAW: u32 = 2;
const ZWC_MODE_KPROBE: u32 = 3;
const ABI_AWARE: u32 = 1 << 3;
const ABI_REQUIRED: u32 = 1 << 4;
const ABI_READY: u32 = 1 << 5;
const ABI_ARMED: u32 = 1 << 6;
const LAYOUT_LEN_V1: usize = 16;
const LAYOUT_LEN: usize = 20;
pub const ABI_LEN: usize = 23 * 4;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ZwcMode {
    #[default]
    Unknown,
    Off,
    Raw,
    Kprobe,
}

impl ZwcMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Off => "off",
            Self::Raw => "raw",
            Self::Kprobe => "kprobe",
        }
    }

    fn from_reserved(value: u32) -> Self {
        match (value >> ZWC_MODE_SHIFT) & 0x3 {
            ZWC_MODE_OFF => Self::Off,
            ZWC_MODE_RAW => Self::Raw,
            ZWC_MODE_KPROBE => Self::Kprobe,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ZwcState {
    pub mode: ZwcMode,
    pub layout_ready: bool,
}

impl ZwcState {
    fn from_reserved(value: u32) -> Self {
        Self {
            mode: ZwcMode::from_reserved(value),
            layout_ready: value & ZWC_LAYOUT_READY != 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AbiState {
    pub aware: bool,
    pub required: bool,
    pub ready: bool,
    pub armed: bool,
}

impl AbiState {
    fn from_reserved(value: u32) -> Self {
        Self {
            aware: value & ABI_AWARE != 0,
            required: value & ABI_REQUIRED != 0,
            ready: value & ABI_READY != 0,
            armed: value & ABI_ARMED != 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyState {
    pub generation: u64,
    pub count: u32,
    pub zwc: ZwcState,
    pub abi: AbiState,
    /// module.prop versionCode baked into the running kernel module; 0 means
    /// the kernel is too old to report it (or was built without module.prop).
    pub version_code: u32,
    /// FGP_STATE_VERSION reported by the kernel; 0 for legacy 16-byte replies.
    pub state_version: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameEntry {
    pub appid: u32,
    pub flags: u16,
    pub name: String,
}

pub const NAME_FLAG_APP_DIR: u16 = 1 << 0;
pub const NAME_FLAG_DATA_DIR: u16 = 1 << 1;

const NLMSG_HDRLEN: usize = 16;
const GENL_HDRLEN: usize = 4;
const NLA_HDRLEN: usize = 4;
const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLA_TYPE_MASK: u16 = 0x3fff;
const CHUNK_BYTES: usize = 32768;

const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn put_u16(buf: &mut [u8], off: usize, value: u16) {
    buf[off..off + 2].copy_from_slice(&value.to_ne_bytes());
}

fn put_u32(buf: &mut [u8], off: usize, value: u32) {
    buf[off..off + 4].copy_from_slice(&value.to_ne_bytes());
}

fn get_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_ne_bytes([buf[off], buf[off + 1]])
}

fn get_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn put_header(buf: &mut [u8], len: usize, msg_type: u16, flags: u16, seq: u32) {
    put_u32(buf, 0, len as u32);
    put_u16(buf, 4, msg_type);
    put_u16(buf, 6, flags);
    put_u32(buf, 8, seq);
    put_u32(buf, 12, 0);
}

fn encode_family_query(seq: u32) -> Vec<u8> {
    let name = GENL_FAMILY_NAME.as_bytes();
    let name_len = name.len() + 1;
    let attr_len = NLA_HDRLEN + name_len;
    let payload = GENL_HDRLEN + attr_len;
    let msg_len = NLMSG_HDRLEN + payload;
    let mut buf = vec![0u8; align4(msg_len)];
    put_header(&mut buf, msg_len, GENL_ID_CTRL, NLM_F_REQUEST, seq);
    buf[NLMSG_HDRLEN] = CTRL_CMD_GETFAMILY;
    buf[NLMSG_HDRLEN + 1] = 1;
    let attr = NLMSG_HDRLEN + GENL_HDRLEN;
    put_u16(&mut buf, attr, attr_len as u16);
    put_u16(&mut buf, attr + 2, CTRL_ATTR_FAMILY_NAME);
    buf[attr + NLA_HDRLEN..attr + NLA_HDRLEN + name.len()].copy_from_slice(name);
    buf[attr + NLA_HDRLEN + name.len()] = 0;
    buf
}

fn encode_command_attr(
    family: u16,
    cmd: u8,
    attr_type: u16,
    blob: Option<&[u8]>,
    seq: u32,
) -> Vec<u8> {
    let attr_len = blob.map_or(0, |b| NLA_HDRLEN + b.len());
    let payload = GENL_HDRLEN + attr_len;
    let msg_len = NLMSG_HDRLEN + payload;
    let mut buf = vec![0u8; align4(msg_len)];
    put_header(&mut buf, msg_len, family, NLM_F_REQUEST | NLM_F_ACK, seq);
    buf[NLMSG_HDRLEN] = cmd;
    buf[NLMSG_HDRLEN + 1] = GENL_VERSION;
    if let Some(blob) = blob {
        let attr = NLMSG_HDRLEN + GENL_HDRLEN;
        put_u16(&mut buf, attr, (NLA_HDRLEN + blob.len()) as u16);
        put_u16(&mut buf, attr + 2, attr_type);
        buf[attr + NLA_HDRLEN..attr + NLA_HDRLEN + blob.len()].copy_from_slice(blob);
    }
    buf
}

fn encode_command(family: u16, cmd: u8, blob: Option<&[u8]>, seq: u32) -> Vec<u8> {
    encode_command_attr(family, cmd, FGP_ATTR_BLOB, blob, seq)
}

fn encode_layout(layout: &Layout) -> Vec<u8> {
    let mut out = if layout.version >= 2 {
        Vec::with_capacity(LAYOUT_LEN)
    } else {
        Vec::with_capacity(LAYOUT_LEN_V1)
    };
    out.extend_from_slice(&layout.version.to_ne_bytes());
    out.extend_from_slice(&layout.nameidata_dentry_off.to_ne_bytes());
    out.extend_from_slice(&layout.nameidata_flags_off.to_ne_bytes());
    out.extend_from_slice(&layout.dentry_parent_off.to_ne_bytes());
    if layout.version >= 2 {
        out.extend_from_slice(&layout.nameidata_path_off.to_ne_bytes());
    }
    out
}

fn legacy_layout(layout: &Layout) -> Layout {
    Layout {
        version: 1,
        nameidata_path_off: 0,
        ..*layout
    }
}

pub(crate) fn encode_abi(abi: &Abi, sender_pid: u32, sender_uid: u32) -> Vec<u8> {
    let fields = [
        abi.version,
        abi.task_cred_off,
        abi.cred_uid_off,
        abi.cred_fsuid_off,
        abi.task_real_parent_off,
        abi.task_mm_off,
        abi.mm_arg_start_off,
        abi.mm_arg_end_off,
        abi.task_tasks_off,
        abi.task_thread_node_off,
        abi.task_signal_off,
        abi.signal_thread_head_off,
        abi.task_flags_off,
        abi.task_seccomp_mode_off,
        abi.task_pid_off,
        abi.task_tgid_off,
        abi.task_comm_off,
        abi.task_size,
        abi.cred_size,
        abi.mm_size,
        abi.signal_size,
        sender_pid,
        sender_uid,
    ];
    let mut out = Vec::with_capacity(ABI_LEN);
    for value in fields {
        out.extend_from_slice(&value.to_ne_bytes());
    }
    out
}

fn parse_family_id(reply: &[u8]) -> Option<u16> {
    let mut off = 0;
    while reply.len() - off >= NLMSG_HDRLEN {
        let rem = &reply[off..];
        let len = get_u32(rem, 0) as usize;
        let msg_type = get_u16(rem, 4);
        if len < NLMSG_HDRLEN || len > rem.len() {
            break;
        }
        if msg_type == GENL_ID_CTRL && len >= NLMSG_HDRLEN + GENL_HDRLEN {
            let mut attr = NLMSG_HDRLEN + GENL_HDRLEN;
            while len - attr >= NLA_HDRLEN {
                let attr_len = get_u16(rem, attr) as usize;
                if attr_len < NLA_HDRLEN || attr + attr_len > len {
                    break;
                }
                let attr_type = get_u16(rem, attr + 2) & NLA_TYPE_MASK;
                if attr_type == CTRL_ATTR_FAMILY_ID && attr_len >= NLA_HDRLEN + 2 {
                    return Some(get_u16(rem, attr + NLA_HDRLEN));
                }
                let step = align4(attr_len);
                if attr + step > len {
                    break;
                }
                attr += step;
            }
        }
        let step = align4(len);
        if step > rem.len() {
            break;
        }
        off += step;
    }
    None
}

fn parse_ack(reply: &[u8], seq: u32) -> Option<i32> {
    let mut off = 0;
    while reply.len() - off >= NLMSG_HDRLEN {
        let rem = &reply[off..];
        let len = get_u32(rem, 0) as usize;
        let msg_type = get_u16(rem, 4);
        let msg_seq = get_u32(rem, 8);
        if len < NLMSG_HDRLEN || len > rem.len() {
            break;
        }
        if msg_type == NLMSG_ERROR && msg_seq == seq && len >= NLMSG_HDRLEN + 4 {
            return Some(get_u32(rem, NLMSG_HDRLEN) as i32);
        }
        let step = align4(len);
        if step > rem.len() {
            break;
        }
        off += step;
    }
    None
}

fn encode_state_query(family: u16, seq: u32) -> Vec<u8> {
    let msg_len = NLMSG_HDRLEN + GENL_HDRLEN;
    let mut buf = vec![0u8; align4(msg_len)];
    put_header(&mut buf, msg_len, family, NLM_F_REQUEST, seq);
    buf[NLMSG_HDRLEN] = FGP_CMD_GET_STATE;
    buf[NLMSG_HDRLEN + 1] = GENL_VERSION;
    buf
}

/// Parse a GET_STATE reply. Returns Ok(None) when the datagram does not
/// contain the state message (e.g. unrelated sequence), Ok(Some(state)) on a
/// valid reply and Err(errno) for an NLMSG_ERROR response.
fn parse_state_reply(reply: &[u8], family: u16, seq: u32) -> Result<Option<PolicyState>, i32> {
    let mut off = 0;
    while reply.len() - off >= NLMSG_HDRLEN {
        let rem = &reply[off..];
        let len = get_u32(rem, 0) as usize;
        let msg_type = get_u16(rem, 4);
        let msg_seq = get_u32(rem, 8);
        if len < NLMSG_HDRLEN || len > rem.len() {
            break;
        }
        if msg_type == NLMSG_ERROR && msg_seq == seq && len >= NLMSG_HDRLEN + 4 {
            let err = get_u32(rem, NLMSG_HDRLEN) as i32;
            if err != 0 {
                return Err(err);
            }
        } else if msg_type == family && msg_seq == seq && len >= NLMSG_HDRLEN + GENL_HDRLEN {
            let mut attr = NLMSG_HDRLEN + GENL_HDRLEN;
            while len - attr >= NLA_HDRLEN {
                let attr_len = get_u16(rem, attr) as usize;
                if attr_len < NLA_HDRLEN || attr + attr_len > len {
                    break;
                }
                let attr_type = get_u16(rem, attr + 2) & NLA_TYPE_MASK;
                if attr_type == FGP_ATTR_STATE && attr_len >= NLA_HDRLEN + STATE_LEN_LEGACY {
                    let data = &rem[attr + NLA_HDRLEN..attr + NLA_HDRLEN + STATE_LEN_LEGACY];
                    let generation = u64::from_ne_bytes(data[0..8].try_into().unwrap());
                    let count = u32::from_ne_bytes(data[8..12].try_into().unwrap());
                    let reserved = u32::from_ne_bytes(data[12..16].try_into().unwrap());
                    let (version_code, state_version) =
                        if attr_len >= NLA_HDRLEN + STATE_LEN {
                            let ext = &rem[attr + NLA_HDRLEN + STATE_LEN_LEGACY
                                ..attr + NLA_HDRLEN + STATE_LEN];
                            (
                                u32::from_ne_bytes(ext[0..4].try_into().unwrap()),
                                u32::from_ne_bytes(ext[4..8].try_into().unwrap()),
                            )
                        } else {
                            (0, 0)
                        };
                    return Ok(Some(PolicyState {
                        generation,
                        count,
                        zwc: ZwcState::from_reserved(reserved),
                        abi: AbiState::from_reserved(reserved),
                        version_code,
                        state_version,
                    }));
                }
                let step = align4(attr_len);
                if attr + step > len {
                    break;
                }
                attr += step;
            }
        }
        let step = align4(len);
        if step > rem.len() {
            break;
        }
        off += step;
    }
    Ok(None)
}

fn encode_pairs(pairs: &[Pair]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pairs.len() * 8);
    for pair in pairs {
        out.extend_from_slice(&pair.caller.to_ne_bytes());
        out.extend_from_slice(&pair.target.to_ne_bytes());
    }
    out
}

pub(crate) fn encode_names(names: &[NameEntry]) -> Result<Vec<u8>, std::io::Error> {
    let mut out = Vec::new();
    for entry in names {
        if !(APP_UID_MIN..=APP_UID_MAX).contains(&entry.appid) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("name entry appid out of range: {}", entry.appid),
            ));
        }
        let len = entry.name.len();
        if len == 0 || len > MAX_NAME_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid package name length: {len}"),
            ));
        }
        if out.len() + 8 + len > MAX_NAME_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "package name table too large",
            ));
        }
        out.extend_from_slice(&entry.appid.to_ne_bytes());
        out.extend_from_slice(&(len as u16).to_ne_bytes());
        out.extend_from_slice(&entry.flags.to_ne_bytes());
        out.extend_from_slice(entry.name.as_bytes());
    }
    Ok(out)
}

fn reset_blob(total_bytes: usize) -> [u8; 4] {
    (total_bytes as u32).to_ne_bytes()
}

fn chunk_blob(offset: usize, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + data.len());
    out.extend_from_slice(&(offset as u32).to_ne_bytes());
    out.extend_from_slice(&(data.len() as u32).to_ne_bytes());
    out.extend_from_slice(data);
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmitStatus {
    Ok,
    /// Older kernels do not implement the command.
    Unsupported,
    /// Transient transport failure; retry with backoff.
    Retryable(String),
    /// Local validation error or kernel -EINVAL; retrying cannot succeed.
    Permanent(String),
}

fn submit_error(e: std::io::Error) -> SubmitStatus {
    if e.kind() == std::io::ErrorKind::Unsupported {
        return SubmitStatus::Unsupported;
    }
    let permanent = e.kind() == std::io::ErrorKind::InvalidInput
        || cfg!(any(target_os = "linux", target_os = "android"))
            && e.raw_os_error() == Some(22); // EINVAL
    let message = e.to_string();
    if permanent {
        SubmitStatus::Permanent(message)
    } else {
        SubmitStatus::Retryable(message)
    }
}

/// Name tables are optional on older kernels. Invalid tables and explicit
/// kernel -EINVAL are permanent failures; transient transport errors can be
/// retried.
pub fn submit_names(
    names: &[NameEntry],
    write: impl FnOnce(&[NameEntry]) -> std::io::Result<()>,
) -> SubmitStatus {
    match write(names) {
        Ok(()) => SubmitStatus::Ok,
        Err(e) => submit_error(e),
    }
}

/// Layout offsets are optional on older kernels.  A 20-byte version 2
/// layout is rejected with -EINVAL by kernels that only know the 16-byte
/// version 1 format, so fall back once to the legacy encoding; transient
/// transport errors are retried as-is and never trigger the fallback.
fn layout_rejected_legacy(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::InvalidInput
        || err.kind() == std::io::ErrorKind::Unsupported
    {
        return true;
    }
    cfg!(any(target_os = "linux", target_os = "android")) && err.raw_os_error() == Some(22)
}

pub fn submit_layout(
    layout: &Layout,
    mut write: impl FnMut(&Layout) -> std::io::Result<()>,
) -> SubmitStatus {
    match write(layout) {
        Ok(()) => SubmitStatus::Ok,
        Err(e) if layout.version >= 2 && layout_rejected_legacy(&e) => {
            let legacy = legacy_layout(layout);
            match write(&legacy) {
                Ok(()) => SubmitStatus::Ok,
                Err(e) => submit_error(e),
            }
        }
        Err(e) => submit_error(e),
    }
}

/// Kernels before SET_ABI return -EOPNOTSUPP for the unknown command (or
/// -EINVAL on a few generic netlink variants); treat only EOPNOTSUPP as
/// "old kernel" so a bad offset payload (-EINVAL) stays a permanent error.
fn abi_unsupported(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::Unsupported {
        return true;
    }
    cfg!(any(target_os = "linux", target_os = "android"))
        && err.raw_os_error() == Some(95) // EOPNOTSUPP
}

/// Runtime ABI offsets are optional on older kernels: an old kernel rejects
/// the new command as unsupported and keeps its existing behavior.  Invalid
/// payloads/kernel -EINVAL are permanent; transport errors retry with backoff.
pub fn submit_abi(
    abi: &Abi,
    write: impl FnOnce(&Abi) -> std::io::Result<()>,
) -> SubmitStatus {
    match write(abi) {
        Ok(()) => SubmitStatus::Ok,
        Err(e) if abi_unsupported(&e) => SubmitStatus::Unsupported,
        Err(e) => submit_error(e),
    }
}

#[cfg(all(not(test), any(target_os = "linux", target_os = "android")))]
mod socket {
    use super::*;
    use std::io;
    use std::mem::size_of;
    use std::os::fd::RawFd;

    struct Socket {
        fd: RawFd,
    }

    impl Drop for Socket {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.fd);
            }
        }
    }

    impl Socket {
        fn open() -> io::Result<Self> {
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    libc::NETLINK_GENERIC,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let sock = Self { fd };
            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            let rc = unsafe {
                libc::bind(
                    fd,
                    &addr as *const _ as *const libc::sockaddr,
                    size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            let tv = libc::timeval {
                tv_sec: 2,
                tv_usec: 0,
            };
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    &tv as *const _ as *const libc::c_void,
                    size_of::<libc::timeval>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(sock)
        }

        fn send(&self, buf: &[u8]) -> io::Result<()> {
            let mut dst: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            let n = unsafe {
                libc::sendto(
                    self.fd,
                    buf.as_ptr() as *const libc::c_void,
                    buf.len(),
                    0,
                    &dst as *const _ as *const libc::sockaddr,
                    size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                let n = unsafe {
                    libc::recv(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0)
                };
                if n < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(e);
                }
                return Ok(n as usize);
            }
        }
    }

    fn resolve_family(sock: &Socket) -> io::Result<u16> {
        let seq = 1;
        sock.send(&encode_family_query(seq))?;
        let mut reply = [0u8; 8192];
        for _ in 0..8 {
            let n = sock.recv(&mut reply)?;
            if let Some(id) = parse_family_id(&reply[..n]) {
                if id != 0 {
                    return Ok(id);
                }
            }
            if let Some(err) = parse_ack(&reply[..n], seq) {
                return Err(io::Error::from_raw_os_error(-err));
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "generic netlink family not found (module loaded?)",
        ))
    }

    fn request(
        sock: &Socket,
        family: u16,
        cmd: u8,
        attr_type: u16,
        blob: Option<&[u8]>,
        seq: u32,
    ) -> io::Result<()> {
        sock.send(&encode_command_attr(family, cmd, attr_type, blob, seq))?;
        let mut reply = [0u8; 8192];
        for _ in 0..32 {
            let n = sock.recv(&mut reply)?;
            if let Some(err) = parse_ack(&reply[..n], seq) {
                return if err == 0 {
                    Ok(())
                } else {
                    Err(io::Error::from_raw_os_error(err.saturating_neg()))
                };
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no netlink acknowledgement",
        ))
    }

    fn is_retryable(err: &io::Error) -> bool {
        if matches!(
            err.kind(),
            io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::NotConnected
                | io::ErrorKind::WouldBlock
                | io::ErrorKind::TimedOut
                | io::ErrorKind::UnexpectedEof
        ) {
            return true;
        }
        match err.raw_os_error() {
            Some(code) => {
                code == libc::EBADF
                    || code == libc::ECONNRESET
                    || code == libc::EPIPE
                    || code == libc::ENOTCONN
                    || code == libc::EAGAIN
                    || code == libc::ETIMEDOUT
                    || code == libc::ENODEV
                    || code == libc::ESHUTDOWN
            }
            None => false,
        }
    }

    // Keep retryable transport failures recognizable after adding context.
    // Kernel errno replies are returned unchanged so callers can still see
    // raw_os_error() (EINVAL/EOPNOTSUPP classification).
    fn transport_error(context: &str, err: io::Error) -> io::Error {
        if is_retryable(&err) {
            return io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("{context}: {err}"),
            );
        }
        if err.raw_os_error().is_some() {
            return err;
        }
        io::Error::new(err.kind(), format!("{context}: {err}"))
    }

    /// Persistent generic netlink connection with a cached family id and
    /// monotonic sequence number. The daemon keeps one Client for its whole
    /// lifetime so periodic state checks cost one send/receive round trip
    /// instead of a new socket, bind, family lookup and close every time.
    pub struct Client {
        sock: Option<Socket>,
        family: Option<u16>,
        seq: u32,
    }

    impl Client {
        pub fn new() -> Self {
            Self {
                sock: None,
                family: None,
                seq: 1,
            }
        }

        fn reset(&mut self) {
            self.sock = None;
            self.family = None;
        }

        fn next_seq(&mut self) -> u32 {
            let seq = self.seq;
            self.seq = self.seq.wrapping_add(1);
            if self.seq == 0 {
                self.seq = 1;
            }
            seq
        }

        fn connect(&mut self) -> io::Result<()> {
            if self.sock.is_some() && self.family.is_some() {
                return Ok(());
            }
            self.reset();
            let sock = Socket::open().map_err(|e| transport_error("netlink socket", e))?;
            let family = resolve_family(&sock)
                .map_err(|e| transport_error("generic netlink family", e))?;
            self.sock = Some(sock);
            self.family = Some(family);
            Ok(())
        }

        fn request_attr(
            &mut self,
            cmd: u8,
            attr_type: u16,
            blob: Option<&[u8]>,
            context: &str,
        ) -> io::Result<()> {
            let seq = self.next_seq();
            let sock = self.sock.as_ref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "netlink not connected")
            })?;
            let family = self.family.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "generic netlink family unknown",
                )
            })?;
            request(sock, family, cmd, attr_type, blob, seq)
                .map_err(|e| transport_error(context, e))
        }

        fn request(&mut self, cmd: u8, blob: Option<&[u8]>, context: &str) -> io::Result<()> {
            self.request_attr(cmd, FGP_ATTR_BLOB, blob, context)
        }

        fn retrying<T>(&mut self, mut op: impl FnMut(&mut Self) -> io::Result<T>) -> io::Result<T> {
            match op(self) {
                Ok(value) => Ok(value),
                Err(e) if is_retryable(&e) => {
                    self.reset();
                    op(self)
                }
                Err(e) => Err(e),
            }
        }

        pub fn push_policy(&mut self, pairs: &[Pair]) -> io::Result<()> {
            let bytes = pairs
                .len()
                .checked_mul(8)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "policy too large"))?;
            if bytes > MAX_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("policy too large ({bytes} bytes)"),
                ));
            }
            let data = encode_pairs(pairs);
            self.retrying(|client| {
                client.connect()?;
                client.request(FGP_CMD_RESET, Some(&reset_blob(bytes)), "reset failed")?;
                for (index, chunk) in data.chunks(CHUNK_BYTES).enumerate() {
                    let offset = index * CHUNK_BYTES;
                    let blob = chunk_blob(offset, chunk);
                    let context = format!("chunk at {offset} failed");
                    client.request(FGP_CMD_CHUNK, Some(&blob), &context)?;
                }
                client.request(FGP_CMD_COMMIT, None, "commit failed")?;
                Ok(())
            })
        }

        pub fn push_names(&mut self, names: &[NameEntry]) -> io::Result<()> {
            let data = encode_names(names)?;
            self.retrying(|client| {
                client.connect()?;
                client.request(FGP_CMD_SET_NAMES, Some(&data), "set names failed")
            })
        }

        pub fn push_layout(&mut self, layout: &Layout) -> io::Result<()> {
            let data = encode_layout(layout);
            self.retrying(|client| {
                client.connect()?;
                client.request_attr(
                    FGP_CMD_SET_LAYOUT,
                    FGP_ATTR_LAYOUT,
                    Some(&data),
                    "set layout failed",
                )
            })
        }

        pub fn push_abi(&mut self, abi: &Abi) -> io::Result<()> {
            let pid = unsafe { libc::getpid() } as u32;
            let uid = unsafe { libc::getuid() } as u32;
            let data = encode_abi(abi, pid, uid);
            self.retrying(|client| {
                client.connect()?;
                client.request_attr(
                    FGP_CMD_SET_ABI,
                    FGP_ATTR_ABI,
                    Some(&data),
                    "set abi failed",
                )
            })
        }

        pub fn query_state(&mut self) -> io::Result<PolicyState> {
            self.retrying(|client| client.try_query_state())
        }

        fn try_query_state(&mut self) -> io::Result<PolicyState> {
            self.connect()?;
            let seq = self.next_seq();
            let sock = self.sock.as_ref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "netlink not connected")
            })?;
            let family = self.family.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "generic netlink family unknown",
                )
            })?;
            sock.send(&encode_state_query(family, seq))
                .map_err(|e| transport_error("state query send", e))?;
            let mut reply = [0u8; 8192];
            for _ in 0..8 {
                let n = sock
                    .recv(&mut reply)
                    .map_err(|e| transport_error("state query recv", e))?;
                match parse_state_reply(&reply[..n], family, seq) {
                    Ok(Some(state)) => return Ok(state),
                    Ok(None) => continue,
                    Err(err) => {
                        let code = err.saturating_neg();
                        let e = io::Error::from_raw_os_error(code);
                        if code == libc::EOPNOTSUPP || code == libc::EINVAL {
                            return Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                format!("kernel state query unavailable: {e}"),
                            ));
                        }
                        return Err(e);
                    }
                }
            }
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "no kernel state reply",
            ))
        }
    }

    pub fn push_policy(pairs: &[Pair]) -> io::Result<()> {
        Client::new().push_policy(pairs)
    }

    pub fn push_names(names: &[NameEntry]) -> io::Result<()> {
        Client::new().push_names(names)
    }

    pub fn push_layout(layout: &Layout) -> io::Result<()> {
        Client::new().push_layout(layout)
    }

    pub fn push_abi(abi: &Abi) -> io::Result<()> {
        Client::new().push_abi(abi)
    }

    pub fn query_state() -> io::Result<PolicyState> {
        Client::new().query_state()
    }
}

// Tests must inject all transport operations. Never open the device's
// netlink socket, even if the test executable happens to run as root.
#[cfg(test)]
mod socket {
    use super::*;
    pub struct Client;
    impl Client {
        pub fn new() -> Self {
            Self
        }
        pub fn push_names(&mut self, _: &[NameEntry]) -> std::io::Result<()> {
            panic!("test reached live push_names")
        }
        pub fn push_policy(&mut self, _: &[Pair]) -> std::io::Result<()> {
            panic!("test reached live push_policy")
        }
        pub fn push_layout(&mut self, _: &Layout) -> std::io::Result<()> {
            panic!("test reached live push_layout")
        }
        pub fn push_abi(&mut self, _: &Abi) -> std::io::Result<()> {
            panic!("test reached live push_abi")
        }
        pub fn query_state(&mut self) -> std::io::Result<PolicyState> {
            panic!("test reached live query_state")
        }
    }
    pub fn push_names(_: &[NameEntry]) -> std::io::Result<()> {
        panic!("test reached live push_names")
    }
    pub fn push_policy(_: &[Pair]) -> std::io::Result<()> {
        panic!("test reached live push_policy")
    }
    pub fn push_layout(_: &Layout) -> std::io::Result<()> {
        panic!("test reached live push_layout")
    }
    pub fn push_abi(_: &Abi) -> std::io::Result<()> {
        panic!("test reached live push_abi")
    }
    pub fn query_state() -> std::io::Result<PolicyState> {
        panic!("test reached live query_state")
    }
}

#[cfg(any(test, target_os = "linux", target_os = "android"))]
pub use socket::{push_abi, push_layout, push_names, push_policy, query_state, Client};

#[cfg(not(any(test, target_os = "linux", target_os = "android")))]
pub fn push_names(_names: &[NameEntry]) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "generic netlink requires Linux or Android",
    ))
}

#[cfg(not(any(test, target_os = "linux", target_os = "android")))]
pub fn push_policy(_pairs: &[Pair]) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "generic netlink requires Linux or Android",
    ))
}

#[cfg(not(any(test, target_os = "linux", target_os = "android")))]
pub fn query_state() -> std::io::Result<PolicyState> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "generic netlink requires Linux or Android",
    ))
}

#[cfg(not(any(test, target_os = "linux", target_os = "android")))]
pub fn push_layout(_layout: &Layout) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "generic netlink requires Linux or Android",
    ))
}

#[cfg(not(any(test, target_os = "linux", target_os = "android")))]
pub fn push_abi(_abi: &Abi) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "generic netlink requires Linux or Android",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn family_query_layout_matches_kernel_wire_format() {
        let buf = encode_family_query(7);
        assert_eq!(get_u32(&buf, 0) as usize, 28);
        assert_eq!(get_u16(&buf, 4), GENL_ID_CTRL);
        assert_eq!(get_u16(&buf, 6), NLM_F_REQUEST);
        assert_eq!(get_u32(&buf, 8), 7);
        assert_eq!(buf[16], CTRL_CMD_GETFAMILY);
        assert_eq!(buf[17], 1);
        assert_eq!(get_u16(&buf, 20) as usize, 8);
        assert_eq!(get_u16(&buf, 22), CTRL_ATTR_FAMILY_NAME);
        assert_eq!(&buf[24..28], b"fgp\0");
        assert_eq!(buf.len(), 28);
    }

    #[test]
    fn encodes_name_table_records() {
        let names = [
            NameEntry {
                appid: 10372,
                flags: NAME_FLAG_APP_DIR,
                name: "com.scdetector.app".to_string(),
            },
            NameEntry {
                appid: 10001,
                flags: NAME_FLAG_APP_DIR | NAME_FLAG_DATA_DIR,
                name: "a.b".to_string(),
            },
        ];
        let buf = encode_names(&names).unwrap();
        assert_eq!(get_u32(&buf, 0), 10372);
        assert_eq!(get_u16(&buf, 4) as usize, "com.scdetector.app".len());
        assert_eq!(get_u16(&buf, 6), NAME_FLAG_APP_DIR);
        assert_eq!(&buf[8..8 + 18], b"com.scdetector.app");
        let off = 8 + 18;
        assert_eq!(get_u32(&buf, off), 10001);
        assert_eq!(get_u16(&buf, off + 4) as usize, 3);
        assert_eq!(
            get_u16(&buf, off + 6),
            NAME_FLAG_APP_DIR | NAME_FLAG_DATA_DIR
        );
        assert_eq!(&buf[off + 8..off + 11], b"a.b");
        assert_eq!(buf.len(), off + 11);
    }

    #[test]
    fn command_layout_carries_blob_and_alignment() {
        let reset = encode_command(0x42, FGP_CMD_RESET, Some(&reset_blob(0)), 97);
        let clear_names = encode_command(0x42, FGP_CMD_SET_NAMES, Some(&[]), 98);
        assert_eq!(get_u16(&reset, 20), 8);
        assert_eq!(get_u32(&reset, 24), 0);
        assert_eq!(get_u16(&clear_names, 20), 4);
        assert_eq!(get_u16(&clear_names, 22), FGP_ATTR_BLOB);
        assert_eq!(clear_names.len(), 24);

        let blob = [1u8, 2, 3, 4, 5];
        let buf = encode_command(0x42, FGP_CMD_CHUNK, Some(&blob), 99);
        assert_eq!(get_u16(&buf, 4), 0x42);
        assert_eq!(get_u16(&buf, 6), NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(get_u32(&buf, 8), 99);
        assert_eq!(buf[16], FGP_CMD_CHUNK);
        assert_eq!(buf[17], GENL_VERSION);
        assert_eq!(get_u16(&buf, 20) as usize, 4 + blob.len());
        assert_eq!(get_u16(&buf, 22), FGP_ATTR_BLOB);
        assert_eq!(&buf[24..29], &blob);
        // nlmsg_len = 16 + 4 + 4 + 5 = 29, padded to 32.
        assert_eq!(get_u32(&buf, 0), 29);
        assert_eq!(buf.len(), 32);
        let commit = encode_command(0x42, FGP_CMD_COMMIT, None, 100);
        assert_eq!(get_u32(&commit, 0), 20);
        assert_eq!(commit.len(), 20);

        let state_query = encode_state_query(0x42, 101);
        assert_eq!(get_u16(&state_query, 4), 0x42);
        assert_eq!(get_u16(&state_query, 6), NLM_F_REQUEST);
        assert_eq!(get_u32(&state_query, 8), 101);
        assert_eq!(state_query[16], FGP_CMD_GET_STATE);
        assert_eq!(state_query[17], GENL_VERSION);
        assert_eq!(get_u32(&state_query, 0), 20);
    }

    #[test]
    fn parses_state_reply_and_kernel_errors() {
        let mut reply = vec![0u8; 40];
        put_header(&mut reply, 40, 0x42, 0, 7);
        reply[16] = FGP_CMD_GET_STATE;
        reply[17] = GENL_VERSION;
        put_u16(&mut reply, 20, 20);
        put_u16(&mut reply, 22, FGP_ATTR_STATE);
        reply[24..32].copy_from_slice(&9u64.to_ne_bytes());
        reply[32..36].copy_from_slice(&187u32.to_ne_bytes());
        reply[36..40].copy_from_slice(&5u32.to_ne_bytes());
        assert_eq!(
            parse_state_reply(&reply, 0x42, 7),
            Ok(Some(PolicyState {
                generation: 9,
                count: 187,
                zwc: ZwcState {
                    mode: ZwcMode::Raw,
                    layout_ready: true,
                },
                abi: AbiState::default(),
                version_code: 0,
                state_version: 0,
            }))
        );
        reply[36..40].copy_from_slice(&0u32.to_ne_bytes());
        assert_eq!(
            parse_state_reply(&reply, 0x42, 7),
            Ok(Some(PolicyState {
                generation: 9,
                count: 187,
                zwc: ZwcState::default(),
                abi: AbiState::default(),
                version_code: 0,
                state_version: 0,
            }))
        );
        reply[36..40].copy_from_slice(&((ZWC_MODE_KPROBE << ZWC_MODE_SHIFT) as u32).to_ne_bytes());
        assert_eq!(
            parse_state_reply(&reply, 0x42, 7),
            Ok(Some(PolicyState {
                generation: 9,
                count: 187,
                zwc: ZwcState {
                    mode: ZwcMode::Kprobe,
                    layout_ready: false,
                },
                abi: AbiState::default(),
                version_code: 0,
                state_version: 0,
            }))
        );
        // Runtime ABI flags live in the same reserved word.
        let abi_bits = ABI_AWARE | ABI_REQUIRED | ABI_READY | ABI_ARMED;
        reply[36..40].copy_from_slice(&abi_bits.to_ne_bytes());
        assert_eq!(
            parse_state_reply(&reply, 0x42, 7),
            Ok(Some(PolicyState {
                generation: 9,
                count: 187,
                zwc: ZwcState::default(),
                abi: AbiState {
                    aware: true,
                    required: true,
                    ready: true,
                    armed: true,
                },
                version_code: 0,
                state_version: 0,
            }))
        );
        reply[36..40].copy_from_slice(&5u32.to_ne_bytes());
        // Extended 24-byte reply carries version_code/state_version.
        let mut ext = vec![0u8; 48];
        put_header(&mut ext, 48, 0x42, 0, 9);
        ext[16] = FGP_CMD_GET_STATE;
        ext[17] = GENL_VERSION;
        put_u16(&mut ext, 20, 28);
        put_u16(&mut ext, 22, FGP_ATTR_STATE);
        ext[24..32].copy_from_slice(&11u64.to_ne_bytes());
        ext[32..36].copy_from_slice(&190u32.to_ne_bytes());
        ext[36..40].copy_from_slice(&5u32.to_ne_bytes());
        ext[40..44].copy_from_slice(&20u32.to_ne_bytes());
        ext[44..48].copy_from_slice(&2u32.to_ne_bytes());
        assert_eq!(
            parse_state_reply(&ext, 0x42, 9),
            Ok(Some(PolicyState {
                generation: 11,
                count: 190,
                zwc: ZwcState {
                    mode: ZwcMode::Raw,
                    layout_ready: true,
                },
                abi: AbiState::default(),
                version_code: 20,
                state_version: 2,
            }))
        );
        assert_eq!(parse_state_reply(&reply, 0x42, 8), Ok(None));
        assert_eq!(parse_state_reply(&reply, 0x43, 7), Ok(None));

        let mut err = vec![0u8; 20];
        put_header(&mut err, 20, NLMSG_ERROR, 0, 7);
        put_u32(&mut err, 16, (-95i32) as u32);
        assert_eq!(parse_state_reply(&err, 0x42, 7), Err(-95));
        assert_eq!(parse_state_reply(&err, 0x42, 8), Ok(None));
    }

    #[test]
    fn parses_family_id_and_ack_from_replies() {
        let mut reply = vec![0u8; 36];
        put_header(&mut reply, 36, GENL_ID_CTRL, 0, 1);
        put_u16(&mut reply, 20, 8);
        put_u16(&mut reply, 22, CTRL_ATTR_FAMILY_NAME);
        reply[24..28].copy_from_slice(b"fgp\0");
        put_u16(&mut reply, 28, 6);
        put_u16(&mut reply, 30, CTRL_ATTR_FAMILY_ID);
        put_u16(&mut reply, 32, 0x1234);
        assert_eq!(parse_family_id(&reply), Some(0x1234));

        let mut ack = vec![0u8; 20];
        put_header(&mut ack, 20, NLMSG_ERROR, 0, 55);
        put_u32(&mut ack, 16, 0);
        assert_eq!(parse_ack(&ack, 55), Some(0));
        put_u32(&mut ack, 16, (-22i32) as u32);
        assert_eq!(parse_ack(&ack, 55), Some(-22));
        assert_eq!(parse_ack(&ack, 54), None);
    }

    #[test]
    fn encodes_layout_command_with_layout_attribute() {
        let layout = Layout {
            version: 2,
            nameidata_dentry_off: 0x18,
            nameidata_flags_off: 0x38,
            dentry_parent_off: 0x20,
            nameidata_path_off: 0x10,
        };
        let blob = encode_layout(&layout);
        assert_eq!(blob.len(), LAYOUT_LEN);
        assert_eq!(get_u32(&blob, 0), 2);
        assert_eq!(get_u32(&blob, 4), 0x18);
        assert_eq!(get_u32(&blob, 8), 0x38);
        assert_eq!(get_u32(&blob, 12), 0x20);
        assert_eq!(get_u32(&blob, 16), 0x10);
        let msg = encode_command_attr(0x42, FGP_CMD_SET_LAYOUT, FGP_ATTR_LAYOUT, Some(&blob), 102);
        assert_eq!(msg[16], FGP_CMD_SET_LAYOUT);
        assert_eq!(get_u16(&msg, 20) as usize, 4 + LAYOUT_LEN);
        assert_eq!(get_u16(&msg, 22), FGP_ATTR_LAYOUT);
        assert_eq!(&msg[24..44], &blob[..]);
        assert_eq!(get_u32(&msg, 0), 44);
        assert_eq!(msg.len(), 44);

        let legacy = legacy_layout(&layout);
        let blob = encode_layout(&legacy);
        assert_eq!(blob.len(), LAYOUT_LEN_V1);
        assert_eq!(get_u32(&blob, 0), 1);
        assert_eq!(get_u32(&blob, 4), 0x18);
        assert_eq!(get_u32(&blob, 8), 0x38);
        assert_eq!(get_u32(&blob, 12), 0x20);
    }

    #[test]
    fn submit_layout_falls_back_to_legacy_on_format_rejection() {
        let layout = Layout {
            version: 2,
            nameidata_dentry_off: 0x18,
            nameidata_flags_off: 0x38,
            dentry_parent_off: 0x20,
            nameidata_path_off: 0x10,
        };
        let mut seen = Vec::new();
        let status = submit_layout(&layout, |layout| {
            seen.push(*layout);
            if layout.version >= 2 {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "old kernel rejected layout",
                ))
            } else {
                Ok(())
            }
        });
        assert_eq!(status, SubmitStatus::Ok);
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0], layout);
        assert_eq!(seen[1].version, 1);
        assert_eq!(seen[1].nameidata_path_off, 0);
        assert_eq!(seen[1].nameidata_dentry_off, 0x18);
        assert_eq!(seen[1].nameidata_flags_off, 0x38);
        assert_eq!(seen[1].dentry_parent_off, 0x20);
    }

    #[test]
    fn submit_layout_fallback_failure_is_permanent() {
        let layout = Layout {
            version: 2,
            nameidata_dentry_off: 0x18,
            nameidata_flags_off: 0x38,
            dentry_parent_off: 0x20,
            nameidata_path_off: 0x10,
        };
        let mut attempts = 0;
        let status = submit_layout(&layout, |_| {
            attempts += 1;
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "rejected",
            ))
        });
        assert!(matches!(status, SubmitStatus::Permanent(_)));
        assert_eq!(attempts, 2);
    }

    #[test]
    fn submit_layout_does_not_fall_back_on_transport_error() {
        let layout = Layout {
            version: 2,
            nameidata_dentry_off: 0x18,
            nameidata_flags_off: 0x38,
            dentry_parent_off: 0x20,
            nameidata_path_off: 0x10,
        };
        let mut attempts = 0;
        let status = submit_layout(&layout, |_| {
            attempts += 1;
            Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "timed out",
            ))
        });
        assert!(matches!(status, SubmitStatus::Retryable(_)));
        assert_eq!(attempts, 1);
    }

    #[test]
    fn encodes_pairs_and_chunks_natively() {
        let pairs = [
            Pair {
                caller: 10001,
                target: 10002,
            },
            Pair {
                caller: 19999,
                target: 10000,
            },
        ];
        let data = encode_pairs(&pairs);
        assert_eq!(data.len(), 16);
        assert_eq!(&data[0..4], &10001u32.to_ne_bytes());
        assert_eq!(&data[4..8], &10002u32.to_ne_bytes());
        let blob = chunk_blob(32768, &data);
        assert_eq!(&blob[0..4], &32768u32.to_ne_bytes());
        assert_eq!(&blob[4..8], &16u32.to_ne_bytes());
        assert_eq!(&blob[8..], &data[..]);
        assert_eq!(reset_blob(16), 16u32.to_ne_bytes());
        assert!(CHUNK_BYTES % 8 == 0);
        assert!(MAX_BYTES == MAX_PAIRS * 8);
    }

    fn sample_abi() -> Abi {
        Abi {
            version: 1,
            task_cred_off: 0xa00,
            cred_uid_off: 0x20,
            cred_fsuid_off: 0x24,
            task_real_parent_off: 0x8,
            task_mm_off: 0x10,
            mm_arg_start_off: 0x90,
            mm_arg_end_off: 0x98,
            task_tasks_off: 0x20,
            task_thread_node_off: 0x30,
            task_signal_off: 0x38,
            signal_thread_head_off: 0x40,
            task_flags_off: 0x0,
            task_seccomp_mode_off: 0x160,
            task_pid_off: 0x40,
            task_tgid_off: 0x44,
            task_comm_off: 0x48,
            task_size: 0x2400,
            cred_size: 0x58,
            mm_size: 0x1a0,
            signal_size: 0x260,
        }
    }

    #[test]
    fn encodes_abi_fields_in_wire_order() {
        let abi = sample_abi();
        let blob = encode_abi(&abi, 4321, 0);
        assert_eq!(blob.len(), ABI_LEN);
        assert_eq!(get_u32(&blob, 0), 1);
        assert_eq!(get_u32(&blob, 4), 0xa00);
        assert_eq!(get_u32(&blob, 8), 0x20);
        assert_eq!(get_u32(&blob, 12), 0x24);
        assert_eq!(get_u32(&blob, 52), 0x160);
        assert_eq!(get_u32(&blob, 56), 0x40);
        assert_eq!(get_u32(&blob, 60), 0x44);
        assert_eq!(get_u32(&blob, 64), 0x48);
        assert_eq!(get_u32(&blob, 68), 0x2400);
        assert_eq!(get_u32(&blob, 72), 0x58);
        assert_eq!(get_u32(&blob, 76), 0x1a0);
        assert_eq!(get_u32(&blob, 80), 0x260);
        assert_eq!(get_u32(&blob, 84), 4321);
        assert_eq!(get_u32(&blob, 88), 0);
        let msg = encode_command_attr(0x42, FGP_CMD_SET_ABI, FGP_ATTR_ABI, Some(&blob), 103);
        assert_eq!(msg[16], FGP_CMD_SET_ABI);
        assert_eq!(get_u16(&msg, 20) as usize, 4 + ABI_LEN);
        assert_eq!(get_u16(&msg, 22), FGP_ATTR_ABI);
        assert_eq!(&msg[24..24 + ABI_LEN], &blob[..]);
    }

    #[test]
    fn submit_abi_classifies_old_kernel_and_rejections() {
        let abi = sample_abi();
        assert_eq!(submit_abi(&abi, |_| Ok(())), SubmitStatus::Ok);
        assert_eq!(
            submit_abi(&abi, |_| Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "old"
            ))),
            SubmitStatus::Unsupported
        );
        assert!(matches!(
            submit_abi(&abi, |_| Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "bad"
            ))),
            SubmitStatus::Permanent(_)
        ));
        assert!(matches!(
            submit_abi(&abi, |_| Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "temporary"
            ))),
            SubmitStatus::Retryable(_)
        ));
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert_eq!(
            submit_abi(&abi, |_| Err(std::io::Error::from_raw_os_error(95))),
            SubmitStatus::Unsupported
        );
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert!(matches!(
            submit_abi(&abi, |_| Err(std::io::Error::from_raw_os_error(22))),
            SubmitStatus::Permanent(_)
        ));
    }
}
