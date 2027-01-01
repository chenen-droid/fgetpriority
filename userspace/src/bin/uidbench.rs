// SPDX-License-Identifier: GPL-2.0-only
//! uidbench - paired timing self-test for the fgetpriority hook.
//!
//! Adapted from the uidbench methodology: every class is sampled in the same
//! round so frequency drift cancels out, and the verdict compares the signal
//! against a same-UID control (noise floor). Classes:
//!
//!   H1/H2/HC : getpriority(PRIO_USER, hidden) / same uid again as control
//!   AB1/AB2  : getpriority(PRIO_USER, absent uid)
//!   L0/L1    : 8998 / 9998 (below the app UID boundary)
//!   U1/U2    : 19998 / 19997 (inside the app UID boundary)
//!   C1       : getpriority(PRIO_PROCESS, dead pid) - unhooked baseline
//!
//! X1 = U1 - L1 and X2 = U2 - L2 measure the UID 10000 threshold step
//! (Honeypot B14); L1 - L0 and U1 - U2 are within-side controls.
//!
//! Run as root with --caller-uid <configured caller uid> so the process drops
//! to that app uid and installs a trivial seccomp filter (the hook only acts
//! for seccomp processes):
//!
//!   uidbench --caller-uid 10372 --hidden 10334,10336 --absent 19998,19997

#[cfg(unix)]
mod unix {
    use std::process::ExitCode;
    use std::time::Duration;

    const PRIO_PROCESS: libc::c_int = 0;
    const PRIO_USER: libc::c_int = 2;

    const CL_H1: usize = 0;
    const CL_H2: usize = 1;
    const CL_HC: usize = 2;
    const CL_AB1: usize = 3;
    const CL_AB2: usize = 4;
    const CL_L0: usize = 5;
    const CL_L1: usize = 6;
    const CL_U1: usize = 7;
    const CL_L2: usize = 8;
    const CL_U2: usize = 9;
    const CL_C1: usize = 10;
    const CL_N: usize = 11;

    const NAMES: [&str; CL_N] = [
        "H1 hidden1",
        "H2 hidden2",
        "HC hidden1x",
        "AB1 absent1",
        "AB2 absent2",
        "L0 8998   ",
        "L1 9998   ",
        "U1 19998  ",
        "L2 9997   ",
        "U2 19997  ",
        "C1 deadpid",
    ];

    fn now_ns() -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        unsafe {
            libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
        }
        (ts.tv_sec as u64) * 1_000_000_000 + (ts.tv_nsec as u64)
    }

    #[inline(never)]
    fn run_block(cls: usize, arg: i32, k: usize) -> i64 {
        let mut acc: i64 = 0;
        for _ in 0..k {
            let which = if cls == CL_C1 {
                PRIO_PROCESS
            } else {
                PRIO_USER
            };
            acc = acc.wrapping_add(unsafe {
                libc::syscall(libc::SYS_getpriority, which, arg) as i64
            });
        }
        std::hint::black_box(acc)
    }

    fn probe_ns(which: libc::c_int, arg: i32, k: usize) -> f64 {
        let a = now_ns();
        for _ in 0..k {
            unsafe {
                libc::syscall(libc::SYS_getpriority, which, arg);
            }
        }
        let b = now_ns();
        (b.saturating_sub(a)) as f64 / k as f64
    }

    #[derive(Clone, Copy)]
    struct Stat {
        mean: f64,
        sd: f64,
        n: usize,
    }

    fn trimmed(src: &[f64], frac: f64) -> Stat {
        if src.is_empty() {
            return Stat {
                mean: 0.0,
                sd: 0.0,
                n: 0,
            };
        }
        let mut c = src.to_vec();
        c.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let lo = (c.len() as f64 * frac) as usize;
        let hi = c.len().saturating_sub(lo);
        let (lo, hi) = if hi <= lo + 1 { (0, c.len()) } else { (lo, hi) };
        let s = &c[lo..hi];
        let mean = s.iter().sum::<f64>() / s.len() as f64;
        let var = if s.len() > 1 {
            s.iter().map(|v| (v - mean) * (v - mean)).sum::<f64>() / (s.len() - 1) as f64
        } else {
            0.0
        };
        Stat {
            mean,
            sd: var.sqrt(),
            n: s.len(),
        }
    }

    fn t_stat(s: &Stat) -> f64 {
        if s.sd > 0.0 && s.n > 1 {
            s.mean / (s.sd / (s.n as f64).sqrt())
        } else {
            0.0
        }
    }

    fn sig_delta(s: &Stat) -> f64 {
        let sem = if s.n > 1 {
            s.sd / (s.n as f64).sqrt()
        } else {
            0.0
        };
        1.96 * sem
    }

    fn usage() -> ! {
        eprintln!(
            "usage: uidbench --hidden A,B [--absent A,B] [--caller-uid UID]\n\
            \x20              [--rounds N] [--block K] [--pin CPU] [--max-ns X] [--force]"
        );
        std::process::exit(2)
    }

    fn parse_list(s: &str) -> Vec<i32> {
        s.split(',')
            .filter(|x| !x.is_empty())
            .filter_map(|x| x.parse::<i32>().ok())
            .collect()
    }

    fn install_trivial_seccomp() -> bool {
        #[repr(C)]
        struct SockFilter {
            code: u16,
            jt: u8,
            jf: u8,
            k: u32,
        }
        #[repr(C)]
        struct SockFprog {
            len: u16,
            filter: *const SockFilter,
        }
        const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
        const PR_SET_SECCOMP: libc::c_int = 22;
        const SECCOMP_MODE_FILTER: libc::c_int = 2;
        const BPF_RET: u16 = 0x06;
        const BPF_K: u16 = 0x00;
        const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

        let filter = [SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        }];
        let prog = SockFprog {
            len: 1,
            filter: filter.as_ptr(),
        };
        unsafe {
            if libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return false;
            }
            libc::prctl(
                PR_SET_SECCOMP,
                SECCOMP_MODE_FILTER,
                &prog as *const SockFprog,
            ) == 0
        }
    }

    pub fn main() -> ExitCode {
        let args: Vec<String> = std::env::args().collect();
        let mut hidden = Vec::new();
        let mut absent = Vec::new();
        let mut caller_uid: Option<u32> = None;
        let mut rounds: usize = 4000;
        let mut block: usize = 64;
        let mut pin: Option<i32> = None;
        let mut max_ns: f64 = 2.0;
        let mut force = false;

        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--hidden" if i + 1 < args.len() => {
                    i += 1;
                    hidden = parse_list(&args[i]);
                }
                "--absent" if i + 1 < args.len() => {
                    i += 1;
                    absent = parse_list(&args[i]);
                }
                "--caller-uid" if i + 1 < args.len() => {
                    i += 1;
                    caller_uid = args[i].parse().ok();
                }
                "--rounds" if i + 1 < args.len() => {
                    i += 1;
                    rounds = args[i].parse().unwrap_or(0);
                }
                "--block" if i + 1 < args.len() => {
                    i += 1;
                    block = args[i].parse().unwrap_or(0);
                }
                "--pin" if i + 1 < args.len() => {
                    i += 1;
                    let Ok(cpu) = args[i].parse::<i32>() else {
                        eprintln!(
                            "uidbench: --pin expects a CPU index in 0..{}",
                            libc::CPU_SETSIZE
                        );
                        return ExitCode::from(2);
                    };
                    if cpu < 0 || cpu as usize >= libc::CPU_SETSIZE as usize {
                        eprintln!(
                            "uidbench: --pin CPU {cpu} out of range 0..{}",
                            libc::CPU_SETSIZE
                        );
                        return ExitCode::from(2);
                    }
                    pin = Some(cpu);
                }
                "--max-ns" if i + 1 < args.len() => {
                    i += 1;
                    max_ns = args[i].parse().unwrap_or(2.0);
                }
                "--force" => force = true,
                _ => usage(),
            }
            i += 1;
        }
        if hidden.len() < 2 || rounds < 100 || block == 0 {
            usage();
        }
        if absent.len() < 2 {
            absent = vec![19998, 19997];
        }

        if let Some(uid) = caller_uid {
            if unsafe { libc::geteuid() } != 0 {
                eprintln!("uidbench: --caller-uid requires root");
                return ExitCode::FAILURE;
            }
            unsafe {
                if libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setgid(uid) != 0
                    || libc::setuid(uid) != 0
                {
                    eprintln!("uidbench: switching to uid {uid} failed");
                    return ExitCode::FAILURE;
                }
            }
            if !install_trivial_seccomp() {
                eprintln!("uidbench: installing seccomp filter failed");
                return ExitCode::FAILURE;
            }
        }

        if let Some(cpu) = pin {
            unsafe {
                let mut set: libc::cpu_set_t = std::mem::zeroed();
                libc::CPU_ZERO(&mut set);
                libc::CPU_SET(cpu as usize, &mut set);
                let _ = libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
            }
        }

        let dead_pid = 0x7fff_ff00u32 as i32;
        let cls_args: [i32; CL_N] = [
            hidden[0],
            hidden[1],
            hidden[0],
            absent[0],
            absent[1],
            8998,
            9998,
            19998,
            9997,
            19997,
            dead_pid,
        ];

        // Sanity: a visible existing hidden target takes the slow PRIO_USER
        // walk; if it is still slow the policy is not hiding it.
        let base = probe_ns(PRIO_PROCESS, dead_pid, 200);
        if !force && probe_ns(PRIO_USER, hidden[0], 200) > 4.0 * base {
            eprintln!(
                "uidbench: hidden uid {} takes the slow visible path (policy not loaded \
                 or uid {} is not a configured caller)",
                hidden[0],
                unsafe { libc::getuid() }
            );
            return ExitCode::from(3);
        }
        for uid in absent.iter().take(2) {
            if !force && probe_ns(PRIO_USER, *uid, 8) > 4.0 * base {
                eprintln!("uidbench: absent uid {uid} exists in the kernel; pick another");
                return ExitCode::from(3);
            }
        }

        eprintln!(
            "uidbench: {rounds} rounds x {block} calls x {CL_N} classes = {:.3}M syscalls",
            (rounds * block * CL_N) as f64 / 1e6
        );

        let mut samples = vec![vec![0f64; rounds]; CL_N];
        let mut d_ab = vec![0f64; rounds];
        let mut d_hc = vec![0f64; rounds];
        let mut d_x1 = vec![0f64; rounds];
        let mut d_x2 = vec![0f64; rounds];
        let mut d_clo = vec![0f64; rounds];
        let mut d_chi = vec![0f64; rounds];
        let mut d_ab2 = vec![0f64; rounds];

        for cls in 0..CL_N {
            run_block(cls, cls_args[cls], block * 16);
        }
        for r in 0..rounds {
            for j in 0..CL_N {
                let cls = (r + j) % CL_N;
                let a = now_ns();
                let _ = run_block(cls, cls_args[cls], block);
                let b = now_ns();
                samples[cls][r] = (b.saturating_sub(a)) as f64 / block as f64;
            }
            d_ab[r] = samples[CL_H1][r] - samples[CL_AB1][r];
            d_hc[r] = samples[CL_H1][r] - samples[CL_HC][r];
            d_x1[r] = samples[CL_U1][r] - samples[CL_L1][r];
            d_x2[r] = samples[CL_U2][r] - samples[CL_L2][r];
            d_clo[r] = samples[CL_L1][r] - samples[CL_L0][r];
            d_chi[r] = samples[CL_U1][r] - samples[CL_U2][r];
            d_ab2[r] = samples[CL_AB1][r] - samples[CL_AB2][r];
        }

        let warm = rounds / 10;
        let slice = |v: &[f64]| trimmed(&v[warm..], 0.01);
        let d_ab_s = slice(&d_ab);
        let d_hc_s = slice(&d_hc);
        let d_x1_s = slice(&d_x1);
        let d_x2_s = slice(&d_x2);
        let d_clo_s = slice(&d_clo);
        let d_chi_s = slice(&d_chi);
        let d_ab2_s = slice(&d_ab2);

        println!(
            "uidbench: hidden {},{}, absent {},{}, rounds {rounds}, block {block}{}",
            hidden[0],
            hidden[1],
            absent[0],
            absent[1],
            pin.map(|c| format!(", pin {c}")).unwrap_or_default()
        );
        println!("\n  class                mean ns      sd ns");
        for cls in 0..CL_N {
            let s = slice(&samples[cls]);
            println!("  {:<16} {:9.2} {:9.2}", NAMES[cls], s.mean, s.sd);
        }
        println!("\n  paired deltas (same round, trimmed):");
        println!(
            "    H1 - AB1  (hidden vs absent) : {:+.3} ns  sd {:.2}  t {:.2}",
            d_ab_s.mean,
            d_ab_s.sd,
            t_stat(&d_ab_s)
        );
        println!(
            "    H1 - HC   (same uid control) : {:+.3} ns  sd {:.2}  t {:.2}",
            d_hc_s.mean,
            d_hc_s.sd,
            t_stat(&d_hc_s)
        );
        let h1_s = slice(&samples[CL_H1]);
        let h2_s = slice(&samples[CL_H2]);
        println!(
            "    H1 - H2   (hidden vs hidden) : {:+.3} ns  sd {:.2}",
            h1_s.mean - h2_s.mean,
            h2_s.sd
        );
        println!(
            "    X1 U1-L1  (9998->19998)      : {:+.3} ns  sd {:.2}  t {:.2}",
            d_x1_s.mean,
            d_x1_s.sd,
            t_stat(&d_x1_s)
        );
        println!(
            "    X2 U2-L2  (9997->19997)      : {:+.3} ns  sd {:.2}  t {:.2}",
            d_x2_s.mean,
            d_x2_s.sd,
            t_stat(&d_x2_s)
        );
        println!(
            "    ctrl lo L1-L0 (8998->9998)   : {:+.3} ns  sd {:.2}  t {:.2}",
            d_clo_s.mean,
            d_clo_s.sd,
            t_stat(&d_clo_s)
        );
        println!(
            "    ctrl hi U1-U2 (19998/19997)  : {:+.3} ns  sd {:.2}  t {:.2}",
            d_chi_s.mean,
            d_chi_s.sd,
            t_stat(&d_chi_s)
        );
        println!(
            "    AB1 - AB2 (absent spread)    : {:+.3} ns  sd {:.2}  t {:.2}",
            d_ab2_s.mean,
            d_ab2_s.sd,
            t_stat(&d_ab2_s)
        );

        let tol = (3.0 * d_hc_s.sd).max(max_ns);
        let hidden_ok = d_ab_s.mean.abs() <= tol;
        let x1_ok = d_x1_s.mean.abs() <= tol;
        let x2_ok = d_x2_s.mean.abs() <= tol;
        let pass = hidden_ok && x1_ok && x2_ok;

        println!("\n  tolerance: max(3*sd(control), {max_ns:.2} ns) = {tol:.3} ns");
        println!(
            "    hidden vs absent : {}  (signal {:+.3} ns, 95% CI {:+.3}..{:+.3})",
            if hidden_ok { "PASS" } else { "FAIL" },
            d_ab_s.mean,
            d_ab_s.mean - sig_delta(&d_ab_s),
            d_ab_s.mean + sig_delta(&d_ab_s)
        );
        println!(
            "    X1 threshold     : {}  ({:+.3} ns)",
            if x1_ok { "PASS" } else { "FAIL" },
            d_x1_s.mean
        );
        println!(
            "    X2 threshold     : {}  ({:+.3} ns)",
            if x2_ok { "PASS" } else { "FAIL" },
            d_x2_s.mean
        );
        println!(
            "    verdict          : {}",
            if pass { "PASS" } else { "FAIL" }
        );

        if pass {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    }

    #[allow(dead_code)]
    fn _unused(_: Duration) {}
}

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    unix::main()
}

#[cfg(not(unix))]
fn main() {
    eprintln!("uidbench requires Linux or Android");
    std::process::exit(2);
}
