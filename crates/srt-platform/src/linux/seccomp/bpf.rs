use nix::libc;

const ALLOW: u32 = 0x7fff0000;
const KILL: u32 = 0x80000000;
const ERRNO: u32 = 0x00050000;
fn op(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}
fn header() -> Vec<libc::sock_filter> {
    let arch = if cfg!(target_arch = "x86_64") {
        0xc000003e
    } else {
        0xc00000b7
    };
    let mut f = vec![
        op(0x20, 0, 0, 4),
        op(0x15, 1, 0, arch),
        op(0x06, 0, 0, KILL),
        op(0x20, 0, 0, 0),
    ];
    if cfg!(target_arch = "x86_64") {
        // x32 使用不同 syscall ABI；与 libseccomp 生成的过滤器一样拒绝。
        f.extend([op(0x45, 0, 1, 0x40000000), op(0x06, 0, 0, KILL)]);
    }
    f
}
fn deny(f: &mut Vec<libc::sock_filter>, nr: libc::c_long, errno: i32) {
    f.extend([
        op(0x15, 0, 1, nr as u32),
        op(0x06, 0, 0, ERRNO | errno as u32),
    ]);
}
pub(super) fn unix() -> Vec<libc::sock_filter> {
    let mut f = header();
    for nr in [
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
    ] {
        deny(&mut f, nr, libc::EPERM);
    }
    // seccomp_data.args[0] 的低 32 位：socket domain 是 int，高位不参与比较。
    f.extend([
        op(0x15, 0, 4, libc::SYS_socket as u32),
        op(0x20, 0, 0, 16),
        op(0x15, 1, 0, libc::AF_UNIX as u32),
        op(0x15, 0, 1, libc::AF_VSOCK as u32),
        op(0x06, 0, 0, ERRNO | libc::EPERM as u32),
        op(0x06, 0, 0, ALLOW),
    ]);
    f
}
pub(super) fn namespaces() -> Vec<libc::sock_filter> {
    let mut f = header();
    for nr in [
        libc::SYS_setns,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        428,
        429,
        430,
        431,
        432,
        433,
        442,
        467,
    ] {
        // 新 mount API 的编号在 x86_64/aarch64 一致，包含 open_tree_attr (467)。
        deny(&mut f, nr, libc::EPERM);
    }
    deny(&mut f, libc::SYS_clone3, libc::ENOSYS);
    for (nr, mask) in [
        (
            libc::SYS_unshare,
            libc::CLONE_NEWUSER | libc::CLONE_NEWNS | 0x00100000,
        ),
        (libc::SYS_clone, libc::CLONE_NEWUSER | libc::CLONE_NEWNS),
    ] {
        f.extend([
            op(0x15, 0, 3, nr as u32),
            op(0x20, 0, 0, 16),
            op(0x45, 0, 1, mask as u32),
            op(0x06, 0, 0, ERRNO | libc::EPERM as u32),
            op(0x20, 0, 0, 0),
        ]);
    }
    f.push(op(0x06, 0, 0, ALLOW));
    f
}

#[cfg(test)]
mod tests {
    use super::*;
    fn evaluate(f: &[libc::sock_filter], nr: u32, arg: u64, arch: u32) -> u32 {
        let mut pc = 0;
        let mut a = 0;
        loop {
            let i = &f[pc];
            match i.code {
                0x20 => {
                    a = match i.k {
                        0 => nr,
                        4 => arch,
                        16 => arg as u32,
                        _ => panic!("未知 load"),
                    }
                }
                0x15 | 0x45 => {
                    pc += if if i.code == 0x15 {
                        a == i.k
                    } else {
                        a & i.k != 0
                    } {
                        i.jt
                    } else {
                        i.jf
                    } as usize
                }
                0x06 => return i.k,
                _ => panic!("未知指令"),
            }
            pc += 1;
        }
    }
    #[test]
    fn rules_cover_abi_flags_and_thread_fallback() {
        let arch = if cfg!(target_arch = "x86_64") {
            0xc000003e
        } else {
            0xc00000b7
        };
        let unix = unix();
        for domain in [1, 40, 0xffff_ffff_0000_0001] {
            assert_eq!(
                evaluate(&unix, libc::SYS_socket as u32, domain, arch),
                ERRNO | 1
            );
        }
        assert_eq!(evaluate(&unix, libc::SYS_socket as u32, 2, arch), ALLOW);
        assert_eq!(evaluate(&unix, libc::SYS_socketpair as u32, 1, arch), ALLOW);
        for nr in [425, 426, 427] {
            assert_eq!(evaluate(&unix, nr, 0, arch), ERRNO | 1);
        }
        let ns = namespaces();
        for nr in [
            428,
            429,
            430,
            431,
            432,
            433,
            442,
            467,
            libc::SYS_mount as u32,
            libc::SYS_setns as u32,
        ] {
            assert_eq!(evaluate(&ns, nr, 0, arch), ERRNO | 1);
        }
        for nr in [libc::SYS_clone, libc::SYS_unshare] {
            for flag in [libc::CLONE_NEWUSER, libc::CLONE_NEWNS] {
                assert_eq!(
                    evaluate(&ns, nr as u32, (flag | 17) as u64, arch),
                    ERRNO | 1
                );
            }
        }
        assert_eq!(
            evaluate(&ns, libc::SYS_clone as u32, 0x00100000, arch),
            ALLOW
        );
        assert_eq!(
            evaluate(&ns, libc::SYS_unshare as u32, 0x00100000, arch),
            ERRNO | 1
        );
        assert_eq!(
            evaluate(&ns, libc::SYS_clone3 as u32, 0, arch),
            ERRNO | libc::ENOSYS as u32
        );
        assert_eq!(evaluate(&ns, 0, 0, 0), KILL);
        if cfg!(target_arch = "x86_64") {
            assert_eq!(evaluate(&ns, 0x40000000, 0, arch), KILL);
        }
    }
}
