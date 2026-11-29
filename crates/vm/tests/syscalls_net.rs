//! Networking syscall characterization tests (`AF_INET` loopback TCP/UDP, `Isolated` mode
//! `-EACCES`, `AF_UNIX` `socketpair` + `SCM_RIGHTS` FD passing, and `sendmmsg`/`recvmmsg`).

#![allow(clippy::panic)]

mod support;

use support::{
    decode_i64s, linux, run_wasm, run_wasm_with_env, Arg, BaseImage, Errno, NetworkConfig,
    NetworkMode, WasmProg,
};

const SCM_RIGHTS: i32 = 1;

fn copy_at(dst: &mut [u8], off: usize, src: &[u8]) {
    if let Some(s) = dst.get_mut(off..off.saturating_add(src.len())) {
        s.copy_from_slice(src);
    }
}

fn encode_sockaddr_in(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut out = [0_u8; 16];
    copy_at(&mut out, 0, &linux::AF_INET.to_le_bytes());
    copy_at(&mut out, 2, &port.to_be_bytes());
    copy_at(&mut out, 4, &ip);
    out
}

fn encode_sockaddr_un(path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len().saturating_add(3));
    out.extend_from_slice(&linux::AF_UNIX.to_le_bytes());
    out.extend_from_slice(path);
    out.push(0);
    out
}

fn encode_iovec(base: i64, len: i64) -> [u8; 16] {
    let mut out = [0_u8; 16];
    copy_at(&mut out, 0, &base.to_le_bytes());
    copy_at(&mut out, 8, &len.to_le_bytes());
    out
}

fn encode_msghdr(
    name: i64,
    namelen: u32,
    iov: i64,
    iovlen: i32,
    ctrl: i64,
    ctrllen: u32,
) -> [u8; 56] {
    let mut out = [0_u8; 56];
    copy_at(&mut out, 0, &name.to_le_bytes());
    copy_at(&mut out, 8, &namelen.to_le_bytes());
    copy_at(&mut out, 16, &iov.to_le_bytes());
    copy_at(&mut out, 24, &iovlen.to_le_bytes());
    copy_at(&mut out, 32, &ctrl.to_le_bytes());
    copy_at(&mut out, 40, &ctrllen.to_le_bytes());
    out
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    buf.get(off..off.saturating_add(2)).and_then(|s| <[u8; 2]>::try_from(s).ok()).map(u16::from_le_bytes)
}

fn read_u16_be(buf: &[u8], off: usize) -> Option<u16> {
    buf.get(off..off.saturating_add(2)).and_then(|s| <[u8; 2]>::try_from(s).ok()).map(u16::from_be_bytes)
}

fn read_i32_le(buf: &[u8], off: usize) -> Option<i32> {
    buf.get(off..off.saturating_add(4)).and_then(|s| <[u8; 4]>::try_from(s).ok()).map(i32::from_le_bytes)
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    buf.get(off..off.saturating_add(4)).and_then(|s| <[u8; 4]>::try_from(s).ok()).map(u32::from_le_bytes)
}

fn load_local_i32(p: &mut WasmProg, addr: i64) -> u32 {
    let loc = p.local_i64();
    p.load_i32_sext_at(addr);
    p.local_set(loc);
    loc
}

fn rec_getsockopt(p: &mut WasmProg, fd: u32, level: i32, opt: i32, val: i64, len: i64) {
    let _ = p.record_sys(
        "SYS_getsockopt",
        &[Arg::WrapLocalI64(fd), Arg::I32(level), Arg::I32(opt), Arg::I64(val), Arg::I64(len)],
    );
}

fn rec_setsockopt(p: &mut WasmProg, fd: u32, level: i32, opt: i32, val: i64, len: i32) {
    let _ = p.record_sys(
        "SYS_setsockopt",
        &[Arg::WrapLocalI64(fd), Arg::I32(level), Arg::I32(opt), Arg::I64(val), Arg::I32(len)],
    );
}

fn rec_sendto(p: &mut WasmProg, fd: u32, buf: i64, len: i64, flags: i32, dst: i64, alen: i32) {
    let _ = p.record_sys(
        "SYS_sendto",
        &[Arg::WrapLocalI64(fd), Arg::I64(buf), Arg::I64(len), Arg::I32(flags), Arg::I64(dst), Arg::I32(alen)],
    );
}

fn rec_recvfrom(p: &mut WasmProg, fd: u32, buf: i64, len: i64, flags: i32, src: i64, alen: i64) {
    let _ = p.record_sys(
        "SYS_recvfrom",
        &[Arg::WrapLocalI64(fd), Arg::I64(buf), Arg::I64(len), Arg::I32(flags), Arg::I64(src), Arg::I64(alen)],
    );
}

#[test]
fn inet_loopback_tcp_lifecycle_sockopts_peek_shutdown_and_isolated_eacces() {
    let mut p = WasmProg::new();
    let bind_loop0 = p.data(&encode_sockaddr_in([127, 0, 0, 1], 0));
    let ext_addr = p.data(&encode_sockaddr_in([8, 8, 8, 8], 80));
    let srv_addr = p.scratch(16);
    let peer_addr = p.scratch(16);
    let cli_local = p.scratch(16);
    let cli_peer = p.scratch(16);
    let addrlen = p.data(&16_u32.to_le_bytes());
    let opt_zero = p.data(&0_i32.to_le_bytes());
    let opt_one = p.data(&1_i32.to_le_bytes());
    let opt_out = p.scratch(16);
    let opt_len = p.data(&4_u32.to_le_bytes());
    let tx_msg = p.data(b"ping-tcp");
    let peek_buf = p.scratch(8);
    let full_buf = p.scratch(16);

    // 1. Nonblocking TCP server socket; inspect/toggle SO_TYPE, SO_ERROR, SO_REUSEADDR
    let srv_flags = linux::SOCK_STREAM | linux::SOCK_NONBLOCK | linux::SOCK_CLOEXEC;
    let srv = p.record_sys("SYS_socket", &[Arg::I32(i32::from(linux::AF_INET)), Arg::I32(srv_flags), Arg::I32(0)]);
    rec_getsockopt(&mut p, srv, linux::SOL_SOCKET, linux::SO_TYPE, opt_out, opt_len);
    rec_getsockopt(&mut p, srv, linux::SOL_SOCKET, linux::SO_ERROR, opt_out.saturating_add(4), opt_len);
    rec_setsockopt(&mut p, srv, linux::SOL_SOCKET, linux::SO_REUSEADDR, opt_zero, 4);
    rec_getsockopt(&mut p, srv, linux::SOL_SOCKET, linux::SO_REUSEADDR, opt_out.saturating_add(8), opt_len);
    rec_setsockopt(&mut p, srv, linux::SOL_SOCKET, linux::SO_REUSEADDR, opt_one, 4);
    rec_getsockopt(&mut p, srv, linux::SOL_SOCKET, linux::SO_REUSEADDR, opt_out.saturating_add(12), opt_len);

    // 2. Bind 127.0.0.1:0, getsockname, unconnected getpeername -> -ENOTCONN, listen, empty accept4 -> -EAGAIN
    let _ = p.record_sys("SYS_bind", &[Arg::WrapLocalI64(srv), Arg::I64(bind_loop0), Arg::I32(16)]);
    let _ = p.record_sys("SYS_getsockname", &[Arg::WrapLocalI64(srv), Arg::I64(srv_addr), Arg::I64(addrlen)]);
    let _ = p.record_sys("SYS_getpeername", &[Arg::WrapLocalI64(srv), Arg::I64(peer_addr), Arg::I64(addrlen)]);
    let _ = p.record_sys("SYS_listen", &[Arg::WrapLocalI64(srv), Arg::I32(8)]);
    let _ = p.record_sys(
        "SYS_accept4",
        &[Arg::WrapLocalI64(srv), Arg::I64(peer_addr), Arg::I64(addrlen), Arg::I32(linux::SOCK_NONBLOCK)],
    );

    // 3. Client socket: external IP connect -> -EACCES under Isolated, then loopback connect -> 0, accept4 -> fd
    let cli = p.record_sys("SYS_socket", &[Arg::I32(i32::from(linux::AF_INET)), Arg::I32(linux::SOCK_STREAM), Arg::I32(0)]);
    let _ = p.record_sys("SYS_connect", &[Arg::WrapLocalI64(cli), Arg::I64(ext_addr), Arg::I32(16)]);
    let _ = p.record_sys("SYS_connect", &[Arg::WrapLocalI64(cli), Arg::I64(srv_addr), Arg::I32(16)]);
    let _ = p.record_sys("SYS_connect", &[Arg::WrapLocalI64(cli), Arg::I64(srv_addr), Arg::I32(16)]);
    p.store_i32_at(addrlen, 16);
    let acc = p.record_sys(
        "SYS_accept4",
        &[Arg::WrapLocalI64(srv), Arg::I64(peer_addr), Arg::I64(addrlen), Arg::I32(linux::SOCK_CLOEXEC)],
    );
    p.store_i32_at(addrlen, 16);
    let _ = p.record_sys("SYS_getsockname", &[Arg::WrapLocalI64(cli), Arg::I64(cli_local), Arg::I64(addrlen)]);
    p.store_i32_at(addrlen, 16);
    let _ = p.record_sys("SYS_getpeername", &[Arg::WrapLocalI64(cli), Arg::I64(cli_peer), Arg::I64(addrlen)]);

    // 4. sendto + recvfrom(MSG_PEEK) + full recvfrom + shutdown(SHUT_WR) -> peer EOF & writer -EPIPE
    rec_sendto(&mut p, cli, tx_msg, 8, 0, 0, 0);
    rec_recvfrom(&mut p, acc, peek_buf, 4, linux::MSG_PEEK, 0, 0);
    rec_recvfrom(&mut p, acc, full_buf, 16, 0, 0, 0);
    let _ = p.record_sys("SYS_shutdown", &[Arg::WrapLocalI64(cli), Arg::I32(linux::SHUT_WR)]);
    rec_recvfrom(&mut p, acc, full_buf, 16, 0, 0, 0);
    rec_sendto(&mut p, cli, tx_msg, 1, linux::MSG_NOSIGNAL, 0, 0);

    for (addr, len) in [
        (opt_out, 16),
        (srv_addr, 16),
        (peer_addr, 16),
        (cli_local, 16),
        (cli_peer, 16),
        (peek_buf, 4),
        (full_buf, 8),
    ] {
        p.write_stdout(addr, len);
    }

    let net_cfg = NetworkConfig { mode: NetworkMode::Isolated, ..NetworkConfig::default() };
    let out = run_wasm_with_env(&p.finish(), BaseImage::new(), Vec::new(), net_cfg, vec!["/bin/test".to_string()], Vec::new());
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout.len(), 292);
    let rets = decode_i64s(out.stdout.get(..200).unwrap_or(&[]));
    let enotconn = Errno::Enotconn.to_syscall_ret();
    let eagain = Errno::Eagain.to_syscall_ret();
    let eacces = Errno::Eacces.to_syscall_ret();
    let eisconn = Errno::Eisconn.to_syscall_ret();
    let epipe = Errno::Epipe.to_syscall_ret();
    assert_eq!(
        rets,
        vec![3, 0, 0, 0, 0, 0, 0, 0, 0, enotconn, 0, eagain, 4, eacces, 0, eisconn, 5, 0, 0, 8, 4, 8, 0, 0, epipe]
    );

    let opts = out.stdout.get(200..216).unwrap_or(&[]);
    assert_eq!(read_i32_le(opts, 0), Some(linux::SOCK_STREAM));
    assert_eq!(read_i32_le(opts, 4), Some(0));
    assert_eq!(read_i32_le(opts, 8), Some(0));
    assert_eq!(read_i32_le(opts, 12), Some(1));

    let srv_sa = out.stdout.get(216..232).unwrap_or(&[]);
    let peer_sa = out.stdout.get(232..248).unwrap_or(&[]);
    let cli_loc_sa = out.stdout.get(248..264).unwrap_or(&[]);
    let cli_peer_sa = out.stdout.get(264..280).unwrap_or(&[]);
    assert_eq!(read_u16_le(srv_sa, 0), Some(linux::AF_INET));
    assert_ne!(read_u16_be(srv_sa, 2), Some(0));
    assert_eq!(srv_sa.get(4..8), Some([127, 0, 0, 1].as_slice()));
    assert_eq!(srv_sa, cli_peer_sa);
    assert_eq!(peer_sa, cli_loc_sa);
    assert_eq!(out.stdout.get(280..284), Some(b"ping".as_slice()));
    assert_eq!(out.stdout.get(284..292), Some(b"ping-tcp".as_slice()));
}

#[test]
fn inet_loopback_udp_sendto_recvfrom_peek_connect_and_isolated_eacces() {
    let mut p = WasmProg::new();
    let bind_loop0 = p.data(&encode_sockaddr_in([127, 0, 0, 1], 0));
    let ext_dns = p.data(&encode_sockaddr_in([1, 1, 1, 1], 53));
    let rx_addr = p.scratch(16);
    let src_addr = p.scratch(16);
    let addrlen = p.data(&16_u32.to_le_bytes());
    let opt_out = p.scratch(4);
    let opt_len = p.data(&4_u32.to_le_bytes());
    let dgram1 = p.data(b"udp-dgram");
    let dgram2 = p.data(b"conn!");
    let peek_buf = p.scratch(8);
    let rbuf1 = p.scratch(16);
    let rbuf2 = p.scratch(16);

    let dgram_nb = linux::SOCK_DGRAM | linux::SOCK_NONBLOCK;
    let rx = p.record_sys("SYS_socket", &[Arg::I32(i32::from(linux::AF_INET)), Arg::I32(dgram_nb), Arg::I32(0)]);
    let tx = p.record_sys("SYS_socket", &[Arg::I32(i32::from(linux::AF_INET)), Arg::I32(dgram_nb), Arg::I32(0)]);
    rec_getsockopt(&mut p, rx, linux::SOL_SOCKET, linux::SO_TYPE, opt_out, opt_len);
    let _ = p.record_sys("SYS_bind", &[Arg::WrapLocalI64(rx), Arg::I64(bind_loop0), Arg::I32(16)]);
    let _ = p.record_sys("SYS_getsockname", &[Arg::WrapLocalI64(rx), Arg::I64(rx_addr), Arg::I64(addrlen)]);

    rec_recvfrom(&mut p, rx, rbuf1, 16, 0, 0, 0);
    rec_sendto(&mut p, tx, dgram1, 9, 0, 0, 0);
    rec_sendto(&mut p, tx, dgram1, 9, 0, ext_dns, 16);
    rec_sendto(&mut p, tx, dgram1, 9, 0, rx_addr, 16);
    p.store_i32_at(addrlen, 16);
    rec_recvfrom(&mut p, rx, peek_buf, 3, linux::MSG_PEEK, src_addr, addrlen);
    rec_recvfrom(&mut p, rx, rbuf1, 16, 0, 0, 0);
    let _ = p.record_sys("SYS_connect", &[Arg::WrapLocalI64(tx), Arg::I64(rx_addr), Arg::I32(16)]);
    rec_sendto(&mut p, tx, dgram2, 5, 0, 0, 0);
    rec_recvfrom(&mut p, rx, rbuf2, 16, 0, 0, 0);

    for (addr, len) in [(opt_out, 4), (src_addr, 16), (peek_buf, 3), (rbuf1, 9), (rbuf2, 5)] {
        p.write_stdout(addr, len);
    }

    let out = run_wasm(&p.finish(), &["/bin/net_udp"], &[], b"");
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout.len(), 149);
    let rets = decode_i64s(out.stdout.get(..112).unwrap_or(&[]));
    let eagain = Errno::Eagain.to_syscall_ret();
    let edest = Errno::Edestaddrreq.to_syscall_ret();
    let eacces = Errno::Eacces.to_syscall_ret();
    assert_eq!(rets, vec![3, 4, 0, 0, 0, eagain, edest, eacces, 9, 3, 9, 0, 5, 5]);
    assert_eq!(read_i32_le(&out.stdout, 112), Some(linux::SOCK_DGRAM));
    let src_sa = out.stdout.get(116..132).unwrap_or(&[]);
    assert_eq!(read_u16_le(src_sa, 0), Some(linux::AF_INET));
    assert_ne!(read_u16_be(src_sa, 2), Some(0));
    assert_eq!(src_sa.get(4..8), Some([127, 0, 0, 1].as_slice()));
    assert_eq!(out.stdout.get(132..135), Some(b"udp".as_slice()));
    assert_eq!(out.stdout.get(135..144), Some(b"udp-dgram".as_slice()));
    assert_eq!(out.stdout.get(144..149), Some(b"conn!".as_slice()));
}

#[test]
fn unix_socketpair_sendmsg_recvmsg_scm_rights_and_mmsg_batch_transfer() {
    let mut p = WasmProg::new();
    let secret_path = p.cstr("/secret_scm.txt");
    let secret_data = p.data(b"scm-rights-content!");
    let unix_sock_addr = p.data(&encode_sockaddr_un(b"/tmp_u.sock"));
    let sv = p.scratch(8);
    let dgram_sv = p.scratch(8);

    // 1. Open /secret_scm.txt and write 19 bytes; create AF_UNIX SOCK_STREAM socketpair
    let creat_rw = linux::O_CREAT | linux::O_RDWR | linux::O_TRUNC;
    let file_fd = p.record_sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(secret_path), Arg::I32(creat_rw), Arg::I32(0o600)]);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(file_fd), Arg::I64(secret_data), Arg::I64(19)]);
    let _ = p.record_sys("SYS_socketpair", &[Arg::I32(i32::from(linux::AF_INET)), Arg::I32(linux::SOCK_STREAM), Arg::I32(0), Arg::I64(sv)]);
    let _ = p.record_sys("SYS_socketpair", &[Arg::I32(i32::from(linux::AF_UNIX)), Arg::I32(linux::SOCK_STREAM), Arg::I32(0), Arg::I64(sv)]);
    let sv0 = load_local_i32(&mut p, sv);
    let sv1 = load_local_i32(&mut p, sv.saturating_add(4));

    // 2. Scatter/gather sendmsg + SCM_RIGHTS (cmsg_len=20, SOL_SOCKET=1, SCM_RIGHTS=1)
    let tx_part1 = p.data(b"hdr:");
    let tx_part2 = p.data(b"body");
    let mut tx_iov_bytes = Vec::with_capacity(32);
    tx_iov_bytes.extend_from_slice(&encode_iovec(tx_part1, 4));
    tx_iov_bytes.extend_from_slice(&encode_iovec(tx_part2, 4));
    let tx_iov = p.data(&tx_iov_bytes);

    let mut cmsg_tx = [0_u8; 24];
    copy_at(&mut cmsg_tx, 0, &20_u32.to_le_bytes());
    copy_at(&mut cmsg_tx, 8, &linux::SOL_SOCKET.to_le_bytes());
    copy_at(&mut cmsg_tx, 12, &SCM_RIGHTS.to_le_bytes());
    let cmsg_tx_ptr = p.data(&cmsg_tx);
    p.store_local_i32_at(cmsg_tx_ptr.saturating_add(16), file_fd);
    let send_hdr = p.data(&encode_msghdr(0, 0, tx_iov, 2, cmsg_tx_ptr, 24));

    let _ = p.record_sys("SYS_sendmsg", &[Arg::WrapLocalI64(sv0), Arg::I64(send_hdr), Arg::I32(0)]);
    let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(file_fd)]);
    let _ = p.record_sys("SYS_unlinkat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(secret_path), Arg::I32(0)]);

    // 3. recvmsg(MSG_CMSG_CLOEXEC): verify new FD has FD_CLOEXEC and preads original 19 bytes!
    let rx_part1 = p.scratch(4);
    let rx_part2 = p.scratch(4);
    let mut rx_iov_bytes = Vec::with_capacity(32);
    rx_iov_bytes.extend_from_slice(&encode_iovec(rx_part1, 4));
    rx_iov_bytes.extend_from_slice(&encode_iovec(rx_part2, 4));
    let rx_iov = p.data(&rx_iov_bytes);
    let cmsg_rx_ptr = p.scratch(32);
    let recv_hdr = p.data(&encode_msghdr(0, 0, rx_iov, 2, cmsg_rx_ptr, 32));

    let _ = p.record_sys("SYS_recvmsg", &[Arg::WrapLocalI64(sv1), Arg::I64(recv_hdr), Arg::I32(linux::MSG_CMSG_CLOEXEC)]);
    let new_fd = load_local_i32(&mut p, cmsg_rx_ptr.saturating_add(16));
    p.record_local_i64(new_fd);
    let _ = p.record_sys("SYS_fcntl", &[Arg::WrapLocalI64(new_fd), Arg::I32(linux::F_GETFD), Arg::I64(0)]);
    let file_rbuf = p.scratch(24);
    let _ = p.record_sys("SYS_pread64", &[Arg::WrapLocalI64(new_fd), Arg::I64(file_rbuf), Arg::I64(19), Arg::I64(0)]);
    let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(new_fd)]);

    // 4. Batch datagram transfer via sendmmsg / recvmmsg + AF_UNIX filesystem bind/listen
    let dgram_nb = linux::SOCK_DGRAM | linux::SOCK_NONBLOCK;
    let _ = p.record_sys("SYS_socketpair", &[Arg::I32(i32::from(linux::AF_UNIX)), Arg::I32(dgram_nb), Arg::I32(0), Arg::I64(dgram_sv)]);
    let dsv0 = load_local_i32(&mut p, dgram_sv);
    let dsv1 = load_local_i32(&mut p, dgram_sv.saturating_add(4));

    let m1 = p.data(b"batch-1");
    let m2 = p.data(b"batch-two!");
    let m3 = p.data(b"b3");
    let send_iovs = [
        p.data(&encode_iovec(m1, 7)),
        p.data(&encode_iovec(m2, 10)),
        p.data(&encode_iovec(m3, 2)),
    ];
    let mut send_vec = vec![0_u8; 192];
    for (idx, iov_addr) in send_iovs.into_iter().enumerate() {
        copy_at(&mut send_vec, idx.saturating_mul(64), &encode_msghdr(0, 0, iov_addr, 1, 0, 0));
    }
    let send_mmsg = p.data(&send_vec);

    let r1 = p.scratch(16);
    let r2 = p.scratch(16);
    let r3 = p.scratch(16);
    let r4 = p.scratch(16);
    let recv_iovs = [
        p.data(&encode_iovec(r1, 16)),
        p.data(&encode_iovec(r2, 16)),
        p.data(&encode_iovec(r3, 16)),
        p.data(&encode_iovec(r4, 16)),
    ];
    let mut recv_vec = vec![0_u8; 256];
    for (idx, iov_addr) in recv_iovs.into_iter().enumerate() {
        copy_at(&mut recv_vec, idx.saturating_mul(64), &encode_msghdr(0, 0, iov_addr, 1, 0, 0));
    }
    let recv_mmsg = p.data(&recv_vec);

    let _ = p.record_sys("SYS_sendmmsg", &[Arg::WrapLocalI64(dsv0), Arg::I64(send_mmsg), Arg::I32(3), Arg::I32(0)]);
    let _ = p.record_sys("SYS_recvmmsg", &[Arg::WrapLocalI64(dsv1), Arg::I64(recv_mmsg), Arg::I32(4), Arg::I32(0), Arg::I64(0)]);

    let usock = p.record_sys("SYS_socket", &[Arg::I32(i32::from(linux::AF_UNIX)), Arg::I32(linux::SOCK_STREAM), Arg::I32(0)]);
    let _ = p.record_sys("SYS_bind", &[Arg::WrapLocalI64(usock), Arg::I64(unix_sock_addr), Arg::I32(14)]);
    let _ = p.record_sys("SYS_listen", &[Arg::WrapLocalI64(usock), Arg::I32(4)]);

    for (addr, len) in [
        (rx_part1, 4),
        (rx_part2, 4),
        (cmsg_rx_ptr, 16),
        (file_rbuf, 19),
        (recv_mmsg.saturating_add(56), 4),
        (recv_mmsg.saturating_add(120), 4),
        (recv_mmsg.saturating_add(184), 4),
        (r1, 7),
        (r2, 10),
        (r3, 2),
    ] {
        p.write_stdout(addr, len);
    }

    let out = run_wasm(&p.finish(), &["/bin/net_unix"], &[], b"");
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout.len(), 218);
    let rets = decode_i64s(out.stdout.get(..144).unwrap_or(&[]));
    let eop = Errno::Eopnotsupp.to_syscall_ret();
    let cloexec = i64::from(linux::FD_CLOEXEC);
    assert_eq!(rets, vec![3, 19, eop, 0, 8, 0, 0, 8, 3, cloexec, 19, 0, 0, 3, 3, 7, 0, 0]);

    assert_eq!(out.stdout.get(144..152), Some(b"hdr:body".as_slice()));
    let cmsg_hdr = out.stdout.get(152..168).unwrap_or(&[]);
    assert_eq!(read_u32_le(cmsg_hdr, 0), Some(20));
    assert_eq!(read_i32_le(cmsg_hdr, 8), Some(linux::SOL_SOCKET));
    assert_eq!(read_i32_le(cmsg_hdr, 12), Some(SCM_RIGHTS));
    assert_eq!(out.stdout.get(168..187), Some(b"scm-rights-content!".as_slice()));
    assert_eq!(read_u32_le(&out.stdout, 187), Some(7));
    assert_eq!(read_u32_le(&out.stdout, 191), Some(10));
    assert_eq!(read_u32_le(&out.stdout, 195), Some(2));
    assert_eq!(out.stdout.get(199..206), Some(b"batch-1".as_slice()));
    assert_eq!(out.stdout.get(206..216), Some(b"batch-two!".as_slice()));
    assert_eq!(out.stdout.get(216..218), Some(b"b3".as_slice()));
}
