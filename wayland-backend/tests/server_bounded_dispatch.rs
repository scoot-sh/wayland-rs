//! `Backend::dispatch_all_clients_bounded` reads each ready client's socket
//! at most once per call, so a client writing without pause cannot keep it
//! from returning, and calling it while the poll fd is readable dispatches
//! every request, in order.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use wayland_backend::rs::server::{Backend, ClientData};

struct Data;
impl ClientData for Data {}

fn syncs(first_id: u32, count: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(12 * count as usize);
    for id in first_id..first_id + count {
        for word in [1u32, 12 << 16, id] {
            bytes.extend_from_slice(&word.to_ne_bytes());
        }
    }
    bytes
}

fn readable(backend: &Backend<()>) -> bool {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    let fd = backend.poll_fd();
    let mut fds = [PollFd::new(&fd, PollFlags::IN)];
    poll(&mut fds, Some(&Timespec::default())).unwrap() > 0
}

#[test]
fn bounded_dispatch_reads_each_client_once_and_keeps_every_request_in_order() {
    const COUNT: u32 = 2000;
    let mut backend = Backend::<()>::new().unwrap();
    let (server, mut client) = UnixStream::pair().unwrap();
    backend.handle().insert_client(server, Arc::new(Data)).unwrap();
    client.write_all(&syncs(2, COUNT)).unwrap();

    // One read is at most one in-buffer (4096 bytes): far fewer than COUNT.
    let first = backend.dispatch_all_clients_bounded(&mut ()).unwrap();
    assert!(first > 0 && first <= 4096 / 12, "first pass dispatched {first}");
    assert!(readable(&backend), "the unread rest must keep the poll fd readable");

    let mut total = first;
    let mut passes = 1;
    let mut replies = Vec::new();
    let mut buf = vec![0u8; 1 << 16];
    client.set_nonblocking(true).unwrap();
    while readable(&backend) {
        total += backend.dispatch_all_clients_bounded(&mut ()).unwrap();
        passes += 1;
        backend.flush(None).unwrap();
        while let Ok(n) = client.read(&mut buf) {
            replies.extend_from_slice(&buf[..n]);
        }
        assert!(passes < 10_000, "the poll fd never stopped being readable");
    }
    backend.flush(None).unwrap();
    while let Ok(n) = client.read(&mut buf) {
        replies.extend_from_slice(&buf[..n]);
    }
    assert_eq!(total, COUNT as usize);
    assert!(passes > 1);
    assert_eq!(backend.dispatch_all_clients_bounded(&mut ()).unwrap(), 0);

    // Each sync is answered by wl_callback.done (sent by the callback) then
    // wl_display.delete_id: the callbacks' ids must come back in order.
    let words: Vec<u32> =
        replies.chunks_exact(4).map(|w| u32::from_ne_bytes([w[0], w[1], w[2], w[3]])).collect();
    let done: Vec<u32> =
        words.chunks_exact(3).filter(|m| m[1] == (12 << 16) && m[0] != 1).map(|m| m[0]).collect();
    assert_eq!(done, (2..2 + COUNT).collect::<Vec<_>>());
}

#[test]
fn bounded_dispatch_returns_while_a_client_writes_without_pause() {
    let mut backend = Backend::<()>::new().unwrap();
    let (server, client) = UnixStream::pair().unwrap();
    backend.handle().insert_client(server, Arc::new(Data)).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let mut reader = client.try_clone().unwrap();
    reader.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
    let read_stop = stop.clone();
    let read = std::thread::spawn(move || {
        let mut buf = vec![0u8; 1 << 16];
        while !read_stop.load(Ordering::Relaxed) {
            if let Ok(0) = reader.read(&mut buf) {
                return;
            }
        }
    });
    let write_stop = stop.clone();
    let mut writer = client;
    writer.set_write_timeout(Some(Duration::from_millis(20))).unwrap();
    let write = std::thread::spawn(move || {
        let until = Instant::now() + Duration::from_secs(5);
        let mut id = 2u32;
        while !write_stop.load(Ordering::Relaxed) && Instant::now() < until {
            let _ = writer.write(&syncs(id, 256));
            id = id.wrapping_add(256).max(2);
        }
    });
    std::thread::sleep(Duration::from_millis(20));
    let mut slowest = Duration::ZERO;
    for _ in 0..200 {
        let start = Instant::now();
        backend.dispatch_all_clients_bounded(&mut ()).unwrap();
        slowest = slowest.max(start.elapsed());
        let _ = backend.flush(None);
    }
    stop.store(true, Ordering::Relaxed);
    write.join().unwrap();
    read.join().unwrap();
    assert!(slowest < Duration::from_secs(1), "one bounded pass took {slowest:?}");
}
