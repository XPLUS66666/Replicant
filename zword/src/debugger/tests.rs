//! A scripted in-process debug server: the protocol client against good and
//! hostile servers (malformed packets, huge lengths, checksum errors, a
//! server that never answers, a server that hangs up).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use super::client::{Client, RunState};
use super::link::{Link, Lost, TimedOut};
use super::rsp::{self, Event, Framer};
use super::tdesc::Arch;
use super::{Connection, Registry};

/// The client's end of an in-memory stream.
struct ChannelReader {
    incoming: mpsc::Receiver<Vec<u8>>,
    pending: Vec<u8>,
}

impl Read for ChannelReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.pending.is_empty() {
            match self.incoming.recv() {
                Ok(bytes) => self.pending = bytes,
                Err(_) => return Ok(0),
            }
        }
        let count = buffer.len().min(self.pending.len());
        buffer[..count].copy_from_slice(&self.pending[..count]);
        self.pending.drain(..count);
        Ok(count)
    }
}

struct ChannelWriter(mpsc::Sender<Vec<u8>>);

impl Write for ChannelWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .send(bytes.to_vec())
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What the server does with a packet: raw bytes to send back (each item
/// is written as is), or hang up.
enum Reply {
    Raw(Vec<Vec<u8>>),
    HangUp,
}

fn packet(payload: &str) -> Vec<u8> {
    rsp::frame(payload.as_bytes())
}

fn reply(payload: &str) -> Reply {
    Reply::Raw(vec![packet(payload)])
}

/// Start a server thread with `handler` and return a link to it. The server
/// acknowledges packets until no-ack mode is accepted.
fn serve(mut handler: impl FnMut(&[u8]) -> Reply + Send + 'static) -> Link {
    let (to_server, from_client) = mpsc::channel::<Vec<u8>>();
    let (to_client, from_server) = mpsc::channel::<Vec<u8>>();
    thread::spawn(move || {
        let mut framer = Framer::default();
        let mut ack = true;
        while let Ok(bytes) = from_client.recv() {
            if bytes == [0x03] {
                match handler(b"\x03") {
                    Reply::Raw(items) => {
                        for item in items {
                            let _ = to_client.send(item);
                        }
                    }
                    Reply::HangUp => return,
                }
                continue;
            }
            let mut events = Vec::new();
            if framer.feed(&bytes, &mut events).is_err() {
                return;
            }
            for event in events {
                let Event::Packet(payload) = event else {
                    continue;
                };
                if ack {
                    let _ = to_client.send(b"+".to_vec());
                }
                if payload == b"QStartNoAckMode" {
                    let _ = to_client.send(packet("OK"));
                    ack = false;
                    continue;
                }
                match handler(&payload) {
                    Reply::Raw(items) => {
                        for item in items {
                            let _ = to_client.send(item);
                        }
                    }
                    Reply::HangUp => return,
                }
            }
        }
    });
    Link::from_parts(
        ChannelReader {
            incoming: from_server,
            pending: Vec::new(),
        },
        ChannelWriter(to_server),
    )
    .expect("link")
}

/// A small x86-64 target: builtin register layout (no target.xml), memory
/// at 0x401000, a breakpoint the continue packet runs to.
struct Target {
    registers: Vec<u64>,
    memory: BTreeMap<u64, u8>,
    breakpoints: Vec<u64>,
}

const ENTRY: u64 = 0x401000;

fn target_handler() -> impl FnMut(&[u8]) -> Reply + Send + 'static {
    let mut target = Target {
        registers: vec![0; 24],
        memory: BTreeMap::new(),
        breakpoints: Vec::new(),
    };
    target.registers[16] = ENTRY;
    target.registers[0] = 0x1234;
    // mov eax, 0x2a; ret; then "hello"
    for (offset, byte) in [0xb8, 0x2a, 0, 0, 0, 0xc3, b'h', b'e', b'l', b'l', b'o']
        .into_iter()
        .enumerate()
    {
        target.memory.insert(ENTRY + offset as u64, byte);
    }
    move |payload: &[u8]| {
        let text = String::from_utf8_lossy(payload).into_owned();
        if text.starts_with("qSupported") {
            return reply("PacketSize=4000;QStartNoAckMode+;qXfer:auxv:read+");
        }
        if text.starts_with("qXfer:auxv:read::") {
            let mut auxv = Vec::new();
            for (key, value) in [(9_u64, ENTRY), (0, 0)] {
                auxv.extend_from_slice(&key.to_le_bytes());
                auxv.extend_from_slice(&value.to_le_bytes());
            }
            let mut body = b"l".to_vec();
            for byte in auxv {
                if matches!(byte, b'$' | b'#' | b'}' | b'*') {
                    body.push(b'}');
                    body.push(byte ^ 0x20);
                } else {
                    body.push(byte);
                }
            }
            // Frame raw (already escaped): compute the checksum by hand.
            let sum = body.iter().fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
            let mut framed = vec![b'$'];
            framed.extend_from_slice(&body);
            framed.extend_from_slice(format!("#{sum:02x}").as_bytes());
            return Reply::Raw(vec![framed]);
        }
        if text == "?" {
            return reply("S05");
        }
        if text == "qOffsets" {
            return reply("");
        }
        if text == "g" {
            let mut out = String::new();
            for (index, value) in target.registers.iter().enumerate() {
                let width = if index < 17 { 8 } else { 4 };
                for byte in &value.to_le_bytes()[..width] {
                    out.push_str(&format!("{byte:02x}"));
                }
            }
            return reply(&out);
        }
        if let Some(rest) = text.strip_prefix('m') {
            let (address, length) = rest.split_once(',').unwrap();
            let address = u64::from_str_radix(address, 16).unwrap();
            let length = usize::from_str_radix(length, 16).unwrap();
            let mut out = String::new();
            for offset in 0..length as u64 {
                match target.memory.get(&(address + offset)) {
                    Some(byte) => out.push_str(&format!("{byte:02x}")),
                    None if offset == 0 => return reply("E14"),
                    None => break,
                }
            }
            return reply(&out);
        }
        if let Some(rest) = text.strip_prefix("Z0,") {
            let address = u64::from_str_radix(rest.split(',').next().unwrap(), 16).unwrap();
            target.breakpoints.push(address);
            return reply("OK");
        }
        if text.starts_with("Z1,") {
            return reply("");
        }
        if let Some(rest) = text.strip_prefix("z0,") {
            let address = u64::from_str_radix(rest.split(',').next().unwrap(), 16).unwrap();
            target.breakpoints.retain(|at| *at != address);
            return reply("OK");
        }
        if text == "c" {
            if let Some(&at) = target.breakpoints.first() {
                target.registers[16] = at;
                return Reply::Raw(vec![
                    packet(&format!("O{}", rsp::to_hex(b"hi\n"))),
                    packet("T05thread:p1.1;swbreak:;"),
                ]);
            }
            // No breakpoint: keep running until interrupted.
            return Reply::Raw(Vec::new());
        }
        if text == "\x03" {
            return reply("T02thread:p1.1;");
        }
        if text == "s" {
            target.registers[16] += 5;
            return reply("T05thread:p1.1;");
        }
        if text == "D" {
            return reply("OK");
        }
        if text == "k" {
            return Reply::HangUp;
        }
        reply("")
    }
}

#[test]
fn a_session_against_a_scripted_server() {
    let link = serve(target_handler());
    let mut connection = Connection::over("b", link, Arch::X86_64).unwrap();
    assert!(!connection.client.ack_mode());
    assert_eq!(connection.client.layout.source, "builtin");
    assert_eq!(connection.load.auxv_entry, Some(ENTRY));
    let stop = connection.last_stop.clone().unwrap();
    assert_eq!(stop.reason, "initial");
    assert_eq!(stop.pc, Some(ENTRY));
    assert_eq!(stop.instruction[..6], [0xb8, 0x2a, 0, 0, 0, 0xc3]);
    let registers = connection.register_values(true);
    assert_eq!(registers["rax"], "0x1234");
    assert_eq!(registers["rip"], "0x401000");

    // A read cut short by the end of mapped memory returns what was read.
    let bytes = connection.client.read_memory(ENTRY + 6, 64).unwrap();
    assert_eq!(bytes, b"hello");
    assert!(connection.client.read_memory(0x10, 4).is_err());

    // Hardware breakpoints unsupported: an explicit unsupported error.
    let error = connection
        .client
        .breakpoint(true, true, ENTRY + 5)
        .unwrap_err();
    assert!(
        error.downcast_ref::<super::Unsupported>().is_some(),
        "{error:#}"
    );

    connection
        .client
        .breakpoint(true, false, ENTRY + 5)
        .unwrap();
    connection.breakpoints.insert(
        ENTRY + 5,
        super::Breakpoint {
            hardware: false,
            static_address: None,
            function: None,
        },
    );
    connection.client.resume(false, None).unwrap();
    let stop = connection
        .client
        .wait_stop(Instant::now() + Duration::from_secs(5))
        .unwrap()
        .unwrap();
    let record = connection.record_stop(stop, None);
    assert_eq!(record.reason, "breakpoint");
    assert_eq!(record.pc, Some(ENTRY + 5));
    assert_eq!(record.console, b"hi\n");
    assert_eq!(record.instruction[0], 0xc3);

    connection
        .client
        .breakpoint(false, false, ENTRY + 5)
        .unwrap();
    connection.breakpoints.clear();
    connection.client.resume(true, None).unwrap();
    connection.stepping = true;
    let stop = connection
        .client
        .wait_stop(Instant::now() + Duration::from_secs(5))
        .unwrap()
        .unwrap();
    assert_eq!(connection.record_stop(stop, None).reason, "step");

    // A continue with no breakpoint runs past the timeout: still running.
    connection.client.resume(false, None).unwrap();
    let waited = connection
        .client
        .wait_stop(Instant::now() + Duration::from_millis(100))
        .unwrap();
    assert!(waited.is_none());
    assert_eq!(connection.client.state, RunState::Running);
    // Reads are refused while running.
    assert!(connection.client.read_registers().is_err());
    connection.client.interrupt().unwrap();
    connection.interrupted = true;
    let stop = connection
        .client
        .wait_stop(Instant::now() + Duration::from_secs(5))
        .unwrap()
        .unwrap();
    assert_eq!(connection.record_stop(stop, None).reason, "interrupted");
    connection.client.close(false).unwrap();
}

#[test]
fn a_server_that_never_answers_times_out() {
    let link = serve(|_| Reply::Raw(Vec::new()));
    let started = Instant::now();
    let error = match Client::handshake(link, Arch::X86_64) {
        Ok(_) => panic!("handshake against a silent server succeeded"),
        Err(error) => error,
    };
    assert!(error.downcast_ref::<TimedOut>().is_some(), "{error:#}");
    assert!(started.elapsed() < Duration::from_secs(20));
}

#[test]
fn checksum_errors_are_bounded() {
    // Every reply has a wrong checksum: the client asks for resends and
    // then gives up.
    let link = serve(|_| Reply::Raw(vec![b"$OK#00".to_vec(); 5]));
    let error = match Client::handshake(link, Arch::X86_64) {
        Ok(_) => panic!("accepted bad checksums"),
        Err(error) => error,
    };
    assert!(format!("{error:#}").contains("checksum"), "{error:#}");
}

#[test]
fn a_huge_packet_loses_the_connection() {
    let link = serve(|payload| {
        if payload.starts_with(b"qSupported") {
            let mut huge = b"$".to_vec();
            huge.extend(std::iter::repeat_n(b'a', rsp::MAX_PACKET + 10));
            Reply::Raw(vec![huge])
        } else {
            reply("")
        }
    });
    let error = match Client::handshake(link, Arch::X86_64) {
        Ok(_) => panic!("accepted a huge packet"),
        Err(error) => error,
    };
    assert!(error.downcast_ref::<Lost>().is_some(), "{error:#}");
}

#[test]
fn malformed_replies_are_errors_not_panics() {
    for bad in [
        "zzzz",                // stop reply of an unknown kind
        "T",                   // stop reply without a signal
        "T05thread:1;01:abc;", // odd register hex
        "W",                   // exit without a code
    ] {
        let link = serve(move |payload| {
            if payload.starts_with(b"qSupported") {
                reply("PacketSize=1000")
            } else if payload == b"?" {
                reply(bad)
            } else {
                reply("")
            }
        });
        assert!(Client::handshake(link, Arch::X86_64).is_err(), "{bad}");
    }
    // A register reply that is not hex, and run-length abuse.
    for g in ["zz", "0*\x7f", "*"] {
        let link = serve(move |payload| {
            if payload.starts_with(b"qSupported") {
                reply("PacketSize=1000")
            } else if payload == b"?" {
                reply("S05")
            } else if payload == b"g" {
                Reply::Raw(vec![{
                    let sum = g.bytes().fold(0_u8, |sum, byte| sum.wrapping_add(byte));
                    format!("${g}#{sum:02x}").into_bytes()
                }])
            } else {
                reply("")
            }
        });
        let (mut client, _) = Client::handshake(link, Arch::X86_64).unwrap();
        assert!(client.read_registers().is_err(), "{g:?}");
    }
    // A target description that is not XML.
    let link = serve(|payload| {
        if payload.starts_with(b"qSupported") {
            reply("qXfer:features:read+")
        } else if payload.starts_with(b"qXfer:features:read:target.xml") {
            reply("l<target><reg name=\"a\" bitsize=\"x\"/></target>")
        } else if payload == b"?" {
            reply("S05")
        } else {
            reply("")
        }
    });
    assert!(Client::handshake(link, Arch::X86_64).is_err());
    // A qXfer that never ends ('m' forever) stops at the bound.
    let link = serve(|payload| {
        if payload.starts_with(b"qSupported") {
            reply("qXfer:features:read+;PacketSize=10000")
        } else if payload.starts_with(b"qXfer:features:read:") {
            reply(&format!("m{}", "a".repeat(60_000)))
        } else if payload == b"?" {
            reply("S05")
        } else {
            reply("")
        }
    });
    let error = match Client::handshake(link, Arch::X86_64) {
        Ok(_) => panic!("an endless qXfer was accepted"),
        Err(error) => error,
    };
    assert!(format!("{error:#}").contains("exceeds"), "{error:#}");
}

#[test]
fn a_hang_up_is_a_lost_connection() {
    let mut handler = target_handler();
    let link = serve(move |payload| {
        if payload == b"c" {
            Reply::HangUp
        } else {
            handler(payload)
        }
    });
    let mut connection = Connection::over("b", link, Arch::X86_64).unwrap();
    connection.client.resume(false, None).unwrap();
    let error = connection
        .client
        .wait_stop(Instant::now() + Duration::from_secs(5))
        .unwrap_err();
    assert!(error.downcast_ref::<Lost>().is_some(), "{error:#}");
    assert!(connection.client.lost.is_some());
    // Every later request reports the lost connection.
    connection.client.state = RunState::Stopped;
    let error = connection.client.read_registers().unwrap_err();
    assert!(error.downcast_ref::<Lost>().is_some(), "{error:#}");
}

#[test]
fn noise_floods_are_bounded() {
    let link = serve(|payload| {
        if payload.starts_with(b"qSupported") {
            Reply::Raw(vec![vec![b'z'; rsp::MAX_NOISE + 1]])
        } else {
            reply("")
        }
    });
    let error = match Client::handshake(link, Arch::X86_64) {
        Ok(_) => panic!("accepted a noise flood"),
        Err(error) => error,
    };
    assert!(error.downcast_ref::<Lost>().is_some(), "{error:#}");
}

#[test]
fn registry_holds_one_connection_per_binary() {
    let registry = Registry::default();
    let first = Connection::over("b", serve(target_handler()), Arch::X86_64).unwrap();
    registry.insert(first).unwrap();
    let second = Connection::over("b", serve(target_handler()), Arch::X86_64).unwrap();
    assert!(registry.insert(second).is_err());
    let pc = registry
        .with("b", Duration::from_millis(100), |connection| {
            connection.last_stop.as_ref().unwrap().pc
        })
        .unwrap();
    assert_eq!(pc, Some(ENTRY));
    assert!(matches!(
        registry.with("other", Duration::ZERO, |_| ()),
        Err(super::Access::None)
    ));
    assert!(registry.remove("b").is_some());
    assert!(registry.is_empty());
}

/// A connection to a command zword started kills the program when it is
/// dropped or closed without a choice; a socket's server is detached from.
#[test]
fn only_a_socket_connection_detaches_by_default() {
    use super::Endpoint;
    assert!(Endpoint::Pipe(vec!["gdbserver".into()]).launched());
    assert!(
        Endpoint::Profile {
            name: "gdb".into(),
            argv: vec!["/usr/bin/gdbserver".into()]
        }
        .launched()
    );
    assert!(!Endpoint::Socket("/tmp/gdb.sock".into()).launched());
}

/// A scripted server whose thread list and writes are hostile.
fn thread_server(list: &'static str) -> Link {
    serve(move |payload| {
        if payload.starts_with(b"qSupported") {
            reply("PacketSize=1000")
        } else if payload == b"?" {
            reply("S05")
        } else if payload == b"qfThreadInfo" || payload == b"qsThreadInfo" {
            reply(list)
        } else if payload.starts_with(b"Hg") {
            reply("OK")
        } else if payload.starts_with(b"M") {
            reply("E01")
        } else {
            reply("")
        }
    })
}

#[test]
fn thread_lists_and_writes_are_bounded() {
    // A list that never ends (`m` on every page) stops at the page bound.
    let (mut client, _) = Client::handshake(thread_server("m1,2"), Arch::X86_64).unwrap();
    assert!(client.threads().is_err());
    // An invalid thread id in the list is an error.
    let (mut client, _) = Client::handshake(thread_server("mzz!"), Arch::X86_64).unwrap();
    assert!(client.threads().is_err());
    // No list at all: the server does not list threads.
    let (mut client, _) = Client::handshake(thread_server(""), Arch::X86_64).unwrap();
    assert_eq!(client.threads().unwrap(), None);
    // An empty list.
    let (mut client, _) = Client::handshake(thread_server("l"), Arch::X86_64).unwrap();
    assert_eq!(client.threads().unwrap(), Some(Vec::new()));
    // Selecting a thread: invalid ids are refused before anything is sent.
    assert!(client.select_thread("p1.2").is_ok());
    assert!(client.select_thread("not a thread").is_err());
    assert!(client.select_thread(&"1".repeat(41)).is_err());
    assert!(client.step_thread("$", None).is_err());
    // Writes: bounded, and a server error is an error.
    assert!(client.write_memory(0x1000, &[]).is_err());
    assert!(
        client
            .write_memory(0x1000, &vec![0; super::client::MAX_MEMORY_WRITE + 1])
            .is_err()
    );
    assert!(client.write_memory(u64::MAX, &[1, 2]).is_err());
    assert!(client.write_memory(0x1000, &[1]).is_err());
    // A watchpoint the server does not support is unsupported.
    let error = client.watchpoint(true, 2, 0x1000, 8).unwrap_err();
    assert!(
        error.downcast_ref::<super::Unsupported>().is_some(),
        "{error:#}"
    );
    assert!(client.watchpoint(true, 7, 0x1000, 8).is_err());
    assert!(super::client::valid_thread_id("p1f.1f"));
    assert!(super::client::valid_thread_id("-1"));
    assert!(!super::client::valid_thread_id(""));
}

/// A server that never stops sending acknowledgements keeps the event
/// queue full. The handshake must end with an error, not spin for ever.
#[test]
fn an_endless_stream_of_acks_ends_the_request() {
    struct Acks;
    impl std::io::Read for Acks {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            buffer.fill(b'+');
            Ok(buffer.len())
        }
    }
    let (done, finished) = mpsc::channel();
    thread::spawn(move || {
        let link = Link::from_parts(Acks, std::io::sink()).unwrap();
        let _ = done.send(Client::handshake(link, Arch::Other).is_err());
    });
    assert_eq!(
        finished.recv_timeout(Duration::from_secs(60)),
        Ok(true),
        "the request ended with an error"
    );
}

/// A server that answers every request with console output of its own,
/// without pause, is cut off by bytes and by the clock: one request never
/// decodes more than the console byte cap of the server's text.
#[test]
fn endless_console_output_ends_the_request() {
    struct Console {
        packet: Vec<u8>,
        at: usize,
        sent: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }
    impl std::io::Read for Console {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let mut count = 0;
            while count < buffer.len() {
                let take = (buffer.len() - count).min(self.packet.len() - self.at);
                buffer[count..count + take].copy_from_slice(&self.packet[self.at..self.at + take]);
                count += take;
                self.at = (self.at + take) % self.packet.len();
            }
            self.sent
                .fetch_add(count, std::sync::atomic::Ordering::Relaxed);
            Ok(count)
        }
    }
    // One console packet of 32 KiB of text.
    let text = rsp::to_hex(&vec![b'A'; 16 * 1024]);
    let mut packet = b"+".to_vec();
    packet.extend(rsp::frame(format!("O{text}").as_bytes()));
    let sent = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reader = Console {
        packet,
        at: 0,
        sent: sent.clone(),
    };
    let (done, finished) = mpsc::channel();
    thread::spawn(move || {
        let link = Link::from_parts(reader, std::io::sink()).unwrap();
        let error = Client::handshake(link, Arch::Other)
            .err()
            .map(|e| format!("{e:#}"));
        let _ = done.send(error);
    });
    let error = finished
        .recv_timeout(Duration::from_secs(60))
        .expect("the request ended")
        .expect("the request failed");
    assert!(
        error.contains("console output") || error.contains("in time"),
        "{error}"
    );
    // The cap is 16 MiB of skipped packets, far below the 4096 packets of
    // 32 KiB (128 MiB) the count alone would allow.
    assert!(
        sent.load(std::sync::atomic::Ordering::Relaxed) < 64 << 20,
        "read {} bytes",
        sent.load(std::sync::atomic::Ordering::Relaxed)
    );
}
