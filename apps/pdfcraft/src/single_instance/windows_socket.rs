//! The single-instance socket on Windows: a Unix domain socket or, where Windows has none (before
//! Windows 10 1803), a TCP port that only this computer can reach.
//!
//! Any program on the computer can connect to such a port, so the socket's path then holds an
//! ordinary file with the port and a random key, in the folder that only the user can read, and a
//! launch has to send the key first. The first PdfCraft keeps that file open without sharing it
//! for writing or deleting, until the process ends however it ends. So a later launch can tell a
//! file left behind from one in use without trying the port, which may belong to another program
//! by then (and Windows takes a second to refuse a connection to a port nobody listens on).

use std::fs::{File, OpenOptions};
use std::io::{Error, ErrorKind, Read, Result, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

use uds_windows::{UnixListener, UnixStream};

use super::TIMEOUT;

/// `WSAEAFNOSUPPORT`: this Windows has no Unix domain sockets.
const NO_SUCH_SOCKET_FAMILY: i32 = 10047;
/// `ERROR_SHARING_VIOLATION`: another process has the file open and doesn't share it.
const IN_USE: i32 = 32;
/// `FILE_SHARE_READ`.
const SHARE_READ: u32 = 1;
/// Random bytes in the key; it is written in hexadecimal.
const KEY_BYTES: usize = 32;

fn has_no_unix_sockets(e: &Error) -> bool {
    e.raw_os_error() == Some(NO_SUCH_SOCKET_FAMILY)
}

/// One connection between a launch and the running PdfCraft.
pub enum Stream {
    Unix(UnixStream),
    Loopback(TcpStream),
}

impl Stream {
    /// Connect to the PdfCraft that listens at `path`.
    pub fn connect(path: &Path) -> Result<Self> {
        match UnixStream::connect(path) {
            Err(e) if has_no_unix_sockets(&e) => connect_loopback(path).map(Self::Loopback),
            other => other.map(Self::Unix),
        }
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        match self {
            Self::Unix(s) => s.set_read_timeout(timeout),
            Self::Loopback(s) => s.set_read_timeout(timeout),
        }
    }

    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        match self {
            Self::Unix(s) => s.set_write_timeout(timeout),
            Self::Loopback(s) => s.set_write_timeout(timeout),
        }
    }
}

impl Read for &Stream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        match **self {
            Stream::Unix(ref s) => Read::read(&mut &*s, buf),
            Stream::Loopback(ref s) => Read::read(&mut &*s, buf),
        }
    }
}

impl Write for &Stream {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        match **self {
            Stream::Unix(ref s) => Write::write(&mut &*s, buf),
            Stream::Loopback(ref s) => Write::write(&mut &*s, buf),
        }
    }

    fn flush(&mut self) -> Result<()> {
        match **self {
            Stream::Unix(ref s) => Write::flush(&mut &*s),
            Stream::Loopback(ref s) => Write::flush(&mut &*s),
        }
    }
}

/// The first PdfCraft's end.
pub enum Listener {
    Unix(UnixListener),
    Loopback(Loopback),
}

impl Listener {
    /// Listen at `path`. `AddrInUse` if something is there already.
    pub fn bind(path: &Path) -> Result<Self> {
        match UnixListener::bind(path) {
            Err(e) if has_no_unix_sockets(&e) => Loopback::bind(path).map(Self::Loopback),
            other => other.map(Self::Unix),
        }
    }

    /// The launches that connect, one after the other, for as long as it is asked.
    pub fn incoming(&self) -> impl Iterator<Item = Result<Stream>> + '_ {
        std::iter::repeat_with(|| match self {
            Self::Unix(l) => l.accept().map(|(s, _)| Stream::Unix(s)),
            Self::Loopback(l) => l.accept().map(Stream::Loopback),
        })
    }
}

/// A TCP port of this computer, and the file that names it.
pub struct Loopback {
    listener: TcpListener,
    key: String,
    /// Open for as long as the port is: see the module's description.
    _file: File,
}

impl Loopback {
    fn bind(path: &Path) -> Result<Self> {
        let mut random = [0; KEY_BYTES];
        getrandom::fill(&mut random).map_err(|e| Error::other(format!("no random key: {e}")))?;
        let key: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        let mut file = OpenOptions::new().write(true).create_new(true).share_mode(SHARE_READ).open(path).map_err(|e| match e.kind() {
            ErrorKind::AlreadyExists => Error::new(ErrorKind::AddrInUse, e),
            _ => e,
        })?;
        file.write_all(format!("{port} {key}\n").as_bytes())?;
        Ok(Self { listener, key, _file: file })
    }

    /// The next connection, once it has sent the key.
    fn accept(&self) -> Result<TcpStream> {
        let (mut stream, _) = self.listener.accept()?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        let mut given = [0; KEY_BYTES * 2];
        stream.read_exact(&mut given)?;
        // Compared whole, so the time taken doesn't tell how much of it was right.
        let differs = given.iter().zip(self.key.as_bytes()).fold(0, |all, (a, b)| all | (a ^ b));
        if differs == 0 { Ok(stream) } else { Err(Error::new(ErrorKind::PermissionDenied, "a connection without the key")) }
    }
}

fn connect_loopback(path: &Path) -> Result<TcpStream> {
    // Writing is only refused while the PdfCraft that made the file runs.
    match OpenOptions::new().write(true).open(path) {
        Ok(_) => return Err(Error::new(ErrorKind::ConnectionRefused, "left by a PdfCraft that has ended")),
        Err(e) if e.raw_os_error() == Some(IN_USE) => {}
        Err(e) => return Err(e),
    }
    let text = std::fs::read_to_string(path)?;
    let (port, key) = parse_address(&text).ok_or_else(|| Error::new(ErrorKind::InvalidData, "not the address of a PdfCraft"))?;
    let mut stream = TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), TIMEOUT)?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    stream.write_all(key.as_bytes())?;
    Ok(stream)
}

/// The port and the key in the file that [`Loopback::bind`] writes.
fn parse_address(text: &str) -> Option<(u16, &str)> {
    let (port, key) = text.strip_suffix('\n')?.split_once(' ')?;
    let port = port.parse().ok().filter(|p| *p != 0)?;
    (key.len() == KEY_BYTES * 2 && key.bytes().all(|b| b.is_ascii_hexdigit())).then_some((port, key))
}

// These use the TCP port on every Windows, also where PdfCraft itself uses Unix domain sockets.
#[cfg(test)]
mod tests {
    use super::*;

    fn place(test: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("pdfcraft-loopback-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("instance.sock")
    }

    #[test]
    fn a_launch_with_the_key_is_heard_and_answered() {
        let path = place("answer");
        let server = Loopback::bind(&path).unwrap();
        assert!(server.listener.local_addr().unwrap().ip().is_loopback(), "never reachable from the network");
        let mut launch = connect_loopback(&path).unwrap();
        launch.write_all(b"files\n").unwrap();
        let mut heard = server.accept().unwrap();
        let mut line = [0; 6];
        heard.read_exact(&mut line).unwrap();
        assert_eq!(&line, b"files\n", "the key is not part of the request");
        heard.write_all(b"ok\n").unwrap();
        let mut reply = [0; 3];
        launch.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"ok\n");
    }

    #[test]
    fn a_connection_without_the_key_is_refused() {
        let path = place("key");
        let server = Loopback::bind(&path).unwrap();
        let address = server.listener.local_addr().unwrap();
        let mut wrong = server.key.clone().into_bytes();
        wrong[KEY_BYTES * 2 - 1] ^= 1;
        TcpStream::connect(address).unwrap().write_all(&wrong).unwrap();
        assert_eq!(server.accept().unwrap_err().kind(), ErrorKind::PermissionDenied);
        TcpStream::connect(address).unwrap().write_all(&wrong[..10]).unwrap();
        assert_eq!(server.accept().unwrap_err().kind(), ErrorKind::UnexpectedEof);
        // The next launch with the key is still served, and every start has a key of its own.
        let _launch = connect_loopback(&path).unwrap();
        assert!(server.accept().is_ok());
        assert_ne!(Loopback::bind(&place("other-key")).unwrap().key, server.key);
    }

    #[test]
    fn the_file_is_held_while_its_pdfcraft_runs_and_free_afterwards() {
        let path = place("held");
        let server = Loopback::bind(&path).unwrap();
        assert!(std::fs::remove_file(&path).is_err(), "no other launch can clear it");
        assert_eq!(Loopback::bind(&path).err().map(|e| e.kind()), Some(ErrorKind::AddrInUse));
        assert!(connect_loopback(&path).is_ok());
        // The port may belong to another program by now, so it isn't tried.
        let port = server.listener.local_addr().unwrap();
        drop(server);
        let other = TcpListener::bind(port).unwrap();
        other.set_nonblocking(true).unwrap();
        assert_eq!(connect_loopback(&path).unwrap_err().kind(), ErrorKind::ConnectionRefused);
        assert_eq!(other.accept().unwrap_err().kind(), ErrorKind::WouldBlock, "nothing was sent there");
        std::fs::remove_file(&path).unwrap();
        assert_eq!(connect_loopback(&path).unwrap_err().kind(), ErrorKind::NotFound);
    }

    #[test]
    fn only_a_port_and_a_whole_key_are_an_address() {
        let key = "0123456789abcdef".repeat(4);
        assert_eq!(parse_address(&format!("4711 {key}\n")), Some((4711, key.as_str())));
        for text in [
            String::new(),
            "4711\n".into(),
            format!("4711 {key}"),
            format!("0 {key}\n"),
            format!("65536 {key}\n"),
            format!("4711 {}\n", &key[1..]),
            format!("4711 {}g\n", &key[1..]),
            format!("example.com:4711 {key}\n"),
        ] {
            assert_eq!(parse_address(&text), None, "{text:?}");
        }
    }
}
