//! Starts, watches and stops the NetworkTools engine (the Python API that also serves the UI).
//!
//! The engine runs as a child process with no console window. It reports on stdout (see engine/networktools/desktop.py):
//!   NT-READY <port> <token>   the API listens on 127.0.0.1:<port>
//!   NT-QUIT                   close the app (an administrator copy has started)
//! Closing its stdin, or writing "quit", stops it cleanly; if that takes too long it is killed.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// Where the engine listens once it is ready.
#[derive(Clone, Debug)]
pub struct Endpoint {
    pub port: u16,
    pub token: String,
}

impl Endpoint {
    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.port)
    }
}

/// Messages from the engine.
pub enum Event {
    Ready(Endpoint),
    Quit,
    /// The engine process ended (its output pipe closed).
    Exited,
}

#[derive(Default)]
pub struct Engine {
    child: Mutex<Option<Child>>,
    stdin: Mutex<Option<ChildStdin>>,
    pub endpoint: Mutex<Option<Endpoint>>,
}

/// %LOCALAPPDATA%\NetworkTools, the same folder the engine uses for its database (config.data_dir()).
pub fn data_dir() -> PathBuf {
    if let Ok(p) = std::env::var("NETWORKTOOLS_DATA") {
        return PathBuf::from(p);
    }
    let base = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    base.join("NetworkTools")
}

pub fn log_path() -> PathBuf {
    data_dir().join("logs").join("engine.log")
}

/// How to start the engine: the packaged engine next to the app, or (development) Python from the source tree.
fn command(resource_dir: Option<&Path>) -> Result<Command, String> {
    let name = if cfg!(windows) { "networktools-engine.exe" } else { "networktools-engine" };
    let packaged = resource_dir.map(|d| d.join("engine").join(name));
    if let Some(exe) = packaged.filter(|p| p.is_file()) {
        let mut cmd = Command::new(&exe);
        if let Some(dir) = exe.parent() {
            cmd.current_dir(dir);
        }
        return Ok(cmd);
    }
    // Development: run the engine from the repository (desktop/src-tauri -> ../../engine) with the Python on PATH,
    // or the one named by NETWORKTOOLS_PYTHON (for example engine\.venv\Scripts\python.exe).
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("engine");
    if cfg!(debug_assertions) && src.join("networktools").is_dir() {
        let python = std::env::var("NETWORKTOOLS_PYTHON").unwrap_or_else(|_| {
            let venv = src.join(".venv").join("Scripts").join("python.exe");
            if venv.is_file() { venv.to_string_lossy().into_owned() } else { "python".into() }
        });
        let mut cmd = Command::new(python);
        cmd.args(["-m", "networktools.desktop"]).current_dir(&src);
        return Ok(cmd);
    }
    Err("The engine is missing from the installation (engine\\networktools-engine.exe). Reinstall NetworkTools.".into())
}

impl Engine {
    /// Start the engine and call `on_event` from a reader thread for each message.
    pub fn start(
        &self,
        resource_dir: Option<&Path>,
        on_event: impl Fn(Event) + Send + 'static,
    ) -> Result<(), String> {
        let mut cmd = command(resource_dir)?;
        let log = log_path();
        if let Some(dir) = log.parent() {
            let _ = fs::create_dir_all(dir);
        }
        rotate(&log);
        let stderr = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .map(Stdio::from)
            .unwrap_or_else(|_| Stdio::null());
        let exe = std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        cmd.env("NETWORKTOOLS_SHELL", "1")
            .env("NETWORKTOOLS_SHELL_EXE", exe)
            .env("NETWORKTOOLS_SHELL_PID", std::process::id().to_string())
            .env("NETWORKTOOLS_NO_BROWSER", "1")
            .env("PYTHONUNBUFFERED", "1")
            .env("PYTHONIOENCODING", "utf-8")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr);
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: no console window behind the app

        let mut child = cmd.spawn().map_err(|e| format!("Could not start the engine: {e}"))?;
        let stdout = child.stdout.take().ok_or("The engine has no output pipe")?;
        *self.stdin.lock().unwrap() = child.stdin.take();
        *self.child.lock().unwrap() = Some(child);

        std::thread::Builder::new()
            .name("engine-reader".into())
            .spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    let mut parts = line.split_whitespace();
                    match parts.next() {
                        Some("NT-READY") => {
                            let port = parts.next().and_then(|p| p.parse().ok());
                            let token = parts.next().map(str::to_owned);
                            if let (Some(port), Some(token)) = (port, token) {
                                on_event(Event::Ready(Endpoint { port, token }));
                            }
                        }
                        Some("NT-QUIT") => on_event(Event::Quit),
                        _ => {}
                    }
                }
                on_event(Event::Exited); // stdout closed: the engine has ended
            })
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// The engine's exit code, if it has ended.
    pub fn exit_code(&self) -> Option<Option<i32>> {
        let mut guard = self.child.lock().unwrap();
        let child = guard.as_mut()?;
        match child.try_wait() {
            Ok(Some(status)) => Some(status.code()),
            _ => None,
        }
    }

    /// Ask the engine to stop, give it a few seconds to close cleanly, then kill it.
    pub fn stop(&self) {
        if let Some(mut stdin) = self.stdin.lock().unwrap().take() {
            let _ = stdin.write_all(b"quit\n");
            let _ = stdin.flush();
            // dropping stdin closes the pipe, which the engine also treats as "stop"
        }
        let Some(mut child) = self.child.lock().unwrap().take() else { return };
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    /// A small HTTP request to the engine's API with the session token (no HTTP library needed for this).
    pub fn request(&self, method: &str, path: &str, body: Option<&str>) -> Result<serde_json::Value, String> {
        let ep = self.endpoint.lock().unwrap().clone().ok_or("The engine is not ready yet")?;
        let addr = format!("127.0.0.1:{}", ep.port);
        let mut stream = TcpStream::connect_timeout(&addr.parse().map_err(|_| "bad address")?, Duration::from_secs(2))
            .map_err(|e| e.to_string())?;
        stream.set_read_timeout(Some(Duration::from_secs(20))).ok();
        let body = body.unwrap_or("");
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-NT-Token: {token}\r\nContent-Type: application/json\r\n\
             Content-Length: {len}\r\nConnection: close\r\n\r\n{body}",
            port = ep.port,
            token = ep.token,
            len = body.len()
        );
        stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&raw);
        let (head, rest) = text.split_once("\r\n\r\n").ok_or("Empty reply from the engine")?;
        let status: u16 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        let chunked = head.to_ascii_lowercase().contains("transfer-encoding: chunked");
        let payload = if chunked { dechunk(rest) } else { rest.to_string() };
        let json: serde_json::Value = serde_json::from_str(&payload).unwrap_or(serde_json::Value::Null);
        if (200..300).contains(&status) {
            Ok(json)
        } else {
            Err(json.get("detail").and_then(|d| d.as_str()).map(str::to_owned).unwrap_or_else(|| format!("HTTP {status}")))
        }
    }
}

fn dechunk(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some((size, after)) = rest.split_once("\r\n") {
        let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
        if n == 0 || after.len() < n {
            break;
        }
        out.push_str(&after[..n]);
        rest = after[n..].trim_start_matches("\r\n");
    }
    out
}

/// Keep the log from growing without end: past 5 MB, the old log becomes engine.log.1.
fn rotate(log: &Path) {
    if fs::metadata(log).map(|m| m.len() > 5 * 1024 * 1024).unwrap_or(false) {
        let _ = fs::rename(log, log.with_extension("log.1"));
    }
}
