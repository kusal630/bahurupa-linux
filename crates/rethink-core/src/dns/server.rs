//! DNS server: UDP + TCP listeners, block decisions, upstream forwarding.

use super::upstream::Upstream;
use super::wire;
use serde_json::Value;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Returns a block reason for the queried name, given the best-effort
/// originating UID (from `/proc` socket attribution) when available.
pub type Matcher = Arc<dyn Fn(&str, Option<u32>) -> Option<String> + Send + Sync>;
pub type QueryHook = Arc<dyn Fn(&str, u16, &str, bool, Option<&str>) + Send + Sync>;
pub type AnswersHook = Arc<dyn Fn(&str, Vec<String>) + Send + Sync>;
pub type RewriteHook = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

pub struct DnsHooks {
    pub matcher: Matcher,
    pub on_query: QueryHook,
    pub on_answers: Option<AnswersHook>,
    /// Optional local rewrite lookup (returns an IP address string). Checked
    /// before block rules so user overrides always win.
    pub rewrite: Option<RewriteHook>,
}

enum Job {
    Udp(Vec<u8>, SocketAddr, Arc<UdpSocket>),
    Tcp(TcpStream, SocketAddr),
}

struct Queue {
    jobs: VecDeque<Job>,
    closed: bool,
}

pub struct DnsServer {
    endpoints: Vec<String>,
    upstream: Arc<Upstream>,
    hooks: Arc<DnsHooks>,
    block_mode: Arc<RwLock<String>>,
    stop: Arc<AtomicBool>,
    queue: Arc<(Mutex<Queue>, Condvar)>,
    listeners: Mutex<Vec<JoinHandle<()>>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
}

impl DnsServer {
    pub fn new(
        endpoints: Vec<String>,
        upstream: Arc<Upstream>,
        hooks: DnsHooks,
        block_mode: &str,
    ) -> Self {
        Self {
            endpoints,
            upstream,
            hooks: Arc::new(hooks),
            block_mode: Arc::new(RwLock::new(block_mode.to_string())),
            stop: Arc::new(AtomicBool::new(false)),
            queue: Arc::new((Mutex::new(Queue { jobs: VecDeque::new(), closed: false }), Condvar::new())),
            listeners: Mutex::new(Vec::new()),
            workers: Mutex::new(Vec::new()),
        }
    }

    pub fn endpoints(&self) -> Vec<String> {
        self.endpoints.clone()
    }

    pub fn set_block_mode(&self, mode: &str) {
        *self.block_mode.write().unwrap() = mode.to_string();
    }

    pub fn start(&self) -> Result<(), String> {
        // Reset lifecycle state before binding so a stopped server instance can
        // be started again without its loops immediately exiting.
        self.stop.store(false, Ordering::SeqCst);
        {
            let (lock, _) = &*self.queue;
            let mut g = lock.lock().unwrap();
            g.jobs.clear();
            g.closed = false;
        }
        // Bind everything first so a partial failure leaves nothing running.
        // A short retry handles the kernel/another thread dropping a just-closed
        // socket (common when DNS restarts during bypass rollback).
        let mut sockets: Vec<(UdpSocket, TcpListener)> = Vec::new();
        for endpoint in &self.endpoints {
            let addr: SocketAddr = endpoint
                .parse()
                .map_err(|_| format!("bad DNS listen endpoint: {endpoint}"))?;
            let mut last_err = None;
            let mut bound = None;
            for attempt in 0..20 {
                match (UdpSocket::bind(addr), TcpListener::bind(addr)) {
                    (Ok(udp), Ok(tcp)) => {
                        bound = Some((udp, tcp));
                        break;
                    }
                    (u, t) => {
                        let err = u.err().or_else(|| t.err());
                        let retryable = err
                            .as_ref()
                            .map(|e| e.kind() == std::io::ErrorKind::AddrInUse)
                            .unwrap_or(false);
                        last_err = err.map(|e| e.to_string());
                        if !retryable || attempt == 19 {
                            break;
                        }
                        thread::sleep(Duration::from_millis(25));
                    }
                }
            }
            let (udp, tcp) = bound.ok_or_else(|| {
                format!(
                    "bind {endpoint}: {}",
                    last_err.unwrap_or_else(|| "address unavailable".into())
                )
            })?;
            udp.set_read_timeout(Some(Duration::from_millis(250))).ok();
            // Blocking accept serves TCP DNS queries immediately with zero idle CPU.
            tcp.set_nonblocking(false).map_err(|e| e.to_string())?;
            sockets.push((udp, tcp));
        }

        let workers = thread::available_parallelism().map(|n| n.get()).unwrap_or(2).clamp(2, 4);
        let mut worker_handles = Vec::new();
        for _ in 0..workers {
            let queue = self.queue.clone();
            let stop = self.stop.clone();
            let upstream = self.upstream.clone();
            let hooks = self.hooks.clone();
            let block_mode = self.block_mode.clone();
            worker_handles.push(thread::spawn(move || {
                worker_loop(queue, stop, upstream, hooks, block_mode)
            }));
        }

        let mut handles = Vec::new();
        for (udp, tcp) in sockets {
            let udp = Arc::new(udp);
            let u = udp.clone();
            let stop = self.stop.clone();
            let queue = self.queue.clone();
            handles.push(thread::spawn(move || udp_loop(u, stop, queue)));
            let stop = self.stop.clone();
            let queue = self.queue.clone();
            handles.push(thread::spawn(move || tcp_loop(tcp, stop, queue)));
        }
        *self.listeners.lock().unwrap() = handles;
        *self.workers.lock().unwrap() = worker_handles;
        Ok(())
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        {
            let (lock, cvar) = &*self.queue;
            let mut g = lock.lock().unwrap();
            g.closed = true;
            // Drop queued jobs now: a queued UDP job owns an Arc<UdpSocket>,
            // which would otherwise keep the listen port bound after the
            // listener thread has exited and make an immediate restart fail
            // with EADDRINUSE.
            g.jobs.clear();
            cvar.notify_all();
        }
        // Wake each blocking TCP accept loop with a throwaway connection.
        for endpoint in &self.endpoints {
            if let Ok(addr) = endpoint.parse::<SocketAddr>() {
                let _ = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200));
            }
        }
        let handles: Vec<JoinHandle<()>> = self.listeners.lock().unwrap().drain(..).collect();
        for h in handles {
            let _ = h.join();
        }
        // Workers may still hold a socket (or an in-flight blocking query).
        // Join them too so stop() releases every listener before returning.
        let workers: Vec<JoinHandle<()>> = self.workers.lock().unwrap().drain(..).collect();
        for h in workers {
            let _ = h.join();
        }
    }

    pub fn status(&self) -> Value {
        serde_json::json!({"listening": self.endpoints, "block_mode": *self.block_mode.read().unwrap()})
    }
}

fn udp_loop(sock: Arc<UdpSocket>, stop: Arc<AtomicBool>, queue: Arc<(Mutex<Queue>, Condvar)>) {
    let mut buf = [0u8; 4096];
    while !stop.load(Ordering::SeqCst) {
        match sock.recv_from(&mut buf) {
            Ok((n, addr)) if n > 0 => {
                let (lock, cvar) = &*queue;
                let mut g = lock.lock().unwrap();
                if !g.closed {
                    g.jobs.push_back(Job::Udp(buf[..n].to_vec(), addr, sock.clone()));
                    cvar.notify_one();
                }
            }
            Ok(_) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(_) => break,
        }
    }
}

fn tcp_loop(listener: TcpListener, stop: Arc<AtomicBool>, queue: Arc<(Mutex<Queue>, Condvar)>) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, addr)) => {
                let (lock, cvar) = &*queue;
                let mut g = lock.lock().unwrap();
                if !g.closed {
                    g.jobs.push_back(Job::Tcp(stream, addr));
                    cvar.notify_one();
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

fn worker_loop(
    queue: Arc<(Mutex<Queue>, Condvar)>,
    stop: Arc<AtomicBool>,
    upstream: Arc<Upstream>,
    hooks: Arc<DnsHooks>,
    block_mode: Arc<RwLock<String>>,
) {
    loop {
        let job = {
            let (lock, cvar) = &*queue;
            let mut g = lock.lock().unwrap();
            loop {
                if g.closed || stop.load(Ordering::SeqCst) {
                    break None;
                }
                if let Some(job) = g.jobs.pop_front() {
                    break Some(job);
                }
                // Block until work arrives or stop() closes the queue and
                // notifies every worker; no periodic idle wakeups.
                g = cvar.wait(g).unwrap();
            }
        };
        let Some(job) = job else { break };
        match job {
            Job::Udp(data, addr, sock) => {
                if let Some(reply) = handle_query(&data, &addr.to_string(), &upstream, &hooks, &block_mode) {
                    let _ = sock.send_to(&reply, addr);
                }
            }
            Job::Tcp(mut stream, addr) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(8)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(8)));
                let mut header = [0u8; 2];
                if stream.read_exact(&mut header).is_err() {
                    continue;
                }
                let len = u16::from_be_bytes(header) as usize;
                let mut query = vec![0u8; len];
                if stream.read_exact(&mut query).is_err() {
                    continue;
                }
                if let Some(reply) =
                    handle_query(&query, &addr.to_string(), &upstream, &hooks, &block_mode)
                {
                    let mut frame = Vec::with_capacity(2 + reply.len());
                    frame.extend_from_slice(&(reply.len() as u16).to_be_bytes());
                    frame.extend_from_slice(&reply);
                    let _ = stream.write_all(&frame);
                }
            }
        }
    }
}

pub fn handle_query(
    query: &[u8],
    client: &str,
    upstream: &Upstream,
    hooks: &DnsHooks,
    block_mode: &RwLock<String>,
) -> Option<Vec<u8>> {
    let parsed = match wire::parse_query(query) {
        Ok(p) => p,
        Err(_) => return None,
    };
    let (name, qtype, _qclass) = parsed.questions.first()?.clone();
    if let Some(rewrite) = &hooks.rewrite {
        if let Some(target) = rewrite(&name) {
            (hooks.on_query)(&name, qtype, client, false, None);
            if let Ok(reply) = wire::rewrite_reply(query, &target) {
                if let Some(cb) = &hooks.on_answers {
                    cb(&name, wire::answer_ips(&reply));
                }
                return Some(reply);
            }
        }
    }
    // Attribute the query to its local process so per-app DNS bypass and
    // per-app privacy presets can make different decisions for each UID.
    let uid = crate::procfs::app_for_client(client).and_then(|a| a.uid);
    let reason = (hooks.matcher)(&name, uid);
    if let Some(reason) = reason {
        (hooks.on_query)(&name, qtype, client, true, Some(&reason));
        let mode = block_mode.read().unwrap().clone();
        return wire::build_reply(query, &mode).ok();
    }
    match upstream.resolve(query) {
        Ok(reply) => {
            if let Some(cb) = &hooks.on_answers {
                cb(&name, wire::answer_ips(&reply));
            }
            (hooks.on_query)(&name, qtype, client, false, None);
            Some(reply)
        }
        Err(_) => {
            (hooks.on_query)(&name, qtype, client, false, None);
            wire::build_reply(query, "servfail").ok()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn free_port() -> u16 {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap().port()
    }

    fn test_hooks(delay_ms: u64) -> DnsHooks {
        DnsHooks {
            matcher: Arc::new(move |_name: &str, _uid: Option<u32>| {
                if delay_ms > 0 {
                    thread::sleep(Duration::from_millis(delay_ms));
                }
                Some("test-block".into())
            }),
            on_query: Arc::new(|_, _, _, _, _| {}),
            on_answers: None,
            rewrite: None,
        }
    }

    #[test]
    fn stop_joins_workers_and_releases_port_for_immediate_restart() {
        let port = free_port();
        let addr = format!("127.0.0.1:{port}");
        let server = DnsServer::new(
            vec![addr.clone()],
            Arc::new(Upstream::new()),
            test_hooks(350),
            "nxdomain",
        );
        server.start().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let query = crate::dns::wire::build_query(0x1234, "example.com", 1);
        client
            .send_to(&query, addr.parse::<SocketAddr>().unwrap())
            .unwrap();
        thread::sleep(Duration::from_millis(80));
        let started = Instant::now();
        server.stop();
        assert!(
            started.elapsed() >= Duration::from_millis(250),
            "stop() must wait for in-flight workers holding a UDP socket"
        );
        // Both sockets must be immediately rebindable after stop().
        let _udp = UdpSocket::bind(&addr).unwrap();
        let _tcp = TcpListener::bind(&addr).unwrap();
        drop((_udp, _tcp));
        // The same instance can be started again after stop().
        server.start().unwrap();
        server.stop();
    }
}
