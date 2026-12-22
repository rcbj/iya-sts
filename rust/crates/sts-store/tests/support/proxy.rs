// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A connection to a database that is cut at a COMMIT.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use super::Engine;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cut {
    /// The server gets the COMMIT, and its answer goes nowhere.
    After,
    /// The server never gets it.
    Before,
    /// As `After`, and the store cannot be reached from then on.
    AfterAndGone,
}

/// A TCP proxy in front of a database that acts on one COMMIT. The sessions
/// are TLS, so the COMMIT is known by its record's length: nothing else a
/// flush sends is that short but for what the two protocols fix.
pub struct Proxy {
    port: u16,
    pub armed: Mutex<Option<Cut>>,
    pub gone: AtomicBool,
    cuts: watch::Sender<u64>,
    pub seen: AtomicU64,
}

impl Proxy {
    /// A proxy in front of the database `url` names, and the URL that goes
    /// through it.
    pub async fn before(engine: Engine, url: &str) -> (Arc<Proxy>, String) {
        let at = url.rfind('@').unwrap() + 1;
        let slash = at + url[at..].find('/').unwrap();
        let proxy = Proxy::new(engine, url[at..slash].to_string()).await;
        let through =
            format!("{}127.0.0.1:{}{}", &url[..at], proxy.port, &url[slash..]);
        (proxy, through)
    }

    async fn new(engine: Engine, to: String) -> Arc<Proxy> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let me = Arc::new(Proxy {
            port: listener.local_addr().unwrap().port(),
            armed: Mutex::new(None),
            gone: AtomicBool::new(false),
            cuts: watch::channel(0).0,
            seen: AtomicU64::new(0),
        });
        let proxy = me.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                if proxy.gone.load(Ordering::SeqCst) {
                    continue;
                }
                let server = TcpStream::connect(&to).await.unwrap();
                tokio::spawn(proxy.clone().carry(engine, client, server));
            }
        });
        me
    }

    fn cut_all(&self) {
        self.cuts.send_modify(|n| *n += 1);
    }

    async fn carry(
        self: Arc<Proxy>,
        engine: Engine,
        client: TcpStream,
        server: TcpStream,
    ) {
        let mut cut = self.cuts.subscribe();
        cut.mark_unchanged();
        let (mut from_client, mut to_client) = client.into_split();
        let (mut from_server, mut to_server) = server.into_split();
        let silent = Arc::new(AtomicBool::new(false));
        let (me, quiet) = (self.clone(), silent.clone());
        let up = async move {
            // What is said before TLS: PostgreSQL's SSLRequest, MariaDB's.
            let mut head = [0u8; 4];
            from_client.read_exact(&mut head).await?;
            let rest = match engine {
                Engine::Postgres => 4,
                Engine::Mariadb => {
                    u32::from_le_bytes([head[0], head[1], head[2], 0]) as usize
                }
            };
            let mut first = vec![0u8; rest];
            from_client.read_exact(&mut first).await?;
            to_server.write_all(&head).await?;
            to_server.write_all(&first).await?;
            // `COMMIT` as a simple query, and the 17 octets TLS 1.3 adds.
            // PostgreSQL's client sends the Close and Sync of the last
            // statement it dropped (`s0` to `s9999`) in the same record.
            let commits = match engine {
                Engine::Postgres => {
                    let plain = 1 + 4 + 7;
                    let close = |digits: usize| 1 + 4 + 1 + 1 + digits + 1 + 5;
                    let mut out = vec![plain];
                    out.extend((1..=4).map(|d| plain + close(d)));
                    out
                }
                Engine::Mariadb => vec![4 + 1 + 6],
            };
            loop {
                let mut record = [0u8; 5];
                from_client.read_exact(&mut record).await?;
                let n = u16::from_be_bytes([record[3], record[4]]) as usize;
                let mut body = vec![0u8; n];
                from_client.read_exact(&mut body).await?;
                let is_commit =
                    record[0] == 23 && commits.iter().any(|c| c + 17 == n);
                let act = if is_commit {
                    me.armed.lock().unwrap().take()
                } else {
                    None
                };
                if act.is_some() {
                    me.seen.fetch_add(1, Ordering::SeqCst);
                }
                match act {
                    Some(Cut::Before) => {
                        me.cut_all();
                        return Ok::<(), std::io::Error>(());
                    }
                    Some(what) => {
                        if what == Cut::AfterAndGone {
                            me.gone.store(true, Ordering::SeqCst);
                        }
                        quiet.store(true, Ordering::SeqCst);
                    }
                    None => {}
                }
                to_server.write_all(&record).await?;
                to_server.write_all(&body).await?;
            }
        };
        let me = self.clone();
        let down = async move {
            let mut buffer = vec![0u8; 65536];
            loop {
                let n = from_server.read(&mut buffer).await?;
                if n == 0 {
                    return Ok::<(), std::io::Error>(());
                }
                if silent.load(Ordering::SeqCst) {
                    // The server answered: it has committed.
                    me.cut_all();
                    return Ok(());
                }
                to_client.write_all(&buffer[..n]).await?;
            }
        };
        tokio::select! {
            _ = up => {}
            _ = down => {}
            _ = cut.changed() => {}
        }
    }
}
