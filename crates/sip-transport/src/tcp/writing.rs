//! Sending: one SIP message per write (raw or as a WebSocket frame), never interleaved.

use super::*;

impl TcpService {
    /// Send a complete message from any thread.
    pub fn send(&self, dst: &Dest, data: &[u8]) -> io::Result<()> {
        self.send_from(dst, data, None)
    }

    /// `send`, dialling a new connection from `local` (the listener chosen
    /// for the destination on a multi-homed host). An open connection to the
    /// destination is reused whatever its local address.
    pub fn send_from(&self, dst: &Dest, data: &[u8], local: Option<IpAddr>) -> io::Result<()> {
        let conn = match self.lookup(dst) {
            Some(c) => c,
            None if dst.no_connect => return Err(io::Error::new(ErrorKind::NotConnected, "connection closed and set_reply_no_connect() is on")),
            None => self.connect_from(dst.proto, dst.addr, local)?,
        };
        self.write(&conn, data)
    }

    /// Send one SIP message: raw on TCP/TLS, as one WebSocket frame on WS/WSS.
    pub(super) fn write(&self, conn: &Arc<Conn>, data: &[u8]) -> io::Result<()> {
        if !conn.proto.is_ws() {
            return self.write_parts(conn, &[data]);
        }
        if !conn.ws_open.load(Ordering::Acquire) {
            if conn.ws_key.is_some() {
                // Our own connection, upgrade in progress: send after the 101.
                let mut q = lock(&conn.ws_pending);
                if !conn.ws_open.load(Ordering::Acquire) {
                    // Bounded like any write queue (tcp_conn_wq_max).
                    if q.iter().map(Vec::len).sum::<usize>().saturating_add(data.len()) > self.opts.conn_wq_max {
                        return Err(io::Error::other("WebSocket upgrade pending and the queue is full"));
                    }
                    q.push(data.to_vec());
                    return Ok(());
                }
            } else {
                return Err(io::Error::new(ErrorKind::NotConnected, "WebSocket handshake not complete"));
            }
        }
        // RFC 7118 §5: text frames must be UTF-8; anything else goes as binary.
        let opcode = if std::str::from_utf8(data).is_ok() { op::TEXT } else { op::BINARY };
        if conn.ws_key.is_some() {
            // Client → server frames are masked (RFC 6455 §5.3).
            let mut f = Vec::with_capacity(data.len().saturating_add(14));
            ws::encode(true, opcode, data, Some(mask()), &mut f);
            return self.write_parts(conn, &[&f]);
        }
        if conn.ws_deflate.load(Ordering::Acquire) && data.len() >= WS_DEFLATE_MIN {
            let sent = ws::with_deflated(data, |z| {
                let h = ws::frame_header(true, opcode, z.len(), None).compressed();
                self.write_parts(conn, &[h.as_bytes(), z])
            });
            if let Some(r) = sent {
                return r;
            }
            // The compressor failed: an uncompressed frame is valid too.
        }
        let h = ws::frame_header(true, opcode, data.len(), None);
        self.write_parts(conn, &[h.as_bytes(), data]) // header + payload, no copy
    }

    pub(super) fn ws_control(&self, conn: &Arc<Conn>, opcode: u8, payload: &[u8]) -> io::Result<()> {
        if conn.ws_key.is_some() {
            let mut f = Vec::with_capacity(payload.len().saturating_add(14));
            ws::encode(true, opcode, payload, Some(mask()), &mut f);
            return self.write_parts(conn, &[&f]);
        }
        let h = ws::frame_header(true, opcode, payload.len(), None);
        self.write_parts(conn, &[h.as_bytes(), payload])
    }

    /// Write `parts` back to back under the connection lock, so concurrent
    /// senders never interleave (a frame header and its payload stay together).
    pub(super) fn write_parts(&self, conn: &Arc<Conn>, parts: &[&[u8]]) -> io::Result<()> {
        if conn.closed.load(Ordering::Acquire) {
            return Err(ErrorKind::NotConnected.into());
        }
        let r = match &mut *conn.io() {
            ConnIo::Plain(wq) => parts.iter().try_for_each(|&p| {
                // Fast path: nothing queued → write directly from this thread.
                let n = if wq.is_empty() { write_some(&conn.stream, p)? } else { 0 };
                let rest = p.get(n..).unwrap_or_default();
                if wq.len().saturating_add(rest.len()) > self.opts.conn_wq_max {
                    return Err(io::Error::other("tcp_conn_wq_max exceeded"));
                }
                wq.extend_from_slice(rest);
                Ok(())
            }),
            ConnIo::Tls(sess) => parts.iter().try_for_each(|p| sess.writer().write_all(p)).and_then(|()| flush_tls(&conn.stream, sess)),
        };
        match r {
            Ok(()) => {
                conn.last_active.store(self.now(), Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                self.kill(conn);
                Err(e)
            }
        }
    }
}
