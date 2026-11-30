//! Reader threads: the accept and poll loops, reading, and framing SIP over TCP, TLS and WebSocket.

use super::*;

impl TcpService {
    pub(super) fn main_loop(self: Arc<Self>, mut poll: Poll, listeners: Vec<(TcpListener, Proto)>) {
        let mut events = Events::with_capacity(64);
        loop {
            // With a timeout, so a listener that hit EMFILE (and lost its edge)
            // is retried at least once a second.
            if let Err(e) = poll.poll(&mut events, Some(Duration::from_secs(1)))
                && e.kind() != ErrorKind::Interrupted
            {
                sip_core::elog!("tcp-main: poll: {e}");
            }
            for (l, proto) in &listeners {
                loop {
                    match l.accept() {
                        Ok((s, peer)) => self.accepted(s, peer, *proto),
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => {}
                        Err(e) => {
                            sip_core::elog!("tcp-main: accept: {e}");
                            break;
                        }
                    }
                }
            }
        }
    }

    pub(super) fn reader_loop(self: Arc<Self>, mut poll: Poll, rx: Receiver<Arc<Conn>>, net: Arc<dyn Outbound>, handler: Arc<dyn Handler>, worker: usize) {
        let mut conns: HashMap<ConnId, Local> = HashMap::new();
        let mut events = Events::with_capacity(1024);
        let mut scratch = Scratch::default();
        let mut dead = Vec::new();
        let mut last_sweep = Instant::now();
        let lifetime = millis(self.opts.connection_lifetime);
        let connect_timeout = millis(self.opts.connect_timeout);
        loop {
            if let Err(e) = poll.poll(&mut events, Some(Duration::from_millis(250))) {
                if e.kind() != ErrorKind::Interrupted {
                    sip_core::elog!("tcp-reader: poll: {e}");
                }
                continue;
            }
            for ev in &events {
                if ev.token() == WAKER {
                    while let Ok(c) = rx.try_recv() {
                        let fd = c.stream.as_raw_fd();
                        // Edge-triggered, always interested in both directions:
                        // EPOLLOUT fires whenever a full socket drains, which is
                        // exactly when queued data (from any thread) can go out.
                        // Ids that don't fit a token (32-bit hosts) can't be polled.
                        let r = match usize::try_from(c.id) {
                            Ok(t) if Token(t) != WAKER => poll.registry().register(&mut SourceFd(&fd), Token(t), Interest::READABLE | Interest::WRITABLE),
                            _ => Err(io::Error::other("connection id out of token range")),
                        };
                        if r.is_err() {
                            self.close(&c, poll.registry(), &*handler);
                            continue;
                        }
                        let ws = c.proto.is_ws().then(WsLocal::default);
                        conns.insert(c.id, Local { conn: c, rbuf: Vec::new(), start: 0, ws });
                    }
                    continue;
                }
                let id = ev.token().0 as ConnId;
                let Some(l) = conns.get_mut(&id) else { continue };
                let mut close = ev.is_error() || l.conn.closed.load(Ordering::Acquire);
                if !close && ev.is_writable() {
                    close = matches!(l.conn.stream.take_error(), Ok(Some(_)) | Err(_)) || flush(&l.conn).is_err();
                    if !close && !l.conn.proto.is_tls() && !l.conn.proto.is_ws() {
                        l.conn.established.store(true, Ordering::Release); // TCP connect completed
                    }
                }
                if !close && (ev.is_readable() || ev.is_read_closed()) {
                    close = self.read_and_process(l, &*net, &*handler, &mut scratch, worker);
                }
                if !close
                    && l.conn.proto.is_tls()
                    && !l.conn.proto.is_ws()
                    && !l.conn.established.load(Ordering::Relaxed)
                    && let ConnIo::Tls(sess) = &*l.conn.io()
                    && !sess.is_handshaking()
                {
                    l.conn.established.store(true, Ordering::Release);
                }
                if close {
                    dead.push(id);
                }
            }
            if last_sweep.elapsed() >= Duration::from_millis(250) {
                last_sweep = Instant::now();
                let now = self.now();
                for (id, l) in &mut conns {
                    let idle = now.saturating_sub(l.conn.last_active.load(Ordering::Relaxed));
                    let never_up = !l.conn.established.load(Ordering::Acquire) && now.saturating_sub(l.conn.created) >= connect_timeout;
                    if l.conn.closed.load(Ordering::Acquire) || idle >= lifetime || never_up {
                        dead.push(*id);
                    } else if let Some(w) = l.ws.as_mut().filter(|w| w.open && !w.pinged && idle >= lifetime / 2) {
                        // Kamailio websocket keepalive_mechanism=1: ping idle
                        // clients; the pong counts as activity.
                        w.pinged = true;
                        #[allow(clippy::let_underscore_must_use, reason = "a failed write closes the connection")]
                        let _ = self.ws_control(&l.conn, op::PING, b"");
                    }
                }
            }
            for id in dead.drain(..) {
                if let Some(l) = conns.remove(&id) {
                    self.close(&l.conn, poll.registry(), &*handler);
                }
            }
        }
    }

    /// Drain the socket in capped chunks, running complete messages after each
    /// chunk. Returns true when the connection must close: EOF, a read error
    /// (bytes read before it are still processed), a framing error, a panic,
    /// or a single message that outgrows the buffer cap.
    pub(super) fn read_and_process(&self, l: &mut Local, net: &dyn Outbound, handler: &dyn Handler, s: &mut Scratch, worker: usize) -> bool {
        let cap = self.opts.max_msg_size.saturating_add(64 * 1024);
        loop {
            let read = read_available(&l.conn, &mut l.rbuf, cap);
            if let Some(w) = &mut l.ws {
                w.pinged = false;
            }
            // A panic in framing, a handshake hook or the script closes this
            // connection, not the reader (which owns many others).
            let ok = sip_core::panic::catch(|| self.process(l, net, handler, s, worker)).unwrap_or_else(|_| {
                sip_core::elog!("tcp: panic while processing {}; closing it", l.conn.peer);
                false
            });
            // Only complete messages count as activity: a peer trickling one
            // never-ending message still hits tcp_connection_lifetime.
            if l.rbuf.is_empty() {
                l.conn.last_active.store(self.now(), Ordering::Relaxed);
            }
            match read {
                _ if !ok => return true,
                Ok(ReadEnd::Drained) => return false,
                Ok(ReadEnd::Eof) | Err(_) => return true,
                Ok(ReadEnd::Full) if l.rbuf.len() >= cap => {
                    sip_core::elog!("tcp: closing {}: more than {cap} bytes without a complete message", l.conn.peer);
                    return true;
                }
                Ok(ReadEnd::Full) => {}
            }
        }
    }

    /// Split the stream into messages and run them. false = close connection.
    pub(super) fn process(&self, l: &mut Local, net: &dyn Outbound, handler: &dyn Handler, s: &mut Scratch, worker: usize) -> bool {
        let src = Dest { proto: l.conn.proto, addr: l.conn.peer, conn: Some(l.conn.id), no_connect: false };
        let ok = if l.ws.is_some() {
            self.process_ws(l, src, net, handler, s, worker)
        } else {
            loop {
                let unread = l.rbuf.get(l.start..).unwrap_or_default();
                match stream_frame(unread, self.opts.max_msg_size) {
                    Frame::Incomplete => break true,
                    Frame::Keepalive { len, ping } => {
                        l.start = l.start.saturating_add(len);
                        if ping && self.write(&l.conn, b"\r\n").is_err() {
                            break false;
                        }
                    }
                    Frame::Message(n) => {
                        dispatch(unread.get(..n).unwrap_or_default(), src, net, None, handler, s, worker);
                        l.start = l.start.saturating_add(n);
                    }
                    Frame::Error(e) => {
                        sip_core::elog!("tcp: closing {}: {e}", src);
                        break false;
                    }
                }
            }
        };
        if l.start == l.rbuf.len() {
            l.rbuf.clear();
            l.start = 0;
            if l.rbuf.capacity() > 64 * 1024 {
                l.rbuf.shrink_to(16 * 1024);
            }
        } else if l.start > 0 {
            l.rbuf.drain(..l.start);
            l.start = 0;
        }
        ok
    }

    /// WebSocket: opening handshake, then one SIP message per WS message.
    pub(super) fn process_ws(&self, l: &mut Local, src: Dest, net: &dyn Outbound, handler: &dyn Handler, s: &mut Scratch, worker: usize) -> bool {
        let max = self.opts.max_msg_size;
        let fail = |conn: &Arc<Conn>, code: u16, why: &str| {
            sip_core::elog!("ws: closing {src}: {why}");
            #[allow(clippy::let_underscore_must_use, reason = "a failed write closes the connection")]
            let _ = self.ws_control(conn, op::CLOSE, &code.to_be_bytes());
            false
        };
        loop {
            let Some(w) = l.ws.as_mut() else { return false };
            if !w.open {
                if let Some(key) = &l.conn.ws_key {
                    match ws::client_handshake(l.rbuf.get(l.start..).unwrap_or_default(), key) {
                        ws::ClientHandshake::Incomplete => return true,
                        ws::ClientHandshake::Failed(why) => {
                            sip_core::elog!("ws: upgrade to {src} failed: {why}");
                            return false;
                        }
                        ws::ClientHandshake::Open { len } => {
                            w.open = true;
                            l.conn.established.store(true, Ordering::Release);
                            l.start = l.start.saturating_add(len);
                            let queued = {
                                let mut q = lock(&l.conn.ws_pending);
                                l.conn.ws_open.store(true, Ordering::Release);
                                std::mem::take(&mut *q)
                            };
                            for m in queued {
                                if self.write(&l.conn, &m).is_err() {
                                    return false;
                                }
                            }
                            continue;
                        }
                    }
                }
                let unread = l.rbuf.get(l.start..).unwrap_or_default();
                match ws::server_handshake(unread, &self.opts.ws) {
                    Handshake::Incomplete => return true,
                    Handshake::Reject { response } => {
                        sip_core::elog!("ws: rejecting upgrade from {src}: {}", response.lines().next().unwrap_or(""));
                        #[allow(clippy::let_underscore_must_use, reason = "a failed write closes the connection")]
                        let _ = self.write_parts(&l.conn, &[response.as_bytes()]);
                        return false;
                    }
                    Handshake::Accept { len, response, deflate } => {
                        if !handler.ws_handshake(net, unread.get(..len).unwrap_or_default(), src) {
                            sip_core::elog!("ws: upgrade from {src} refused by event_route[websocket:handshake]");
                            #[allow(clippy::let_underscore_must_use, reason = "a failed write closes the connection")]
                            let _ = self.write_parts(&l.conn, &[ws::HOOK_FORBIDDEN.as_bytes()]);
                            return false;
                        }
                        if self.write_parts(&l.conn, &[response.as_bytes()]).is_err() {
                            return false;
                        }
                        w.inflater = deflate.map(ws::Inflater::new);
                        l.conn.ws_deflate.store(deflate.is_some(), Ordering::Release);
                        l.conn.ws_open.store(true, Ordering::Release);
                        l.conn.established.store(true, Ordering::Release);
                        w.open = true;
                        l.start = l.start.saturating_add(len);
                        continue;
                    }
                }
            }
            let client = l.conn.ws_key.is_some();
            let unread = l.rbuf.get_mut(l.start..).unwrap_or_default();
            let f = match ws::parse_frame(unread, max, !client, w.inflater.is_some()) {
                Parsed::Incomplete => return true,
                Parsed::Error(code, why) => return fail(&l.conn, code, why),
                Parsed::Frame(f) => f,
            };
            let payload = f.payload(unread);
            match f.opcode {
                op::PING => {
                    if self.ws_control(&l.conn, op::PONG, payload).is_err() {
                        return false;
                    }
                }
                op::PONG => {}
                op::CLOSE => {
                    // Echo the status code, then close (RFC 6455 §5.5.1).
                    let code = payload.get(..2).unwrap_or(&ws::close::NORMAL.to_be_bytes()).to_vec();
                    #[allow(clippy::let_underscore_must_use, reason = "a failed write closes the connection")]
                    let _ = self.ws_control(&l.conn, op::CLOSE, &code);
                    return false;
                }
                op::TEXT | op::BINARY if w.frag_op != 0 => {
                    return fail(&l.conn, ws::close::PROTOCOL_ERROR, "new message inside a fragmented one")
                }
                // Unfragmented (the common case): the unmasked payload is
                // parsed straight out of the read buffer, zero-copy (unless
                // it was compressed).
                op::TEXT | op::BINARY if f.fin => {
                    match complete_message(payload, f.opcode, f.rsv1, w.inflater.as_mut(), &mut w.inflated, max) {
                        Ok(m) => dispatch(m, src, net, None, handler, s, worker),
                        Err((code, why)) => return fail(&l.conn, code, why),
                    }
                }
                op::TEXT | op::BINARY => {
                    w.frag.clear();
                    w.frag.extend_from_slice(payload);
                    w.frag_op = f.opcode;
                    w.frag_rsv1 = f.rsv1;
                }
                _ /* CONT */ => {
                    if w.frag_op == 0 {
                        return fail(&l.conn, ws::close::PROTOCOL_ERROR, "continuation without a message");
                    }
                    if w.frag.len().saturating_add(payload.len()) > max {
                        return fail(&l.conn, ws::close::TOO_BIG, "fragmented message too big");
                    }
                    w.frag.extend_from_slice(payload);
                    if f.fin {
                        match complete_message(&w.frag, w.frag_op, w.frag_rsv1, w.inflater.as_mut(), &mut w.inflated, max) {
                            Ok(m) => dispatch(m, src, net, None, handler, s, worker),
                            Err((code, why)) => return fail(&l.conn, code, why),
                        }
                        w.frag_op = 0;
                        w.frag.clear();
                    }
                }
            }
            l.start = l.start.saturating_add(f.frame_len());
        }
    }
}
