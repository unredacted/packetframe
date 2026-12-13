//! Socket transport for VPP's binary API.
//!
//! Blocking `UnixStream`, deliberately. The sink's concurrency lives
//! above this layer (a prefix-keyed pending map drained in batches),
//! so an async runtime here would buy nothing but a dependency and a
//! second scheduler inside a process whose whole job is to be boring
//! while forwarding happens elsewhere.
//!
//! The connection is **stateful and version-bound**: after
//! [`Transport::connect`] the handshake yields a name→id table, every
//! subsequent send resolves its id through that table, and a CRC
//! mismatch on any message we speak is a connect-time refusal rather
//! than a decode surprise a million routes later.
//!
//! What this module does NOT do: batching, retry, or resync policy.
//! Those belong to the sink, which owns the notion of what *should* be
//! installed. Keeping them out means a transport error is always
//! "this connection is unusable", never "this route was rejected".

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use super::codec::{
    encode_request, parse_frame_header, peek_context, peek_msg_id, write_frame_header, Decode,
    Decoder, Message, MSG_HEADER_LEN, SOCKCLNT_CREATE_MSG_ID,
};
use super::generated::{
    ControlPing, ControlPingReply, SockclntCreate, SockclntCreateReply, MESSAGE_META,
};

/// Largest payload we will accept from VPP before declaring the
/// stream unusable.
///
/// A corrupt or desynchronised length prefix must not become a
/// multi-gigabyte allocation in the process that supervises the
/// dataplane. The real ceiling is the full-table dump reply, which is
/// well under a megabyte per message; 16 MiB is generous by three
/// orders of magnitude and still bounded.
const MAX_PAYLOAD: u32 = 16 * 1024 * 1024;

/// Client name registered with VPP. Shows up in `show api clients`,
/// so make it obvious who is holding the connection at 3am.
const CLIENT_NAME: &str = "packetframe-vpp-offload";

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("connecting to {path}: {source}")]
    Connect {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("socket I/O: {0}")]
    Io(#[from] std::io::Error),

    #[error("wire format: {0}")]
    Wire(#[from] super::codec::WireError),

    /// VPP refused the handshake outright.
    #[error("sockclnt_create refused: response {0}")]
    HandshakeRefused(i32),

    /// The pinned API definitions describe a different VPP than the
    /// one on the other end of this socket. Refusing here is the
    /// entire point of carrying CRCs: the alternative is encoding a
    /// route with fields in the wrong places and watching traffic take
    /// a path nobody chose.
    #[error(
        "API mismatch for `{name}`: our definitions say {ours}, this VPP says {theirs}. \
         The running binary disagrees with the vendored API definitions \
         (crates/modules/vpp-offload/vpp-api/SOURCE.json names the VPP release they came from)."
    )]
    CrcMismatch {
        name: &'static str,
        ours: &'static str,
        theirs: String,
    },

    /// A message we must speak is absent from VPP's table — typically
    /// a plugin that did not load (e.g. no `dev_*` without the device
    /// framework).
    #[error("this VPP does not implement `{0}` — is the plugin loaded?")]
    MessageUnknown(&'static str),

    /// An [`OPTIONAL_MESSAGES`] message this VPP cannot be spoken to in:
    /// absent, or present with another CRC. Raised only when something
    /// tries to use it; the handshake let the connection through.
    #[error("this VPP cannot be sent `{name}`: {why}")]
    OptionalUnavailable { name: &'static str, why: String },

    /// A reply arrived whose id is not in the table. Distinct from a
    /// CRC mismatch: the stream is intact, we simply cannot interpret
    /// this message, which usually means an async event we did not
    /// subscribe to.
    #[error("reply with unknown message id {0}")]
    UnknownReplyId(u16),

    #[error("payload of {0} bytes exceeds the {MAX_PAYLOAD}-byte ceiling")]
    PayloadTooLarge(u32),

    /// Read a reply whose context does not match the request in
    /// flight. With one request outstanding at a time this means the
    /// stream has desynchronised, which is not recoverable in place.
    #[error("expected context {expected}, got {got} — stream desynchronised")]
    ContextMismatch { expected: u32, got: u32 },

    #[error("dump completion ping failed with retval {0}")]
    DumpPingFailed(i32),
}

/// Messages a VPP may lack, or carry in another shape, without failing
/// the handshake: a plugin's API that only some configurations use.
///
/// Every other message is checked eagerly at connect, because a skew
/// found halfway through a FIB load is a half-populated FIB. These
/// cannot be: refusing every VPP without the `mss_clamp` plugin would
/// refuse attaching to VPPs that were never asked to clamp. So an
/// absent or mismatched one is recorded instead, its id forgotten
/// (nothing unchecked can be sent or decoded), and the reason returned
/// by [`Transport::unavailable`] and by any attempt to use it.
pub const OPTIONAL_MESSAGES: &[&str] = &[
    "mss_clamp_enable_disable",
    "mss_clamp_enable_disable_reply",
    "mss_clamp_get",
    "mss_clamp_get_reply",
    "mss_clamp_details",
];

/// How much a read asks the socket for beyond what the frame being read
/// still lacks. An `ip_route_add_del_reply` is 26 bytes framed, so one
/// read takes a whole window of them where reading frame by frame took two
/// syscalls a reply.
const READ_CHUNK: usize = 64 * 1024;

/// Bytes read from the socket and not yet framed: `buf[start..end]`.
///
/// Every frame is read through here, so nothing the socket delivered past
/// the frame being read is lost: it is the start of the next one.
#[derive(Default)]
struct RxBuf {
    buf: Vec<u8>,
    start: usize,
    end: usize,
}

impl RxBuf {
    fn held(&self) -> usize {
        self.end - self.start
    }

    /// Room for `need` unconsumed bytes plus a [`READ_CHUNK`] to read
    /// into: what is held moves to the front, and the buffer grows only
    /// for a frame larger than any before it.
    fn make_room(&mut self, need: usize) {
        if self.start > 0 {
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        let want = need.max(self.end) + READ_CHUNK;
        if self.buf.len() < want {
            self.buf.resize(want, 0);
        }
    }

    /// Take the next `len` bytes as a frame's span in `buf`.
    fn take(&mut self, len: usize) -> std::ops::Range<usize> {
        let span = self.start..self.start + len;
        self.start += len;
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        }
        span
    }
}

/// A connected, handshaken VPP API client.
pub struct Transport {
    sock: UnixStream,
    client_index: u32,
    /// Wire name → message id, from the handshake.
    ids: HashMap<String, u16>,
    /// Message id → byte offset of `context`, for correlating replies
    /// before their type is known. Built from [`MESSAGE_META`], because
    /// the offset is per message and not a constant.
    context_offsets: HashMap<u16, usize>,
    /// Monotonic request context. Wraps, which is fine: correlation
    /// only needs uniqueness among requests in flight, and we keep one.
    next_context: u32,
    /// Scratch buffer a request's payload is encoded into, reused so a
    /// full-table load does not allocate per route.
    tx: Vec<u8>,
    /// Framed requests [`Self::queue`]d and not yet written. [`Self::flush`]
    /// writes them in one `write_all`, and every read flushes first, so a
    /// reply is never awaited for a request still sitting here.
    wbuf: Vec<u8>,
    /// What the socket delivered and no frame has consumed yet.
    rx: RxBuf,
    /// The read/write deadline in force — see [`Self::waited`].
    timeout: Duration,
    /// Wall time spent blocked in frame I/O since the handshake. See
    /// [`Self::waited`].
    waited: Duration,
    /// While connecting: the instant the whole connect must be done by.
    /// Every socket operation re-arms its timeout to what is left of it.
    connect_deadline: Option<Instant>,
    /// Frames VPP has sent us since the handshake. See [`Self::answers`].
    answers: u64,
    /// [`OPTIONAL_MESSAGES`] this VPP cannot be spoken to in, and why.
    unavailable: HashMap<&'static str, String>,
}

impl Transport {
    /// Connect and complete the handshake, all of it within `timeout`.
    ///
    /// On return the connection is proven usable: VPP accepted us, and
    /// every message in our whitelist exists on the other side with a
    /// matching CRC.
    ///
    /// **Bounded end to end**, the socket's own connect included. A
    /// plain `UnixStream::connect` is not: on Linux, connecting to a
    /// listener whose backlog is full sleeps until VPP accepts, with no
    /// timeout at all. A hung VPP does not accept, and every handshake
    /// that times out against it leaves its connection queued, so a few
    /// reconnects fill the backlog and the next one would park the
    /// supervision loop for good — no ping, no wedge verdict, steering
    /// left on a dead dataplane. See [`connect_within`].
    pub fn connect(path: impl AsRef<Path>, timeout: Duration) -> Result<Self, TransportError> {
        Self::connect_inner(path.as_ref(), timeout, None)
    }

    /// [`Self::connect`], but checking only the named messages, and
    /// forgetting every other id so nothing unchecked can be sent or
    /// decoded (it fails as [`TransportError::MessageUnknown`]). `names`
    /// is every message the caller speaks, replies included.
    ///
    /// Not for attaching: the eager whole-whitelist check is what keeps a
    /// version skew from surfacing halfway through a FIB load. This is for
    /// checks of other surfaces that speak a known few messages, against a
    /// VPP whose other messages may have drifted: the CLI-parser test
    /// (`tests/vpp_cli_compat.rs`) speaks only `cli_inband`, and CI runs it
    /// on fd.io releases other than the one `vpp-api/SOURCE.json` names,
    /// where a drift elsewhere is permitted and reported separately.
    pub fn connect_speaking(
        path: impl AsRef<Path>,
        timeout: Duration,
        names: &[&str],
    ) -> Result<Self, TransportError> {
        Self::connect_inner(path.as_ref(), timeout, Some(names))
    }

    fn connect_inner(
        path: &Path,
        timeout: Duration,
        only: Option<&[&str]>,
    ) -> Result<Self, TransportError> {
        let deadline = Instant::now() + timeout;
        let sock = connect_within(path, timeout).map_err(|source| TransportError::Connect {
            path: path.display().to_string(),
            source,
        })?;
        // Timeouts on both directions: a wedged VPP must surface as an
        // error the supervisor can act on, not a thread parked forever
        // holding the sink's only connection.
        sock.set_read_timeout(Some(timeout))?;
        sock.set_write_timeout(Some(timeout))?;

        let mut t = Self {
            sock,
            client_index: 0,
            ids: HashMap::new(),
            context_offsets: HashMap::new(),
            next_context: 1,
            tx: Vec::with_capacity(4096),
            wbuf: Vec::with_capacity(4096),
            rx: RxBuf::default(),
            timeout,
            waited: Duration::ZERO,
            connect_deadline: Some(deadline),
            unavailable: HashMap::new(),
            answers: 0,
        };
        t.handshake(only)?;
        t.connect_deadline = None;
        // The meter starts after the handshake: a connect that fails
        // leaves no transport to read it from, so the caller times the
        // whole connect itself, and counting the handshake here too would
        // charge it twice.
        t.waited = Duration::ZERO;
        t.answers = 0;
        Ok(t)
    }

    /// While connecting, give the next socket operation only what is
    /// left of the connect's deadline. A no-op once connected.
    fn arm_for_connect(&mut self) -> Result<(), TransportError> {
        let Some(deadline) = self.connect_deadline else {
            return Ok(());
        };
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(TransportError::Io(std::io::Error::new(
                ErrorKind::TimedOut,
                "VPP did not complete the handshake before the connect deadline",
            )));
        }
        self.sock.set_read_timeout(Some(left))?;
        self.sock.set_write_timeout(Some(left))?;
        Ok(())
    }

    /// `sockclnt_create` and the table it returns.
    ///
    /// The bootstrap chicken-and-egg: this one message's id cannot be
    /// looked up, because the lookup table arrives in its reply. See
    /// [`SOCKCLNT_CREATE_MSG_ID`].
    fn handshake(&mut self, only: Option<&[&str]>) -> Result<(), TransportError> {
        let mut req = SockclntCreate {
            context: 0,
            name: CLIENT_NAME.to_string(),
        };
        let context = self.take_context();
        self.tx.clear();
        encode_request(
            &mut self.tx,
            &mut req,
            SOCKCLNT_CREATE_MSG_ID,
            /* client_index */ 0,
            context,
        );
        self.frame_tx();
        self.flush()?;

        let span = self.read_frame()?;
        let mut d = Decoder::new(&self.rx.buf[span]);
        let reply = SockclntCreateReply::decode(&mut d)?;
        if reply.response != 0 {
            return Err(TransportError::HandshakeRefused(reply.response));
        }
        self.client_index = reply.index;

        for entry in &reply.message_table {
            // Entries are `name_crc`; split on the LAST underscore
            // because message names contain plenty of their own
            // (`ip_route_add_del_b8ecfe0d`). The CRC half is checked
            // in verify_against, which reads the same table.
            if let Some((name, _crc)) = entry.name.rsplit_once('_') {
                self.ids.insert(name.to_string(), entry.index);
            }
        }
        self.unavailable = self.verify_against(&reply, only)?;
        if let Some(only) = only {
            self.ids.retain(|name, _| only.contains(&name.as_str()));
        }
        let unavailable = &self.unavailable;
        self.ids
            .retain(|name, _| !unavailable.contains_key(name.as_str()));

        // Now that ids are known, index the per-message context offsets.
        for meta in MESSAGE_META {
            if let Some(&id) = self.ids.get(meta.name) {
                self.context_offsets.insert(id, meta.context_offset);
            }
        }
        Ok(())
    }

    /// Every message we speak must exist with our CRC: the whole
    /// whitelist, or only `only`'s names of it (see
    /// [`Transport::connect_speaking`]). An [`OPTIONAL_MESSAGES`] one
    /// that does not is returned, with why, instead of refused.
    ///
    /// Checked eagerly at connect rather than lazily at first use: a
    /// version skew discovered halfway through installing a million
    /// routes is a half-populated FIB, while one discovered here is a
    /// clean failure the supervisor can report and back off from.
    fn verify_against(
        &self,
        reply: &SockclntCreateReply,
        only: Option<&[&str]>,
    ) -> Result<HashMap<&'static str, String>, TransportError> {
        let mut unavailable = HashMap::new();
        let mut theirs: HashMap<&str, &str> = HashMap::new();
        for entry in &reply.message_table {
            if let Some((name, crc)) = entry.name.rsplit_once('_') {
                theirs.insert(name, crc);
            }
        }
        for meta in MESSAGE_META
            .iter()
            .filter(|m| only.is_none_or(|only| only.contains(&m.name)))
        {
            let optional = OPTIONAL_MESSAGES.contains(&meta.name);
            let Some(their_crc) = theirs.get(meta.name) else {
                if optional {
                    unavailable.insert(
                        meta.name,
                        "this VPP does not implement it — is the plugin loaded?".to_string(),
                    );
                    continue;
                }
                return Err(TransportError::MessageUnknown(meta.name));
            };
            // Ours is `0xdeadbeef`; theirs is the bare hex suffix.
            let ours = meta.crc.trim_start_matches("0x");
            if !their_crc.eq_ignore_ascii_case(ours) {
                if optional {
                    unavailable.insert(
                        meta.name,
                        format!(
                            "API mismatch: our definitions say {}, this VPP says {their_crc}",
                            meta.crc
                        ),
                    );
                    continue;
                }
                return Err(TransportError::CrcMismatch {
                    name: meta.name,
                    ours: meta.crc,
                    theirs: (*their_crc).to_string(),
                });
            }
        }
        Ok(unavailable)
    }

    /// Why this VPP cannot be spoken to in the first of `names` it
    /// cannot, or `None` when it can in all of them
    /// ([`OPTIONAL_MESSAGES`]).
    pub fn unavailable(&self, names: &[&str]) -> Option<String> {
        names.iter().find_map(|n| {
            self.unavailable
                .get_key_value(n)
                .map(|(name, why)| format!("`{name}`: {why}"))
        })
    }

    fn take_context(&mut self) -> u32 {
        let c = self.next_context;
        self.next_context = self.next_context.wrapping_add(1).max(1);
        c
    }

    /// Message id for a name, or a typed error naming what is missing.
    fn id_of<M: Message>(&self) -> Result<u16, TransportError> {
        if let Some(why) = self.unavailable.get(M::NAME) {
            return Err(TransportError::OptionalUnavailable {
                name: M::NAME,
                why: why.clone(),
            });
        }
        self.ids
            .get(M::NAME)
            .copied()
            .ok_or(TransportError::MessageUnknown(M::NAME))
    }

    /// Send a request WITHOUT waiting for its reply; returns the
    /// context to match it by.
    ///
    /// This is what makes a full-table load feasible. Strict
    /// request/reply costs a round trip per route — at ~1.05M routes
    /// and even 30 µs each that is half a minute of pure latency,
    /// against a 60 s convergence budget that also has to cover VPP
    /// actually installing them. Pipelining a window of requests and
    /// collecting the replies afterwards spends that latency once per
    /// window instead of once per route.
    ///
    /// The caller is responsible for eventually reading exactly one
    /// reply per send: VPP answers every request, so an unread reply
    /// desynchronises the next read.
    pub fn send<Req: Message>(&mut self, req: Req) -> Result<u32, TransportError> {
        let context = self.queue(req)?;
        self.flush()?;
        Ok(context)
    }

    /// Queue a request WITHOUT writing it; returns the context to match
    /// its reply by.
    ///
    /// For a caller sending many: a window of queued requests goes out in
    /// one [`Self::flush`], one `write` where [`Self::send`] costs one per
    /// request. Nothing is on the wire until a flush, or until the next
    /// read, which flushes first. The one-reply-per-request rule of
    /// [`Self::send`] applies.
    pub fn queue<Req: Message>(&mut self, mut req: Req) -> Result<u32, TransportError> {
        let id = self.id_of::<Req>()?;
        let context = self.take_context();
        self.tx.clear();
        encode_request(&mut self.tx, &mut req, id, self.client_index, context);
        self.frame_tx();
        Ok(context)
    }

    /// Write every queued request. A no-op with nothing queued.
    ///
    /// On an error the queue is dropped with the stream: how much of it
    /// reached VPP is unknowable, so the caller treats every request it
    /// has no reply to as unacknowledged, as it does for a failed send.
    pub fn flush(&mut self) -> Result<(), TransportError> {
        if self.wbuf.is_empty() {
            return Ok(());
        }
        let started = Instant::now();
        let r = self.flush_unmetered();
        self.charge(started);
        r
    }

    /// Read one reply, returning its context alongside the decoded
    /// message.
    ///
    /// The context is returned rather than checked because a
    /// pipelining caller has several outstanding and must decide which
    /// one this answers.
    pub fn recv<Rep: Message + Decode>(&mut self) -> Result<(u32, Rep), TransportError> {
        let span = self.read_frame()?;
        let payload = &self.rx.buf[span];
        let msg_id = peek_msg_id(payload)?;
        let offset = *self
            .context_offsets
            .get(&msg_id)
            .ok_or(TransportError::UnknownReplyId(msg_id))?;
        let context = peek_context(payload, offset)?;
        let mut d = Decoder::new(payload);
        Ok((context, Rep::decode(&mut d)?))
    }

    /// Send a request and read its reply, matched by context.
    ///
    /// For one-shot operations (attach, ping, a spot verify). Bulk
    /// paths should use [`Self::send`] + [`Self::recv`].
    pub fn request<Req, Rep>(&mut self, req: Req) -> Result<Rep, TransportError>
    where
        Req: Message,
        Rep: Message + Decode,
    {
        let context = self.send(req)?;
        let (got, reply) = self.recv::<Rep>()?;
        if got != context {
            return Err(TransportError::ContextMismatch {
                expected: context,
                got,
            });
        }
        Ok(reply)
    }

    /// Liveness probe. The plan's wedge detector: a VPP that answers
    /// this is scheduling its main loop, which a process-alive check
    /// (pidfd) cannot tell you.
    pub fn ping(&mut self) -> Result<u32, TransportError> {
        let reply: ControlPingReply = self.request(ControlPing { context: 0 })?;
        Ok(reply.vpe_pid)
    }

    /// Run a DUMP request and collect every streamed item.
    pub fn dump<Req, Item>(&mut self, req: Req) -> Result<Vec<Item>, TransportError>
    where
        Req: Message,
        Item: Message + Decode,
    {
        let mut out = Vec::new();
        self.dump_each(req, |item| out.push(item))?;
        Ok(out)
    }

    /// Visit each detail as it arrives. The caller must discard staged
    /// results on error, even if it saw some details before the failure.
    ///
    /// VPP dumps have **no end-of-stream marker**. The idiom every
    /// client uses is to trail the dump with a `control_ping`: replies
    /// come back in order, so the ping's reply arriving means the dump
    /// finished. That is why this cannot be expressed as
    /// [`Self::request`] — one request, N replies, and the terminator is
    /// a different message type.
    ///
    /// A message that is neither an item nor the terminator is a
    /// desynchronised stream, not something to skip: silently ignoring
    /// it would leave the next caller reading someone else's reply.
    pub(crate) fn dump_each<Req, Item>(
        &mut self,
        req: Req,
        mut visit: impl FnMut(Item),
    ) -> Result<(), TransportError>
    where
        Req: Message,
        Item: Message + Decode,
    {
        let item_id = self.id_of::<Item>()?;
        let end_id = self.id_of::<ControlPingReply>()?;
        let item_context = self.send(req)?;
        let end_context = self.send(ControlPing { context: 0 })?;

        loop {
            let span = self.read_frame()?;
            let payload = &self.rx.buf[span];
            let id = peek_msg_id(payload)?;
            let mut d = Decoder::new(payload);
            if id == end_id {
                let reply = ControlPingReply::decode(&mut d)?;
                if reply.context != end_context {
                    return Err(TransportError::ContextMismatch {
                        expected: end_context,
                        got: reply.context,
                    });
                }
                if reply.retval != 0 {
                    return Err(TransportError::DumpPingFailed(reply.retval));
                }
                return Ok(());
            }
            if id != item_id {
                return Err(TransportError::UnknownReplyId(id));
            }
            let got = peek_context(payload, Item::CONTEXT_OFFSET)?;
            if got != item_context {
                return Err(TransportError::ContextMismatch {
                    expected: item_context,
                    got,
                });
            }
            visit(Item::decode(&mut d)?);
        }
    }

    /// Run one call of a cursor-paged `_get` service and collect it:
    /// `req` is answered by any number of `Item`s, then by one `End`
    /// (the `_get_reply`, carrying the retval and the cursor to resume
    /// from). Unlike a dump, the reply IS the end-of-stream marker, so
    /// no `control_ping` trails it.
    ///
    /// A message that is neither is a desynchronised stream, as in
    /// [`Self::dump`].
    pub fn get_page<Req, Item, End>(&mut self, req: Req) -> Result<(Vec<Item>, End), TransportError>
    where
        Req: Message,
        Item: Message + Decode,
        End: Message + Decode,
    {
        let item_id = self.id_of::<Item>()?;
        let end_id = self.id_of::<End>()?;
        self.send(req)?;
        let mut out = Vec::new();
        loop {
            let span = self.read_frame()?;
            let payload = &self.rx.buf[span];
            let id = peek_msg_id(payload)?;
            let mut d = Decoder::new(payload);
            if id == end_id {
                return Ok((out, End::decode(&mut d)?));
            }
            if id != item_id {
                return Err(TransportError::UnknownReplyId(id));
            }
            out.push(Item::decode(&mut d)?);
        }
    }

    pub fn client_index(&self) -> u32 {
        self.client_index
    }

    /// Re-arm the socket's read/write timeouts after the handshake.
    ///
    /// [`Self::connect`]'s `timeout` governs the handshake *and*, because
    /// it is installed with `set_read_timeout`, every request that
    /// follows. Those two want very different values: a connect attempt
    /// should fail fast so the supervision loop stays responsive, while a
    /// request issued during a full-table load legitimately waits far
    /// longer — VPP answers the binary API on its main thread, the same
    /// thread executing the route batch.
    ///
    /// Leaving one short value in force means the transport errors before
    /// the wedge detector's budget expires, which hands the transport a
    /// veto over a decision that belongs to the detector: a busy but
    /// healthy VPP would be disconnected, requeued and eventually
    /// restarted. The socket timeout is a backstop against parking
    /// forever, not a liveness policy.
    pub fn set_timeout(&mut self, timeout: Duration) -> Result<(), TransportError> {
        self.sock.set_read_timeout(Some(timeout))?;
        self.sock.set_write_timeout(Some(timeout))?;
        self.timeout = timeout;
        Ok(())
    }

    /// Wall time this connection has spent blocked writing requests to
    /// VPP or waiting for its replies, since the handshake.
    ///
    /// What the wedge detector subtracts from a gap between supervision
    /// passes to tell "the loop was away" from "VPP kept the loop
    /// waiting" (see `liveness::WedgeDetector::on_loop_gap`). Without it,
    /// a ping to a hung VPP — which holds the loop for the full deadline —
    /// would read as the loop stalling, and excuse the very silence it
    /// is evidence of.
    ///
    /// Each frame is charged all of its wait up to what its deadline
    /// allows, which is two deadlines: a frame is a header and a body,
    /// and each is read (or written) under the deadline in force. Erring
    /// short here is the dangerous direction — whatever is not charged
    /// reads as the loop's own stall and can excuse VPP's silence — so
    /// the cap sits at the most VPP could legitimately have held us.
    /// Beyond it is this thread not being scheduled to notice the
    /// timeout: the host's stall, not VPP's.
    pub fn waited(&self) -> Duration {
        self.waited
    }

    /// Frames read whole from VPP since the handshake: every reply,
    /// refusals included, and every item of a dump.
    ///
    /// Each one is VPP's main thread doing what the wedge detector's ping
    /// asks it to prove it can — scheduling API requests — so the
    /// supervision loop counts them as proof of life alongside the pongs.
    /// A VPP busy applying a route batch it keeps answering is not wedged,
    /// whatever a ping queued behind that batch says.
    pub fn answers(&self) -> u64 {
        self.answers
    }

    fn charge(&mut self, started: Instant) {
        self.waited += started.elapsed().min(self.timeout.saturating_mul(2));
    }

    /// Message id table, for callers that need to recognise async
    /// events. Read-only by design; nothing outside may mutate it.
    pub fn message_id(&self, name: &str) -> Option<u16> {
        self.ids.get(name).copied()
    }

    /// Frame the request encoded in `tx` onto the write queue.
    fn frame_tx(&mut self) {
        write_frame_header(&mut self.wbuf, self.tx.len());
        self.wbuf.extend_from_slice(&self.tx);
    }

    fn flush_unmetered(&mut self) -> Result<(), TransportError> {
        self.arm_for_connect()?;
        let r = self
            .sock
            .write_all(&self.wbuf)
            .and_then(|()| self.sock.flush());
        self.wbuf.clear();
        r?;
        Ok(())
    }

    /// Read exactly one framed message, flushing any queued requests
    /// first, and return where its payload lies in `rx.buf` (valid until
    /// the next read).
    ///
    /// Framed from a buffer rather than read one frame at a time: a unix
    /// stream may deliver a frame across several reads, or several frames
    /// in one, and a frame is only taken once all of its bytes are in.
    /// Treating a short read as a complete message is how a parser
    /// silently desynchronises.
    ///
    /// Metered only when the socket is read: a frame already buffered
    /// kept nobody waiting.
    fn read_frame(&mut self) -> Result<std::ops::Range<usize>, TransportError> {
        self.flush()?;
        let r = match self.buffered_frame() {
            Ok(Some(span)) => Ok(span),
            Ok(None) => {
                let started = Instant::now();
                let r = self.read_frame_unmetered();
                self.charge(started);
                r
            }
            Err(e) => Err(e),
        };
        if r.is_ok() {
            self.answers += 1;
        }
        r
    }

    /// The next frame, if all of it is already buffered.
    fn buffered_frame(&mut self) -> Result<Option<std::ops::Range<usize>>, TransportError> {
        let Some(len) = self.buffered_len()? else {
            return Ok(None);
        };
        if self.rx.held() < MSG_HEADER_LEN + len {
            return Ok(None);
        }
        self.rx.take(MSG_HEADER_LEN);
        Ok(Some(self.rx.take(len)))
    }

    /// The payload length of the buffered frame header, if a whole header
    /// is buffered.
    fn buffered_len(&self) -> Result<Option<usize>, TransportError> {
        if self.rx.held() < MSG_HEADER_LEN {
            return Ok(None);
        }
        let mut hdr = [0u8; MSG_HEADER_LEN];
        hdr.copy_from_slice(&self.rx.buf[self.rx.start..self.rx.start + MSG_HEADER_LEN]);
        let len = parse_frame_header(&hdr);
        if len > MAX_PAYLOAD {
            return Err(TransportError::PayloadTooLarge(len));
        }
        Ok(Some(len as usize))
    }

    fn read_frame_unmetered(&mut self) -> Result<std::ops::Range<usize>, TransportError> {
        loop {
            if let Some(span) = self.buffered_frame()? {
                return Ok(span);
            }
            // The header first, then (once its length is known) the rest.
            let need = MSG_HEADER_LEN + self.buffered_len()?.unwrap_or(0);
            self.fill_to(need)?;
        }
    }

    /// Whether a whole reply can be read without waiting: one already
    /// buffered, or one the socket holds now. Flushes queued requests
    /// first, as every read does, and reads what is there without blocking.
    pub fn reply_ready(&mut self) -> Result<bool, TransportError> {
        self.flush()?;
        loop {
            if let Some(len) = self.buffered_len()? {
                if self.rx.held() >= MSG_HEADER_LEN + len {
                    return Ok(true);
                }
            }
            let need = MSG_HEADER_LEN + self.buffered_len()?.unwrap_or(0);
            self.rx.make_room(need);
            let end = self.rx.end;
            let room = &mut self.rx.buf[end..];
            // SAFETY: a valid fd we own, and a buffer `room.len()` bytes long
            // that nothing else borrows.
            let n = unsafe {
                libc::recv(
                    std::os::fd::AsRawFd::as_raw_fd(&self.sock),
                    room.as_mut_ptr().cast(),
                    room.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            match n {
                0 => {
                    return Err(TransportError::Io(std::io::Error::new(
                        ErrorKind::ConnectionAborted,
                        "VPP closed the API socket",
                    )))
                }
                n if n > 0 => self.rx.end += n as usize,
                _ => {
                    let e = std::io::Error::last_os_error();
                    match e.kind() {
                        ErrorKind::WouldBlock => return Ok(false),
                        ErrorKind::Interrupted => {}
                        _ => return Err(e.into()),
                    }
                }
            }
        }
    }

    /// Sleep for `d` while VPP works through the requests in flight,
    /// charged to the wait meter as the wait on VPP it is.
    ///
    /// VPP writes every reply on its own as it handles it, so a reader
    /// blocked on the socket is woken once per reply: a context switch a
    /// route, which on a gateway's cores costs the sender more than all
    /// its other per-route work, and on VPP's main core (where a starved
    /// sender is moved) preempts VPP once a route as well. A caller with
    /// many requests in flight and nothing to read naps instead, and then
    /// reads every reply that came in meanwhile in one go.
    pub fn nap(&mut self, d: Duration) {
        let started = Instant::now();
        std::thread::sleep(d);
        self.charge(started);
    }

    /// Make at least `need` unconsumed bytes available, reading whatever
    /// the socket holds each time (up to [`READ_CHUNK`] more than that).
    fn fill_to(&mut self, need: usize) -> Result<(), TransportError> {
        while self.rx.held() < need {
            self.rx.make_room(need);
            self.arm_for_connect()?;
            let end = self.rx.end;
            match self.sock.read(&mut self.rx.buf[end..]) {
                // A closed socket, mid-frame or between frames, is VPP
                // exiting, which the supervisor treats differently from a
                // protocol fault.
                Ok(0) => {
                    return Err(TransportError::Io(std::io::Error::new(
                        ErrorKind::ConnectionAborted,
                        "VPP closed the API socket",
                    )))
                }
                Ok(n) => self.rx.end += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}

/// `connect(2)` to a Unix socket path, giving up after `timeout`.
///
/// The send timeout is set on the socket BEFORE the connect, because on
/// Linux that is what bounds a stream connect: `unix_stream_connect`
/// waits for room in the listener's backlog for as long as `SO_SNDTIMEO`
/// allows — forever by default, which is what `UnixStream::connect`
/// gets — and fails with `EAGAIN` when it runs out (socket(7) lists
/// connect among the calls the option governs). A non-blocking connect
/// plus a poll would not do it: for `AF_UNIX` a full backlog answers
/// `EAGAIN` at once, never `EINPROGRESS`, so there is nothing to poll.
/// BSD-derived kernels refuse a full backlog outright, so the option
/// changes nothing there. The timeout is reported as `TimedOut`.
pub fn connect_within(path: &Path, timeout: Duration) -> std::io::Result<UnixStream> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let bytes = path.as_os_str().as_bytes();
    // SAFETY: all-zero is a valid `sockaddr_un`.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    // Room for the terminating NUL the kernel reads up to.
    if bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "socket path does not fit a sockaddr_un",
        ));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, src) in addr.sun_path.iter_mut().zip(bytes) {
        *dst = *src as libc::c_char;
    }
    let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;

    #[cfg(target_os = "linux")]
    let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let kind = libc::SOCK_STREAM;
    // SAFETY: plain socket(2); the result is checked before use.
    let fd = unsafe { libc::socket(libc::AF_UNIX, kind, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor nothing else owns.
    let stream = UnixStream::from(unsafe { OwnedFd::from_raw_fd(fd) });
    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: fcntl(2) on a descriptor this function owns.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    stream.set_write_timeout(Some(timeout))?;
    // SAFETY: `addr` is an initialised `sockaddr_un` and `len` covers
    // the path and its NUL, inside the struct (checked above).
    let rc = unsafe {
        libc::connect(
            stream.as_raw_fd(),
            std::ptr::addr_of!(addr).cast::<libc::sockaddr>(),
            len as libc::socklen_t,
        )
    };
    if rc < 0 {
        let e = std::io::Error::last_os_error();
        return Err(if e.kind() == ErrorKind::WouldBlock {
            std::io::Error::new(
                ErrorKind::TimedOut,
                format!("VPP did not accept the connection within {timeout:?}"),
            )
        } else {
            e
        });
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vpp_api::codec::Encode;
    use crate::vpp_api::generated::MessageTableEntry;

    /// Build a `sockclnt_create_reply` payload whose table is
    /// name-and-CRC exactly as VPP composes it.
    fn table_reply(entries: &[(&str, &str, u16)], response: i32) -> Vec<u8> {
        let mut reply = SockclntCreateReply {
            context: 1,
            response,
            index: 42,
            count: entries.len() as u16,
            message_table: Vec::new(),
        };
        for (name, crc, idx) in entries {
            reply.message_table.push(MessageTableEntry {
                index: *idx,
                name: format!("{name}_{crc}"),
            });
        }
        let mut payload = Vec::new();
        // sockclnt_create_reply carries a client_index prefix.
        payload.extend_from_slice(&SOCKCLNT_CREATE_MSG_ID.to_be_bytes());
        payload.extend_from_slice(&42u32.to_be_bytes());
        reply.encode(&mut payload);
        payload
    }

    fn all_ours(mangle: Option<(&str, &str)>) -> Vec<(String, String, u16)> {
        MESSAGE_META
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let crc = match mangle {
                    Some((n, c)) if n == m.name => c.to_string(),
                    _ => m.crc.trim_start_matches("0x").to_string(),
                };
                (m.name.to_string(), crc, 100 + i as u16)
            })
            .collect()
    }

    fn verify(
        entries: &[(String, String, u16)],
        response: i32,
    ) -> Result<HashMap<&'static str, String>, TransportError> {
        verify_only(entries, response, None)
    }

    fn verify_only(
        entries: &[(String, String, u16)],
        response: i32,
        only: Option<&[&str]>,
    ) -> Result<HashMap<&'static str, String>, TransportError> {
        let owned: Vec<(&str, &str, u16)> = entries
            .iter()
            .map(|(n, c, i)| (n.as_str(), c.as_str(), *i))
            .collect();
        let payload = table_reply(&owned, response);
        let mut d = Decoder::new(&payload);
        let reply = SockclntCreateReply::decode(&mut d).unwrap();
        if reply.response != 0 {
            return Err(TransportError::HandshakeRefused(reply.response));
        }
        let (t, _) = transport_pair();
        t.verify_against(&reply, only)
    }

    fn transport_pair() -> (Transport, UnixStream) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let t = Transport {
            sock: ours,
            client_index: 0,
            ids: HashMap::new(),
            context_offsets: HashMap::new(),
            next_context: 1,
            tx: Vec::new(),
            wbuf: Vec::new(),
            rx: RxBuf::default(),
            timeout: Duration::from_secs(1),
            waited: Duration::ZERO,
            connect_deadline: None,
            answers: 0,
            unavailable: HashMap::new(),
        };
        (t, theirs)
    }

    #[test]
    fn streamed_details_are_provisional_until_the_matching_ping_succeeds() {
        use crate::vpp_api::generated::{IpRouteDetails, IpRouteDump};
        for (detail, ping, retval, visited) in [(9, 2, 0, 0), (1, 9, 0, 1), (1, 2, -1, 1)] {
            let (mut t, mut peer) = transport_pair();
            t.ids = [
                (IpRouteDump::NAME.into(), 1),
                (IpRouteDetails::NAME.into(), 2),
                (ControlPing::NAME.into(), 3),
                (ControlPingReply::NAME.into(), 4),
            ]
            .into();
            let mut send = |id: u16, msg: &dyn Encode| {
                let mut body = id.to_be_bytes().to_vec();
                msg.encode(&mut body);
                let mut frame = Vec::new();
                write_frame_header(&mut frame, body.len());
                frame.extend(body);
                peer.write_all(&frame).unwrap();
            };
            send(
                2,
                &IpRouteDetails {
                    context: detail,
                    ..Default::default()
                },
            );
            send(
                4,
                &ControlPingReply {
                    context: ping,
                    retval,
                    ..Default::default()
                },
            );
            // No further frames, even if a regression reads past the ping.
            peer.shutdown(std::net::Shutdown::Write).unwrap();
            let mut seen = 0;
            let err = t
                .dump_each(IpRouteDump::default(), |_: IpRouteDetails| seen += 1)
                .unwrap_err();
            assert_eq!(seen, visited);
            if retval == 0 {
                assert!(matches!(err, TransportError::ContextMismatch { .. }));
            } else {
                assert!(matches!(err, TransportError::DumpPingFailed(-1)));
            }
        }
    }

    #[test]
    fn a_matching_table_verifies() {
        assert!(verify(&all_ours(None), 0).unwrap().is_empty());
    }

    /// A VPP without an optional plugin, or with its API in another
    /// shape, still connects: each such message is reported, not
    /// refused, and only its use fails.
    #[test]
    fn an_optional_message_absent_or_drifted_is_reported_not_refused() {
        let mut entries = all_ours(Some(("mss_clamp_get", "deadbeef")));
        entries.retain(|(n, _, _)| n != "mss_clamp_enable_disable");
        let unavailable = verify(&entries, 0).expect("connects");
        assert!(unavailable["mss_clamp_enable_disable"].contains("plugin"));
        assert!(unavailable["mss_clamp_get"].contains("deadbeef"));
        assert_eq!(unavailable.len(), 2, "{unavailable:?}");
        // Every optional message really is in the whitelist.
        for name in OPTIONAL_MESSAGES {
            assert!(MESSAGE_META.iter().any(|m| m.name == *name), "{name}");
        }
    }

    #[test]
    fn a_crc_mismatch_is_refused_by_name() {
        let entries = all_ours(Some(("ip_route_add_del", "deadbeef")));
        match verify(&entries, 0) {
            Err(TransportError::CrcMismatch { name, theirs, .. }) => {
                assert_eq!(name, "ip_route_add_del");
                assert_eq!(theirs, "deadbeef");
            }
            other => panic!("expected a CRC mismatch, got {other:?}"),
        }
    }

    #[test]
    fn a_narrowed_check_ignores_drift_outside_its_names() {
        let mut entries = all_ours(Some(("ip_route_add_del", "deadbeef")));
        entries.retain(|(n, _, _)| n != "dev_attach");
        assert!(verify_only(&entries, 0, Some(&["cli_inband", "cli_inband_reply"])).is_ok());
    }

    #[test]
    fn a_narrowed_check_still_refuses_its_own_names() {
        let entries = all_ours(Some(("cli_inband", "deadbeef")));
        match verify_only(&entries, 0, Some(&["cli_inband"])) {
            Err(TransportError::CrcMismatch { name, .. }) => assert_eq!(name, "cli_inband"),
            other => panic!("expected a CRC mismatch, got {other:?}"),
        }
    }

    #[test]
    fn a_missing_message_names_itself() {
        let mut entries = all_ours(None);
        entries.retain(|(n, _, _)| n != "dev_attach");
        match verify(&entries, 0) {
            Err(TransportError::MessageUnknown(name)) => assert_eq!(name, "dev_attach"),
            other => panic!("expected MessageUnknown, got {other:?}"),
        }
    }

    #[test]
    fn a_refused_handshake_surfaces_its_response_code() {
        match verify(&all_ours(None), -1) {
            Err(TransportError::HandshakeRefused(-1)) => {}
            other => panic!("expected HandshakeRefused, got {other:?}"),
        }
    }

    #[test]
    fn crc_comparison_ignores_case_and_the_0x_prefix() {
        // VPP's table gives a bare lowercase suffix; ours are `0x`-
        // prefixed. A naive string compare would reject every message
        // on a perfectly good connection.
        let entries: Vec<(String, String, u16)> = MESSAGE_META
            .iter()
            .enumerate()
            .map(|(i, m)| {
                (
                    m.name.to_string(),
                    m.crc.trim_start_matches("0x").to_uppercase(),
                    100 + i as u16,
                )
            })
            .collect();
        assert!(verify(&entries, 0).is_ok());
    }

    /// The wait meter charges what VPP kept the caller waiting, up to
    /// what the deadline allows a frame: a reply that never comes costs
    /// its deadline, and an answered frame costs what it took.
    #[test]
    fn the_wait_meter_charges_a_frame_up_to_what_its_deadline_allows() {
        let (mut t, mut theirs) = transport_pair();
        let deadline = Duration::from_millis(30);
        t.set_timeout(deadline).unwrap();

        assert!(t.read_frame().is_err(), "nothing was sent");
        let unanswered = t.waited();
        assert!(
            unanswered <= deadline * 2,
            "capped at what the deadline allows a frame: {unanswered:?}"
        );
        assert!(unanswered >= deadline / 2, "and charged: {unanswered:?}");

        let mut frame = Vec::new();
        write_frame_header(&mut frame, 4);
        frame.extend_from_slice(&[0, 1, 2, 3]);
        theirs.write_all(&frame).unwrap();
        assert_eq!(t.answers(), 0, "a read that failed is no answer");
        let span = t.read_frame().unwrap();
        assert_eq!(&t.rx.buf[span], &[0, 1, 2, 3]);
        assert!(t.waited() >= unanswered && t.waited() <= unanswered + deadline * 2);
        assert_eq!(t.answers(), 1);
    }

    #[test]
    fn table_names_split_on_the_last_underscore() {
        // `ip_route_add_del_b8ecfe0d` must yield the full message name,
        // not `ip`. Splitting on the first underscore would leave every
        // multi-word message unresolvable.
        let (name, crc) = "ip_route_add_del_b8ecfe0d".rsplit_once('_').unwrap();
        assert_eq!(name, "ip_route_add_del");
        assert_eq!(crc, "b8ecfe0d");
    }
}
