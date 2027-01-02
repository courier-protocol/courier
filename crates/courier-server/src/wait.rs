//! Open wait requests (Section 6.8).
//!
//! The server machine does no I/O. [`Server::open_wait`] registers a request, and the host holds
//! the connection. After each call to the machine the host sends what [`Server::take_answers`]
//! gives. It calls [`Server::close_wait`] when the time ends or the gateway goes away.

use super::*;
use courier_core::sync::WaitRequest;

/// Handle of an open wait request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WaitId(pub u64);

/// Answer to a wait request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WaitReply {
    /// A downlink request is pending (status 200).
    Now(SyncResponse),
    /// The host holds the request open for [`c::WAIT_TIME`].
    Open(WaitId),
    /// Malformed request or unsupported version (status 400), or the server does not offer the
    /// resource.
    Rejected,
    /// The body is too large (status 413).
    TooLarge,
    /// Overload (status 429 or 503) with a `Retry-After` value in seconds.
    Overloaded { retry_after_s: u32 },
}

/// The EIDs of one device in a wait request, as tags, with the messages that the gateway holds.
type Near = Vec<([u8; 8], Vec<[u8; 8]>)>;

#[derive(Debug)]
struct Open {
    source: SourcePrefix,
    near: Vec<(DevKey, Near)>,
    budget: usize,
}

#[derive(Debug, Default)]
pub(super) struct Waits {
    next: u64,
    open: HashMap<WaitId, Open>,
    by_device: HashMap<DevKey, BTreeSet<WaitId>>,
    by_source: HashMap<SourcePrefix, usize>,
    /// Released requests that no gateway got yet.
    fresh: Vec<(DevKey, Slot)>,
    /// Requests that one gateway got. At this time the other ones get them.
    second: BTreeSet<(Instant, DevKey, Slot)>,
}

impl Waits {
    /// The server released a request.
    pub fn released(&mut self, key: DevKey, slot: Slot) {
        if self.by_device.contains_key(&key) {
            self.fresh.push((key, slot));
        }
    }

    /// A gateway got the request. The other ones get it later.
    pub fn given(&mut self, now: Instant, key: DevKey, slot: Slot) {
        let before = self.fresh.len();
        self.fresh.retain(|f| *f != (key, slot));
        if self.fresh.len() < before {
            self.second.insert((now + c::WAIT_NEXT, key, slot));
        }
    }

    fn insert(&mut self, w: Open) -> WaitId {
        let id = WaitId(self.next);
        self.next += 1;
        for (key, _) in &w.near {
            self.by_device.entry(*key).or_default().insert(id);
        }
        *self.by_source.entry(w.source).or_default() += 1;
        self.open.insert(id, w);
        id
    }

    fn remove(&mut self, id: WaitId) -> Option<Open> {
        let w = self.open.remove(&id)?;
        for (key, _) in &w.near {
            if let Some(ids) = self.by_device.get_mut(key) {
                ids.remove(&id);
                if ids.is_empty() {
                    self.by_device.remove(key);
                }
            }
        }
        if let Some(n) = self.by_source.get_mut(&w.source) {
            *n -= 1;
            if *n == 0 {
                self.by_source.remove(&w.source);
            }
        }
        Some(w)
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        if !self.fresh.is_empty() {
            return Some(Instant::ZERO);
        }
        self.second.first().map(|(at, _, _)| *at)
    }
}

impl<R: RngCore + CryptoRng, S: Store> Server<R, S> {
    /// Handles the body of one wait request from `source`. It changes no state of a device.
    pub fn open_wait<A: Handler<S::Tx>>(
        &mut self,
        now: Instant,
        source: IpAddr,
        body: &[u8],
        app: &mut A,
    ) -> WaitReply {
        self.after_panic();
        if !self.config.wait {
            return WaitReply::Rejected;
        }
        if let Err(retry_after_s) = self.rate.take(now, source, &self.config.limits) {
            return WaitReply::Overloaded { retry_after_s };
        }
        let limits = &self.config.limits;
        if body.len() > limits.sync_body_bytes.max(c::SYNC_BODY_MIN_ACCEPTED) {
            return WaitReply::TooLarge;
        }
        let Ok(request) = WaitRequest::decode(body) else {
            return WaitReply::Rejected;
        };
        let budget = request.downlink_budget().min(limits.downlink_bytes) as usize;
        self.tick(now, app);
        if self.retry_at.is_some() {
            return WaitReply::Overloaded {
                retry_after_s: STORE_RETRY_S,
            };
        }
        self.refresh_eids(now);

        let mut seen = BTreeSet::new();
        let mut near: Vec<(DevKey, Near)> = Vec::new();
        let mut position: HashMap<DevKey, usize> = HashMap::new();
        for n in request.near {
            if !seen.insert(n.eid) {
                continue;
            }
            let devices: BTreeSet<DevKey> = self
                .eids
                .resolve(&n.eid)
                .into_iter()
                .map(|m| m.device)
                .collect();
            for key in devices {
                let at = *position.entry(key).or_insert_with(|| {
                    near.push((key, Vec::new()));
                    near.len() - 1
                });
                if near[at].1.len() < c::TAGS_PER_DOWNLINK_MAX {
                    near[at].1.push((n.eid.tag(), n.held.clone()));
                }
            }
        }
        let w = Open {
            source: SourcePrefix::from(source),
            near,
            budget,
        };
        let answer = self.wait_response(now, &w);
        if !answer.downlinks.is_empty() {
            return WaitReply::Now(answer);
        }
        let limits = &self.config.limits;
        let of_source = self.waits.by_source.get(&w.source).copied().unwrap_or(0);
        if self.waits.open.len() >= limits.waits_total || of_source >= limits.waits_per_prefix {
            return WaitReply::Overloaded {
                retry_after_s: c::WAIT_TIME.as_secs() as u32,
            };
        }
        WaitReply::Open(self.waits.insert(w))
    }

    /// The time of a wait request ended, or its gateway went away. `false`: it is not open.
    pub fn close_wait(&mut self, id: WaitId) -> bool {
        self.waits.remove(id).is_some()
    }

    /// Number of open wait requests.
    pub fn open_waits(&self) -> usize {
        self.waits.open.len()
    }

    /// The next time at which [`Server::take_answers`] can have an answer without another call
    /// before it. [`Server::next_deadline`] includes it.
    pub fn next_answer(&self) -> Option<Instant> {
        let at = self.waits.next_deadline()?;
        Some(self.retry_at.map_or(at, |t| t.max(at)))
    }

    /// The open wait requests that have an answer now. They are closed after this call. The host
    /// calls it after each other function of the server, and at [`Server::next_deadline`].
    pub fn take_answers(&mut self, now: Instant) -> Vec<(WaitId, SyncResponse)> {
        let mut answers = Vec::new();
        if self.waits.next_deadline().is_none_or(|at| !now.reached(at)) {
            return answers;
        }
        // No message leaves the server before its record is durable.
        if !self.ready(Some(now)) {
            return answers;
        }
        for (key, slot) in std::mem::take(&mut self.waits.fresh) {
            let mut can = self.waiting_for(key, slot);
            if can.is_empty() {
                continue;
            }
            let one = can.swap_remove(self.rng.next_u32() as usize % can.len());
            if !can.is_empty() {
                let at = now + c::WAIT_NEXT;
                self.waits.second.insert((at, key, slot));
            }
            self.answer(now, one, &mut answers);
        }
        while let Some(&(at, key, slot)) = self.waits.second.first() {
            if !now.reached(at) {
                break;
            }
            self.waits.second.pop_first();
            for id in self.waiting_for(key, slot) {
                self.answer(now, id, &mut answers);
            }
        }
        answers
    }

    /// The wait requests that can take a pending request.
    fn waiting_for(&self, key: DevKey, slot: Slot) -> Vec<WaitId> {
        let q = self.devices.get(&key).and_then(|d| d.requests.get(&slot));
        let (Some(q), Some(ids)) = (q.filter(|q| !q.abandoned), self.waits.by_device.get(&key))
        else {
            return Vec::new();
        };
        let id = msg_id(&q.msg);
        let takes = |w: &Open| {
            let mut near = w.near.iter().filter(|(k, _)| *k == key);
            q.msg.len() <= w.budget && near.any(|(_, n)| n.iter().any(|(_, h)| !h.contains(&id)))
        };
        let open = ids
            .iter()
            .filter(|i| self.waits.open.get(i).is_some_and(takes));
        open.copied().collect()
    }

    fn answer(&mut self, now: Instant, id: WaitId, out: &mut Vec<(WaitId, SyncResponse)>) {
        if let Some(w) = self.waits.remove(id) {
            out.push((id, self.wait_response(now, &w)));
        }
    }

    /// All pending requests that the gateway does not hold, with the tags of its EIDs.
    fn wait_response(&mut self, now: Instant, w: &Open) -> SyncResponse {
        let mut reply = Reply::new(w.budget, self.config.limits.response_bytes);
        for (key, near) in &w.near {
            let Some(dev) = self.devices.get(key) else {
                continue;
            };
            for (slot, q) in dev.requests.iter().filter(|(_, q)| !q.abandoned) {
                let id = msg_id(&q.msg);
                let tags: Vec<[u8; 8]> = near
                    .iter()
                    .filter(|(_, held)| !held.contains(&id))
                    .map(|(tag, _)| *tag)
                    .collect();
                if tags.is_empty() {
                    continue;
                }
                let given = reply.push(Downlink {
                    tags,
                    msg: q.msg.clone(),
                    ttl: q.ttl_s,
                    wake: q.wake,
                    response_to: None,
                });
                if given {
                    self.waits.given(now, *key, *slot);
                }
            }
        }
        reply.body
    }
}
