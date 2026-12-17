//! One function per route of the profile (section 4), over a [`Transport`].

use identikey_group::{Head, Key, Settled};

use crate::{
    transport::{Method, Response, Transport, TransportError},
    wire::{
        self, Custody, ErrorBody, GroupView, Placed, Proposal, ProposalList, ProposalView, Service,
        Signature, WireError,
    },
};

/// Why a call did not give the shape it asks for.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CallError {
    /// The server refused, with its `Error` map (profile section 7).
    #[error("{} ({}){}", .1.error, .0, .1.reason.as_deref().map(|r| format!(": {r}")).unwrap_or_default())]
    Refused(u16, Box<ErrorBody>),
    /// Nothing usable came back: the transport failed, or a status came with
    /// a body that is not an `Error` map (profile 2.1).
    #[error("unavailable: {0}")]
    Unavailable(String),
    /// A success with a body that is not the route's shape.
    #[error(transparent)]
    Wire(#[from] WireError),
}

impl From<TransportError> for CallError {
    fn from(e: TransportError) -> Self {
        CallError::Unavailable(e.0)
    }
}

impl CallError {
    /// The profile's `error` name, `unavailable` for a transport failure.
    pub fn name(&self) -> &str {
        match self {
            CallError::Refused(_, e) => &e.error,
            CallError::Unavailable(_) => "unavailable",
            CallError::Wire(_) => "malformed-response",
        }
    }

    pub fn body(&self) -> Option<&ErrorBody> {
        match self {
            CallError::Refused(_, e) => Some(e),
            _ => None,
        }
    }
}

pub type Call<T> = Result<T, CallError>;

fn ok(resp: Response) -> Call<Vec<u8>> {
    if (200..300).contains(&resp.status) {
        return Ok(resp.body);
    }
    match ErrorBody::from_bytes(&resp.body) {
        Some(e) if resp.status < 500 || e.error != "unavailable" => {
            Err(CallError::Refused(resp.status, Box::new(e)))
        }
        _ => Err(CallError::Unavailable(format!("status {}", resp.status))),
    }
}

fn path_xid(xid: &[u8; 32]) -> String {
    wire::b58(xid)
}

/// A registrar at a base URL `R`.
pub struct Registrar<'a> {
    pub base: String,
    pub transport: &'a dyn Transport,
}

impl Registrar<'_> {
    fn get(&self, path: &str) -> Call<Vec<u8>> {
        ok(self
            .transport
            .request(Method::Get, &format!("{}{path}", self.base), None)?)
    }

    fn post(&self, path: &str, body: &[u8]) -> Call<Vec<u8>> {
        ok(self
            .transport
            .request(Method::Post, &format!("{}{path}", self.base), Some(body))?)
    }

    pub fn service(&self) -> Call<Service> {
        Ok(Service::from_bytes(&self.get("/service")?)?)
    }

    pub fn group(&self, xid: &[u8; 32]) -> Call<GroupView> {
        Ok(GroupView::from_bytes(
            &self.get(&format!("/groups/{}", path_xid(xid)))?,
        )?)
    }

    /// The bundle bytes, unchanged.
    pub fn log(&self, xid: &[u8; 32]) -> Call<Vec<u8>> {
        self.get(&format!("/groups/{}/log", path_xid(xid)))
    }

    pub fn submit(&self, xid: &[u8; 32], p: &Proposal) -> Call<ProposalView> {
        Ok(ProposalView::from_bytes(&self.post(
            &format!("/groups/{}/proposals", path_xid(xid)),
            &p.to_bytes(),
        )?)?)
    }

    pub fn proposals(&self, xid: &[u8; 32]) -> Call<ProposalList> {
        Ok(ProposalList::from_bytes(
            &self.get(&format!("/groups/{}/proposals", path_xid(xid)))?,
        )?)
    }

    pub fn proposal(&self, xid: &[u8; 32], entry: &[u8; 32]) -> Call<ProposalView> {
        Ok(ProposalView::from_bytes(&self.get(&format!(
            "/groups/{}/proposals/{}",
            path_xid(xid),
            wire::b58(entry)
        ))?)?)
    }

    pub fn sign(&self, xid: &[u8; 32], entry: &[u8; 32], s: &Signature) -> Call<ProposalView> {
        Ok(ProposalView::from_bytes(&self.post(
            &format!(
                "/groups/{}/proposals/{}/signatures",
                path_xid(xid),
                wire::b58(entry)
            ),
            &s.to_bytes(),
        )?)?)
    }

    pub fn deliver(&self, xid: &[u8; 32], s: &Settled) -> Call<Placed> {
        Ok(Placed::from_bytes(&self.post(
            &format!("/groups/{}/entries", path_xid(xid)),
            &wire::settled_to_bytes(s),
        )?)?)
    }
}

/// A witness at a base URL `W`.
pub struct Witness<'a> {
    pub base: String,
    pub transport: &'a dyn Transport,
}

impl Witness<'_> {
    fn get(&self, path: &str) -> Call<Vec<u8>> {
        ok(self
            .transport
            .request(Method::Get, &format!("{}{path}", self.base), None)?)
    }

    fn post(&self, path: &str, body: &[u8]) -> Call<Vec<u8>> {
        ok(self
            .transport
            .request(Method::Post, &format!("{}{path}", self.base), Some(body))?)
    }

    pub fn service(&self) -> Call<Service> {
        Ok(Service::from_bytes(&self.get("/service")?)?)
    }

    pub fn settle(&self, xid: &[u8; 32], p: &Proposal) -> Call<Settled> {
        Ok(wire::settled_from_bytes(&self.post(
            &format!("/groups/{}/settle", path_xid(xid)),
            &p.to_bytes(),
        )?)?)
    }

    pub fn head(&self, xid: &[u8; 32], nonce: Option<[u8; 32]>) -> Call<Head> {
        Ok(wire::head_from_bytes(&self.post(
            &format!("/groups/{}/head", path_xid(xid)),
            &wire::head_request(nonce),
        )?)?)
    }

    pub fn deliver(&self, xid: &[u8; 32], s: &Settled) -> Call<Placed> {
        Ok(Placed::from_bytes(&self.post(
            &format!("/groups/{}/entries", path_xid(xid)),
            &wire::settled_to_bytes(s),
        )?)?)
    }

    pub fn entry(&self, xid: &[u8; 32], seq: u64) -> Call<Settled> {
        Ok(wire::settled_from_bytes(&self.get(&format!(
            "/groups/{}/entries/{seq}",
            path_xid(xid)
        ))?)?)
    }

    pub fn custody(&self, keys: &[Key]) -> Call<Custody> {
        Ok(Custody::from_bytes(
            &self.post("/custody", &wire::custody_request(keys))?,
        )?)
    }
}
