//! The foundation's server list (`docs/12-servers.md` §4.1).
//!
//! The list holds what changes rarely and what the foundation vouches for:
//! which servers, witnesses, relays and push relays exist, their identity
//! keys, operators and families, and the key-transparency keys clients pin.
//! Short-lived material (request keys, ticket keys) comes from the
//! services themselves, signed by the identity keys listed here.
//!
//! ```text
//! list    = u8(3) ‖ u64(seq) ‖ u64(issued) ‖ u64(expires) ‖ u8(witness threshold)
//!         ‖ u32(n) ‖ n × server   ‖ u32(n) ‖ n × witness
//!         ‖ u32(n) ‖ n × relay    ‖ u32(n) ‖ n × push relay
//!         ‖ u32(n) ‖ n × credential gate
//!         ‖ SLH-DSA-SHAKE-256s signature (29,792) ‖ composite signature (4,741)
//! server  = identity pk (2,649) ‖ bytes(domain) ‖ bytes(operator) ‖ bytes(family)
//!         ‖ bytes(Nym address) ‖ bytes(onion address) ‖ u32(weight)
//!         ‖ u8(has kt) [‖ head key (2,649) ‖ bytes(VRF public key)]
//! witness = key (2,649) ‖ bytes(operator) ‖ bytes(family) ‖ bytes(url)
//! relay   = identity pk (2,649) ‖ bytes(operator) ‖ bytes(family) ‖ bytes(addr) ‖ link key (56)
//! push    = bytes(Nym address) ‖ bytes(onion address) ‖ u8(n) ‖ n × (u32 epoch ‖ X448 (56) ‖ ML-KEM-1024 (1,568))
//! gate    = bytes(url) ‖ bytes(issuer name) ‖ u8(n) ‖ n × (u32 epoch ‖ P-384 key (49))
//! ```
//!
//! A credential gate (`enclave-credgate`, `docs/09-transport.md` §7) is
//! listed with its Privacy Pass issuer keys for the epochs the list covers:
//! a device blinds its token requests to the listed key, so the gate can't
//! hand one device a key of its own to tell its tokens apart later.
//!
//! Version 3 (RFC 0010) adds each server's and push relay's onion service,
//! the route devices reach them by through Tor; either address may be
//! empty. Version 2 lists (no onion addresses) are still read.
//!
//! Both signatures are under context `enclave/v1/update/server-list` and
//! both must verify: a break of either the hash-based or the
//! lattice-and-curve scheme alone can't forge a list. Clients only accept a
//! list whose `seq` is higher than the one they hold.

use crate::codec::{Reader, Writer};
use crate::descriptor::KtKeys;
use crate::{FedError, MAX_ADDRESS, MAX_DOMAIN, MAX_NAME, Result, read_composite, read_sig, utf8};
use enclave_crypto::rng::HedgedRng;
use enclave_crypto::sig::{
    COMPOSITE_PK_LEN, COMPOSITE_SEED_LEN, CompositePublic, CompositeSigningKey, ROOT_PK_LEN,
    ROOT_SIG_LEN, RootPublic, RootSigningKey,
};
use zeroize::Zeroizing;

/// Signature context of the list.
pub const CTX_SERVER_LIST: &str = "enclave/v1/update/server-list";
/// KMAC label deriving the foundation's SLH-DSA key from its seed.
pub const FOUNDATION_KEYGEN: &str = "enclave/v1/update/foundation-keygen";
const VERSION: u8 = 3;
/// The version before onion addresses, still read.
const VERSION_2: u8 = 2;
/// Most entries of each kind.
pub const MAX_ENTRIES: usize = 1024;
const MAX_VRF: usize = 64;
/// Bytes of one push-relay key: `u32 epoch ‖ X448 ‖ ML-KEM-1024`.
pub const PUSH_KEY_LEN: usize = 4 + 56 + 1568;
/// Bytes of a Privacy Pass issuer key (compressed P-384).
pub const ISSUER_KEY_LEN: usize = 49;
/// Most issuer keys a gate lists (epochs are 30 days, lists last 90 at most).
pub const MAX_GATE_KEYS: usize = 8;

/// A listed server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedServer {
    /// Identity public key.
    pub identity: CompositePublic,
    /// Domain.
    pub domain: String,
    /// Operator.
    pub operator: String,
    /// Operator family.
    pub family: String,
    /// Nym address of the server's ingress (stable: a persistent identity
    /// on a fixed gateway; a server that moves publishes the new one in
    /// its descriptor). Empty when the server isn't on the mixnet.
    pub nym_address: String,
    /// Its onion service (`NAME.onion`): the route devices take through Tor
    /// (RFC 0010). Empty when it has none.
    pub onion: String,
    /// Relative weight for new accounts (0: listed but not offered).
    pub weight: u32,
    /// Its key-transparency log.
    pub kt: Option<KtKeys>,
}

impl ListedServer {
    /// The server id.
    pub fn id(&self) -> [u8; 16] {
        crate::server_id(&self.identity)
    }
}

/// A listed witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedWitness {
    /// Cosigning key.
    pub key: CompositePublic,
    /// Operator.
    pub operator: String,
    /// Operator family.
    pub family: String,
    /// Cosigning API base URL.
    pub url: String,
}

impl ListedWitness {
    /// The witness id.
    pub fn id(&self) -> [u8; 16] {
        crate::witness_id(&self.key)
    }
}

/// A listed call relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedRelay {
    /// Identity public key.
    pub identity: CompositePublic,
    /// Operator.
    pub operator: String,
    /// Operator family.
    pub family: String,
    /// UDP address.
    pub addr: String,
    /// Relay↔relay link key.
    pub link_key: [u8; 56],
}

/// A push relay: where it is and its keys (current and next epoch).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushRelayEntry {
    /// Nym address (empty when it isn't on the mixnet).
    pub nym_address: String,
    /// Its onion service, where servers send wakes through Tor (empty when
    /// it has none).
    pub onion: String,
    /// `u32 epoch ‖ X448 ‖ ML-KEM-1024` each.
    pub keys: Vec<Vec<u8>>,
}

/// A credential gate: where devices reach it and its issuer key per epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredGateEntry {
    /// Where it answers: `https://HOST`, under `/credgate/v1/`.
    pub url: String,
    /// The issuer name its token challenges carry.
    pub issuer_name: String,
    /// `(epoch, issuer key)`, epochs increasing.
    pub keys: Vec<(u32, [u8; ISSUER_KEY_LEN])>,
}

impl CredGateEntry {
    /// The issuer key of `epoch`.
    pub fn key(&self, epoch: u32) -> Option<&[u8; ISSUER_KEY_LEN]> {
        self.keys.iter().find(|(e, _)| *e == epoch).map(|(_, k)| k)
    }

    fn check(&self) -> Result<()> {
        if !self.url.starts_with("https://")
            || self.url.len() > MAX_ADDRESS
            || self.issuer_name.is_empty()
            || self.issuer_name.len() > MAX_DOMAIN
            || self.keys.is_empty()
            || self.keys.len() > MAX_GATE_KEYS
            || self.keys.windows(2).any(|w| w[0].0 >= w[1].0)
        {
            return Err(FedError::Malformed);
        }
        Ok(())
    }
}

/// The foundation's list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerList {
    /// Sequence number; only ever increases.
    pub seq: u64,
    /// When signed.
    pub issued: u64,
    /// Valid until.
    pub expires: u64,
    /// Cosignatures a client requires on a key-transparency head.
    pub witness_threshold: u8,
    /// Servers.
    pub servers: Vec<ListedServer>,
    /// Witnesses.
    pub witnesses: Vec<ListedWitness>,
    /// Call relays.
    pub relays: Vec<ListedRelay>,
    /// Push relays.
    pub push: Vec<PushRelayEntry>,
    /// Credential gates.
    pub credgates: Vec<CredGateEntry>,
}

/// The foundation's list-signing key: SLH-DSA-SHAKE-256s and composite
/// Ed448 + ML-DSA-87, both from one secret file.
pub struct FoundationKey {
    slh: RootSigningKey,
    composite: CompositeSigningKey,
    secret: Zeroizing<Vec<u8>>,
}

/// The foundation's public key, embedded in every client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundationPublic {
    /// SLH-DSA half.
    pub slh: RootPublic,
    /// Composite half.
    pub composite: CompositePublic,
}

/// Bytes of a foundation secret: SLH-DSA seed (32) ‖ composite seed (89).
pub const FOUNDATION_SECRET_LEN: usize = 32 + COMPOSITE_SEED_LEN;
/// Bytes of a foundation public key.
pub const FOUNDATION_PUBLIC_LEN: usize = ROOT_PK_LEN + COMPOSITE_PK_LEN;

impl FoundationKey {
    /// A fresh key.
    pub fn generate(rng: &mut HedgedRng) -> Result<Self> {
        let s: [u8; 32] = rng
            .array("update/foundation-key")
            .map_err(|_| FedError::Crypto)?;
        let c: [u8; COMPOSITE_SEED_LEN] = *CompositeSigningKey::generate(rng)
            .map_err(|_| FedError::Crypto)?
            .seed();
        Self::from_bytes(&[&s[..], &c[..]].concat())
    }

    /// The key from its secret encoding.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() != FOUNDATION_SECRET_LEN {
            return Err(FedError::Malformed);
        }
        let mut s = Zeroizing::new([0u8; 32]);
        s.copy_from_slice(&b[..32]);
        let mut c = Zeroizing::new([0u8; COMPOSITE_SEED_LEN]);
        c.copy_from_slice(&b[32..]);
        Ok(Self {
            slh: RootSigningKey::derive(&s, FOUNDATION_KEYGEN),
            composite: CompositeSigningKey::from_seed(&c).map_err(|_| FedError::Malformed)?,
            secret: Zeroizing::new(b.to_vec()),
        })
    }

    /// The secret encoding (keep it offline).
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        self.secret.clone()
    }

    /// The public key.
    pub fn public(&self) -> FoundationPublic {
        FoundationPublic {
            slh: self.slh.public(),
            composite: self.composite.public().clone(),
        }
    }
}

impl FoundationPublic {
    /// `SLH-DSA pk (64) ‖ composite pk (2,649)`.
    pub fn encode(&self) -> Vec<u8> {
        [&self.slh.0[..], &self.composite.to_bytes()].concat()
    }

    /// Decode.
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() != FOUNDATION_PUBLIC_LEN {
            return Err(FedError::Malformed);
        }
        let mut slh = [0u8; ROOT_PK_LEN];
        slh.copy_from_slice(&b[..ROOT_PK_LEN]);
        Ok(Self {
            slh: RootPublic(slh),
            composite: CompositePublic::from_slice(&b[ROOT_PK_LEN..])
                .map_err(|_| FedError::Malformed)?,
        })
    }
}

fn check_len(n: usize) -> Result<()> {
    if n > MAX_ENTRIES {
        return Err(FedError::Malformed);
    }
    Ok(())
}

impl ServerList {
    fn body(&self) -> Result<Vec<u8>> {
        for n in [
            self.servers.len(),
            self.witnesses.len(),
            self.relays.len(),
            self.push.len(),
            self.credgates.len(),
        ] {
            check_len(n)?;
        }
        let mut w = Writer::new();
        w.u8(VERSION)
            .u64(self.seq)
            .u64(self.issued)
            .u64(self.expires)
            .u8(self.witness_threshold);
        w.u32(self.servers.len() as u32);
        for s in &self.servers {
            if s.domain.is_empty()
                || s.domain.len() > MAX_DOMAIN
                || s.operator.len() > MAX_NAME
                || s.family.len() > MAX_NAME
                || s.nym_address.len() > MAX_ADDRESS
                || s.onion.len() > MAX_ADDRESS
            {
                return Err(FedError::Malformed);
            }
            w.fixed(&s.identity.to_bytes())
                .bytes(s.domain.as_bytes())
                .bytes(s.operator.as_bytes())
                .bytes(s.family.as_bytes())
                .bytes(s.nym_address.as_bytes())
                .bytes(s.onion.as_bytes())
                .u32(s.weight);
            match &s.kt {
                Some(k) => {
                    if k.vrf_public.len() > MAX_VRF {
                        return Err(FedError::Malformed);
                    }
                    w.u8(1).fixed(&k.head_key.to_bytes()).bytes(&k.vrf_public);
                }
                None => {
                    w.u8(0);
                }
            }
        }
        w.u32(self.witnesses.len() as u32);
        for x in &self.witnesses {
            if x.operator.is_empty() || x.operator.len() > MAX_NAME || x.url.len() > MAX_ADDRESS {
                return Err(FedError::Malformed);
            }
            w.fixed(&x.key.to_bytes())
                .bytes(x.operator.as_bytes())
                .bytes(x.family.as_bytes())
                .bytes(x.url.as_bytes());
        }
        w.u32(self.relays.len() as u32);
        for r in &self.relays {
            if r.family.is_empty() || r.addr.len() > MAX_ADDRESS {
                return Err(FedError::Malformed);
            }
            w.fixed(&r.identity.to_bytes())
                .bytes(r.operator.as_bytes())
                .bytes(r.family.as_bytes())
                .bytes(r.addr.as_bytes())
                .fixed(&r.link_key);
        }
        w.u32(self.push.len() as u32);
        for p in &self.push {
            if p.nym_address.len() > MAX_ADDRESS
                || p.onion.len() > MAX_ADDRESS
                || p.keys.is_empty()
                || p.keys.len() > 4
                || p.keys.iter().any(|k| k.len() != PUSH_KEY_LEN)
            {
                return Err(FedError::Malformed);
            }
            w.bytes(p.nym_address.as_bytes())
                .bytes(p.onion.as_bytes())
                .u8(p.keys.len() as u8);
            for k in &p.keys {
                w.fixed(k);
            }
        }
        w.u32(self.credgates.len() as u32);
        for g in &self.credgates {
            g.check()?;
            w.bytes(g.url.as_bytes())
                .bytes(g.issuer_name.as_bytes())
                .u8(g.keys.len() as u8);
            for (e, k) in &g.keys {
                w.u32(*e).fixed(k);
            }
        }
        Ok(w.finish())
    }

    /// The unsigned encoding (what the foundation key signs), so a list
    /// can be built on one machine and signed on another, offline one.
    pub fn encode_unsigned(&self) -> Result<Vec<u8>> {
        self.body()
    }

    /// Decode an unsigned list ([`Self::encode_unsigned`]).
    pub fn decode_unsigned(b: &[u8]) -> Result<Self> {
        let (list, body_len) = Self::read(b)?;
        if body_len != b.len() {
            return Err(FedError::Malformed);
        }
        Ok(list)
    }

    /// Sign the list.
    pub fn sign(&self, key: &FoundationKey, rng: &mut HedgedRng) -> Result<Vec<u8>> {
        if self.expires <= self.issued {
            return Err(FedError::Malformed);
        }
        let body = self.body()?;
        let ctx = CTX_SERVER_LIST.as_bytes();
        let a = key
            .slh
            .sign(ctx, &body, rng)
            .map_err(|_| FedError::Crypto)?;
        let b = key
            .composite
            .sign(ctx, &body, rng)
            .map_err(|_| FedError::Crypto)?;
        Ok([body, a, b].concat())
    }

    fn read(b: &[u8]) -> Result<(Self, usize)> {
        let mut r = Reader::new(b);
        let v2 = match r.u8()? {
            VERSION => false,
            VERSION_2 => true,
            _ => return Err(FedError::Malformed),
        };
        let seq = r.u64()?;
        let issued = r.u64()?;
        let expires = r.u64()?;
        let witness_threshold = r.u8()?;
        let n = r.u32()? as usize;
        check_len(n)?;
        let mut servers = Vec::with_capacity(n);
        for _ in 0..n {
            servers.push(ListedServer {
                identity: read_composite(&mut r)?,
                domain: utf8(r.bytes(MAX_DOMAIN)?)?,
                operator: utf8(r.bytes(MAX_NAME)?)?,
                family: utf8(r.bytes(MAX_NAME)?)?,
                nym_address: utf8(r.bytes(MAX_ADDRESS)?)?,
                onion: if v2 {
                    String::new()
                } else {
                    utf8(r.bytes(MAX_ADDRESS)?)?
                },
                weight: r.u32()?,
                kt: match r.u8()? {
                    0 => None,
                    1 => Some(KtKeys {
                        head_key: read_composite(&mut r)?,
                        vrf_public: r.bytes(MAX_VRF)?.to_vec(),
                    }),
                    _ => return Err(FedError::Malformed),
                },
            });
        }
        let n = r.u32()? as usize;
        check_len(n)?;
        let mut witnesses = Vec::with_capacity(n);
        for _ in 0..n {
            witnesses.push(ListedWitness {
                key: read_composite(&mut r)?,
                operator: utf8(r.bytes(MAX_NAME)?)?,
                family: utf8(r.bytes(MAX_NAME)?)?,
                url: utf8(r.bytes(MAX_ADDRESS)?)?,
            });
        }
        let n = r.u32()? as usize;
        check_len(n)?;
        let mut relays = Vec::with_capacity(n);
        for _ in 0..n {
            relays.push(ListedRelay {
                identity: read_composite(&mut r)?,
                operator: utf8(r.bytes(MAX_NAME)?)?,
                family: utf8(r.bytes(MAX_NAME)?)?,
                addr: utf8(r.bytes(MAX_ADDRESS)?)?,
                link_key: r.array::<56>()?,
            });
        }
        let n = r.u32()? as usize;
        check_len(n)?;
        let mut push = Vec::with_capacity(n);
        for _ in 0..n {
            let nym_address = utf8(r.bytes(MAX_ADDRESS)?)?;
            let onion = if v2 {
                String::new()
            } else {
                utf8(r.bytes(MAX_ADDRESS)?)?
            };
            let k = usize::from(r.u8()?);
            if k == 0 || k > 4 {
                return Err(FedError::Malformed);
            }
            let keys = (0..k)
                .map(|_| Ok(r.fixed(PUSH_KEY_LEN)?.to_vec()))
                .collect::<Result<Vec<_>>>()?;
            push.push(PushRelayEntry {
                nym_address,
                onion,
                keys,
            });
        }
        let n = r.u32()? as usize;
        check_len(n)?;
        let mut credgates = Vec::with_capacity(n);
        for _ in 0..n {
            let url = utf8(r.bytes(MAX_ADDRESS)?)?;
            let issuer_name = utf8(r.bytes(MAX_DOMAIN)?)?;
            let k = usize::from(r.u8()?);
            if k > MAX_GATE_KEYS {
                return Err(FedError::Malformed);
            }
            let keys = (0..k)
                .map(|_| Ok((r.u32()?, r.array::<ISSUER_KEY_LEN>()?)))
                .collect::<Result<Vec<_>>>()?;
            let g = CredGateEntry {
                url,
                issuer_name,
                keys,
            };
            g.check()?;
            credgates.push(g);
        }
        let body_len = b.len() - r.remaining();
        Ok((
            Self {
                seq,
                issued,
                expires,
                witness_threshold,
                servers,
                witnesses,
                relays,
                push,
                credgates,
            },
            body_len,
        ))
    }

    /// Read a signed list without checking it: only to decide whether a
    /// device needs its mixnet client at all (some server on the mixnet),
    /// never to trust what it says ([`Self::verify`] does that).
    pub fn decode_unverified(b: &[u8]) -> Result<Self> {
        Self::read(b).map(|(l, _)| l)
    }

    /// Decode a signed list and check it: both signatures under `key`, not
    /// expired at `now`, and newer than `held_seq` (the sequence number of
    /// the list the client already has, or 0).
    pub fn verify(b: &[u8], key: &FoundationPublic, now: u64, held_seq: u64) -> Result<Self> {
        let (list, body_len) = Self::read(b)?;
        let mut r = Reader::new(&b[body_len..]);
        let slh = r.fixed(ROOT_SIG_LEN)?;
        let comp = read_sig(&mut r)?;
        r.end()?;
        let body = &b[..body_len];
        let ctx = CTX_SERVER_LIST.as_bytes();
        key.slh
            .verify(ctx, body, slh)
            .map_err(|_| FedError::Signature)?;
        key.composite
            .verify(ctx, body, comp)
            .map_err(|_| FedError::Signature)?;
        if now >= list.expires {
            return Err(FedError::Expired);
        }
        if list.seq <= held_seq {
            return Err(FedError::Stale);
        }
        Ok(list)
    }

    /// The newest list among `files` that verifies under `key` and is
    /// newer than `held_seq`: a service reads the server's live copy (kept
    /// current by registrar pushes) and the setup copy beside the
    /// foundation key, since the live one exists only after a first push
    /// and an operator may replace the setup copy. `Ok(None)`: none newer
    /// than `held_seq`. A missing file is skipped; an error only if no file
    /// gave a list.
    pub fn verify_newest(
        files: &[std::path::PathBuf],
        key: &FoundationPublic,
        now: u64,
        held_seq: u64,
    ) -> std::result::Result<Option<Self>, String> {
        let mut best: Option<Self> = None;
        let (mut stale, mut errors) = (false, Vec::new());
        for f in files {
            let b = match std::fs::read(f) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    errors.push(format!("{}: {e}", f.display()));
                    continue;
                }
            };
            match Self::verify(&b, key, now, held_seq) {
                Ok(l) if best.as_ref().is_none_or(|b| l.seq > b.seq) => best = Some(l),
                Ok(_) => {}
                Err(FedError::Stale) => stale = true,
                Err(e) => errors.push(format!("{}: {e}", f.display())),
            }
        }
        match best {
            Some(l) => Ok(Some(l)),
            None if stale => Ok(None),
            None if errors.is_empty() => Err(format!(
                "no server list at {}",
                files
                    .iter()
                    .map(|f| f.display().to_string())
                    .collect::<Vec<_>>()
                    .join(" or ")
            )),
            None => Err(errors.join("; ")),
        }
    }

    /// The files [`Self::verify_newest`] reads: `live`, and the setup copy
    /// `server-list.bin` beside `foundation_key` (once if they are the same).
    pub fn files(
        live: &std::path::Path,
        foundation_key: &std::path::Path,
    ) -> Vec<std::path::PathBuf> {
        let mut files = vec![live.to_path_buf()];
        if let Some(dir) = foundation_key.parent() {
            let setup = dir.join("server-list.bin");
            if setup != live {
                files.push(setup);
            }
        }
        files
    }

    /// Decode a signed list without checking its signatures: for a server
    /// that serves its operator's copy and holds no foundation key (clients
    /// check it with [`ServerList::verify`]).
    pub fn decode_unchecked(b: &[u8]) -> Result<Self> {
        Ok(Self::read(b)?.0)
    }

    /// The server with `id`.
    pub fn server(&self, id: &[u8; 16]) -> Option<&ListedServer> {
        self.servers.iter().find(|s| s.id() == *id)
    }

    /// The server serving `domain` (case-insensitive).
    pub fn by_domain(&self, domain: &str) -> Option<&ListedServer> {
        self.servers
            .iter()
            .find(|s| s.domain.eq_ignore_ascii_case(domain))
    }

    /// Pick a server for a new account, weighted by `weight`, from a
    /// uniform `draw` in `0..u64::MAX`.
    pub fn pick(&self, draw: u64) -> Option<&ListedServer> {
        let total: u64 = self.servers.iter().map(|s| u64::from(s.weight)).sum();
        if total == 0 {
            return None;
        }
        let mut x = draw % total;
        for s in &self.servers {
            let w = u64::from(s.weight);
            if x < w {
                return Some(s);
            }
            x -= w;
        }
        None
    }
}

#[cfg(test)]
mod v2_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A list written before onion addresses (version 2) still reads, its
    /// servers and push relays with none; a list now writes version 3.
    #[test]
    fn list_v2_still_reads() {
        let mut rng = HedgedRng::new().unwrap();
        let id = CompositeSigningKey::generate(&mut rng).unwrap();
        let mut w = Writer::new();
        w.u8(VERSION_2).u64(5).u64(100).u64(200).u8(1);
        w.u32(1)
            .fixed(&id.public().to_bytes())
            .bytes(b"a.example")
            .bytes(b"A")
            .bytes(b"a")
            .bytes(b"a-nym")
            .u32(2)
            .u8(0);
        w.u32(0).u32(0);
        w.u32(1).bytes(b"push-nym").u8(1).fixed(&[7; PUSH_KEY_LEN]);
        w.u32(0);
        let old = w.finish();
        let l = ServerList::decode_unsigned(&old).unwrap();
        assert_eq!(l.servers[0].nym_address, "a-nym");
        assert_eq!(l.servers[0].onion, "");
        assert_eq!(l.servers[0].weight, 2);
        assert_eq!(l.push[0].nym_address, "push-nym");
        assert_eq!(l.push[0].onion, "");
        // Written again, it is version 3 and keeps everything.
        let new = l.encode_unsigned().unwrap();
        assert_eq!(new[0], VERSION);
        assert_eq!(ServerList::decode_unsigned(&new).unwrap(), l);
    }

    /// Onion addresses round-trip, and one too long is refused.
    #[test]
    fn list_v3_round_trips_onion() {
        let mut rng = HedgedRng::new().unwrap();
        let id = CompositeSigningKey::generate(&mut rng).unwrap();
        let mut l = ServerList {
            seq: 1,
            issued: 1,
            expires: 2,
            witness_threshold: 0,
            servers: vec![ListedServer {
                identity: id.public().clone(),
                domain: "a.example".into(),
                operator: "A".into(),
                family: "a".into(),
                nym_address: String::new(),
                onion: "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion".into(),
                weight: 1,
                kt: None,
            }],
            witnesses: Vec::new(),
            relays: Vec::new(),
            push: vec![PushRelayEntry {
                nym_address: String::new(),
                onion: "push.onion".into(),
                keys: vec![vec![1; PUSH_KEY_LEN]],
            }],
            credgates: Vec::new(),
        };
        let b = l.encode_unsigned().unwrap();
        assert_eq!(ServerList::decode_unsigned(&b).unwrap(), l);
        l.servers[0].onion = "x".repeat(MAX_ADDRESS + 1);
        assert_eq!(l.encode_unsigned(), Err(FedError::Malformed));
    }
}

#[cfg(test)]
mod newest_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn list(seq: u64) -> ServerList {
        ServerList {
            seq,
            issued: 1,
            expires: 1_000,
            witness_threshold: 0,
            servers: Vec::new(),
            witnesses: Vec::new(),
            relays: Vec::new(),
            push: Vec::new(),
            credgates: Vec::new(),
        }
    }

    /// The live copy missing (no push yet): the setup copy. Both there:
    /// the higher sequence. None newer than held: Ok(None). Nothing at all:
    /// an error naming both files.
    #[test]
    fn the_newest_of_the_live_and_setup_copies() {
        let mut rng = HedgedRng::new().unwrap();
        let key = FoundationKey::generate(&mut rng).unwrap();
        let dir = std::env::temp_dir().join(format!("enclave-newest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("foundation")).unwrap();
        std::fs::create_dir_all(dir.join("server")).unwrap();
        let live = dir.join("server/server-list.bin");
        let files = ServerList::files(&live, &dir.join("foundation/foundation.pub"));
        assert_eq!(files.len(), 2);
        let pubkey = key.public();

        let e = ServerList::verify_newest(&files, &pubkey, 10, 0).unwrap_err();
        assert!(e.contains("no server list"), "{e}");

        std::fs::write(&files[1], list(1).sign(&key, &mut rng).unwrap()).unwrap();
        assert_eq!(
            ServerList::verify_newest(&files, &pubkey, 10, 0)
                .unwrap()
                .unwrap()
                .seq,
            1
        );

        std::fs::write(&live, list(87).sign(&key, &mut rng).unwrap()).unwrap();
        assert_eq!(
            ServerList::verify_newest(&files, &pubkey, 10, 0)
                .unwrap()
                .unwrap()
                .seq,
            87
        );
        assert!(
            ServerList::verify_newest(&files, &pubkey, 10, 87)
                .unwrap()
                .is_none()
        );

        // The same file named twice is read once.
        assert_eq!(
            ServerList::files(&files[1], &dir.join("foundation/foundation.pub")).len(),
            1
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
