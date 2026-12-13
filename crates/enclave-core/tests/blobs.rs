//! Files (`docs/09-transport.md` §9, RT-17): uploads are paid with
//! Privacy Pass tokens from the uploader's home server, and downloads
//! mix in fetches of other files' chunks, so the server can't tell which
//! upload a download belongs to.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use enclave_core::{Client, Options};
use enclave_crypto::pwhash::PwParams;
use enclave_sim::LocalTransport;
use enclave_store::MemoryKeystore;
use std::sync::Arc;

const S1: [u8; 16] = [1; 16];
const S2: [u8; 16] = [2; 16];

fn network() -> LocalTransport {
    let t = LocalTransport::new();
    for id in [S1, S2] {
        t.add_server(enclave_server::Config {
            id,
            effort_request: 4,
            effort_claim: 1,
            blob_tokens_per_day: 8,
            effort_username: 1,
            effort_inbox: 1,
            ..Default::default()
        })
        .unwrap();
    }
    t
}

fn memory() -> Options {
    Options {
        path: None,
        keystore: Arc::new(MemoryKeystore::default()),
        passphrase: None,
        pw_params: PwParams::FLOOR,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rt17_fetch_includes_decoys() {
    let net = network();
    let new = |s, n| Client::create(memory(), Arc::new(net.clone()), s, n);
    let (mut ada, _) = new(S1, "Ada").await.unwrap();
    let (mut ben, _) = new(S2, "Ben").await.unwrap();
    ada.add_contact(&ben.card(), "hi").await.unwrap();
    ben.sync().await.unwrap();
    ben.accept(&ada.root()).await.unwrap();
    ada.sync().await.unwrap();

    // Two files, paid with tokens from Ada's server (8 a day buy 8 × 512
    // uploads; these take 5 each).
    let one = ada
        .send_attachment(
            &ben.root(),
            "one.bin",
            "application/octet-stream",
            &[1; 9_000],
            "",
        )
        .await
        .unwrap();
    let two = ada
        .send_attachment(
            &ben.root(),
            "two.bin",
            "application/octet-stream",
            &[2; 9_000],
            "",
        )
        .await
        .unwrap();
    let att = |m: &enclave_core::Message| m.attachment.clone().unwrap();
    let ids = |a: &enclave_core::files::Attachment| -> Vec<[u8; 32]> {
        (0..a.chunks).map(|i| a.chunk_id(i)).collect()
    };
    let (a1, a2) = (att(&one), att(&two));
    ben.sync().await.unwrap();
    let got = ben.messages(&ada.root()).unwrap();
    let seq = |name: &str| {
        got.iter()
            .find(|m| m.attachment.as_ref().is_some_and(|a| a.name == name))
            .unwrap()
            .seq
    };

    // The first download knows no other file: just its chunks.
    net.with_server(&S1, |s| s.take_blob_gets()).unwrap();
    assert_eq!(
        ben.fetch_attachment(&ada.root(), seq("one.bin"))
            .await
            .unwrap(),
        vec![1; 9_000]
    );
    let mut first = net.with_server(&S1, |s| s.take_blob_gets()).unwrap();
    let mut want = ids(&a1);
    first.sort();
    want.sort();
    assert_eq!(first, want);

    // The second fetches 1 to 3 chunks of the first among its own.
    assert_eq!(
        ben.fetch_attachment(&ada.root(), seq("two.bin"))
            .await
            .unwrap(),
        vec![2; 9_000]
    );
    let second = net.with_server(&S1, |s| s.take_blob_gets()).unwrap();
    let decoys: Vec<_> = second.iter().filter(|id| !ids(&a2).contains(id)).collect();
    assert!((1..=3).contains(&decoys.len()), "{} decoys", decoys.len());
    assert!(
        decoys.iter().all(|d| ids(&a1).contains(d)),
        "decoys are real chunks"
    );
    let real: Vec<_> = second
        .iter()
        .filter(|id| ids(&a2).contains(id))
        .copied()
        .collect();
    // Fetched together, so not necessarily in order: every real chunk, once.
    let (mut real, mut want) = (real, ids(&a2));
    real.sort();
    want.sort();
    assert_eq!(real, want, "every real chunk, once");
}

/// Uploads need an allocation bought with a token; the daily quota of
/// tokens caps what an account uploads.
#[tokio::test(flavor = "multi_thread")]
async fn uploads_are_paid_with_tokens() {
    let net = network();
    let (mut ada, _) = Client::create(memory(), Arc::new(net.clone()), S1, "Ada")
        .await
        .unwrap();
    let (mut ben, _) = Client::create(memory(), Arc::new(net.clone()), S2, "Ben")
        .await
        .unwrap();
    ada.add_contact(&ben.card(), "hi").await.unwrap();
    ben.sync().await.unwrap();
    ben.accept(&ada.root()).await.unwrap();
    ada.sync().await.unwrap();
    for i in 0..3u8 {
        ada.send_attachment(&ben.root(), "f", "application/octet-stream", &[i; 100], "")
            .await
            .unwrap();
    }
    ben.sync().await.unwrap();
    let files: Vec<_> = ben
        .messages(&ada.root())
        .unwrap()
        .into_iter()
        .filter(|m| m.attachment.is_some())
        .collect();
    assert_eq!(files.len(), 3);
    for (i, m) in files.iter().enumerate() {
        assert_eq!(
            ben.fetch_attachment(&ada.root(), m.seq).await.unwrap(),
            vec![i as u8; 100]
        );
    }
}

/// Over Tor each chunk is a round trip of seconds, so a file's chunks go
/// up together (`Rpc::blob_put_many`), not one after another: here every
/// upload waits 20 ms on the wire and several are seen on their way at
/// once. Every third chunk's answer is lost after the server kept it: sent
/// again, it is found there and counts as done, and the file arrives
/// whole.
#[tokio::test(flavor = "multi_thread")]
async fn a_files_chunks_go_up_together() {
    use enclave_net::transport::{ServerId, Transport};
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    struct Slow {
        net: LocalTransport,
        on_way: AtomicUsize,
        most: AtomicUsize,
        sent: AtomicUsize,
        lose: std::sync::atomic::AtomicBool,
    }
    #[async_trait::async_trait]
    impl Transport for Slow {
        async fn exchange(&self, s: &ServerId, r: Vec<u8>) -> enclave_net::Result<Vec<u8>> {
            self.net.exchange(s, r).await
        }
        async fn server_key(&self, s: &ServerId) -> enclave_net::Result<enclave_rpc::ServerKey> {
            self.net.server_key(s).await
        }
        fn now(&self) -> u64 {
            self.net.now()
        }
        async fn exchange_deferred(
            &self,
            s: &ServerId,
            r: Vec<u8>,
        ) -> enclave_net::Result<Option<Vec<u8>>> {
            let big = r.len() > 10_000;
            let n = self.on_way.fetch_add(1, SeqCst) + 1;
            self.most.fetch_max(n, SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let reply = self.net.exchange(s, r).await;
            self.on_way.fetch_sub(1, SeqCst);
            let reply = reply?;
            // While losing: every third chunk's answer lost on the way back
            // (five, all among the file's first chunks).
            if big && self.lose.load(SeqCst) && {
                let n = self.sent.fetch_add(1, SeqCst);
                n % 3 == 2 && n < 15
            } {
                return Err(enclave_net::NetError::Unreachable("lost".into()));
            }
            Ok(Some(reply))
        }
    }
    let net = network();
    let wire = Arc::new(Slow {
        net: net.clone(),
        on_way: AtomicUsize::new(0),
        most: AtomicUsize::new(0),
        sent: AtomicUsize::new(0),
        lose: std::sync::atomic::AtomicBool::new(false),
    });
    let (mut ada, _) = Client::create(memory(), wire.clone(), S1, "Ada")
        .await
        .unwrap();
    let (mut ben, _) = Client::create(memory(), Arc::new(net.clone()), S2, "Ben")
        .await
        .unwrap();
    ada.add_contact(&ben.card(), "hi").await.unwrap();
    ben.sync().await.unwrap();
    ben.accept(&ada.root()).await.unwrap();
    ada.sync().await.unwrap();
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    // A small file first: the tokens and an allocation are bought (those
    // requests aren't sent again on their own).
    ada.send_attachment(&ben.root(), "s", "application/octet-stream", &[7; 10], "")
        .await
        .unwrap();
    wire.most.store(0, SeqCst);
    wire.lose.store(true, SeqCst);
    let m = ada
        .send_attachment(
            &ben.root(),
            "big.bin",
            "application/octet-stream",
            &data,
            "",
        )
        .await
        .unwrap();
    wire.lose.store(false, SeqCst);
    let chunks = m.attachment.unwrap().chunks;
    assert!(chunks > 20, "{chunks} chunks");
    assert!(
        wire.most.load(SeqCst) >= 8,
        "at most {} at once",
        wire.most.load(SeqCst)
    );
    ben.sync().await.unwrap();
    let seq = ben
        .messages(&ada.root())
        .unwrap()
        .into_iter()
        .find(|m| m.attachment.as_ref().is_some_and(|a| a.name == "big.bin"))
        .unwrap()
        .seq;
    assert_eq!(ben.fetch_attachment(&ada.root(), seq).await.unwrap(), data);
}
