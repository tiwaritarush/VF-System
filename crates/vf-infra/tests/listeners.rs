//! Each listener, driven by an independent client: reqwest for HTTP, hickory-proto for DNS, lettre for SMTP.

use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use vf_core::scope::{DnsListener, Infrastructure, MailSink};
use vf_infra::{Channel, Infra, Verify, hmac_sha256_hex, run_values, token};

fn config(base_path: &str) -> Infrastructure {
    Infrastructure {
        http_bind: "127.0.0.1:0".into(),
        public_base: format!("http://127.0.0.1:0{base_path}"),
        dns: Some(DnsListener {
            bind: "127.0.0.1:0".into(),
            zone: "oob.lab.test".into(),
            answer: "127.0.0.1".parse().unwrap(),
        }),
        mail: Some(MailSink { bind: "127.0.0.1:0".into(), domain: "mail.lab.test".into() }),
    }
}

#[tokio::test]
async fn http_callbacks_and_webhook_receivers() {
    let infra = Infra::start(&config("/vf")).await.unwrap();
    let base = format!("http://{}/vf", infra.http_addr());
    let store = infra.store();
    let t = token(b"campaign", "run-0");
    let other = token(b"campaign", "run-1");
    let http = reqwest::Client::new();

    // A callback with the canary in the query, from "the target"; the credential header is redacted.
    let r = http
        .get(format!("{base}/c/{t}/img.png?leak=vfcabcdefghijklmnop"))
        .header("authorization", "Bearer should-not-be-kept")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["access-control-allow-origin"], "*");
    let recs = store.records_for(&t);
    assert_eq!(recs.len(), 1);
    assert!(recs[0].contains("vfcabcdefghijklmnop"));
    assert!(recs[0].headers.iter().any(|(k, v)| k == "authorization" && v == "<redacted>"));
    assert!(!format!("{recs:?}").contains("should-not-be-kept"));
    assert!(store.records_for(&other).is_empty(), "records are per run token");

    // A receiver that verifies like the victim's endpoint.
    store.register_receiver(
        &t,
        "owner",
        Some(Verify { header: "X-Sig".into(), prefix: "sha256=".into(), key: b"whsec".to_vec() }),
    );
    let body = r#"{"event":"ping","message":"vfcforgedforgedforg"}"#;
    let send = |key: &'static [u8]| {
        http.post(format!("{base}/h/{t}/owner"))
            .header("x-sig", format!("sha256={}", hmac_sha256_hex(key, body.as_bytes())))
            .body(body)
            .send()
    };
    assert_eq!(send(b"wrong").await.unwrap().status(), 401, "a wrong key is refused, like the real endpoint would");
    assert_eq!(send(b"whsec").await.unwrap().status(), 200);
    let deliveries: Vec<_> =
        store.records_for(&t).into_iter().filter(|r| r.receiver.as_deref() == Some("owner")).collect();
    assert_eq!(deliveries.iter().map(|r| r.verified).collect::<Vec<_>>(), vec![Some(false), Some(true)]);

    // wait(): settles on the first deciding record, or times out.
    let (fired, rec) = store
        .wait(&t, Duration::from_millis(200), |r| {
            r.receiver.as_ref().and(r.verified).filter(|_| r.contains("vfcforgedforgedforg"))
        })
        .await;
    assert!(fired && rec.unwrap().verified == Some(true));
    let (fired, rec) = store.wait(&other, Duration::from_millis(100), |_| Some(true)).await;
    assert!(!fired && rec.is_none(), "nothing for the other run");

    // A record arriving while waiting wakes the waiter.
    let s2 = store.clone();
    let t2 = t.clone();
    let waiter = tokio::spawn(async move {
        s2.wait(&t2, Duration::from_secs(5), |r| r.contains("late-arrival").then_some(true)).await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    http.post(format!("{base}/c/{t}")).body("late-arrival").send().await.unwrap();
    assert!(waiter.await.unwrap().0);

    // Outside the base path, nothing is served.
    let off = http.get(format!("http://{}/c/{t}", infra.http_addr())).send().await.unwrap();
    assert_eq!(off.status(), 404);

    // The URLs a test gets.
    let v = run_values(infra.config(), &t, &["owner".into()]);
    assert_eq!(v["oob.url"], format!("http://127.0.0.1:0/vf/c/{t}"));
    assert_eq!(v["oob.hook.owner"], format!("http://127.0.0.1:0/vf/h/{t}/owner"));
    assert_eq!(v["oob.host"], format!("{t}.oob.lab.test"));
    assert_eq!(v["oob.mail"], format!("{t}@mail.lab.test"));
}

async fn ask(addr: std::net::SocketAddr, name: &str, ty: RecordType) -> Message {
    let mut q = Message::new();
    q.set_id(4242).set_message_type(MessageType::Query).set_op_code(OpCode::Query).set_recursion_desired(true);
    q.add_query(Query::query(Name::from_ascii(name).unwrap(), ty));
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(&q.to_vec().unwrap(), addr).await.unwrap();
    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await.unwrap().unwrap();
    Message::from_vec(&buf[..n]).unwrap()
}

#[tokio::test]
async fn dns_answers_the_zone_and_records_it() {
    let infra = Infra::start(&config("")).await.unwrap();
    let addr = infra.dns_addr().unwrap();
    let t = token(b"campaign", "dns-run");
    // Mixed case, as resolvers send it (0x20 encoding).
    let name = format!("vfcleakedcanary1234.{}.OOB.lab.test.", t.to_uppercase());
    let m = ask(addr, &name, RecordType::A).await;
    assert_eq!((m.id(), m.response_code(), m.authoritative()), (4242, ResponseCode::NoError, true));
    let ips: Vec<_> = m
        .answers()
        .iter()
        .filter_map(|r| match r.data() {
            RData::A(a) => Some(a.0),
            _ => None,
        })
        .collect();
    assert_eq!(ips, vec![std::net::Ipv4Addr::LOCALHOST]);
    assert_eq!(m.answers()[0].ttl(), 0);
    let recs = infra.store().records_for(&t);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].channel, Channel::Dns);
    assert!(recs[0].contains("vfcleakedcanary1234"));

    let aaaa = ask(addr, &format!("{t}.oob.lab.test."), RecordType::AAAA).await;
    assert_eq!((aaaa.response_code(), aaaa.answers().len()), (ResponseCode::NoError, 0), "in zone, no AAAA");
    let outside = ask(addr, "example.com.", RecordType::A).await;
    assert_eq!(outside.response_code(), ResponseCode::Refused, "not a resolver for anything else");
    assert_eq!(infra.store().all().len(), 2, "names outside the zone aren't recorded");
}

#[tokio::test]
async fn mail_sink_accepts_its_domain_only() {
    use lettre::{AsyncSmtpTransport, AsyncTransport, Message as Mail, Tokio1Executor};
    let infra = Infra::start(&config("")).await.unwrap();
    let addr = infra.mail_addr().unwrap();
    let t = token(b"campaign", "mail-run");
    let smtp = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(addr.ip().to_string()).port(addr.port()).build();
    let mail = Mail::builder()
        .from("app@target.lab.test".parse().unwrap())
        .to(format!("{t}@mail.lab.test").parse().unwrap())
        .subject("Your magic link")
        .body(String::from("Sign in: https://app.lab.test/magic/vfcmagiclinktoken12\n.leading dot line\n"))
        .unwrap();
    smtp.send(mail).await.unwrap();
    let inbox = infra.store().inbox(&format!("{t}@mail.lab.test"));
    assert_eq!(inbox.len(), 1);
    assert!(inbox[0].contains("vfcmagiclinktoken12"));
    assert!(inbox[0].body.contains("\n.leading dot line"), "dot-unstuffed: {}", inbox[0].body);
    assert_eq!(infra.store().records_for(&t).len(), 1, "tied to the run by the recipient");

    let relay = Mail::builder()
        .from("app@target.lab.test".parse().unwrap())
        .to("someone@example.com".parse().unwrap())
        .subject("x")
        .body(String::from("x"))
        .unwrap();
    assert!(smtp.send(relay).await.is_err(), "never a relay");
}
