//! Asking a gateway over MQTT, and hearing its pushes: a thin rumqttc
//! wrapper. Topics, request documents, which message is the answer and what
//! it means are [`crate::mgmt`]'s.

use std::time::Duration;

use rumqttc::{AsyncClient, Event, MqttOptions, Packet, QoS, TlsConfiguration, Transport};
use serde_json::{Map, Value};
use tokio::time::{Instant, timeout_at};

use crate::mgmt::{self, Push};

/// Why a question got no result.
#[derive(Debug, thiserror::Error)]
pub enum MqttError {
    /// The gateway did not answer in time: the normal outcome for one that
    /// is off, or on a cellular link slower than the caller would wait.
    #[error("{0}")]
    Unreachable(String),
    /// The gateway answered no, saying why.
    #[error("{0}")]
    Refused(String),
    /// Not a question a gateway is asked.
    #[error("{0}")]
    Invalid(String),
}

/// Where the manager's own MQTT client logs in.
#[derive(Clone, Debug)]
pub struct Broker {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    /// The CA certificate (PEM) to verify the broker by; None for plain MQTT.
    pub tls_ca: Option<Vec<u8>>,
    pub keepalive: Duration,
}

impl Broker {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            username: None,
            password: None,
            tls_ca: None,
            keepalive: Duration::from_secs(30),
        }
    }

    /// MQTT 3.1.1 options for this broker, logged in.
    pub fn options(&self, client_id: &str, clean_session: bool) -> MqttOptions {
        let id = if client_id.is_empty() {
            format!("pulzros-{}", hex::encode(crate::random_bytes(8)))
        } else {
            client_id.into()
        };
        let mut o = MqttOptions::new(id, self.host.clone(), self.port);
        o.set_keep_alive(self.keepalive);
        o.set_clean_session(clean_session);
        o.set_max_packet_size(256 * 1024, 256 * 1024);
        if let Some(user) = &self.username {
            o.set_credentials(user.clone(), self.password.clone().unwrap_or_default());
        }
        if let Some(ca) = &self.tls_ca {
            o.set_transport(Transport::Tls(TlsConfiguration::Simple {
                ca: ca.clone(),
                alpn: None,
                client_auth: None,
            }));
        }
        o
    }
}

/// Ask one gateway to do one thing, and wait for its answer: the `result`
/// it sent, [`MqttError::Unreachable`] if it does not answer in time, and
/// [`MqttError::Refused`], with its sentence, if it answers no.
pub async fn ask(
    broker: &Broker,
    eui: &str,
    op: &str,
    args: &Map<String, Value>,
    wait: Duration,
) -> Result<Map<String, Value>, MqttError> {
    let eui = mgmt::gateway(eui).map_err(MqttError::Invalid)?;
    let doc = mgmt::request(op, args).map_err(MqttError::Invalid)?;
    let id = doc["id"].as_str().expect("a request has an id").to_owned();
    let (client, mut events) = AsyncClient::new(broker.options("", true), 10);
    let unreachable = |e: rumqttc::ClientError| {
        MqttError::Unreachable(format!("The broker could not be reached: {e}."))
    };
    client
        .subscribe(mgmt::response_topic(&eui), QoS::AtLeastOnce)
        .await
        .map_err(unreachable)?;
    let mut deadline = Instant::now() + wait;
    let mut published = false;
    let outcome = loop {
        let event = match timeout_at(deadline, events.poll()).await {
            Err(_) if published => break Err(MqttError::Unreachable(mgmt::NO_ANSWER.into())),
            Err(_) => break Err(MqttError::Unreachable(mgmt::NOT_SUBSCRIBED.into())),
            Ok(Err(e)) => {
                break Err(MqttError::Unreachable(format!(
                    "The broker could not be reached: {e}."
                )));
            }
            Ok(Ok(event)) => event,
        };
        match event {
            // Published only once the broker has the subscription: an answer
            // quicker than the SUBACK would otherwise be lost.
            Event::Incoming(Packet::SubAck(_)) if !published => {
                let body = serde_json::to_vec(&doc).expect("serializable");
                if let Err(e) = client
                    .publish(mgmt::request_topic(&eui), QoS::AtLeastOnce, false, body)
                    .await
                {
                    break Err(unreachable(e));
                }
                published = true;
                deadline = Instant::now() + wait;
            }
            Event::Incoming(Packet::Publish(p)) => {
                if let Some(answer) = mgmt::answer_for(&id, &p.payload) {
                    break mgmt::outcome(&answer).map_err(MqttError::Refused);
                }
            }
            _ => {}
        }
    };
    let _ = client.disconnect().await;
    outcome
}

/// What a [`listen`] hears.
#[derive(Clone, Debug, PartialEq)]
pub enum Heard {
    Push(Push),
    /// A gateway's retained state; None when it was cleared.
    State(String, Option<Map<String, Value>>),
}

/// Hear every gateway's pushes (and, with `states`, their retained state)
/// and hand each to `on`, until the future is dropped.
///
/// On a persistent session (a stable `client_id`), so a push sent while the
/// listener restarts is held by the broker. A broker that goes away is
/// reconnected to after five seconds.
pub async fn listen(broker: &Broker, client_id: &str, states: bool, mut on: impl FnMut(Heard)) {
    let (client, mut events) = AsyncClient::new(broker.options(client_id, false), 64);
    loop {
        match events.poll().await {
            Ok(Event::Incoming(Packet::ConnAck(_))) => {
                let _ = client
                    .subscribe(mgmt::any_response(), QoS::AtLeastOnce)
                    .await;
                if states {
                    let _ = client.subscribe(mgmt::any_state(), QoS::AtLeastOnce).await;
                }
            }
            Ok(Event::Incoming(Packet::Publish(p))) => {
                if let Some(push) = mgmt::parse_push(&p.topic, &p.payload) {
                    on(Heard::Push(push));
                } else if states && let Some((eui, state)) = mgmt::parse_state(&p.topic, &p.payload)
                {
                    on(Heard::State(eui, state));
                }
            }
            Ok(_) => {}
            Err(_) => tokio::time::sleep(Duration::from_secs(5)).await,
        }
    }
}
