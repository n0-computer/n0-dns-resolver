//! DNS transport implementations: UDP, TCP, TLS, and HTTPS.

#[cfg(with_rustls)]
use std::sync::Arc;
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};

use n0_error::{e, stack_error};
use n0_future::time::{Duration, Instant};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UdpSocket,
};
use tracing::{debug, trace};

use super::{pool::ConnPool, query};

/// A network or transport-level failure while querying a single nameserver.
///
/// The source of [`crate::Error::Transport`]; match on it for the specific cause.
#[stack_error(derive, add_meta, std_sources)]
#[non_exhaustive]
pub enum TransportError {
    /// A socket read or write failed.
    #[error("transport I/O failed")]
    Io {
        /// The underlying I/O error.
        #[error(from)]
        source: io::Error,
    },
    /// The query did not fit the 2-byte length prefix used for TCP and DoT.
    #[error("query too large for TCP framing")]
    QueryTooLarge {},
    /// A TCP or DoT frame did not answer the query.
    ///
    /// A connection that delivers one is dropped rather than returned to the
    /// pool, so a stale frame cannot be handed to the next query on it.
    #[error("response frame does not answer the query")]
    UnexpectedResponse {},
    /// The configured TLS server name is not a valid DNS name for SNI.
    #[cfg(transport_tls)]
    #[error("invalid TLS server name: {name}")]
    InvalidServerName {
        /// The rejected server name.
        name: String,
    },
    /// A DNS-over-HTTPS request failed at the HTTP layer.
    #[cfg(transport_https)]
    #[error("DNS-over-HTTPS request failed")]
    Http {
        /// The underlying reqwest error.
        #[error(from)]
        source: reqwest::Error,
    },
    /// The DNS-over-HTTPS client could not be constructed.
    #[cfg(transport_https)]
    #[error("failed to build HTTPS client")]
    BuildClient {
        /// The reqwest error from building the client.
        source: reqwest::Error,
    },
    /// A DNS-over-HTTPS response body grew past the largest DNS message.
    ///
    /// The body is dropped at that point rather than read to its end.
    #[cfg(transport_https)]
    #[error("DNS-over-HTTPS response body exceeds {MAX_HTTPS_BODY} bytes")]
    ResponseTooLarge {},
    /// A DNS-over-HTTPS server answered with a status other than 2xx.
    #[cfg(transport_https)]
    #[error("DNS-over-HTTPS server returned HTTP status {status}")]
    UnexpectedStatus {
        /// The status code the server returned.
        status: u16,
    },
}

/// UDP receive buffer size.
///
/// Well above the advertised EDNS(0) payload of 1232 bytes, so a compliant
/// server's UDP response always fits and a larger answer arrives with the DNS TC
/// bit set (handled by retrying over TCP). A datagram that fills this buffer is
/// treated as possibly truncated and also retried over TCP.
const UDP_RECV_BUFFER: usize = 4096;

/// One UDP socket for a nameserver attempt and all of its retransmissions.
///
/// Each attempt binds a new random source port, which helps prevent cache
/// poisoning, so sockets are never reused across attempts. Each datagram
/// carries its own transaction id: the first keeps the query's, and every
/// retransmission draws a fresh random one. A reply can then be matched to the
/// send it answers and timed from it, as it could when each datagram had its
/// own socket, and an off-path attacker still faces one valid id and port pair
/// per datagram.
///
/// The socket keeps listening until a datagram arrives from the nameserver that
/// answers one of the sends (see [`query::answers_query`]); anything else that
/// reaches the port is logged and ignored, so a spoofed or stray datagram
/// cannot end the query ahead of the real answer. The caller bounds the wait
/// with its timeout.
#[derive(Debug)]
pub(super) struct UdpQuery {
    socket: UdpSocket,
    /// The nameserver queried.
    addr: SocketAddr,
    /// The query as built, carrying the transaction id the caller checks.
    query: Vec<u8>,
    /// Transaction id of `query`.
    id: u16,
    /// Transaction id and send time of every datagram sent so far.
    sends: Vec<(u16, Instant)>,
}

/// A datagram that answers one of the sends of a [`UdpQuery`].
#[derive(Debug)]
pub(super) struct UdpReply {
    /// The response, with its transaction id restored to the query's.
    pub(super) response: Vec<u8>,
    /// Whether the datagram filled the receive buffer and may be truncated.
    pub(super) maybe_truncated: bool,
    /// Time since the datagram this one answers was sent.
    pub(super) rtt: Duration,
}

impl UdpQuery {
    /// Binds a socket on a fresh ephemeral port for querying `addr`.
    pub(super) async fn bind(addr: SocketAddr, query: &[u8]) -> Result<Self, TransportError> {
        let id = transaction_id(query).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "query shorter than a DNS header",
            )
        })?;
        let unspecified = if addr.is_ipv6() {
            Ipv6Addr::UNSPECIFIED.into()
        } else {
            Ipv4Addr::UNSPECIFIED.into()
        };
        let socket = UdpSocket::bind(SocketAddr::new(unspecified, 0)).await?;
        Ok(Self {
            socket,
            addr,
            query: query.to_vec(),
            id,
            sends: Vec::new(),
        })
    }

    /// Sends the query once more, under a transaction id not used before.
    pub(super) async fn send(&mut self) -> Result<(), TransportError> {
        let id = if self.sends.is_empty() {
            self.id
        } else {
            self.fresh_id()
        };
        let mut datagram = self.query.clone();
        datagram[..2].copy_from_slice(&id.to_be_bytes());
        let sent = Instant::now();
        self.socket.send_to(&datagram, self.addr).await?;
        self.sends.push((id, sent));
        Ok(())
    }

    /// Returns a random transaction id that no earlier send used.
    fn fresh_id(&self) -> u16 {
        loop {
            let id: u16 = rand::random();
            if self.sends.iter().all(|&(used, _)| used != id) {
                return id;
            }
        }
    }

    /// Waits for a datagram that answers one of the sends so far.
    ///
    /// Cancel safe: an answering datagram leaves the socket only when returned.
    pub(super) async fn recv(&self) -> Result<UdpReply, TransportError> {
        let addr = self.addr;
        let mut buf = vec![0u8; UDP_RECV_BUFFER];
        loop {
            let (len, src) = self.socket.recv_from(&mut buf).await?;
            if src != addr {
                trace!(%addr, %src, "ignoring UDP datagram from an unexpected source");
                continue;
            }
            let send = transaction_id(&buf[..len])
                .and_then(|id| self.sends.iter().find(|&&(used, _)| used == id));
            let Some(&(_, sent)) = send else {
                debug!(%addr, len, "ignoring UDP datagram that does not answer the query");
                continue;
            };
            // The caller checks the response against the query as built.
            buf[..2].copy_from_slice(&self.id.to_be_bytes());
            if !query::answers_query(&buf[..len], &self.query) {
                debug!(%addr, len, "ignoring UDP datagram that does not answer the query");
                continue;
            }
            // A datagram that fills the whole buffer may have been truncated at the
            // socket by a sender that ignored our advertised EDNS payload size. The
            // DNS TC bit only covers server-side truncation, so flag this separately
            // and let the caller retry over TCP rather than parse a partial message.
            let maybe_truncated = len == buf.len();
            buf.truncate(len);
            return Ok(UdpReply {
                response: buf,
                maybe_truncated,
                rtt: sent.elapsed(),
            });
        }
    }
}

/// Reads the transaction id from the first two bytes of a DNS message.
fn transaction_id(message: &[u8]) -> Option<u16> {
    message.first_chunk().map(|&id| u16::from_be_bytes(id))
}

/// Sends a length-prefixed DNS query on an established stream and reads the reply.
///
/// Uses the 2-byte length prefix framing from RFC 1035 Section 4.2.2. Shared by
/// TCP and DoT.
///
/// The frame read back must answer the query (see [`query::answers_query`]).
/// One query is in flight per connection, so the next frame can only be the
/// answer or something the server sent unasked, such as a second frame after
/// its last answer. Taking that as the answer would fail this query, and
/// leaving it unread would hand it to the next query on the connection once
/// pooled. The error makes the caller drop the connection instead.
async fn framed_query<S>(stream: &mut S, query: &[u8]) -> Result<Vec<u8>, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let len = u16::try_from(query.len())
        .map_err(|_| e!(TransportError::QueryTooLarge))?
        .to_be_bytes();
    stream.write_all(&len).await?;
    stream.write_all(query).await?;
    stream.flush().await?;

    let resp_len = stream.read_u16().await? as usize;
    let mut buf = vec![0u8; resp_len];
    stream.read_exact(&mut buf).await?;
    if !query::answers_query(&buf, query) {
        return Err(e!(TransportError::UnexpectedResponse));
    }
    Ok(buf)
}

/// Sends a DNS query over TCP, reusing a pooled connection when one is available.
///
/// A pooled connection may have been closed by the server while idle, or hold
/// a frame the server sent after its last answer; either only surfaces on the
/// first use, so on failure we dial a fresh connection and retry the query
/// once.
pub(super) async fn tcp_query(
    pool: &ConnPool,
    addr: SocketAddr,
    query: &[u8],
) -> Result<Vec<u8>, TransportError> {
    if let Some(mut stream) = pool.checkout_tcp(addr)
        && let Ok(resp) = framed_query(&mut stream, query).await
    {
        pool.checkin_tcp(addr, stream);
        return Ok(resp);
    }
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    let resp = framed_query(&mut stream, query).await?;
    pool.checkin_tcp(addr, stream);
    Ok(resp)
}

/// Sends a DNS query over TLS (DNS-over-TLS, RFC 7858).
///
/// With `server_name`, that name is used for the TLS handshake and certificate
/// validation; without it the certificate is validated against the IP address,
/// which works for providers that list the IP in their certificate (e.g. Google
/// `8.8.8.8`, Cloudflare `1.1.1.1`) but not for those whose certificates only
/// cover a hostname.
///
/// Reuses a pooled connection when one is available, retrying once on a fresh
/// connection if a pooled one turns out to have been closed while idle.
#[cfg(transport_tls)]
pub(super) async fn tls_query(
    pool: &ConnPool,
    addr: SocketAddr,
    query: &[u8],
    tls_config: &Arc<rustls::ClientConfig>,
    server_name: Option<&str>,
) -> Result<Vec<u8>, TransportError> {
    let key = (addr, server_name.map(str::to_string));
    if let Some(mut stream) = pool.checkout_tls(&key)
        && let Ok(resp) = framed_query(&mut stream, query).await
    {
        pool.checkin_tls(key, stream);
        return Ok(resp);
    }

    let connector = tokio_rustls::TlsConnector::from(tls_config.clone());
    let tcp_stream = tokio::net::TcpStream::connect(addr).await?;
    // Use the explicit server name for SNI and validation if given, otherwise
    // validate against the IP the connection was made to.
    let sni = match server_name {
        Some(name) => rustls::pki_types::ServerName::try_from(name.to_string()).map_err(|_| {
            e!(TransportError::InvalidServerName {
                name: name.to_string()
            })
        })?,
        None => rustls::pki_types::ServerName::IpAddress(addr.ip().into()),
    };
    let mut stream = connector.connect(sni, tcp_stream).await?;
    let resp = framed_query(&mut stream, query).await?;
    pool.checkin_tls(key, stream);
    Ok(resp)
}

/// Builds a [`reqwest::Client`] for DNS-over-HTTPS queries.
///
/// The client speaks the HTTP versions whose features are enabled, listing
/// HTTP/2 first. RFC 8484 recommends HTTP/2 as the minimum for DoH, and some
/// providers no longer serve DoH over HTTP/1.1 at all.
///
/// `resolves` pins each named DoH host to a fixed address, so a hostname-based
/// DoH URL connects to that IP instead of being resolved recursively.
#[cfg(transport_https)]
pub(super) fn build_https_client(
    tls_config: &Arc<rustls::ClientConfig>,
    resolves: &[(String, SocketAddr)],
) -> Result<reqwest::Client, TransportError> {
    // reqwest uses a preconfigured TLS config as given, so the protocols to
    // offer in ALPN are set here, matching the enabled HTTP versions. This
    // copy is for DoH only; DoT keeps none.
    let mut tls_config = (**tls_config).clone();
    tls_config.alpn_protocols = vec![
        #[cfg(https_http2)]
        b"h2".to_vec(),
        #[cfg(https_http1)]
        b"http/1.1".to_vec(),
    ];
    // reqwest wraps the argument in an `Option` and downcasts to
    // `Option<rustls::ClientConfig>`, so hand it a bare `ClientConfig` (not the
    // `Arc`), or it rejects it as an unknown backend at build time.
    let mut builder = reqwest::Client::builder()
        .use_preconfigured_tls(tls_config)
        .redirect(reqwest::redirect::Policy::none());
    // reqwest always speaks HTTP/1.1 when the server negotiates no protocol,
    // so HTTP/2 alone has to be forced.
    #[cfg(not(https_http1))]
    {
        builder = builder.http2_prior_knowledge();
    }
    for (host, addr) in resolves {
        builder = builder.resolve(host, *addr);
    }
    builder
        .build()
        .map_err(|source| e!(TransportError::BuildClient { source }))
}

/// Largest DNS-over-HTTPS response body read, in bytes.
///
/// A DNS message is at most 65535 bytes, the most the length prefix of the
/// TCP framing can express, so a body past that cannot be one. Reading the
/// body to its end before checking would let a server have us buffer as much
/// as it cares to send; [`read_body`] stops at this point instead.
#[cfg(transport_https)]
const MAX_HTTPS_BODY: usize = u16::MAX as usize;

/// Reads a DNS-over-HTTPS response body, giving up once it exceeds [`MAX_HTTPS_BODY`].
#[cfg(transport_https)]
async fn read_body(mut response: reqwest::Response) -> Result<Vec<u8>, TransportError> {
    if response
        .content_length()
        .is_some_and(|len| len > MAX_HTTPS_BODY as u64)
    {
        return Err(e!(TransportError::ResponseTooLarge));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > MAX_HTTPS_BODY {
            return Err(e!(TransportError::ResponseTooLarge));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Sends a DNS query over HTTPS (DNS-over-HTTPS, RFC 8484).
///
/// With `server_name`, the URL is addressed by hostname (the client pins it to
/// `addr`); without it the URL is addressed by IP (e.g.
/// `https://1.1.1.1/dns-query`), which works only for providers whose
/// certificates include the IP address.
#[cfg(transport_https)]
pub(super) async fn https_query(
    addr: SocketAddr,
    server_name: Option<&str>,
    query: &[u8],
    client: &reqwest::Client,
) -> Result<Vec<u8>, TransportError> {
    let url = match server_name {
        Some(name) => format!("https://{name}:{}/dns-query", addr.port()),
        None => format!("https://{addr}/dns-query"),
    };
    let response = client
        .post(&url)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(query.to_vec())
        .send()
        .await?;

    let response = response.error_for_status()?;

    if !response.status().is_success() {
        let status = response.status().as_u16();
        return Err(e!(TransportError::UnexpectedStatus { status }));
    }
    read_body(response).await
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use simple_dns::{
        CLASS, Name, Packet, PacketFlag, QCLASS, QTYPE, Question, ResourceRecord, TYPE,
        rdata::{A, RData},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::Record;

    /// Sends `query` in a single datagram and waits for the answer.
    async fn udp_query(addr: SocketAddr, query: &[u8]) -> Result<(Vec<u8>, bool), TransportError> {
        let mut udp = UdpQuery::bind(addr, query).await?;
        udp.send().await?;
        let reply = udp.recv().await?;
        Ok((reply.response, reply.maybe_truncated))
    }

    /// Parses a response down to its A record addresses and TTL.
    ///
    /// Lets the transport tests compare against a plain `Vec<Ipv4Addr>`.
    fn parse_a_addrs(data: &[u8]) -> (Vec<Ipv4Addr>, u32) {
        let packet = super::super::query::parse_packet(data).unwrap();
        let (records, ttl) =
            super::super::query::parse_records(&packet, crate::RecordKind::A).unwrap();
        let addrs = records
            .into_iter()
            .filter_map(|r| match r {
                Record::A(ip) => Some(ip),
                _ => None,
            })
            .collect();
        (addrs, ttl)
    }

    fn build_a_response(id: u16, addrs: &[Ipv4Addr]) -> Vec<u8> {
        build_a_response_for(id, "example.com", addrs)
    }

    /// Builds an A response for `name`, echoing a question for it.
    fn build_a_response_for(id: u16, name: &str, addrs: &[Ipv4Addr]) -> Vec<u8> {
        let mut packet = Packet::new_reply(id);
        packet.set_flags(PacketFlag::RECURSION_DESIRED | PacketFlag::RECURSION_AVAILABLE);
        // Echo the question section, as a real server does.
        packet.questions.push(Question::new(
            Name::new_unchecked(name),
            QTYPE::TYPE(TYPE::A),
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
        for addr in addrs {
            let rdata = RData::A(A {
                address: u32::from(*addr),
            });
            packet.answers.push(ResourceRecord::new(
                Name::new_unchecked(name),
                CLASS::IN,
                300,
                rdata,
            ));
        }
        packet.build_bytes_vec().unwrap()
    }

    /// Spawns a mock UDP server that echoes back an A response for any query.
    async fn mock_udp_server(addrs: &[Ipv4Addr]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let addrs = addrs.to_vec();
        let handle = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (len, client_addr) = server.recv_from(&mut buf).await.unwrap();
            let id = Packet::parse(&buf[..len]).unwrap().id();
            server
                .send_to(&build_a_response(id, &addrs), client_addr)
                .await
                .unwrap();
        });
        (server_addr, handle)
    }

    /// Spawns a mock TCP server that echoes back an A response for any query.
    async fn mock_tcp_server(addrs: &[Ipv4Addr]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let addrs = addrs.to_vec();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let query_len = stream.read_u16().await.unwrap() as usize;
            let mut query_buf = vec![0u8; query_len];
            stream.read_exact(&mut query_buf).await.unwrap();
            let id = Packet::parse(&query_buf).unwrap().id();
            let resp = build_a_response(id, &addrs);
            stream
                .write_all(&(resp.len() as u16).to_be_bytes())
                .await
                .unwrap();
            stream.write_all(&resp).await.unwrap();
            stream.flush().await.unwrap();
        });
        (server_addr, handle)
    }

    fn build_query() -> (u16, Vec<u8>) {
        let name = simple_dns::Name::new("example.com").unwrap();
        super::super::query::build_query(&name, TYPE::A).unwrap()
    }

    #[tokio::test]
    async fn test_udp_query() {
        let (addr, handle) = mock_udp_server(&[Ipv4Addr::new(93, 184, 216, 34)]).await;
        let (_, query) = build_query();
        let (addrs, _) = parse_a_addrs(&udp_query(addr, &query).await.unwrap().0);
        assert_eq!(addrs, [Ipv4Addr::new(93, 184, 216, 34)]);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_tcp_query() {
        let (addr, handle) = mock_tcp_server(&[Ipv4Addr::new(93, 184, 216, 34)]).await;
        let (_, query) = build_query();
        let pool = ConnPool::new();
        let (addrs, _) = parse_a_addrs(&tcp_query(&pool, addr, &query).await.unwrap());
        assert_eq!(addrs, [Ipv4Addr::new(93, 184, 216, 34)]);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_udp_multiple_records() {
        let expected = [
            Ipv4Addr::new(1, 2, 3, 4),
            Ipv4Addr::new(5, 6, 7, 8),
            Ipv4Addr::new(9, 10, 11, 12),
        ];
        let (addr, handle) = mock_udp_server(&expected).await;
        let (_, query) = build_query();
        let (addrs, ttl) = parse_a_addrs(&udp_query(addr, &query).await.unwrap().0);
        assert_eq!(addrs, expected);
        assert_eq!(ttl, 300);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_tcp_large_response() {
        let expected: Vec<Ipv4Addr> = (0..50).map(|i| Ipv4Addr::new(10, 0, 0, i)).collect();
        let (addr, handle) = mock_tcp_server(&expected).await;
        let (_, query) = build_query();
        let pool = ConnPool::new();
        let (addrs, _) = parse_a_addrs(&tcp_query(&pool, addr, &query).await.unwrap());
        assert_eq!(addrs, expected);
        handle.await.unwrap();
    }

    /// The socket keeps listening past datagrams that do not answer the query.
    ///
    /// An off-path attacker who guesses the source port can deliver anything to
    /// it. The mock sends, ahead of the real answer, an answer from another
    /// socket, one with a wrong id, one for a different question, and a short
    /// datagram. Each would have ended the query with a mismatch or the wrong
    /// records had it been accepted.
    #[tokio::test]
    async fn udp_query_ignores_datagrams_that_do_not_answer_the_query() {
        let expected = Ipv4Addr::new(93, 184, 216, 34);
        let spoofed = Ipv4Addr::new(6, 6, 6, 6);
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (len, peer) = server.recv_from(&mut buf).await.unwrap();
            let id = Packet::parse(&buf[..len]).unwrap().id();

            let other = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            other
                .send_to(&build_a_response(id, &[spoofed]), peer)
                .await
                .unwrap();
            for datagram in [
                build_a_response(id.wrapping_add(1), &[spoofed]),
                build_a_response_for(id, "attacker.example", &[spoofed]),
                vec![0u8; 4],
                build_a_response(id, &[expected]),
            ] {
                server.send_to(&datagram, peer).await.unwrap();
            }
        });

        let (_, query) = build_query();
        let (addrs, _) = parse_a_addrs(&udp_query(addr, &query).await.unwrap().0);
        assert_eq!(addrs, [expected]);
        handle.await.unwrap();
    }

    /// A DoH body past the largest DNS message is dropped, not buffered.
    ///
    /// One that just fits is read whole.
    #[cfg(transport_https)]
    #[tokio::test]
    async fn https_body_is_capped_at_the_dns_message_maximum() {
        let fits = vec![0u8; MAX_HTTPS_BODY];
        let response = reqwest::Response::from(http::Response::new(fits.clone()));
        assert_eq!(read_body(response).await.unwrap(), fits);

        let too_large = vec![0u8; MAX_HTTPS_BODY + 1];
        let response = reqwest::Response::from(http::Response::new(too_large));
        assert!(matches!(
            read_body(response).await,
            Err(TransportError::ResponseTooLarge { .. })
        ));
    }

    /// A frame that does not answer the query is an error, not the answer.
    #[tokio::test]
    async fn framed_query_rejects_a_frame_for_another_query() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let (id, query) = build_query();
        let stale = build_a_response(id.wrapping_add(1), &[Ipv4Addr::new(6, 6, 6, 6)]);
        server
            .write_all(&(stale.len() as u16).to_be_bytes())
            .await
            .unwrap();
        server.write_all(&stale).await.unwrap();

        assert!(matches!(
            framed_query(&mut client, &query).await,
            Err(TransportError::UnexpectedResponse { .. })
        ));
    }

    /// A pooled connection holding a stale frame is dropped, not reused.
    ///
    /// The mock answers the first query and then sends a frame nobody asked
    /// for. The next query on the pooled connection reads that frame, must not
    /// take it as its answer, and gets a fresh connection instead, which is why
    /// the mock accepts twice.
    #[tokio::test]
    async fn tcp_query_drops_a_pooled_connection_with_a_stale_frame() {
        let expected = Ipv4Addr::new(93, 184, 216, 34);
        let spoofed = Ipv4Addr::new(6, 6, 6, 6);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            /// Reads one framed query and returns its id.
            async fn read_query(stream: &mut tokio::net::TcpStream) -> u16 {
                let len = stream.read_u16().await.unwrap() as usize;
                let mut buf = vec![0u8; len];
                stream.read_exact(&mut buf).await.unwrap();
                Packet::parse(&buf).unwrap().id()
            }
            /// Writes one framed message.
            async fn write_frame(stream: &mut tokio::net::TcpStream, frame: &[u8]) {
                stream
                    .write_all(&(frame.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                stream.write_all(frame).await.unwrap();
                stream.flush().await.unwrap();
            }

            let (mut first, _) = listener.accept().await.unwrap();
            let id = read_query(&mut first).await;
            write_frame(&mut first, &build_a_response(id, &[expected])).await;
            write_frame(&mut first, &build_a_response(id ^ 1, &[spoofed])).await;

            let (mut second, _) = listener.accept().await.unwrap();
            let id = read_query(&mut second).await;
            write_frame(&mut second, &build_a_response(id, &[expected])).await;
            // Keep the first connection open until the second query is done,
            // so the stale frame is read rather than a reset.
            drop(first);
        });

        let pool = ConnPool::new();
        let (_, query) = build_query();
        let (addrs, _) = parse_a_addrs(&tcp_query(&pool, addr, &query).await.unwrap());
        assert_eq!(addrs, [expected]);

        let (_, query) = build_query();
        let (addrs, _) = parse_a_addrs(&tcp_query(&pool, addr, &query).await.unwrap());
        assert_eq!(addrs, [expected]);
        handle.await.unwrap();
    }

    /// A datagram that exactly fills the receive buffer is flagged as truncated.
    ///
    /// It may have been cut off, so the caller can retry over TCP.
    #[tokio::test]
    async fn udp_query_flags_full_buffer_as_maybe_truncated() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = server.recv_from(&mut buf).await.unwrap();
            // A real answer, padded out to the buffer.
            let id = Packet::parse(&buf[..len]).unwrap().id();
            let mut reply = build_a_response(id, &[Ipv4Addr::new(1, 2, 3, 4)]);
            reply.resize(UDP_RECV_BUFFER, 0);
            server.send_to(&reply, peer).await.unwrap();
        });
        let (_, query) = build_query();
        let (resp, maybe_truncated) = udp_query(addr, &query).await.unwrap();
        assert_eq!(resp.len(), UDP_RECV_BUFFER);
        assert!(maybe_truncated);
        handle.await.unwrap();
    }

    /// Returns a DoH client and a TLS acceptor that trust each other on 127.0.0.1.
    ///
    /// The acceptor offers `server_alpn` in ALPN.
    #[cfg(all(transport_https, transport_tls, with_crypto_provider))]
    fn local_doh_pair(server_alpn: &[&[u8]]) -> (reqwest::Client, tokio_rustls::TlsAcceptor) {
        let key = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let cert = key.cert.der().clone();
        let provider = crate::DnsResolver::default_tls_config()
            .unwrap()
            .crypto_provider()
            .clone();
        let mut server_config = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
            )
            .unwrap();
        server_config.alpn_protocols = server_alpn.iter().map(|p| p.to_vec()).collect();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let client_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = build_https_client(&Arc::new(client_config), &[]).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        (client, acceptor)
    }

    // The server here speaks HTTP/1.1, so the test needs a client that does.
    #[cfg(all(https_http1, transport_tls, with_crypto_provider))]
    #[tokio::test]
    async fn https_query_does_not_follow_a_redirect() {
        let bystander = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bystander_addr = bystander.local_addr().unwrap();
        let doh = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let doh_addr = doh.local_addr().unwrap();
        let (client, acceptor) = local_doh_pair(&[]);

        let (_, query) = build_query();
        let expected = query.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = doh.accept().await.unwrap();
            let mut stream = acceptor.accept(stream).await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(&expected) {
                assert_ne!(stream.read_buf(&mut request).await.unwrap(), 0);
            }
            let response = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nlocation: https://{bystander_addr}/admin\r\ncontent-length: 0\r\n\r\n"
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
        });

        let did_follow_redirect = tokio::select! {
            _ = https_query(doh_addr, None, &query, &client) => false,
            _ = bystander.accept() => true,
        };
        assert!(!did_follow_redirect);
        server.await.unwrap();
    }

    /// Accepts one DoH connection whose server offers `server_alpn`.
    ///
    /// Returns the negotiated protocol and the first bytes the client sent.
    #[cfg(all(transport_https, transport_tls, with_crypto_provider))]
    async fn negotiate_doh_version(server_alpn: &[&[u8]]) -> (Option<Vec<u8>>, Vec<u8>) {
        let doh = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let doh_addr = doh.local_addr().unwrap();
        let (client, acceptor) = local_doh_pair(server_alpn);

        let server = tokio::spawn(async move {
            let (stream, _) = doh.accept().await.unwrap();
            let mut stream = acceptor.accept(stream).await.unwrap();
            let alpn = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
            let mut start = vec![0; HTTP2_PREFACE.len()];
            stream.read_exact(&mut start).await.unwrap();
            (alpn, start)
        });

        let (_, query) = build_query();
        tokio::select! {
            res = server => res.unwrap(),
            _ = https_query(doh_addr, None, &query, &client) => panic!("the query finished without a server"),
        }
    }

    /// The bytes an HTTP/2 client opens a connection with.
    #[cfg(all(transport_https, transport_tls, with_crypto_provider))]
    const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

    #[cfg(all(https_http2, transport_tls, with_crypto_provider))]
    #[tokio::test]
    async fn https_query_speaks_http2_when_offered() {
        let (alpn, start) = negotiate_doh_version(&[b"h2", b"http/1.1"]).await;
        assert_eq!(alpn.as_deref(), Some(&b"h2"[..]));
        assert_eq!(start, HTTP2_PREFACE);
    }

    #[cfg(all(https_http1, not(https_http2), transport_tls, with_crypto_provider))]
    #[tokio::test]
    async fn https_query_speaks_only_http1_without_http2() {
        let (alpn, start) = negotiate_doh_version(&[b"h2", b"http/1.1"]).await;
        assert_eq!(alpn.as_deref(), Some(&b"http/1.1"[..]));
        assert!(start.starts_with(b"POST /dns-query HTTP/1.1"));
    }

    #[cfg(all(https_http2, not(https_http1), transport_tls, with_crypto_provider))]
    #[tokio::test]
    async fn https_query_speaks_only_http2_without_http1() {
        let (alpn, start) = negotiate_doh_version(&[]).await;
        assert_eq!(alpn, None);
        assert_eq!(start, HTTP2_PREFACE);
    }
}
