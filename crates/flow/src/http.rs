use flagsight_proto::Timestamp;
use flagsight_proto::http::{HttpRequest, HttpResponse};

use crate::flow::Flow;
use crate::key::{Direction, L4};

#[derive(Debug, Clone)]
pub struct HttpExchange<'a> {
    pub index: usize,
    pub request: HttpRequest<'a>,
    pub request_ts: Timestamp,
    pub response: Option<HttpResponse<'a>>,
    pub response_ts: Option<Timestamp>,
}

pub fn http_exchanges(flow: &Flow) -> Vec<HttpExchange<'_>> {
    if flow.l4 != L4::Tcp {
        return Vec::new();
    }
    let mut exchanges = Vec::new();
    let up = flow.stream(Direction::ToServer);
    let mut pos = 0;
    while pos < up.len() {
        let Ok((request, used)) = HttpRequest::parse(&up[pos..]) else {
            break;
        };
        exchanges.push(HttpExchange {
            index: exchanges.len(),
            request,
            request_ts: flow.timestamp_at(Direction::ToServer, pos),
            response: None,
            response_ts: None,
        });
        pos += used.max(1);
    }

    let down = flow.stream(Direction::ToClient);
    let mut pos = 0;
    for exchange in &mut exchanges {
        if pos >= down.len() {
            break;
        }
        let Ok((response, used)) = HttpResponse::parse(&down[pos..], Some(exchange.request.method))
        else {
            break;
        };
        exchange.response = Some(response);
        exchange.response_ts = Some(flow.timestamp_at(Direction::ToClient, pos));
        pos += used.max(1);
    }
    exchanges
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::Endpoint;

    fn flow_with(up: &[u8], down: &[u8]) -> Flow {
        let client = Endpoint::new("10.0.0.1".parse().unwrap(), 40000);
        let server = Endpoint::new("10.0.0.2".parse().unwrap(), 80);
        let mut flow = Flow::new(1, L4::Tcp, client, server, Timestamp(0), 1 << 20);
        flow.streams[0].set_isn(0);
        flow.streams[1].set_isn(0);
        flow.streams[0].push(1, up);
        flow.record_chunk(Direction::ToServer, 0, up.len(), Timestamp(10));
        flow.streams[1].push(1, down);
        flow.record_chunk(Direction::ToClient, 0, down.len(), Timestamp(20));
        flow
    }

    #[test]
    fn pairs_keep_alive_requests_with_responses() {
        let up =
            b"GET /a HTTP/1.1\r\nHost: x\r\n\r\nPOST /b HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi";
        let down = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nAHTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        let flow = flow_with(up, down);
        let ex = http_exchanges(&flow);
        assert_eq!(ex.len(), 2);
        assert_eq!(ex[0].request.target, "/a");
        assert_eq!(ex[0].response.as_ref().unwrap().status, 200);
        assert_eq!(ex[1].request.method, "POST");
        assert_eq!(ex[1].response.as_ref().unwrap().status, 404);
        assert_eq!(ex[1].request_ts, Timestamp(10));
        assert_eq!(ex[0].response_ts, Some(Timestamp(20)));
    }

    #[test]
    fn non_http_stream_gives_nothing() {
        let flow = flow_with(b"\x00\x01binary", b"");
        assert!(http_exchanges(&flow).is_empty());
    }
}
