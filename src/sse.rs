//! Byte-level WHATWG HTML Living Standard §9.2 Server-Sent Events (`text/event-stream`) parser.
//!
//! Operates directly on raw network byte chunks (`&[u8]`) so multi-byte UTF-8 characters
//! (e.g. Japanese text, 4-byte emoji) and `\r\n` line endings split across TCP/QUIC packet
//! boundaries are reassembled losslessly without mojibake or spurious empty events.

use crate::types::{HttpError, SseEvent};

const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// Incremental WHATWG §9.2.6 Server-Sent Events state machine.
pub(crate) struct SseParser {
    bom_buf: [u8; 3],
    bom_len: usize,
    bom_done: bool,
    line_buf: Vec<u8>,
    pending_cr: bool,
    event_type: Option<String>,
    data_lines: Vec<String>,
    has_data: bool,
    buffered_data_bytes: u64,
    last_event_id: Option<String>,
    pending_retry_ms: Option<u64>,
    max_event_bytes: u64,
}

impl SseParser {
    pub(crate) fn new(max_event_bytes: u64) -> Self {
        Self {
            bom_buf: [0; 3],
            bom_len: 0,
            bom_done: false,
            line_buf: Vec::new(),
            pending_cr: false,
            event_type: None,
            data_lines: Vec::new(),
            has_data: false,
            buffered_data_bytes: 0,
            last_event_id: None,
            pending_retry_ms: None,
            max_event_bytes,
        }
    }

    /// Feeds raw network bytes into the parser and appends any completed `SseEvent`s to `out`.
    pub(crate) fn feed(&mut self, chunk: &[u8], out: &mut Vec<SseEvent>) -> Result<(), HttpError> {
        for &b in chunk {
            if !self.bom_done {
                if b == UTF8_BOM[self.bom_len] {
                    self.bom_buf[self.bom_len] = b;
                    self.bom_len += 1;
                    if self.bom_len == UTF8_BOM.len() {
                        // Complete leading UTF-8 BOM stripped per WHATWG §9.2.6.
                        self.bom_done = true;
                        self.bom_len = 0;
                    }
                    continue;
                } else {
                    self.bom_done = true;
                    let prefix_len = self.bom_len;
                    self.bom_len = 0;
                    for i in 0..prefix_len {
                        let prev = self.bom_buf[i];
                        self.feed_byte(prev, out)?;
                    }
                }
            }
            self.feed_byte(b, out)?;
        }
        Ok(())
    }

    fn feed_byte(&mut self, b: u8, out: &mut Vec<SseEvent>) -> Result<(), HttpError> {
        if self.pending_cr {
            self.pending_cr = false;
            if b == b'\n' {
                // Consume the `\n` half of a `\r\n` sequence (even if split across packets).
                return Ok(());
            }
        }

        match b {
            b'\r' => {
                self.dispatch_line(out)?;
                self.pending_cr = true;
            }
            b'\n' => {
                self.dispatch_line(out)?;
            }
            _ => {
                let next_total = self
                    .buffered_data_bytes
                    .saturating_add(self.line_buf.len() as u64)
                    .saturating_add(1);
                if next_total > self.max_event_bytes {
                    return Err(HttpError::ResponseTooLarge {
                        limit_bytes: self.max_event_bytes,
                        reason: format!(
                            "SSE event exceeded configured limit of {} bytes",
                            self.max_event_bytes
                        ),
                    });
                }
                self.line_buf.push(b);
            }
        }
        Ok(())
    }

    fn dispatch_line(&mut self, out: &mut Vec<SseEvent>) -> Result<(), HttpError> {
        // Because ASCII `\r` (0x0D) and `\n` (0x0A) never appear inside multi-byte UTF-8
        // codepoints, any valid UTF-8 character split across chunks is now fully reassembled.
        let raw = std::mem::take(&mut self.line_buf);
        let line = String::from_utf8_lossy(&raw);

        if line.is_empty() {
            if self.has_data {
                let data = self.data_lines.join("\n");
                self.data_lines.clear();
                self.has_data = false;
                self.buffered_data_bytes = 0;
                let event = self
                    .event_type
                    .take()
                    .unwrap_or_else(|| "message".to_string());
                let retry_ms = self.pending_retry_ms.take();
                out.push(SseEvent {
                    event,
                    data,
                    id: self.last_event_id.clone(),
                    retry_ms,
                });
            } else {
                // Blank line without any `data:` lines resets transient event state per WHATWG §9.2.6.
                self.event_type = None;
                self.pending_retry_ms = None;
            }
            return Ok(());
        }

        // Comment / heartbeat line (`: keep-alive`) — ignored by parser.
        if line.starts_with(':') {
            return Ok(());
        }

        let (field, value) = match line.split_once(':') {
            Some((f, rest)) => (f, rest.strip_prefix(' ').unwrap_or(rest)),
            None => (line.as_ref(), ""),
        };

        match field {
            "event" => {
                self.event_type = if value.is_empty() {
                    None
                } else {
                    Some(value.to_string())
                };
            }
            "data" => {
                let next_total = self
                    .buffered_data_bytes
                    .saturating_add(value.len() as u64)
                    .saturating_add(1);
                if next_total > self.max_event_bytes {
                    return Err(HttpError::ResponseTooLarge {
                        limit_bytes: self.max_event_bytes,
                        reason: format!(
                            "SSE event exceeded configured limit of {} bytes",
                            self.max_event_bytes
                        ),
                    });
                }
                self.buffered_data_bytes = next_total;
                self.has_data = true;
                self.data_lines.push(value.to_string());
            }
            "id" => {
                // Per WHATWG §9.2.6, ignore `id` fields containing U+0000 NULL.
                if !value.contains('\0') {
                    self.last_event_id = Some(value.to_string());
                }
            }
            "retry" => {
                if !value.is_empty()
                    && value.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(ms) = value.parse::<u64>()
                {
                    self.pending_retry_ms = Some(ms);
                }
            }
            _ => {}
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_parser_reassembles_1byte_split_utf8_crlf_multiline_comments_id_and_retry() {
        let mut raw = Vec::new();
        // Leading UTF-8 BOM
        raw.extend_from_slice(&UTF8_BOM);
        // Heartbeat comment + blank line (must NOT emit an event)
        raw.extend_from_slice(b": keep-alive\r\n\r\n");
        // Event 1: Japanese multi-byte + 4-byte emoji + CRLF + id + retry + two leading spaces rule
        raw.extend_from_slice(
            "event: delta\r\nid: evt-1\r\nretry: 2500\r\ndata: こんにちは🚀unireq\r\ndata:  indented\r\n\r\n"
                .as_bytes(),
        );
        // Event 2: CR-only line endings, omitted `event:` -> defaults to "message", id persists,
        // and invalid `id` with NUL byte is ignored per WHATWG spec.
        raw.extend_from_slice("id: bad\0id\rdata: line-cr-only\r\r".as_bytes());
        // Event 3: LF line endings, empty data line, new id
        raw.extend_from_slice(b"id: evt-3\ndata:\n\n");
        // Trailing incomplete event without blank line (must be discarded on EOF)
        raw.extend_from_slice(b"data: truncated-without-blank-line\n");

        let mut parser = SseParser::new(64 * 1024);
        let mut events = Vec::new();

        // Feed 1 single byte at a time to stress-test BOM, UTF-8, and `\r\n` splitting!
        for byte in raw {
            parser
                .feed(&[byte], &mut events)
                .expect("1-byte feed must succeed");
        }

        assert_eq!(events.len(), 3);
        assert_eq!(
            events[0],
            SseEvent {
                event: "delta".to_string(),
                data: "こんにちは🚀unireq\n indented".to_string(),
                id: Some("evt-1".to_string()),
                retry_ms: Some(2500),
            }
        );
        assert_eq!(
            events[1],
            SseEvent {
                event: "message".to_string(),
                data: "line-cr-only".to_string(),
                id: Some("evt-1".to_string()),
                retry_ms: None,
            }
        );
        assert_eq!(
            events[2],
            SseEvent {
                event: "message".to_string(),
                data: "".to_string(),
                id: Some("evt-3".to_string()),
                retry_ms: None,
            }
        );
    }

    #[test]
    fn sse_parser_enforces_max_event_size_limit() {
        let mut parser = SseParser::new(16);
        let mut events = Vec::new();
        let err = parser
            .feed(b"data: 0123456789abcdef0123456789\n\n", &mut events)
            .expect_err("oversized SSE line must fail");
        assert!(matches!(
            err,
            HttpError::ResponseTooLarge {
                limit_bytes: 16,
                ..
            }
        ));
    }
}
