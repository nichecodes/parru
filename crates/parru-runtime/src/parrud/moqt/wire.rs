//! Zero-unsafe self-contained IETF MOQT binary wire codec over QUIC streams.
//!
//! Implements the `draft-ietf-moq-transport-14` (`0xff00_000e`) single control-stream
//! framing profile using RFC 9000 Section 16 variable-length integers (`<= 2^62 - 1`),
//! unidirectional `SUBGROUP_HEADER` (`0x10`/`0x14`) & `FETCH_HEADER` (`0x05`) streams,
//! strict pre-allocation length guards, and explicit separation of `-14` vs `-22`
//! `PUBLISH_DONE` `TOO_FAR_BEHIND` / `EXPIRED` status codes.
//!
//! Inherits `#![forbid(unsafe_code)]` from crate root.

use std::fmt;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

pub const MAX_VARINT: u64 = (1u64 << 62) - 1;
pub const MOQT_VERSION_DRAFT_14: u64 = 0xff00_000e;

// Hard pre-allocation bounds (validated BEFORE any Vec::with_capacity!).
pub const MAX_CONTROL_FRAME_BYTES: usize = 65_535;
pub const MAX_OBJECT_BYTES: usize = 1024 * 1024; // 1 MiB
pub const MAX_NAMESPACE_TUPLE_LEN: usize = 16;
pub const MAX_NAMESPACE_PART_BYTES: usize = 256;
pub const MAX_TRACK_NAME_BYTES: usize = 256;
pub const MAX_REASON_BYTES: usize = 256;
pub const MAX_PARAMS: usize = 32;
pub const MAX_PARAM_VALUE_BYTES: usize = 1024;
pub const MAX_SUPPORTED_VERSIONS: usize = 16;

// Control message wire IDs (`draft-ietf-moq-transport-14` Section 9).
pub const MSG_SUBSCRIBE: u64 = 0x03;
pub const MSG_SUBSCRIBE_OK: u64 = 0x04;
pub const MSG_SUBSCRIBE_ERROR: u64 = 0x05;
pub const MSG_PUBLISH_NAMESPACE: u64 = 0x06; // ANNOUNCE
pub const MSG_PUBLISH_NAMESPACE_OK: u64 = 0x07; // ANNOUNCE_OK
pub const MSG_PUBLISH_NAMESPACE_ERROR: u64 = 0x08;
pub const MSG_PUBLISH_NAMESPACE_DONE: u64 = 0x09; // UNANNOUNCE
pub const MSG_UNSUBSCRIBE: u64 = 0x0a;
pub const MSG_PUBLISH_DONE: u64 = 0x0b;
pub const MSG_GOAWAY: u64 = 0x10;
pub const MSG_FETCH: u64 = 0x16;
pub const MSG_FETCH_OK: u64 = 0x18;
pub const MSG_FETCH_ERROR: u64 = 0x19;
pub const MSG_PUBLISH: u64 = 0x1d;
pub const MSG_PUBLISH_OK: u64 = 0x1e;
pub const MSG_PUBLISH_ERROR: u64 = 0x1f;
pub const MSG_CLIENT_SETUP: u64 = 0x20;
pub const MSG_SERVER_SETUP: u64 = 0x21;

// Unidirectional data stream type IDs.
pub const STREAM_TYPE_FETCH_HEADER: u64 = 0x05;
pub const STREAM_TYPE_SUBGROUP_ZERO: u64 = 0x10;
pub const STREAM_TYPE_SUBGROUP_EXPLICIT: u64 = 0x14;

// Object status codes when `payload_len == 0`.
pub const OBJ_STATUS_NORMAL: u64 = 0x00;
pub const OBJ_STATUS_END_OF_GROUP: u64 = 0x03;
pub const OBJ_STATUS_END_OF_TRACK: u64 = 0x04;

// Subscription filter types.
pub const FILTER_NEXT_GROUP_START: u64 = 0x01;
pub const FILTER_LATEST_OBJECT: u64 = 0x02;
pub const FILTER_ABSOLUTE_START: u64 = 0x03;

// MOQT session termination / request error codes.
pub const MOQT_ERR_INTERNAL: u64 = 0x00;
pub const MOQT_ERR_UNAUTHORIZED: u64 = 0x01;
pub const MOQT_ERR_PROTOCOL_VIOLATION: u64 = 0x02;
pub const MOQT_ERR_DOES_NOT_EXIST: u64 = 0x04;
pub const MOQT_ERR_INVALID_RANGE: u64 = 0x05;
pub const MOQT_ERR_EXCESSIVE_LOAD: u64 = 0x10;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MoqtWireProfile {
    /// Active Gate 2C profile (`0xff00_000e`): single bidi control stream + RFC 9000 varints.
    Draft14,
    /// Separate mapping table for `draft-ietf-moq-transport-22` relay interop.
    Draft22,
}

/// Semantic `PUBLISH_DONE` status reasons cleanly isolating the `-14` vs `-22`
/// code-point swap between `Expired` (`0x05` in `-14`, `0x06` in `-22`) and
/// `TooFarBehind` (`0x06` in `-14`, `0x05` in `-22`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublishDoneReason {
    InternalError,
    Unauthorized,
    TrackEnded,
    SubscriptionEnded,
    GoingAway,
    Expired,
    TooFarBehind,
    ExcessiveLoad,
}

impl PublishDoneReason {
    pub fn to_wire(self, profile: MoqtWireProfile) -> u64 {
        match (profile, self) {
            (_, Self::InternalError) => 0x00,
            (_, Self::Unauthorized) => 0x01,
            (_, Self::TrackEnded) => 0x02,
            (_, Self::SubscriptionEnded) => 0x03,
            (_, Self::GoingAway) => 0x04,
            (MoqtWireProfile::Draft14, Self::Expired) => 0x05,
            (MoqtWireProfile::Draft14, Self::TooFarBehind) => 0x06,
            (MoqtWireProfile::Draft22, Self::TooFarBehind) => 0x05,
            (MoqtWireProfile::Draft22, Self::Expired) => 0x06,
            (_, Self::ExcessiveLoad) => 0x10,
        }
    }

    pub fn from_wire(code: u64, profile: MoqtWireProfile) -> Self {
        match (profile, code) {
            (_, 0x01) => Self::Unauthorized,
            (_, 0x02) => Self::TrackEnded,
            (_, 0x03) => Self::SubscriptionEnded,
            (_, 0x04) => Self::GoingAway,
            (MoqtWireProfile::Draft14, 0x05) => Self::Expired,
            (MoqtWireProfile::Draft14, 0x06) => Self::TooFarBehind,
            (MoqtWireProfile::Draft22, 0x05) => Self::TooFarBehind,
            (MoqtWireProfile::Draft22, 0x06) => Self::Expired,
            (_, 0x10) => Self::ExcessiveLoad,
            _ => Self::InternalError,
        }
    }
}

#[derive(Debug)]
pub enum WireError {
    Io(std::io::Error),
    UnexpectedEof,
    VarintOverflow,
    FrameTooLarge { limit: usize, actual: usize },
    ProtocolViolation(String),
    InvalidUtf8,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "moqt wire io: {e}"),
            Self::UnexpectedEof => write!(f, "moqt wire unexpected EOF"),
            Self::VarintOverflow => write!(f, "moqt varint exceeds 2^62 - 1"),
            Self::FrameTooLarge { limit, actual } => {
                write!(f, "moqt frame/field too large: {actual} > {limit}")
            }
            Self::ProtocolViolation(msg) => write!(f, "moqt protocol violation: {msg}"),
            Self::InvalidUtf8 => write!(f, "moqt invalid UTF-8 string"),
        }
    }
}

impl std::error::Error for WireError {}

impl From<std::io::Error> for WireError {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            Self::UnexpectedEof
        } else {
            Self::Io(e)
        }
    }
}

// ---------------------------------------------------------------------------
// RFC 9000 Section 16 Variable-Length Integer Codec
// ---------------------------------------------------------------------------

pub fn encode_varint(v: u64, out: &mut Vec<u8>) -> Result<(), WireError> {
    if v <= 0x3f {
        out.push(v as u8);
    } else if v <= 0x3fff {
        let enc = (v as u16) | 0x4000;
        out.extend_from_slice(&enc.to_be_bytes());
    } else if v <= 0x3fff_ffff {
        let enc = (v as u32) | 0x8000_0000;
        out.extend_from_slice(&enc.to_be_bytes());
    } else if v <= MAX_VARINT {
        let enc = v | 0xc000_0000_0000_0000;
        out.extend_from_slice(&enc.to_be_bytes());
    } else {
        return Err(WireError::VarintOverflow);
    }
    Ok(())
}

pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize), WireError> {
    let Some(&first) = buf.first() else {
        return Err(WireError::UnexpectedEof);
    };
    let tag = first >> 6;
    let len = 1usize << tag;
    if buf.len() < len {
        return Err(WireError::UnexpectedEof);
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Ok((val, len))
}

pub async fn read_varint<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<u64>, WireError> {
    let mut first = [0u8; 1];
    if reader.read(&mut first).await? == 0 {
        return Ok(None);
    }
    let tag = first[0] >> 6;
    let len = 1usize << tag;
    let mut val = u64::from(first[0] & 0x3f);
    if len > 1 {
        let mut rest = [0u8; 7];
        reader.read_exact(&mut rest[..len - 1]).await?;
        for &b in &rest[..len - 1] {
            val = (val << 8) | u64::from(b);
        }
    }
    Ok(Some(val))
}

pub async fn write_varint<W: AsyncWrite + Unpin>(writer: &mut W, v: u64) -> Result<(), WireError> {
    let mut buf = Vec::with_capacity(8);
    encode_varint(v, &mut buf)?;
    writer.write_all(&buf).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Bounded Slice Reader / Writer Helpers (Pre-Allocation Safe)
// ---------------------------------------------------------------------------

struct SliceReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_varint(&mut self) -> Result<u64, WireError> {
        let (v, n) = decode_varint(&self.buf[self.pos..])?;
        self.pos += n;
        Ok(v)
    }

    fn read_u8(&mut self) -> Result<u8, WireError> {
        let Some(&b) = self.buf.get(self.pos) else {
            return Err(WireError::UnexpectedEof);
        };
        self.pos += 1;
        Ok(b)
    }

    fn read_bounded_bytes(&mut self, limit: usize) -> Result<Vec<u8>, WireError> {
        let raw_len = self.read_varint()?;
        let len = usize::try_from(raw_len).map_err(|_| WireError::FrameTooLarge {
            limit,
            actual: usize::MAX,
        })?;
        if len > limit {
            return Err(WireError::FrameTooLarge { limit, actual: len });
        }
        if self.remaining() < len {
            return Err(WireError::UnexpectedEof);
        }
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice.to_vec())
    }

    fn read_bounded_string(&mut self, limit: usize) -> Result<String, WireError> {
        let bytes = self.read_bounded_bytes(limit)?;
        String::from_utf8(bytes).map_err(|_| WireError::InvalidUtf8)
    }

    fn read_namespace(&mut self) -> Result<Vec<String>, WireError> {
        let raw_count = self.read_varint()?;
        let count = usize::try_from(raw_count).map_err(|_| WireError::FrameTooLarge {
            limit: MAX_NAMESPACE_TUPLE_LEN,
            actual: usize::MAX,
        })?;
        if count == 0 || count > MAX_NAMESPACE_TUPLE_LEN {
            return Err(WireError::ProtocolViolation(format!(
                "invalid namespace tuple length {count} (must be 1..={MAX_NAMESPACE_TUPLE_LEN})"
            )));
        }
        let mut parts = Vec::with_capacity(count);
        for idx in 0..count {
            let seg = self.read_bounded_string(MAX_NAMESPACE_PART_BYTES)?;
            if idx == 0 && seg.starts_with('.') {
                return Err(WireError::ProtocolViolation(
                    "namespaces beginning with '.' (0x2e) are reserved by MOQT".to_owned(),
                ));
            }
            parts.push(seg);
        }
        Ok(parts)
    }

    fn read_params(&mut self) -> Result<Vec<(u64, Vec<u8>)>, WireError> {
        let raw_count = self.read_varint()?;
        let count = usize::try_from(raw_count).map_err(|_| WireError::FrameTooLarge {
            limit: MAX_PARAMS,
            actual: usize::MAX,
        })?;
        if count > MAX_PARAMS {
            return Err(WireError::FrameTooLarge {
                limit: MAX_PARAMS,
                actual: count,
            });
        }
        let mut params = Vec::with_capacity(count);
        for _ in 0..count {
            let key = self.read_varint()?;
            let val = self.read_bounded_bytes(MAX_PARAM_VALUE_BYTES)?;
            params.push((key, val));
        }
        Ok(params)
    }
}

fn write_bounded_bytes(bytes: &[u8], limit: usize, out: &mut Vec<u8>) -> Result<(), WireError> {
    if bytes.len() > limit {
        return Err(WireError::FrameTooLarge {
            limit,
            actual: bytes.len(),
        });
    }
    encode_varint(bytes.len() as u64, out)?;
    out.extend_from_slice(bytes);
    Ok(())
}

fn write_namespace(ns: &[String], out: &mut Vec<u8>) -> Result<(), WireError> {
    if ns.is_empty() || ns.len() > MAX_NAMESPACE_TUPLE_LEN {
        return Err(WireError::ProtocolViolation(
            "namespace tuple length must be in 1..=16".to_owned(),
        ));
    }
    if ns[0].starts_with('.') {
        return Err(WireError::ProtocolViolation(
            "namespaces beginning with '.' are reserved".to_owned(),
        ));
    }
    encode_varint(ns.len() as u64, out)?;
    for seg in ns {
        write_bounded_bytes(seg.as_bytes(), MAX_NAMESPACE_PART_BYTES, out)?;
    }
    Ok(())
}

fn write_params(params: &[(u64, Vec<u8>)], out: &mut Vec<u8>) -> Result<(), WireError> {
    if params.len() > MAX_PARAMS {
        return Err(WireError::FrameTooLarge {
            limit: MAX_PARAMS,
            actual: params.len(),
        });
    }
    encode_varint(params.len() as u64, out)?;
    for (k, v) in params {
        encode_varint(*k, out)?;
        write_bounded_bytes(v, MAX_PARAM_VALUE_BYTES, out)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Control Messages
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ControlMessage {
    ClientSetup {
        supported_versions: Vec<u64>,
        params: Vec<(u64, Vec<u8>)>,
    },
    ServerSetup {
        selected_version: u64,
        params: Vec<(u64, Vec<u8>)>,
    },
    Subscribe {
        request_id: u64,
        track_namespace: Vec<String>,
        track_name: String,
        subscriber_priority: u8,
        group_order: u8,
        forward: u8,
        filter_type: u64,
        params: Vec<(u64, Vec<u8>)>,
    },
    SubscribeOk {
        request_id: u64,
        track_alias: u64,
        expires_ms: u64,
        group_order: u8,
        content_exists: bool,
        largest_location: Option<(u64, u64)>,
        params: Vec<(u64, Vec<u8>)>,
    },
    SubscribeError {
        request_id: u64,
        error_code: u64,
        reason: String,
    },
    Unsubscribe {
        request_id: u64,
    },
    PublishDone {
        request_id: u64,
        reason: PublishDoneReason,
        stream_count: u64,
        detail: String,
    },
    PublishNamespace {
        request_id: u64,
        track_namespace: Vec<String>,
        params: Vec<(u64, Vec<u8>)>,
    },
    PublishNamespaceOk {
        request_id: u64,
    },
    PublishNamespaceError {
        request_id: u64,
        error_code: u64,
        reason: String,
    },
    PublishNamespaceDone {
        track_namespace: Vec<String>,
    },
    Fetch {
        request_id: u64,
        subscriber_priority: u8,
        group_order: u8,
        track_namespace: Vec<String>,
        track_name: String,
        start_group: u64,
        start_object: u64,
        end_group: u64,
        end_object: u64,
        params: Vec<(u64, Vec<u8>)>,
    },
    FetchOk {
        request_id: u64,
        group_order: u8,
        end_of_track: bool,
        end_group: u64,
        end_object: u64,
        params: Vec<(u64, Vec<u8>)>,
    },
    FetchError {
        request_id: u64,
        error_code: u64,
        reason: String,
    },
    Publish {
        request_id: u64,
        track_namespace: Vec<String>,
        track_name: String,
        track_alias: u64,
        group_order: u8,
        forward: u8,
        params: Vec<(u64, Vec<u8>)>,
    },
    PublishOk {
        request_id: u64,
        forward: u8,
        subscriber_priority: u8,
        group_order: u8,
        filter_type: u64,
        params: Vec<(u64, Vec<u8>)>,
    },
    PublishError {
        request_id: u64,
        error_code: u64,
        reason: String,
    },
    Goaway {
        new_session_uri: String,
    },
}

pub fn encode_control_frame(
    msg: &ControlMessage,
    profile: MoqtWireProfile,
) -> Result<Vec<u8>, WireError> {
    let mut body = Vec::new();
    let msg_type = match msg {
        ControlMessage::ClientSetup {
            supported_versions,
            params,
        } => {
            if supported_versions.is_empty() || supported_versions.len() > MAX_SUPPORTED_VERSIONS {
                return Err(WireError::ProtocolViolation(
                    "invalid supported_versions count".to_owned(),
                ));
            }
            encode_varint(supported_versions.len() as u64, &mut body)?;
            for &v in supported_versions {
                encode_varint(v, &mut body)?;
            }
            write_params(params, &mut body)?;
            MSG_CLIENT_SETUP
        }
        ControlMessage::ServerSetup {
            selected_version,
            params,
        } => {
            encode_varint(*selected_version, &mut body)?;
            write_params(params, &mut body)?;
            MSG_SERVER_SETUP
        }
        ControlMessage::Subscribe {
            request_id,
            track_namespace,
            track_name,
            subscriber_priority,
            group_order,
            forward,
            filter_type,
            params,
        } => {
            encode_varint(*request_id, &mut body)?;
            write_namespace(track_namespace, &mut body)?;
            write_bounded_bytes(track_name.as_bytes(), MAX_TRACK_NAME_BYTES, &mut body)?;
            body.push(*subscriber_priority);
            body.push(*group_order);
            body.push(*forward);
            encode_varint(*filter_type, &mut body)?;
            write_params(params, &mut body)?;
            MSG_SUBSCRIBE
        }
        ControlMessage::SubscribeOk {
            request_id,
            track_alias,
            expires_ms,
            group_order,
            content_exists,
            largest_location,
            params,
        } => {
            encode_varint(*request_id, &mut body)?;
            encode_varint(*track_alias, &mut body)?;
            encode_varint(*expires_ms, &mut body)?;
            body.push(*group_order);
            if *content_exists {
                body.push(1);
                let (g, o) = largest_location.unwrap_or((0, 0));
                encode_varint(g, &mut body)?;
                encode_varint(o, &mut body)?;
            } else {
                body.push(0);
            }
            write_params(params, &mut body)?;
            MSG_SUBSCRIBE_OK
        }
        ControlMessage::SubscribeError {
            request_id,
            error_code,
            reason,
        } => {
            encode_varint(*request_id, &mut body)?;
            encode_varint(*error_code, &mut body)?;
            write_bounded_bytes(reason.as_bytes(), MAX_REASON_BYTES, &mut body)?;
            MSG_SUBSCRIBE_ERROR
        }
        ControlMessage::Unsubscribe { request_id } => {
            encode_varint(*request_id, &mut body)?;
            MSG_UNSUBSCRIBE
        }
        ControlMessage::PublishDone {
            request_id,
            reason,
            stream_count,
            detail,
        } => {
            encode_varint(*request_id, &mut body)?;
            encode_varint(reason.to_wire(profile), &mut body)?;
            encode_varint(*stream_count, &mut body)?;
            write_bounded_bytes(detail.as_bytes(), MAX_REASON_BYTES, &mut body)?;
            MSG_PUBLISH_DONE
        }
        ControlMessage::PublishNamespace {
            request_id,
            track_namespace,
            params,
        } => {
            encode_varint(*request_id, &mut body)?;
            write_namespace(track_namespace, &mut body)?;
            write_params(params, &mut body)?;
            MSG_PUBLISH_NAMESPACE
        }
        ControlMessage::PublishNamespaceOk { request_id } => {
            encode_varint(*request_id, &mut body)?;
            MSG_PUBLISH_NAMESPACE_OK
        }
        ControlMessage::PublishNamespaceError {
            request_id,
            error_code,
            reason,
        } => {
            encode_varint(*request_id, &mut body)?;
            encode_varint(*error_code, &mut body)?;
            write_bounded_bytes(reason.as_bytes(), MAX_REASON_BYTES, &mut body)?;
            MSG_PUBLISH_NAMESPACE_ERROR
        }
        ControlMessage::PublishNamespaceDone { track_namespace } => {
            write_namespace(track_namespace, &mut body)?;
            MSG_PUBLISH_NAMESPACE_DONE
        }
        ControlMessage::Fetch {
            request_id,
            subscriber_priority,
            group_order,
            track_namespace,
            track_name,
            start_group,
            start_object,
            end_group,
            end_object,
            params,
        } => {
            encode_varint(*request_id, &mut body)?;
            body.push(*subscriber_priority);
            body.push(*group_order);
            write_namespace(track_namespace, &mut body)?;
            write_bounded_bytes(track_name.as_bytes(), MAX_TRACK_NAME_BYTES, &mut body)?;
            encode_varint(*start_group, &mut body)?;
            encode_varint(*start_object, &mut body)?;
            encode_varint(*end_group, &mut body)?;
            encode_varint(*end_object, &mut body)?;
            write_params(params, &mut body)?;
            MSG_FETCH
        }
        ControlMessage::FetchOk {
            request_id,
            group_order,
            end_of_track,
            end_group,
            end_object,
            params,
        } => {
            encode_varint(*request_id, &mut body)?;
            body.push(*group_order);
            body.push(u8::from(*end_of_track));
            encode_varint(*end_group, &mut body)?;
            encode_varint(*end_object, &mut body)?;
            write_params(params, &mut body)?;
            MSG_FETCH_OK
        }
        ControlMessage::FetchError {
            request_id,
            error_code,
            reason,
        } => {
            encode_varint(*request_id, &mut body)?;
            encode_varint(*error_code, &mut body)?;
            write_bounded_bytes(reason.as_bytes(), MAX_REASON_BYTES, &mut body)?;
            MSG_FETCH_ERROR
        }
        ControlMessage::Publish {
            request_id,
            track_namespace,
            track_name,
            track_alias,
            group_order,
            forward,
            params,
        } => {
            encode_varint(*request_id, &mut body)?;
            write_namespace(track_namespace, &mut body)?;
            write_bounded_bytes(track_name.as_bytes(), MAX_TRACK_NAME_BYTES, &mut body)?;
            encode_varint(*track_alias, &mut body)?;
            body.push(*group_order);
            body.push(*forward);
            write_params(params, &mut body)?;
            MSG_PUBLISH
        }
        ControlMessage::PublishOk {
            request_id,
            forward,
            subscriber_priority,
            group_order,
            filter_type,
            params,
        } => {
            encode_varint(*request_id, &mut body)?;
            body.push(*forward);
            body.push(*subscriber_priority);
            body.push(*group_order);
            encode_varint(*filter_type, &mut body)?;
            write_params(params, &mut body)?;
            MSG_PUBLISH_OK
        }
        ControlMessage::PublishError {
            request_id,
            error_code,
            reason,
        } => {
            encode_varint(*request_id, &mut body)?;
            encode_varint(*error_code, &mut body)?;
            write_bounded_bytes(reason.as_bytes(), MAX_REASON_BYTES, &mut body)?;
            MSG_PUBLISH_ERROR
        }
        ControlMessage::Goaway { new_session_uri } => {
            write_bounded_bytes(new_session_uri.as_bytes(), MAX_REASON_BYTES, &mut body)?;
            MSG_GOAWAY
        }
    };

    if body.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(WireError::FrameTooLarge {
            limit: MAX_CONTROL_FRAME_BYTES,
            actual: body.len(),
        });
    }
    let mut frame = Vec::with_capacity(10 + body.len());
    encode_varint(msg_type, &mut frame)?;
    frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

pub async fn write_control_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &ControlMessage,
    profile: MoqtWireProfile,
) -> Result<(), WireError> {
    let bytes = encode_control_frame(msg, profile)?;
    writer.write_all(&bytes).await?;
    Ok(())
}

pub async fn read_control_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    profile: MoqtWireProfile,
) -> Result<Option<ControlMessage>, WireError> {
    let Some(msg_type) = read_varint(reader).await? else {
        return Ok(None);
    };
    let mut len_bytes = [0u8; 2];
    reader.read_exact(&mut len_bytes).await?;
    let payload_len = usize::from(u16::from_be_bytes(len_bytes));
    if payload_len > MAX_CONTROL_FRAME_BYTES {
        return Err(WireError::FrameTooLarge {
            limit: MAX_CONTROL_FRAME_BYTES,
            actual: payload_len,
        });
    }
    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut payload).await?;
    let msg = decode_control_payload(msg_type, &payload, profile)?;
    Ok(Some(msg))
}

pub fn decode_control_payload(
    msg_type: u64,
    payload: &[u8],
    profile: MoqtWireProfile,
) -> Result<ControlMessage, WireError> {
    let mut r = SliceReader::new(payload);
    let msg = match msg_type {
        MSG_CLIENT_SETUP => {
            let raw_n = r.read_varint()?;
            let n = usize::try_from(raw_n).map_err(|_| WireError::FrameTooLarge {
                limit: MAX_SUPPORTED_VERSIONS,
                actual: usize::MAX,
            })?;
            if n == 0 || n > MAX_SUPPORTED_VERSIONS {
                return Err(WireError::ProtocolViolation(format!(
                    "CLIENT_SETUP invalid version count {n}"
                )));
            }
            let mut supported_versions = Vec::with_capacity(n);
            for _ in 0..n {
                supported_versions.push(r.read_varint()?);
            }
            let params = r.read_params()?;
            ControlMessage::ClientSetup {
                supported_versions,
                params,
            }
        }
        MSG_SERVER_SETUP => {
            let selected_version = r.read_varint()?;
            let params = r.read_params()?;
            ControlMessage::ServerSetup {
                selected_version,
                params,
            }
        }
        MSG_SUBSCRIBE => {
            let request_id = r.read_varint()?;
            let track_namespace = r.read_namespace()?;
            let track_name = r.read_bounded_string(MAX_TRACK_NAME_BYTES)?;
            let subscriber_priority = r.read_u8()?;
            let group_order = r.read_u8()?;
            let forward = r.read_u8()?;
            let filter_type = r.read_varint()?;
            let params = r.read_params()?;
            ControlMessage::Subscribe {
                request_id,
                track_namespace,
                track_name,
                subscriber_priority,
                group_order,
                forward,
                filter_type,
                params,
            }
        }
        MSG_SUBSCRIBE_OK => {
            let request_id = r.read_varint()?;
            let track_alias = r.read_varint()?;
            let expires_ms = r.read_varint()?;
            let group_order = r.read_u8()?;
            let content_exists_b = r.read_u8()?;
            let (content_exists, largest_location) = match content_exists_b {
                0 => (false, None),
                1 => (true, Some((r.read_varint()?, r.read_varint()?))),
                other => {
                    return Err(WireError::ProtocolViolation(format!(
                        "invalid content_exists byte {other}"
                    )));
                }
            };
            let params = r.read_params()?;
            ControlMessage::SubscribeOk {
                request_id,
                track_alias,
                expires_ms,
                group_order,
                content_exists,
                largest_location,
                params,
            }
        }
        MSG_SUBSCRIBE_ERROR => ControlMessage::SubscribeError {
            request_id: r.read_varint()?,
            error_code: r.read_varint()?,
            reason: r.read_bounded_string(MAX_REASON_BYTES)?,
        },
        MSG_UNSUBSCRIBE => ControlMessage::Unsubscribe {
            request_id: r.read_varint()?,
        },
        MSG_PUBLISH_DONE => {
            let request_id = r.read_varint()?;
            let status_raw = r.read_varint()?;
            let stream_count = r.read_varint()?;
            let detail = r.read_bounded_string(MAX_REASON_BYTES)?;
            ControlMessage::PublishDone {
                request_id,
                reason: PublishDoneReason::from_wire(status_raw, profile),
                stream_count,
                detail,
            }
        }
        MSG_PUBLISH_NAMESPACE => ControlMessage::PublishNamespace {
            request_id: r.read_varint()?,
            track_namespace: r.read_namespace()?,
            params: r.read_params()?,
        },
        MSG_PUBLISH_NAMESPACE_OK => ControlMessage::PublishNamespaceOk {
            request_id: r.read_varint()?,
        },
        MSG_PUBLISH_NAMESPACE_ERROR => ControlMessage::PublishNamespaceError {
            request_id: r.read_varint()?,
            error_code: r.read_varint()?,
            reason: r.read_bounded_string(MAX_REASON_BYTES)?,
        },
        MSG_PUBLISH_NAMESPACE_DONE => ControlMessage::PublishNamespaceDone {
            track_namespace: r.read_namespace()?,
        },
        MSG_FETCH => ControlMessage::Fetch {
            request_id: r.read_varint()?,
            subscriber_priority: r.read_u8()?,
            group_order: r.read_u8()?,
            track_namespace: r.read_namespace()?,
            track_name: r.read_bounded_string(MAX_TRACK_NAME_BYTES)?,
            start_group: r.read_varint()?,
            start_object: r.read_varint()?,
            end_group: r.read_varint()?,
            end_object: r.read_varint()?,
            params: r.read_params()?,
        },
        MSG_FETCH_OK => {
            let request_id = r.read_varint()?;
            let group_order = r.read_u8()?;
            let eot = r.read_u8()? != 0;
            let end_group = r.read_varint()?;
            let end_object = r.read_varint()?;
            let params = r.read_params()?;
            ControlMessage::FetchOk {
                request_id,
                group_order,
                end_of_track: eot,
                end_group,
                end_object,
                params,
            }
        }
        MSG_FETCH_ERROR => ControlMessage::FetchError {
            request_id: r.read_varint()?,
            error_code: r.read_varint()?,
            reason: r.read_bounded_string(MAX_REASON_BYTES)?,
        },
        MSG_PUBLISH => ControlMessage::Publish {
            request_id: r.read_varint()?,
            track_namespace: r.read_namespace()?,
            track_name: r.read_bounded_string(MAX_TRACK_NAME_BYTES)?,
            track_alias: r.read_varint()?,
            group_order: r.read_u8()?,
            forward: r.read_u8()?,
            params: r.read_params()?,
        },
        MSG_PUBLISH_OK => ControlMessage::PublishOk {
            request_id: r.read_varint()?,
            forward: r.read_u8()?,
            subscriber_priority: r.read_u8()?,
            group_order: r.read_u8()?,
            filter_type: r.read_varint()?,
            params: r.read_params()?,
        },
        MSG_PUBLISH_ERROR => ControlMessage::PublishError {
            request_id: r.read_varint()?,
            error_code: r.read_varint()?,
            reason: r.read_bounded_string(MAX_REASON_BYTES)?,
        },
        MSG_GOAWAY => ControlMessage::Goaway {
            new_session_uri: r.read_bounded_string(MAX_REASON_BYTES)?,
        },
        other => {
            return Err(WireError::ProtocolViolation(format!(
                "unknown MOQT control message type 0x{other:x}"
            )));
        }
    };
    if r.remaining() != 0 {
        return Err(WireError::ProtocolViolation(format!(
            "trailing {} unparsed bytes in MOQT control frame 0x{msg_type:x}",
            r.remaining()
        )));
    }
    Ok(msg)
}

// ---------------------------------------------------------------------------
// Unidirectional Data Streams (`SUBGROUP_HEADER` & `FETCH_HEADER`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubgroupHeader {
    pub track_alias: u64,
    pub group_id: u64,
    pub subgroup_id: u64,
    pub publisher_priority: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubgroupObject {
    pub object_id: u64,
    pub status: u64,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FetchHeader {
    pub request_id: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FetchObject {
    pub group_id: u64,
    pub subgroup_id: u64,
    pub object_id: u64,
    pub publisher_priority: u8,
    pub status: u64,
    pub payload: Vec<u8>,
}

pub async fn write_subgroup_header<W: AsyncWrite + Unpin>(
    writer: &mut W,
    hdr: &SubgroupHeader,
) -> Result<(), WireError> {
    let mut buf = Vec::with_capacity(32);
    if hdr.subgroup_id == 0 {
        encode_varint(STREAM_TYPE_SUBGROUP_ZERO, &mut buf)?;
        encode_varint(hdr.track_alias, &mut buf)?;
        encode_varint(hdr.group_id, &mut buf)?;
        buf.push(hdr.publisher_priority);
    } else {
        encode_varint(STREAM_TYPE_SUBGROUP_EXPLICIT, &mut buf)?;
        encode_varint(hdr.track_alias, &mut buf)?;
        encode_varint(hdr.group_id, &mut buf)?;
        encode_varint(hdr.subgroup_id, &mut buf)?;
        buf.push(hdr.publisher_priority);
    }
    writer.write_all(&buf).await?;
    Ok(())
}

pub async fn read_subgroup_header_after_type<R: AsyncRead + Unpin>(
    reader: &mut R,
    stream_type: u64,
) -> Result<SubgroupHeader, WireError> {
    let track_alias = read_varint(reader).await?.ok_or(WireError::UnexpectedEof)?;
    let group_id = read_varint(reader).await?.ok_or(WireError::UnexpectedEof)?;
    let subgroup_id = match stream_type {
        STREAM_TYPE_SUBGROUP_ZERO => 0,
        STREAM_TYPE_SUBGROUP_EXPLICIT => {
            read_varint(reader).await?.ok_or(WireError::UnexpectedEof)?
        }
        other => {
            return Err(WireError::ProtocolViolation(format!(
                "unsupported subgroup stream type 0x{other:x}"
            )));
        }
    };
    let mut prio = [0u8; 1];
    reader.read_exact(&mut prio).await?;
    Ok(SubgroupHeader {
        track_alias,
        group_id,
        subgroup_id,
        publisher_priority: prio[0],
    })
}

pub async fn write_subgroup_object<W: AsyncWrite + Unpin>(
    writer: &mut W,
    obj_id_delta: u64,
    status: u64,
    payload: &[u8],
    max_object_bytes: usize,
) -> Result<(), WireError> {
    if payload.len() > max_object_bytes {
        return Err(WireError::FrameTooLarge {
            limit: max_object_bytes,
            actual: payload.len(),
        });
    }
    let mut hdr = Vec::with_capacity(24);
    encode_varint(obj_id_delta, &mut hdr)?;
    encode_varint(payload.len() as u64, &mut hdr)?;
    if payload.is_empty() {
        encode_varint(status, &mut hdr)?;
    }
    writer.write_all(&hdr).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    Ok(())
}

pub async fn read_subgroup_object<R: AsyncRead + Unpin>(
    reader: &mut R,
    prev_object_id: Option<u64>,
    max_object_bytes: usize,
) -> Result<Option<SubgroupObject>, WireError> {
    let Some(delta) = read_varint(reader).await? else {
        return Ok(None);
    };
    let object_id = match prev_object_id {
        None => delta,
        Some(prev) => prev
            .checked_add(delta)
            .and_then(|v| v.checked_add(1))
            .filter(|&v| v <= MAX_VARINT)
            .ok_or(WireError::VarintOverflow)?,
    };
    let raw_len = read_varint(reader).await?.ok_or(WireError::UnexpectedEof)?;
    let payload_len = usize::try_from(raw_len).map_err(|_| WireError::FrameTooLarge {
        limit: max_object_bytes,
        actual: usize::MAX,
    })?;
    if payload_len > max_object_bytes {
        return Err(WireError::FrameTooLarge {
            limit: max_object_bytes,
            actual: payload_len,
        });
    }
    if payload_len == 0 {
        let status = read_varint(reader).await?.ok_or(WireError::UnexpectedEof)?;
        Ok(Some(SubgroupObject {
            object_id,
            status,
            payload: Vec::new(),
        }))
    } else {
        let mut payload = vec![0u8; payload_len];
        reader.read_exact(&mut payload).await?;
        Ok(Some(SubgroupObject {
            object_id,
            status: OBJ_STATUS_NORMAL,
            payload,
        }))
    }
}

pub async fn write_fetch_header<W: AsyncWrite + Unpin>(
    writer: &mut W,
    hdr: &FetchHeader,
) -> Result<(), WireError> {
    let mut buf = Vec::with_capacity(16);
    encode_varint(STREAM_TYPE_FETCH_HEADER, &mut buf)?;
    encode_varint(hdr.request_id, &mut buf)?;
    writer.write_all(&buf).await?;
    Ok(())
}

pub async fn write_fetch_object<W: AsyncWrite + Unpin>(
    writer: &mut W,
    obj: &FetchObject,
    max_object_bytes: usize,
) -> Result<(), WireError> {
    if obj.payload.len() > max_object_bytes {
        return Err(WireError::FrameTooLarge {
            limit: max_object_bytes,
            actual: obj.payload.len(),
        });
    }
    let mut hdr = Vec::with_capacity(40);
    encode_varint(obj.group_id, &mut hdr)?;
    encode_varint(obj.subgroup_id, &mut hdr)?;
    encode_varint(obj.object_id, &mut hdr)?;
    hdr.push(obj.publisher_priority);
    encode_varint(obj.payload.len() as u64, &mut hdr)?;
    if obj.payload.is_empty() {
        encode_varint(obj.status, &mut hdr)?;
    }
    writer.write_all(&hdr).await?;
    if !obj.payload.is_empty() {
        writer.write_all(&obj.payload).await?;
    }
    Ok(())
}

pub async fn read_fetch_object<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_object_bytes: usize,
) -> Result<Option<FetchObject>, WireError> {
    let Some(group_id) = read_varint(reader).await? else {
        return Ok(None);
    };
    let subgroup_id = read_varint(reader).await?.ok_or(WireError::UnexpectedEof)?;
    let object_id = read_varint(reader).await?.ok_or(WireError::UnexpectedEof)?;
    let mut prio = [0u8; 1];
    reader.read_exact(&mut prio).await?;
    let raw_len = read_varint(reader).await?.ok_or(WireError::UnexpectedEof)?;
    let payload_len = usize::try_from(raw_len).map_err(|_| WireError::FrameTooLarge {
        limit: max_object_bytes,
        actual: usize::MAX,
    })?;
    if payload_len > max_object_bytes {
        return Err(WireError::FrameTooLarge {
            limit: max_object_bytes,
            actual: payload_len,
        });
    }
    if payload_len == 0 {
        let status = read_varint(reader).await?.ok_or(WireError::UnexpectedEof)?;
        Ok(Some(FetchObject {
            group_id,
            subgroup_id,
            object_id,
            publisher_priority: prio[0],
            status,
            payload: Vec::new(),
        }))
    } else {
        let mut payload = vec![0u8; payload_len];
        reader.read_exact(&mut payload).await?;
        Ok(Some(FetchObject {
            group_id,
            subgroup_id,
            object_id,
            publisher_priority: prio[0],
            status: OBJ_STATUS_NORMAL,
            payload,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip_and_overflow_rejection() {
        for &v in &[
            0u64,
            1,
            63,
            64,
            16_383,
            16_384,
            1_073_741_823,
            1_073_741_824,
            MAX_VARINT,
        ] {
            let mut buf = Vec::new();
            encode_varint(v, &mut buf).unwrap();
            let (dec, n) = decode_varint(&buf).unwrap();
            assert_eq!(dec, v);
            assert_eq!(n, buf.len());
        }
        let mut buf = Vec::new();
        assert!(matches!(
            encode_varint(MAX_VARINT + 1, &mut buf),
            Err(WireError::VarintOverflow)
        ));
    }

    #[test]
    fn draft14_and_draft22_publish_done_swap_is_explicitly_separated() {
        assert_eq!(
            PublishDoneReason::Expired.to_wire(MoqtWireProfile::Draft14),
            0x05
        );
        assert_eq!(
            PublishDoneReason::TooFarBehind.to_wire(MoqtWireProfile::Draft14),
            0x06
        );
        assert_eq!(
            PublishDoneReason::TooFarBehind.to_wire(MoqtWireProfile::Draft22),
            0x05
        );
        assert_eq!(
            PublishDoneReason::Expired.to_wire(MoqtWireProfile::Draft22),
            0x06
        );
    }

    #[tokio::test]
    async fn oversized_100mb_fake_object_length_rejected_without_allocation() {
        let mut wire = Vec::new();
        encode_varint(0, &mut wire).unwrap(); // object_id_delta = 0
        encode_varint(100 * 1024 * 1024, &mut wire).unwrap(); // 100 MiB fake length
        let mut cursor = std::io::Cursor::new(wire);
        let err = read_subgroup_object(&mut cursor, None, MAX_OBJECT_BYTES).await;
        assert!(matches!(err, Err(WireError::FrameTooLarge { .. })));
    }

    #[test]
    fn dot_prefixed_namespace_rejected() {
        let msg = ControlMessage::Subscribe {
            request_id: 1,
            track_namespace: vec![".reserved".to_owned()],
            track_name: "catalog".to_owned(),
            subscriber_priority: 10,
            group_order: 1,
            forward: 1,
            filter_type: FILTER_LATEST_OBJECT,
            params: Vec::new(),
        };
        assert!(matches!(
            encode_control_frame(&msg, MoqtWireProfile::Draft14),
            Err(WireError::ProtocolViolation(_))
        ));
    }
}
