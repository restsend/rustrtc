use super::record::ProtocolVersion;
use super::{Result, bail};
use crate::prelude::*;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use core::convert::TryFrom;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeType {
    HelloRequest = 0,
    ClientHello = 1,
    ServerHello = 2,
    HelloVerifyRequest = 3,
    Certificate = 11,
    ServerKeyExchange = 12,
    CertificateRequest = 13,
    ServerHelloDone = 14,
    CertificateVerify = 15,
    ClientKeyExchange = 16,
    Finished = 20,
}

impl TryFrom<u8> for HandshakeType {
    type Error = crate::errors::RtcError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(HandshakeType::HelloRequest),
            1 => Ok(HandshakeType::ClientHello),
            2 => Ok(HandshakeType::ServerHello),
            3 => Ok(HandshakeType::HelloVerifyRequest),
            11 => Ok(HandshakeType::Certificate),
            12 => Ok(HandshakeType::ServerKeyExchange),
            13 => Ok(HandshakeType::CertificateRequest),
            14 => Ok(HandshakeType::ServerHelloDone),
            15 => Ok(HandshakeType::CertificateVerify),
            16 => Ok(HandshakeType::ClientKeyExchange),
            20 => Ok(HandshakeType::Finished),
            _ => bail!("Invalid HandshakeType: {}", value),
        }
    }
}

#[derive(Debug, Clone)]
pub struct HandshakeMessage {
    pub msg_type: HandshakeType,
    pub total_length: u32,
    pub message_seq: u16,
    pub fragment_offset: u32, // 24-bit
    pub fragment_length: u32, // 24-bit
    pub body: Bytes,
}

impl HandshakeMessage {
    pub const HEADER_SIZE: usize = 12;

    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u8(self.msg_type as u8);

        // Length (24-bit) — RFC 6347 §4.2.2: total length of the whole
        // handshake message, NOT the fragment length. For non-fragmented
        // messages total_length == body.len(), so existing behavior is
        // unchanged; fragmented messages now encode a spec-compliant header.
        let len = self.total_length;
        buf.put_u8((len >> 16) as u8);
        buf.put_u8((len >> 8) as u8);
        buf.put_u8(len as u8);

        buf.put_u16(self.message_seq);

        buf.put_u8((self.fragment_offset >> 16) as u8);
        buf.put_u8((self.fragment_offset >> 8) as u8);
        buf.put_u8(self.fragment_offset as u8);

        buf.put_u8((self.fragment_length >> 16) as u8);
        buf.put_u8((self.fragment_length >> 8) as u8);
        buf.put_u8(self.fragment_length as u8);

        buf.put_slice(&self.body);
    }

    pub fn decode(buf: &mut Bytes) -> Result<Option<Self>> {
        if buf.len() < Self::HEADER_SIZE {
            return Ok(None);
        }

        let msg_type = HandshakeType::try_from(buf[0])?;

        let total_length = u32::from_be_bytes([0, buf[1], buf[2], buf[3]]);
        let message_seq = u16::from_be_bytes([buf[4], buf[5]]);
        let fragment_offset = u32::from_be_bytes([0, buf[6], buf[7], buf[8]]);
        let fragment_length = u32::from_be_bytes([0, buf[9], buf[10], buf[11]]);

        if buf.len() < Self::HEADER_SIZE + fragment_length as usize {
            return Ok(None);
        }

        buf.advance(Self::HEADER_SIZE);
        let body = buf.split_to(fragment_length as usize);

        Ok(Some(Self {
            msg_type,
            total_length,
            message_seq,
            fragment_offset,
            fragment_length,
            body,
        }))
    }
}

#[derive(Debug, Clone)]
pub struct Random {
    pub gmt_unix_time: u32,
    pub random_bytes: [u8; 28],
}

impl Default for Random {
    fn default() -> Self {
        Self::new()
    }
}

impl Random {
    pub fn new() -> Self {
        let gmt_unix_time = crate::platform::time::unix_ms().unwrap_or(0) as u32;

        let mut random_bytes = [0u8; 28];
        crate::platform::rng::fill(&mut random_bytes);

        Self {
            gmt_unix_time,
            random_bytes,
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u32(self.gmt_unix_time);
        buf.put_slice(&self.random_bytes);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = BytesMut::new();
        self.encode(&mut buf);
        buf.to_vec()
    }
}

#[derive(Debug, Clone)]
pub struct ClientHello {
    pub version: ProtocolVersion,
    pub random: Random,
    pub session_id: Vec<u8>,
    pub cookie: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    pub compression_methods: Vec<u8>,
    pub extensions: Vec<u8>,
}

impl ClientHello {
    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u8(self.version.major);
        buf.put_u8(self.version.minor);

        self.random.encode(buf);

        buf.put_u8(self.session_id.len() as u8);
        buf.put_slice(&self.session_id);

        buf.put_u8(self.cookie.len() as u8);
        buf.put_slice(&self.cookie);

        buf.put_u16((self.cipher_suites.len() * 2) as u16);
        for suite in &self.cipher_suites {
            buf.put_u16(*suite);
        }

        buf.put_u8(self.compression_methods.len() as u8);
        buf.put_slice(&self.compression_methods);

        if !self.extensions.is_empty() {
            buf.put_u16(self.extensions.len() as u16);
            buf.put_slice(&self.extensions);
        }
    }

    pub fn decode(buf: &mut Bytes) -> Result<Self> {
        if buf.len() < 34 {
            // Version(2) + Random(32)
            bail!("ClientHello too short");
        }

        let major = buf.get_u8();
        let minor = buf.get_u8();
        let version = ProtocolVersion { major, minor };

        let gmt_unix_time = buf.get_u32();
        let mut random_bytes = [0u8; 28];
        buf.copy_to_slice(&mut random_bytes);
        let random = Random {
            gmt_unix_time,
            random_bytes,
        };

        let session_id_len = buf.get_u8() as usize;
        if buf.len() < session_id_len {
            bail!("ClientHello too short for session_id");
        }
        let session_id = buf.split_to(session_id_len).to_vec();

        if buf.is_empty() {
            bail!("ClientHello too short for cookie length");
        }
        let cookie_len = buf.get_u8() as usize;
        if buf.len() < cookie_len {
            bail!("ClientHello too short for cookie");
        }
        let cookie = buf.split_to(cookie_len).to_vec();

        if buf.len() < 2 {
            bail!("ClientHello too short for cipher suites length");
        }
        let cipher_suites_len = buf.get_u16() as usize;
        if buf.len() < cipher_suites_len {
            bail!("ClientHello too short for cipher suites");
        }
        let mut cipher_suites = Vec::new();
        let mut cs_buf = buf.split_to(cipher_suites_len);
        while cs_buf.len() >= 2 {
            cipher_suites.push(cs_buf.get_u16());
        }

        if buf.is_empty() {
            bail!("ClientHello too short for compression methods length");
        }
        let compression_methods_len = buf.get_u8() as usize;
        if buf.len() < compression_methods_len {
            bail!("ClientHello too short for compression methods");
        }
        let compression_methods = buf.split_to(compression_methods_len).to_vec();

        let extensions = if buf.len() >= 2 {
            let ext_len = buf.get_u16() as usize;
            if buf.len() < ext_len {
                bail!("ClientHello too short for extensions");
            }
            buf.split_to(ext_len).to_vec()
        } else {
            vec![]
        };

        Ok(Self {
            version,
            random,
            session_id,
            cookie,
            cipher_suites,
            compression_methods,
            extensions,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ServerHello {
    pub version: ProtocolVersion,
    pub random: Random,
    pub session_id: Vec<u8>,
    pub cipher_suite: u16,
    pub compression_method: u8,
    pub extensions: Vec<u8>,
}

impl ServerHello {
    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u8(self.version.major);
        buf.put_u8(self.version.minor);

        self.random.encode(buf);

        buf.put_u8(self.session_id.len() as u8);
        buf.put_slice(&self.session_id);

        buf.put_u16(self.cipher_suite);
        buf.put_u8(self.compression_method);

        if !self.extensions.is_empty() {
            buf.put_u16(self.extensions.len() as u16);
            buf.put_slice(&self.extensions);
        }
    }

    pub fn decode(buf: &mut Bytes) -> Result<Self> {
        if buf.len() < 34 {
            // Version(2) + Random(32)
            bail!("ServerHello too short");
        }

        let major = buf.get_u8();
        let minor = buf.get_u8();
        let version = ProtocolVersion { major, minor };

        let gmt_unix_time = buf.get_u32();
        let mut random_bytes = [0u8; 28];
        buf.copy_to_slice(&mut random_bytes);
        let random = Random {
            gmt_unix_time,
            random_bytes,
        };

        let session_id_len = buf.get_u8() as usize;
        if buf.len() < session_id_len {
            bail!("ServerHello too short for session_id");
        }
        let session_id = buf.split_to(session_id_len).to_vec();

        if buf.len() < 3 {
            bail!("ServerHello too short for cipher suite and compression");
        }
        let cipher_suite = buf.get_u16();
        let compression_method = buf.get_u8();

        let extensions = if buf.len() >= 2 {
            let ext_len = buf.get_u16() as usize;
            if buf.len() < ext_len {
                bail!("ServerHello too short for extensions");
            }
            buf.split_to(ext_len).to_vec()
        } else {
            vec![]
        };

        Ok(Self {
            version,
            random,
            session_id,
            cipher_suite,
            compression_method,
            extensions,
        })
    }
}

#[derive(Debug, Clone)]
pub struct HelloVerifyRequest {
    pub version: ProtocolVersion,
    pub cookie: Vec<u8>,
}

impl HelloVerifyRequest {
    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u8(self.version.major);
        buf.put_u8(self.version.minor);
        buf.put_u8(self.cookie.len() as u8);
        buf.put_slice(&self.cookie);
    }

    pub fn decode(buf: &mut Bytes) -> Result<Self> {
        if buf.len() < 3 {
            bail!("HelloVerifyRequest too short");
        }
        let major = buf.get_u8();
        let minor = buf.get_u8();
        let version = ProtocolVersion { major, minor };

        let cookie_len = buf.get_u8() as usize;
        if buf.len() < cookie_len {
            bail!("HelloVerifyRequest too short for cookie");
        }
        let cookie = buf.split_to(cookie_len).to_vec();

        Ok(Self { version, cookie })
    }
}

#[derive(Debug, Clone)]
pub struct ServerHelloDone {}

impl ServerHelloDone {
    pub fn encode(&self, _buf: &mut BytesMut) {
        // Empty body
    }
}

/// RFC 5246 §7.4.4 / RFC 8422 §5.5 ClientCertificateType values.
pub const CLIENT_CERT_TYPE_RSA_SIGN: u8 = 1;
pub const CLIENT_CERT_TYPE_ECDSA_SIGN: u8 = 64;

/// RFC 5246 §7.4.1.4.1 HashAlgorithm / SignatureAlgorithm values.
pub const HASH_ALGO_SHA256: u8 = 4;
pub const SIG_ALGO_ECDSA: u8 = 3;

/// DTLS 1.2 CertificateRequest (RFC 5246 §7.4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateRequest {
    pub certificate_types: Vec<u8>,
    pub supported_signature_algorithms: Vec<(u8, u8)>,
    pub certificate_authorities: Vec<Vec<u8>>,
}

impl CertificateRequest {
    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u8(self.certificate_types.len() as u8);
        buf.put_slice(&self.certificate_types);

        buf.put_u16((self.supported_signature_algorithms.len() * 2) as u16);
        for &(hash, sig) in &self.supported_signature_algorithms {
            buf.put_u8(hash);
            buf.put_u8(sig);
        }

        let ca_total_len: usize = self
            .certificate_authorities
            .iter()
            .map(|dn| 2 + dn.len())
            .sum();
        buf.put_u16(ca_total_len as u16);
        for dn in &self.certificate_authorities {
            buf.put_u16(dn.len() as u16);
            buf.put_slice(dn);
        }
    }

    pub fn decode(buf: &mut Bytes) -> Result<Self> {
        if buf.is_empty() {
            bail!("CertificateRequest too short for certificate_types length");
        }
        let types_len = buf.get_u8() as usize;
        if types_len == 0 || buf.len() < types_len {
            bail!("CertificateRequest invalid certificate_types length");
        }
        let certificate_types = buf.split_to(types_len).to_vec();

        if buf.len() < 2 {
            bail!("CertificateRequest too short for signature_algorithms length");
        }
        let sig_algs_len = buf.get_u16() as usize;
        if sig_algs_len < 2 || !sig_algs_len.is_multiple_of(2) || buf.len() < sig_algs_len {
            bail!("CertificateRequest invalid signature_algorithms length");
        }
        let mut sig_buf = buf.split_to(sig_algs_len);
        let mut supported_signature_algorithms = Vec::with_capacity(sig_algs_len / 2);
        while sig_buf.len() >= 2 {
            let hash = sig_buf.get_u8();
            let sig = sig_buf.get_u8();
            supported_signature_algorithms.push((hash, sig));
        }

        if buf.len() < 2 {
            bail!("CertificateRequest too short for certificate_authorities length");
        }
        let ca_len = buf.get_u16() as usize;
        if buf.len() < ca_len {
            bail!("CertificateRequest shorter than declared certificate_authorities length");
        }
        let mut ca_buf = buf.split_to(ca_len);
        let mut certificate_authorities = Vec::new();
        while !ca_buf.is_empty() {
            if ca_buf.len() < 2 {
                bail!("CertificateRequest CA entry missing length");
            }
            let dn_len = ca_buf.get_u16() as usize;
            if dn_len == 0 || ca_buf.len() < dn_len {
                bail!("CertificateRequest invalid CA entry length");
            }
            certificate_authorities.push(ca_buf.split_to(dn_len).to_vec());
        }

        Ok(Self {
            certificate_types,
            supported_signature_algorithms,
            certificate_authorities,
        })
    }
}

/// DTLS 1.2 CertificateVerify (RFC 5246 §7.4.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateVerify {
    pub hash_algo: u8,
    pub sig_algo: u8,
    pub signature: Vec<u8>,
}

impl CertificateVerify {
    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u8(self.hash_algo);
        buf.put_u8(self.sig_algo);
        buf.put_u16(self.signature.len() as u16);
        buf.put_slice(&self.signature);
    }

    pub fn decode(buf: &mut Bytes) -> Result<Self> {
        if buf.len() < 4 {
            bail!("CertificateVerify too short");
        }
        let hash_algo = buf.get_u8();
        let sig_algo = buf.get_u8();
        let sig_len = buf.get_u16() as usize;
        if buf.len() < sig_len {
            bail!("CertificateVerify shorter than declared signature length");
        }
        let signature = buf.split_to(sig_len).to_vec();
        Ok(Self {
            hash_algo,
            sig_algo,
            signature,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ServerKeyExchange {
    pub curve_type: u8,
    pub named_curve: u16,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

impl ServerKeyExchange {
    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u8(self.curve_type);
        buf.put_u16(self.named_curve);
        buf.put_u8(self.public_key.len() as u8);
        buf.put_slice(&self.public_key);

        // Signature and Hash Algorithm
        // SHA256
        buf.put_u8(4);
        // ECDSA
        buf.put_u8(3);

        buf.put_u16(self.signature.len() as u16);
        buf.put_slice(&self.signature);
    }

    pub fn decode(buf: &mut Bytes) -> Result<Self> {
        if buf.len() < 4 {
            bail!("ServerKeyExchange too short");
        }
        let curve_type = buf.get_u8();
        let named_curve = buf.get_u16();

        let public_key_len = buf.get_u8() as usize;
        if buf.len() < public_key_len {
            bail!("ServerKeyExchange too short for public key");
        }
        let public_key = buf.split_to(public_key_len).to_vec();

        if buf.len() < 4 {
            bail!("ServerKeyExchange too short for signature header");
        }
        let _hash_algo = buf.get_u8();
        let _sig_algo = buf.get_u8();

        let sig_len = buf.get_u16() as usize;
        if buf.len() < sig_len {
            bail!("ServerKeyExchange too short for signature");
        }
        let signature = buf.split_to(sig_len).to_vec();

        Ok(Self {
            curve_type,
            named_curve,
            public_key,
            signature,
        })
    }
}

#[derive(Debug, Clone)]
pub struct CertificateMessage {
    pub certificates: Vec<Vec<u8>>,
}

impl CertificateMessage {
    pub fn encode(&self, buf: &mut BytesMut) {
        let mut total_len = 0;
        for cert in &self.certificates {
            total_len += 3 + cert.len(); // 3 bytes for length + cert data
        }

        buf.put_u24(total_len as u32);

        for cert in &self.certificates {
            buf.put_u24(cert.len() as u32);
            buf.put_slice(cert);
        }
    }
    pub fn decode(buf: &mut Bytes) -> Result<Self> {
        if buf.len() < 3 {
            bail!("Certificate message too short");
        }

        let total_len = u32::from_be_bytes([0, buf[0], buf[1], buf[2]]) as usize;
        buf.advance(3);

        if buf.len() < total_len {
            bail!("Certificate message shorter than declared length");
        }

        let mut certs_buf = buf.split_to(total_len);
        let mut certificates = Vec::new();

        while !certs_buf.is_empty() {
            if certs_buf.len() < 3 {
                bail!("Certificate entry missing length");
            }

            let cert_len =
                u32::from_be_bytes([0, certs_buf[0], certs_buf[1], certs_buf[2]]) as usize;
            certs_buf.advance(3);

            if certs_buf.len() < cert_len {
                bail!("Certificate entry shorter than declared length");
            }

            certificates.push(certs_buf.split_to(cert_len).to_vec());
        }

        Ok(Self { certificates })
    }
}

#[derive(Debug, Clone)]
pub struct ClientKeyExchange {
    pub identity_hint: Vec<u8>,
    pub public_key: Vec<u8>,
}

impl ClientKeyExchange {
    pub fn encode(&self, buf: &mut BytesMut) {
        if !self.identity_hint.is_empty() {
            buf.put_u16(self.identity_hint.len() as u16);
            buf.put_slice(&self.identity_hint);
        }

        buf.put_u8(self.public_key.len() as u8);
        buf.put_slice(&self.public_key);
    }

    pub fn decode(buf: &mut Bytes) -> Result<Self> {
        // For ECDH:
        if buf.is_empty() {
            bail!("ClientKeyExchange too short");
        }
        let public_key_len = buf.get_u8() as usize;
        if buf.len() < public_key_len {
            bail!("ClientKeyExchange too short for public key");
        }
        let public_key = buf.split_to(public_key_len).to_vec();

        Ok(Self {
            identity_hint: vec![], // TODO: Parse identity hint if present
            public_key,
        })
    }
}

#[derive(Debug, Clone)]
pub struct Finished {
    pub verify_data: Vec<u8>,
}

impl Finished {
    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_slice(&self.verify_data);
    }

    pub fn decode(buf: &mut Bytes) -> Result<Self> {
        let verify_data = buf.to_vec();
        buf.advance(verify_data.len());
        Ok(Self { verify_data })
    }
}

trait BufMutExt {
    fn put_u24(&mut self, n: u32);
}

impl<T: BufMut> BufMutExt for T {
    fn put_u24(&mut self, n: u32) {
        self.put_u8((n >> 16) as u8);
        self.put_u8((n >> 8) as u8);
        self.put_u8(n as u8);
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    #[test]
    fn test_handshake_message_encode_decode() {
        let msg = HandshakeMessage {
            msg_type: HandshakeType::ClientHello,
            message_seq: 1,
            fragment_offset: 0,
            fragment_length: 5,
            total_length: 5,
            body: Bytes::from_static(b"hello"),
        };

        let mut buf = BytesMut::new();
        msg.encode(&mut buf);

        let mut decode_buf = buf.freeze();
        let decoded = HandshakeMessage::decode(&mut decode_buf).unwrap().unwrap();

        assert_eq!(decoded.msg_type, msg.msg_type);
        assert_eq!(decoded.message_seq, msg.message_seq);
        assert_eq!(decoded.fragment_offset, msg.fragment_offset);
        assert_eq!(decoded.fragment_length, msg.fragment_length);
        assert_eq!(decoded.body, msg.body);
    }

    #[test]
    fn test_client_hello_encode() {
        let client_hello = ClientHello {
            version: ProtocolVersion::DTLS_1_2,
            random: Random::new(),
            session_id: vec![1, 2, 3],
            cookie: vec![4, 5],
            cipher_suites: vec![0xC02B],
            compression_methods: vec![0],
            extensions: vec![],
        };

        let mut buf = BytesMut::new();
        client_hello.encode(&mut buf);

        assert!(!buf.is_empty());
        // Basic length check:
        // Version (2) + Random (32) + SessionID Len (1) + SessionID (3) +
        // Cookie Len (1) + Cookie (2) + CipherSuites Len (2) + CipherSuites (2) +
        // CompressionMethods Len (1) + CompressionMethods (1) = 47 bytes
        assert_eq!(buf.len(), 47);
    }

    #[test]
    fn test_server_hello_encode() {
        let server_hello = ServerHello {
            version: ProtocolVersion::DTLS_1_2,
            random: Random::new(),
            session_id: vec![1, 2, 3, 4],
            cipher_suite: 0xC02B,
            compression_method: 0,
            extensions: vec![],
        };

        let mut buf = BytesMut::new();
        server_hello.encode(&mut buf);

        assert!(!buf.is_empty());
        // Basic length check:
        // Version (2) + Random (32) + SessionID Len (1) + SessionID (4) +
        // CipherSuite (2) + CompressionMethod (1) = 42 bytes
        assert_eq!(buf.len(), 42);
    }

    #[test]
    fn test_certificate_message_encode_decode() {
        let message = CertificateMessage {
            certificates: vec![vec![1, 2, 3], vec![4, 5]],
        };

        let mut buf = BytesMut::new();
        message.encode(&mut buf);

        let mut encoded = buf.freeze();
        let decoded = CertificateMessage::decode(&mut encoded).unwrap();

        assert_eq!(decoded.certificates, message.certificates);
        assert!(encoded.is_empty());
    }

    #[test]
    fn test_certificate_request_encode_decode() {
        let req = CertificateRequest {
            certificate_types: vec![CLIENT_CERT_TYPE_ECDSA_SIGN, CLIENT_CERT_TYPE_RSA_SIGN],
            supported_signature_algorithms: vec![(HASH_ALGO_SHA256, SIG_ALGO_ECDSA)],
            certificate_authorities: vec![],
        };

        let mut buf = BytesMut::new();
        req.encode(&mut buf);

        let mut encoded = buf.freeze();
        let decoded = CertificateRequest::decode(&mut encoded).unwrap();
        assert_eq!(decoded, req);
        assert!(encoded.is_empty());

        let req_with_ca = CertificateRequest {
            certificate_types: vec![CLIENT_CERT_TYPE_ECDSA_SIGN],
            supported_signature_algorithms: vec![(HASH_ALGO_SHA256, SIG_ALGO_ECDSA), (4, 1)],
            certificate_authorities: vec![vec![0x30, 0x05, 0x01, 0x02, 0x03]],
        };
        let mut buf = BytesMut::new();
        req_with_ca.encode(&mut buf);
        let mut encoded = buf.freeze();
        let decoded = CertificateRequest::decode(&mut encoded).unwrap();
        assert_eq!(decoded, req_with_ca);
        assert!(encoded.is_empty());
    }

    #[test]
    fn test_certificate_verify_encode_decode() {
        let verify = CertificateVerify {
            hash_algo: HASH_ALGO_SHA256,
            sig_algo: SIG_ALGO_ECDSA,
            signature: vec![0x30, 0x44, 0x02, 0x20, 0xaa, 0xbb],
        };

        let mut buf = BytesMut::new();
        verify.encode(&mut buf);

        let mut encoded = buf.freeze();
        let decoded = CertificateVerify::decode(&mut encoded).unwrap();
        assert_eq!(decoded, verify);
        assert!(encoded.is_empty());
    }
}
