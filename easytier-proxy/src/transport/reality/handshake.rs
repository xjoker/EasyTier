use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use bytes::BytesMut;
use ed25519_dalek::{Signature, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::{Ciphertext, Decapsulate, DecapsulationKey, KeyExport, MlKem768, Seed};
use rand::{RngCore, rngs::OsRng};
use sha2::{Sha256, Sha512};
use tokio::io::AsyncWriteExt;
use x509_parser::parse_x509_certificate;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::dialer::BoxStream;

use super::keys::{Suite, TrafficKey, Transcript};
use super::record::{
    ALERT, CCS, HANDSHAKE, RealityStream, RecordReader, encode_handshake, encode_record,
    take_handshake,
};
use super::{RealityClientTransport, invalid};

const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
const ENCRYPTED_EXTENSIONS: u8 = 8;
const CERTIFICATE: u8 = 11;
const CERTIFICATE_VERIFY: u8 = 15;
const FINISHED: u8 = 20;
const X25519: u16 = 0x001d;
const X25519_MLKEM768: u16 = 0x11ec;
const ED25519: u16 = 0x0807;
const MLKEM_CIPHERTEXT_LEN: usize = 1088;
const SERVER_NAME: u16 = 0;
const SUPPORTED_GROUPS: u16 = 10;
const SIGNATURE_ALGORITHMS: u16 = 13;
const ALPN: u16 = 16;
const SUPPORTED_VERSIONS: u16 = 43;
const KEY_SHARE: u16 = 51;
const SESSION_ID_OFFSET: usize = 4 + 2 + 32 + 1;
const SESSION_ID_LEN: usize = 32;
const REALITY_VERSION: [u8; 3] = [26, 11, 9];
const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

struct KeyShares {
    x25519: StaticSecret,
    hybrid_x25519: StaticSecret,
    mlkem: DecapsulationKey<MlKem768>,
}

impl KeyShares {
    fn new() -> io::Result<Self> {
        let mut randomness = Zeroizing::new([0u8; 128]);
        OsRng
            .try_fill_bytes(&mut *randomness)
            .map_err(io::Error::other)?;
        let (x25519, rest) = randomness.split_at(32);
        let (hybrid, seed) = rest.split_at(32);
        Ok(Self {
            x25519: StaticSecret::from(<[u8; 32]>::try_from(x25519).unwrap()),
            hybrid_x25519: StaticSecret::from(<[u8; 32]>::try_from(hybrid).unwrap()),
            mlkem: DecapsulationKey::from_seed(Seed::try_from(seed).unwrap()),
        })
    }

    fn encode(&self) -> Vec<u8> {
        let mut hybrid = self.mlkem.encapsulation_key().to_bytes().to_vec();
        hybrid.extend_from_slice(PublicKey::from(&self.hybrid_x25519).as_bytes());
        let mut shares = Vec::new();
        push_extension(&mut shares, X25519_MLKEM768, &hybrid);
        push_extension(
            &mut shares,
            X25519,
            PublicKey::from(&self.x25519).as_bytes(),
        );
        shares
    }

    fn agree(&self, group: u16, data: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        match group {
            X25519 => {
                let secret = x25519_agree(&self.x25519, data)?;
                Ok(Zeroizing::new(secret.as_bytes().to_vec()))
            }
            X25519_MLKEM768 if data.len() == MLKEM_CIPHERTEXT_LEN + 32 => {
                let (ciphertext, public) = data.split_at(MLKEM_CIPHERTEXT_LEN);
                let secret = x25519_agree(&self.hybrid_x25519, public)?;
                let ciphertext = Ciphertext::<MlKem768>::try_from(ciphertext).unwrap();
                let mut shared = Zeroizing::new(self.mlkem.decapsulate(&ciphertext).to_vec());
                shared.extend_from_slice(secret.as_bytes());
                Ok(shared)
            }
            _ => Err(invalid("unsupported REALITY TLS key share")),
        }
    }
}

fn x25519_agree(secret: &StaticSecret, data: &[u8]) -> io::Result<x25519_dalek::SharedSecret> {
    let public = <[u8; 32]>::try_from(data).map_err(|_| invalid("invalid REALITY X25519 share"))?;
    let shared = secret.diffie_hellman(&PublicKey::from(public));
    if !shared.was_contributory() {
        return Err(invalid("invalid REALITY X25519 shared secret"));
    }
    Ok(shared)
}

fn push_vector16(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn push_extension(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    push_vector16(out, data);
}

fn client_hello(
    transport: &RealityClientTransport,
    keys: &KeyShares,
    random: &[u8; 32],
    timestamp: u32,
) -> io::Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    let mut extensions = Vec::new();
    if let Some(name) = &transport.server_name {
        let mut sni = vec![0];
        push_vector16(&mut sni, name.as_bytes());
        let mut names = Vec::new();
        push_vector16(&mut names, &sni);
        push_extension(&mut extensions, SERVER_NAME, &names);
    }
    push_extension(&mut extensions, SUPPORTED_VERSIONS, &[2, 3, 4]);
    push_extension(
        &mut extensions,
        SUPPORTED_GROUPS,
        &[0, 4, 0x11, 0xec, 0, 0x1d],
    );
    // Ed25519 authenticates REALITY. The other schemes allow the target to complete its TLS flight.
    push_extension(
        &mut extensions,
        SIGNATURE_ALGORITHMS,
        &[0, 16, 8, 7, 4, 3, 5, 3, 6, 3, 8, 4, 8, 5, 8, 6, 4, 1],
    );
    if !transport.alpn.is_empty() {
        let mut names = Vec::new();
        for name in &transport.alpn {
            names.push(name.len() as u8);
            names.extend_from_slice(name);
        }
        let mut alpn = Vec::new();
        push_vector16(&mut alpn, &names);
        push_extension(&mut extensions, ALPN, &alpn);
    }
    let mut shares = Vec::new();
    push_vector16(&mut shares, &keys.encode());
    push_extension(&mut extensions, KEY_SHARE, &shares);

    let mut body = Vec::new();
    body.extend_from_slice(&[3, 3]);
    body.extend_from_slice(random);
    body.push(SESSION_ID_LEN as u8);
    body.extend_from_slice(&[0; SESSION_ID_LEN]);
    push_vector16(&mut body, &[0x13, 1, 0x13, 2, 0x13, 3]);
    body.extend_from_slice(&[1, 0]); // null legacy compression
    push_vector16(&mut body, &extensions);
    let mut hello = encode_handshake(CLIENT_HELLO, &body);

    let shared = x25519_agree(&keys.x25519, transport.public_key.as_bytes())?;
    let mut auth_key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(&random[..20]), shared.as_bytes())
        .expand(b"REALITY", &mut *auth_key)
        .expect("REALITY AuthKey fits HKDF");
    let mut plaintext = [0; 16];
    plaintext[..3].copy_from_slice(&REALITY_VERSION);
    plaintext[4..8].copy_from_slice(&timestamp.to_be_bytes());
    plaintext[8..].copy_from_slice(&transport.short_id);
    let tag = Aes256Gcm::new((&*auth_key).into())
        .encrypt_in_place_detached(random[20..].into(), &hello, &mut plaintext)
        .map_err(|_| invalid("could not seal REALITY session ID"))?;
    hello[SESSION_ID_OFFSET..SESSION_ID_OFFSET + 16].copy_from_slice(&plaintext);
    hello[SESSION_ID_OFFSET + 16..SESSION_ID_OFFSET + SESSION_ID_LEN].copy_from_slice(&tag);
    Ok((hello, auth_key))
}

struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn read(&mut self, len: usize) -> io::Result<&'a [u8]> {
        let (head, tail) = self
            .0
            .split_at_checked(len)
            .ok_or_else(|| invalid("truncated REALITY TLS handshake field"))?;
        self.0 = tail;
        Ok(head)
    }

    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_be_bytes(self.read(2)?.try_into().unwrap()))
    }

    fn vector8(&mut self) -> io::Result<&'a [u8]> {
        let len = self.read(1)?[0] as usize;
        self.read(len)
    }

    fn vector16(&mut self) -> io::Result<&'a [u8]> {
        let len = self.u16()? as usize;
        self.read(len)
    }

    fn vector24(&mut self) -> io::Result<&'a [u8]> {
        let &[a, b, c] = self.read(3)? else {
            unreachable!()
        };
        self.read(u32::from_be_bytes([0, a, b, c]) as usize)
    }

    fn end(&self) -> io::Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(invalid("trailing bytes in REALITY TLS handshake"))
        }
    }
}

fn server_hello(
    data: &[u8],
    session_id: &[u8],
    keys: &KeyShares,
) -> io::Result<(Suite, Zeroizing<Vec<u8>>)> {
    let mut fields = Fields(data);
    if fields.u16()? != 0x0303 {
        return Err(invalid("invalid REALITY ServerHello legacy version"));
    }
    if fields.read(32)? == HELLO_RETRY_RANDOM {
        return Err(invalid("unexpected TLS HelloRetryRequest in REALITY"));
    }
    if fields.vector8()? != session_id {
        return Err(invalid("REALITY ServerHello session ID mismatch"));
    }
    let suite = Suite::from_wire(fields.u16()?)?;
    if fields.read(1)? != [0] {
        return Err(invalid("invalid REALITY ServerHello compression"));
    }
    let mut extensions = Fields(fields.vector16()?);
    fields.end()?;
    let mut tls13 = false;
    let mut share = None;
    while !extensions.0.is_empty() {
        let kind = extensions.u16()?;
        let data = extensions.vector16()?;
        match kind {
            SUPPORTED_VERSIONS if !tls13 && data == [3, 4] => tls13 = true,
            KEY_SHARE if share.is_none() => {
                let mut data = Fields(data);
                let group = data.u16()?;
                let bytes = data.vector16()?;
                data.end()?;
                share = Some((group, bytes));
            }
            _ => return Err(invalid("invalid REALITY ServerHello extension")),
        }
    }
    let (group, bytes) = share
        .filter(|_| tls13)
        .ok_or_else(|| invalid("REALITY requires a TLS 1.3 ServerHello with a key share"))?;
    Ok((suite, keys.agree(group, bytes)?))
}

fn encrypted_extensions(data: &[u8], transport: &RealityClientTransport) -> io::Result<()> {
    let mut fields = Fields(data);
    let mut extensions = Fields(fields.vector16()?);
    fields.end()?;
    let mut seen = 0u8;
    while !extensions.0.is_empty() {
        let kind = extensions.u16()?;
        let data = extensions.vector16()?;
        let bit = match kind {
            SERVER_NAME if transport.server_name.is_some() && data.is_empty() => 1,
            SUPPORTED_GROUPS => {
                let mut groups = Fields(data);
                let groups_list = groups.vector16()?;
                groups.end()?;
                if groups_list.is_empty() || groups_list.len() % 2 != 0 {
                    return Err(invalid("invalid REALITY TLS supported groups"));
                }
                2
            }
            ALPN => {
                let mut data = Fields(data);
                let mut names = Fields(data.vector16()?);
                data.end()?;
                let name = names.vector8()?;
                names.end()?;
                if !transport.alpn.iter().any(|offered| offered == name) {
                    return Err(invalid("unexpected REALITY TLS ALPN selection"));
                }
                4
            }
            _ => return Err(invalid("unexpected REALITY EncryptedExtensions field")),
        };
        if seen & bit != 0 {
            return Err(invalid("duplicate REALITY EncryptedExtensions field"));
        }
        seen |= bit;
    }
    Ok(())
}

fn verify_certificate(data: &[u8], auth_key: &[u8]) -> io::Result<VerifyingKey> {
    let mut fields = Fields(data);
    if !fields.vector8()?.is_empty() {
        return Err(invalid("unexpected REALITY certificate request context"));
    }
    let mut list = Fields(fields.vector24()?);
    fields.end()?;
    let leaf = list.vector24()?;
    list.vector16()?;
    while !list.0.is_empty() {
        list.vector24()?;
        list.vector16()?;
    }
    let (rest, cert) =
        parse_x509_certificate(leaf).map_err(|_| invalid("invalid REALITY server certificate"))?;
    let public = cert.public_key();
    if !rest.is_empty()
        || public.algorithm.algorithm.as_bytes() != [0x2b, 0x65, 0x70]
        || public.algorithm.parameters.is_some()
        || public.subject_public_key.unused_bits != 0
        || cert.signature_value.unused_bits != 0
    {
        return Err(invalid("REALITY server certificate authentication failed"));
    }
    let bytes = <[u8; 32]>::try_from(public.subject_public_key.data.as_ref())
        .map_err(|_| invalid("invalid REALITY Ed25519 public key"))?;
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth_key).expect("HMAC key");
    mac.update(&bytes);
    mac.verify_slice(&cert.signature_value.data)
        .map_err(|_| invalid("REALITY server certificate authentication failed"))?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| invalid("invalid REALITY Ed25519 public key"))
}

fn verify_certificate_signature(
    data: &[u8],
    key: &VerifyingKey,
    transcript: &Transcript,
) -> io::Result<()> {
    let mut fields = Fields(data);
    if fields.u16()? != ED25519 {
        return Err(invalid("REALITY CertificateVerify must use Ed25519"));
    }
    let signature = Signature::from_slice(fields.vector16()?)
        .map_err(|_| invalid("invalid REALITY CertificateVerify signature"))?;
    fields.end()?;
    let mut input = Vec::from([0x20; 64]);
    input.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    input.extend_from_slice(&transcript.digest());
    key.verify_strict(&input, &signature)
        .map_err(|_| invalid("invalid REALITY TLS CertificateVerify"))
}

#[derive(Default)]
struct HandshakeReader {
    reader: RecordReader,
    pending: BytesMut,
}

impl HandshakeReader {
    async fn read(
        &mut self,
        raw: &mut BoxStream,
        mut key: Option<&mut TrafficKey>,
        expected: u8,
    ) -> io::Result<BytesMut> {
        loop {
            if let Some(message) = take_handshake(&mut self.pending)? {
                if message[0] != expected {
                    return Err(invalid("unexpected REALITY TLS handshake message"));
                }
                return Ok(message);
            }
            let record = std::future::poll_fn(|cx| self.reader.poll_record(raw, cx)).await?;
            if record.kind() == CCS && record.body == [1] {
                continue;
            }
            let (kind, body) = match key.as_deref_mut() {
                Some(key) => record.decrypt(key)?,
                None => (record.kind(), record.body),
            };
            if kind == ALERT {
                return Err(invalid("REALITY TLS peer sent a handshake alert"));
            }
            if kind != HANDSHAKE || body.is_empty() || body.len() > (1 << 14) {
                return Err(invalid("invalid REALITY TLS handshake record"));
            }
            self.pending.extend_from_slice(&body);
        }
    }

    fn at_key_boundary(&self) -> io::Result<()> {
        if !self.pending.is_empty() {
            return Err(invalid("unexpected bytes at REALITY TLS key transition"));
        }
        Ok(())
    }
}

pub(super) async fn connect(
    mut raw: BoxStream,
    transport: &RealityClientTransport,
) -> io::Result<RealityStream> {
    let keys = KeyShares::new()?;
    let mut random = [0; 32];
    OsRng
        .try_fill_bytes(&mut random)
        .map_err(io::Error::other)?;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs() as u32;
    let (hello, auth_key) = client_hello(transport, &keys, &random, timestamp)?;
    let mut outgoing = Vec::new();
    encode_record(&mut outgoing, HANDSHAKE, &hello, None)?;
    outgoing[2] = 1; // RFC 8446 permits 0x0301 on the initial ClientHello record.
    raw.write_all(&outgoing).await?;
    raw.flush().await?;

    let mut reader = HandshakeReader::default();
    let reply = reader.read(&mut raw, None, SERVER_HELLO).await?;
    reader.at_key_boundary()?;
    let session_id = &hello[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN];
    let (suite, shared) = server_hello(&reply[4..], session_id, &keys)?;
    let handshake_secret = suite.handshake_secret(&shared);
    drop((keys, shared));
    let mut transcript = suite.transcript();
    transcript.update(&hello);
    transcript.update(&reply);
    let mut client_key = TrafficKey::new(
        suite,
        suite.derive(&handshake_secret, b"c hs traffic", &transcript),
    );
    let mut server_key = TrafficKey::new(
        suite,
        suite.derive(&handshake_secret, b"s hs traffic", &transcript),
    );

    let extensions = reader
        .read(&mut raw, Some(&mut server_key), ENCRYPTED_EXTENSIONS)
        .await?;
    encrypted_extensions(&extensions[4..], transport)?;
    transcript.update(&extensions);

    let cert = reader
        .read(&mut raw, Some(&mut server_key), CERTIFICATE)
        .await?;
    let peer_key = verify_certificate(&cert[4..], &auth_key[..])?;
    transcript.update(&cert);

    let signature = reader
        .read(&mut raw, Some(&mut server_key), CERTIFICATE_VERIFY)
        .await?;
    verify_certificate_signature(&signature[4..], &peer_key, &transcript)?;
    transcript.update(&signature);

    let finished = reader
        .read(&mut raw, Some(&mut server_key), FINISHED)
        .await?;
    reader.at_key_boundary()?;
    server_key.finished(&transcript).verify(&finished[4..])?;
    transcript.update(&finished);

    let master = suite.master_secret(&handshake_secret);
    let read_key = TrafficKey::new(suite, suite.derive(&master, b"s ap traffic", &transcript));
    let write_key = TrafficKey::new(suite, suite.derive(&master, b"c ap traffic", &transcript));

    let finished = encode_handshake(FINISHED, &client_key.finished(&transcript).bytes());
    outgoing.clear();
    encode_record(&mut outgoing, CCS, &[1], None)?;
    encode_record(&mut outgoing, HANDSHAKE, &finished, Some(&mut client_key))?;
    raw.write_all(&outgoing).await?;
    raw.flush().await?;
    Ok(RealityStream::new(raw, read_key, write_key))
}
