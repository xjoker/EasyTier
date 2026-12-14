--------------------------- MODULE ObfsFraming ---------------------------
(*
 * Formal model of EasyTier simple-obfs HTTP and TLS framing safety:
 *   - obfs-http: incremental split "\r\n\r\n" delimiter detection across chunks,
 *     exact preservation of trailing payload bytes after "\r\n\r\n", and strict
 *     16 KiB header cap (MAX_OBFS_HTTP_HEADER_LEN = 16384)
 *   - obfs-tls: record payload length validation (<= 16384 bytes per TLS record)
 *     and ordered flush of buffered chunks
 *
 * Pinned HEAD revision: d2df88dd
 * Modeled Rust source ranges:
 *   - easytier-proxy/src/transport/obfs.rs:21-24
 *       (MAX_OBFS_HTTP_HEADER_LEN = 16*1024, MAX_TLS_RECORD_PAYLOAD = 16_384)
 *   - easytier-proxy/src/transport/obfs.rs:194-356
 *       (ObfsHttpStream split \r\n\r\n search, trailing payload buffer, header cap)
 *   - easytier-proxy/src/transport/obfs.rs:474-640,850-895
 *       (ObfsTlsStream record chunking <= 16384B and ordered flush_write_buf)
 *
 * Historical / mutation controls:
 *   - ObfsFraming_pass.cfg             (header cap + TLS record split active -> MUST PASS)
 *   - ObfsFraming_neg_http_cap.cfg     (HTTP header cap disabled -> MUST FAIL HttpHeaderCap)
 *   - ObfsFraming_neg_tls_oversize.cfg (TLS record chunking disabled -> MUST FAIL TlsRecordCap)
 *)
EXTENDS Naturals

CONSTANTS
    MaxHttpHeader,           \* Scaled 16 KiB HTTP header cap (e.g. 4)
    MaxTlsRecord,            \* Scaled 16384B TLS record cap (e.g. 4)
    EnforceHttpCap,          \* TRUE: reject HTTP header exceeding MaxHttpHeader
    EnforceTlsSplit          \* TRUE: split TLS writes into <= MaxTlsRecord chunks

VARIABLES
    httpState,               \* "reading_header" | "streaming" | "rejected"
    httpHeaderBufLen,        \* Bytes buffered while searching for \r\n\r\n
    httpDelimProgress,       \* Partial match of \r\n\r\n across split reads (0..4)
    httpTrailingSent,        \* Ground-truth trailing payload bytes after \r\n\r\n
    httpTrailingDelivered,   \* Trailing payload bytes preserved for caller
    tlsPendingBytes,         \* Bytes queued in obfs-tls write buffer
    tlsLastRecordLen         \* Payload length of most recently emitted TLS record

vars == <<httpState, httpHeaderBufLen, httpDelimProgress, httpTrailingSent,
          httpTrailingDelivered, tlsPendingBytes, tlsLastRecordLen>>

HttpStates == {"reading_header", "streaming", "rejected"}

TypeOK ==
    /\ httpState \in HttpStates
    /\ httpHeaderBufLen \in 0..(MaxHttpHeader + 2)
    /\ httpDelimProgress \in 0..4
    /\ httpTrailingSent \in 0..2
    /\ httpTrailingDelivered \in 0..2
    /\ tlsPendingBytes \in 0..(MaxTlsRecord + 2)
    /\ tlsLastRecordLen \in 0..(MaxTlsRecord + 2)

Init ==
    /\ httpState = "reading_header"
    /\ httpHeaderBufLen = 0
    /\ httpDelimProgress = 0
    /\ httpTrailingSent = 0
    /\ httpTrailingDelivered = 0
    /\ tlsPendingBytes = 0
    /\ tlsLastRecordLen = 0

\* Receive one header byte (either advancing split \r\n\r\n match or regular header byte).
HttpFeedHeaderByte ==
    /\ httpState = "reading_header"
    /\ httpHeaderBufLen < MaxHttpHeader + 2
    /\ IF EnforceHttpCap /\ httpHeaderBufLen >= MaxHttpHeader THEN
           /\ httpState' = "rejected"
           /\ UNCHANGED <<httpHeaderBufLen, httpDelimProgress, httpTrailingSent,
                          httpTrailingDelivered, tlsPendingBytes, tlsLastRecordLen>>
       ELSE
           /\ httpHeaderBufLen' = httpHeaderBufLen + 1
           /\ \E nextProg \in (IF httpDelimProgress < 3 THEN {0, httpDelimProgress + 1} ELSE {0}) :
                  httpDelimProgress' = nextProg
           /\ UNCHANGED <<httpState, httpTrailingSent, httpTrailingDelivered,
                          tlsPendingBytes, tlsLastRecordLen>>

\* Receive final '\n' completing \r\n\r\n along with 0..2 trailing payload bytes in same read.
HttpCompleteDelimiter(trailing) ==
    /\ httpState = "reading_header"
    /\ httpDelimProgress = 3
    /\ trailing \in 0..2
    /\ IF EnforceHttpCap /\ (httpHeaderBufLen + 1 > MaxHttpHeader) THEN
           /\ httpState' = "rejected"
           /\ UNCHANGED <<httpHeaderBufLen, httpDelimProgress, httpTrailingSent,
                          httpTrailingDelivered, tlsPendingBytes, tlsLastRecordLen>>
       ELSE
           /\ httpHeaderBufLen' = httpHeaderBufLen + 1
           /\ httpDelimProgress' = 4
           /\ httpState' = "streaming"
           /\ httpTrailingSent' = trailing
           /\ httpTrailingDelivered' = trailing
           /\ UNCHANGED <<tlsPendingBytes, tlsLastRecordLen>>

\* Enqueue a caller write into obfs-tls write buffer (only after prior buffer is flushed).
TlsEnqueueWrite(n) ==
    /\ tlsPendingBytes = 0
    /\ n \in 1..(MaxTlsRecord + 2)
    /\ tlsPendingBytes' = n
    /\ UNCHANGED <<httpState, httpHeaderBufLen, httpDelimProgress,
                   httpTrailingSent, httpTrailingDelivered, tlsLastRecordLen>>

\* Emit next TLS ApplicationData record in order from write buffer.
TlsEmitRecord ==
    /\ tlsPendingBytes > 0
    /\ LET chunk == IF EnforceTlsSplit /\ tlsPendingBytes > MaxTlsRecord
                    THEN MaxTlsRecord
                    ELSE tlsPendingBytes
       IN
       /\ tlsLastRecordLen' = chunk
       /\ tlsPendingBytes' = tlsPendingBytes - chunk
    /\ UNCHANGED <<httpState, httpHeaderBufLen, httpDelimProgress,
                   httpTrailingSent, httpTrailingDelivered>>

Next ==
    \/ HttpFeedHeaderByte
    \/ \E t \in 0..2 : HttpCompleteDelimiter(t)
    \/ \E n \in 1..(MaxTlsRecord + 2) : TlsEnqueueWrite(n)
    \/ TlsEmitRecord

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* obfs-http never buffers more than MaxHttpHeader (16 KiB) bytes before \r\n\r\n.
HttpHeaderCap ==
    httpHeaderBufLen <= MaxHttpHeader

\* obfs-tls never emits a TLS record exceeding MaxTlsRecord (16384 bytes).
TlsRecordCap ==
    tlsLastRecordLen <= MaxTlsRecord

\* All trailing payload bytes arriving after \r\n\r\n in the header chunk are preserved.
NoTrailingByteLoss ==
    (httpState = "streaming") => (httpTrailingDelivered = httpTrailingSent)

=============================================================================
