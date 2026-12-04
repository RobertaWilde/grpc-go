/*
 *
 * Copyright 2026 gRPC authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

package metasign

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/metadata"
)

const (
	// Version1 is the only supported metadata signing envelope format.
	Version1 = "1"

	// HeaderPrefix prefixes every control header owned by this package.
	HeaderPrefix = "x-msig-"

	// HeaderVersion carries the envelope format version.
	HeaderVersion = HeaderPrefix + "v"
	// HeaderAlgorithm carries the signature algorithm identifier.
	HeaderAlgorithm = HeaderPrefix + "alg"
	// HeaderKeyID carries the optional key identifier.
	HeaderKeyID = HeaderPrefix + "kid"
	// HeaderCreated carries the signing time as unix seconds.
	HeaderCreated = HeaderPrefix + "ts"
	// HeaderProtectedKeys carries the comma-separated sorted manifest of
	// protected metadata keys.
	HeaderProtectedKeys = HeaderPrefix + "pkeys"
	// HeaderSignature carries the RawURL-base64 encoded signature.
	HeaderSignature = HeaderPrefix + "sig"
)

// Algorithm identifies the signature algorithm used by an envelope.
type Algorithm string

const (
	// AlgorithmHMACSHA256 is HMAC-SHA-256 with a shared secret.
	AlgorithmHMACSHA256 Algorithm = "hmac-sha256"
	// AlgorithmEd25519 is the Ed25519 signature scheme.
	AlgorithmEd25519 Algorithm = "ed25519"
)

// signatureSize returns the decoded signature length for alg, or 0 when alg
// is unknown.
func signatureSize(alg Algorithm) int {
	switch alg {
	case AlgorithmHMACSHA256:
		return sha256.Size
	case AlgorithmEd25519:
		return ed25519.SignatureSize
	default:
		return 0
	}
}

const maxKeyIDLength = 128

// knownControlHeaders is the fixed set of envelope headers. Any other
// x-msig-* header is rejected so the reserved namespace cannot be used to
// smuggle uninterpreted fields past verification.
var knownControlHeaders = map[string]bool{
	HeaderVersion:       true,
	HeaderAlgorithm:     true,
	HeaderKeyID:         true,
	HeaderCreated:       true,
	HeaderProtectedKeys: true,
	HeaderSignature:     true,
}

// Kind classifies a verification failure so callers can map it to an RPC
// status code or take targeted action.
type Kind int

const (
	// KindMissingSignature means the metadata has no signature header.
	KindMissingSignature Kind = iota
	// KindMalformedEnvelope means an envelope control header is missing or
	// not parseable.
	KindMalformedEnvelope
	// KindUnknownControlHeader means an unrecognized x-msig-* header is
	// present.
	KindUnknownControlHeader
	// KindUnsupportedAlgorithm means the envelope algorithm is unknown or
	// does not match the verifier.
	KindUnsupportedAlgorithm
	// KindKeyIDMismatch means the envelope key id does not match the
	// verifier's expected key id.
	KindKeyIDMismatch
	// KindMalformedSignature means the signature value cannot be decoded or
	// has the wrong length (for example a truncated signature).
	KindMalformedSignature
	// KindMissingProtectedKey means a manifest-listed key is absent from the
	// received metadata.
	KindMissingProtectedKey
	// KindSignatureMismatch means the cryptographic check failed, which
	// covers any modification of the protected segment or envelope.
	KindSignatureMismatch
	// KindExpired means the signed metadata is outside the freshness window.
	KindExpired
	// KindInvalidInput means the caller supplied invalid data to a signing or
	// segmentation helper.
	KindInvalidInput
)

// String returns a stable, human-readable name for the failure kind.
func (k Kind) String() string {
	switch k {
	case KindMissingSignature:
		return "missing-signature"
	case KindMalformedEnvelope:
		return "malformed-envelope"
	case KindUnknownControlHeader:
		return "unknown-control-header"
	case KindUnsupportedAlgorithm:
		return "unsupported-algorithm"
	case KindKeyIDMismatch:
		return "key-id-mismatch"
	case KindMalformedSignature:
		return "malformed-signature"
	case KindMissingProtectedKey:
		return "missing-protected-key"
	case KindSignatureMismatch:
		return "signature-mismatch"
	case KindExpired:
		return "expired"
	case KindInvalidInput:
		return "invalid-input"
	default:
		return "unknown"
	}
}

// Sentinel errors that VerificationError wraps. Callers can use errors.Is to
// test for a class of failure and errors.As to inspect the Kind.
var (
	ErrMissingSignature   = errors.New("missing signature header")
	ErrMalformedEnvelope  = errors.New("malformed signing envelope")
	ErrUnknownControl     = errors.New("unknown metasign control header")
	ErrUnsupportedAlg     = errors.New("unsupported signature algorithm")
	ErrKeyIDMismatch      = errors.New("key id does not match verifier")
	ErrMalformedSignature = errors.New("malformed signature value")
	ErrMissingProtected   = errors.New("protected key missing from metadata")
	ErrSignatureInvalid   = errors.New("signature verification failed")
	ErrExpired            = errors.New("signed metadata outside freshness window")
	ErrInvalidInput       = errors.New("invalid metasign input")
	// ErrProxyAppendProtected is returned by ProxyAppend when a caller tries
	// to write into the protected segment or the control namespace.
	ErrProxyAppendProtected = errors.New("proxy may only append to the appendable segment")
)

// VerificationError describes a rejected metadata set.
type VerificationError struct {
	// Kind is the machine-readable failure class.
	Kind Kind
	// Header is the control header or metadata key associated with the
	// failure, when applicable.
	Header string
	// Err wraps the corresponding sentinel error and any detail.
	Err error
}

func (e *VerificationError) Error() string {
	if e.Header != "" {
		return fmt.Sprintf("metasign: %s at %q: %v", e.Kind, e.Header, e.Err)
	}
	return fmt.Sprintf("metasign: %s: %v", e.Kind, e.Err)
}

// Unwrap exposes the wrapped sentinel error for errors.Is/errors.As.
func (e *VerificationError) Unwrap() error { return e.Err }

func verificationError(kind Kind, sentinel error, header, format string, args ...any) *VerificationError {
	return &VerificationError{
		Kind:   kind,
		Header: header,
		Err:    fmt.Errorf("%w: "+format, append([]any{sentinel}, args...)...),
	}
}

// Source identifies which structural segment a metadata entry belongs to.
type Source uint8

const (
	// SourceUnspecified is returned when no segmentation result is available.
	SourceUnspecified Source = iota
	// SourceClient marks entries in the signature-protected segment.
	SourceClient
	// SourceProxy marks entries in the appendable segment, typically added by
	// a proxy or intermediary.
	SourceProxy
	// SourceControl marks the x-msig-* envelope headers themselves.
	SourceControl
)

// String returns the stable source name used in logs and test output.
func (s Source) String() string {
	switch s {
	case SourceClient:
		return "client"
	case SourceProxy:
		return "proxy"
	case SourceControl:
		return "control"
	default:
		return "unknown"
	}
}

// Envelope is the parsed signing envelope.
type Envelope struct {
	// Version is the envelope format version.
	Version string
	// Alg is the signature algorithm.
	Alg Algorithm
	// KeyID is the optional key identifier.
	KeyID string
	// Created is the signing time.
	Created time.Time
	// ProtectedKeys is the canonical sorted list of protected keys.
	ProtectedKeys []string
	// Signature is the decoded signature bytes.
	Signature []byte
}

// Result is the outcome of a successful Verify.
type Result struct {
	// Envelope is the parsed envelope.
	Envelope Envelope
	// Protected is the client-owned protected segment. Every key in this map
	// was covered by the valid signature.
	Protected metadata.MD
	// Appendable is the proxy-owned appendable segment: all received entries
	// that are neither envelope headers nor protected keys.
	Appendable metadata.MD
	// Sources maps each lowercase metadata key to its segment source.
	Sources map[string]Source
	// VerifiedAt is the verifier clock time at which verification succeeded.
	VerifiedAt time.Time
}

// Source returns the source of key (matched case-insensitively), or
// SourceUnspecified when the key is absent.
func (r *Result) Source(key string) Source {
	if r == nil {
		return SourceUnspecified
	}
	return r.Sources[strings.ToLower(key)]
}

// Signer produces signed metadata. A Signer is safe for concurrent use.
type Signer struct {
	alg     Algorithm
	hmacKey []byte
	edPriv  ed25519.PrivateKey
	keyID   string
	now     func() time.Time
}

// SignerOption configures a Signer.
type SignerOption func(*Signer)

// WithSignerKeyID sets the key identifier written to x-msig-kid.
func WithSignerKeyID(keyID string) SignerOption {
	return func(s *Signer) { s.keyID = keyID }
}

// withSignerClock overrides the signing clock. It is intended for tests.
func withSignerClock(now func() time.Time) SignerOption {
	return func(s *Signer) { s.now = now }
}

// NewHMACSigner creates a Signer using HMAC-SHA-256 with secret. The secret
// must be non-empty; a 32-byte (or longer) random secret is recommended.
func NewHMACSigner(secret []byte, opts ...SignerOption) (*Signer, error) {
	if len(secret) == 0 {
		return nil, errors.New("metasign: HMAC secret must not be empty")
	}
	s := &Signer{
		alg:     AlgorithmHMACSHA256,
		hmacKey: append([]byte(nil), secret...),
		now:     time.Now,
	}
	for _, opt := range opts {
		opt(s)
	}
	if err := validateKeyID(s.keyID); err != nil {
		return nil, err
	}
	return s, nil
}

// NewEd25519Signer creates a Signer using an Ed25519 private key.
func NewEd25519Signer(privateKey ed25519.PrivateKey, opts ...SignerOption) (*Signer, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("metasign: Ed25519 private key must be %d bytes, got %d", ed25519.PrivateKeySize, len(privateKey))
	}
	s := &Signer{
		alg:    AlgorithmEd25519,
		edPriv: append(ed25519.PrivateKey(nil), privateKey...),
		now:    time.Now,
	}
	for _, opt := range opts {
		opt(s)
	}
	if err := validateKeyID(s.keyID); err != nil {
		return nil, err
	}
	return s, nil
}

func validateKeyID(keyID string) error {
	if len(keyID) > maxKeyIDLength {
		return fmt.Errorf("%w: key id exceeds %d bytes", ErrInvalidInput, maxKeyIDLength)
	}
	for i := 0; i < len(keyID); i++ {
		c := keyID[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.':
		default:
			return fmt.Errorf("%w: key id %q contains unsupported character %q", ErrInvalidInput, keyID, c)
		}
	}
	return nil
}

// Sign signs every non-control entry in md as the protected segment and
// returns a new metadata.MD containing the original entries plus the envelope
// headers. Existing x-msig-* envelope headers in md are discarded and replaced,
// which makes signing idempotent.
func (s *Signer) Sign(md metadata.MD) (metadata.MD, error) {
	protected := make(metadata.MD)
	for key, values := range md {
		canonicalKey := strings.ToLower(key)
		if isControlHeader(canonicalKey) {
			continue
		}
		if !validMetadataKey(canonicalKey) {
			return nil, fmt.Errorf("%w: metadata key %q is not a valid gRPC metadata key", ErrInvalidInput, key)
		}
		protected[canonicalKey] = append([]string(nil), values...)
	}
	return s.SignSegments(protected, nil)
}

// SignSegments signs only the protected segment and returns metadata that
// carries both segments: the protected entries are covered by the signature;
// the appendable entries are passed through untouched and are classified as
// SourceProxy by the verifier. The two segments must not share keys and must
// not contain x-msig-* control headers.
func (s *Signer) SignSegments(protected, appendable metadata.MD) (metadata.MD, error) {
	protectedMD, protectedKeys, err := normalizeSegment(protected, "protected")
	if err != nil {
		return nil, err
	}
	appendableMD, _, err := normalizeSegment(appendable, "appendable")
	if err != nil {
		return nil, err
	}
	for _, key := range protectedKeys {
		if _, conflict := appendableMD[key]; conflict {
			return nil, fmt.Errorf("%w: key %q cannot belong to both segments", ErrInvalidInput, key)
		}
	}

	sort.Strings(protectedKeys)
	manifest := strings.Join(protectedKeys, ",")
	createdUnix := strconv.FormatInt(s.now().Unix(), 10)
	message := canonicalMessage(Version1, string(s.alg), s.keyID, createdUnix, manifest, protectedMD, protectedKeys)
	signature, err := s.signMessage(message)
	if err != nil {
		return nil, err
	}

	out := protectedMD.Copy()
	for key, values := range appendableMD {
		out[key] = append([]string(nil), values...)
	}
	out.Set(HeaderVersion, Version1)
	out.Set(HeaderAlgorithm, string(s.alg))
	if s.keyID != "" {
		out.Set(HeaderKeyID, s.keyID)
	} else {
		out.Delete(HeaderKeyID)
	}
	out.Set(HeaderCreated, createdUnix)
	out.Set(HeaderProtectedKeys, manifest)
	out.Set(HeaderSignature, base64.RawURLEncoding.EncodeToString(signature))
	return out, nil
}

func (s *Signer) signMessage(message []byte) ([]byte, error) {
	switch s.alg {
	case AlgorithmHMACSHA256:
		mac := hmac.New(sha256.New, s.hmacKey)
		_, _ = mac.Write(message)
		return mac.Sum(nil), nil
	case AlgorithmEd25519:
		return ed25519.Sign(s.edPriv, message), nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedAlg, s.alg)
	}
}

// Verifier verifies signed metadata. A Verifier is safe for concurrent use.
type Verifier struct {
	alg         Algorithm
	hmacKey     []byte
	edPublicKey ed25519.PublicKey
	maxAge      time.Duration
	now         func() time.Time
	expectedKID string
}

// VerifierOption configures a Verifier.
type VerifierOption func(*Verifier)

// WithMaxAge enables freshness enforcement: signed metadata whose signing time
// is more than d away from the verifier clock is rejected with KindExpired.
// A zero duration (the default) disables the freshness check.
func WithMaxAge(d time.Duration) VerifierOption {
	return func(v *Verifier) { v.maxAge = d }
}

// WithVerifierClock overrides the verifier clock. It is intended for tests.
func WithVerifierClock(now func() time.Time) VerifierOption {
	return func(v *Verifier) { v.now = now }
}

// WithExpectedKeyID requires the envelope x-msig-kid to equal keyID.
func WithExpectedKeyID(keyID string) VerifierOption {
	return func(v *Verifier) { v.expectedKID = keyID }
}

// NewHMACVerifier creates a Verifier using HMAC-SHA-256 with the shared secret.
func NewHMACVerifier(secret []byte, opts ...VerifierOption) (*Verifier, error) {
	if len(secret) == 0 {
		return nil, errors.New("metasign: HMAC secret must not be empty")
	}
	v := &Verifier{
		alg:     AlgorithmHMACSHA256,
		hmacKey: append([]byte(nil), secret...),
		now:     time.Now,
	}
	for _, opt := range opts {
		opt(v)
	}
	if err := validateKeyID(v.expectedKID); err != nil {
		return nil, err
	}
	return v, nil
}

// NewEd25519Verifier creates a Verifier using an Ed25519 public key.
func NewEd25519Verifier(publicKey ed25519.PublicKey, opts ...VerifierOption) (*Verifier, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("metasign: Ed25519 public key must be %d bytes, got %d", ed25519.PublicKeySize, len(publicKey))
	}
	v := &Verifier{
		alg:         AlgorithmEd25519,
		edPublicKey: append(ed25519.PublicKey(nil), publicKey...),
		now:         time.Now,
	}
	for _, opt := range opts {
		opt(v)
	}
	if err := validateKeyID(v.expectedKID); err != nil {
		return nil, err
	}
	return v, nil
}

// Verify validates md and returns the segmented result. Any failure to parse
// the envelope or verify the signature returns a *VerificationError. Verify
// does not modify md.
func (v *Verifier) Verify(md metadata.MD) (*Result, error) {
	// Metadata arriving through gRPC already uses lowercase canonical keys;
	// the fast path avoids copying the whole map on every verification.
	normalized := normalizeForVerify(md)
	envelope, err := parseEnvelope(normalized)
	if err != nil {
		return nil, err
	}

	if Algorithm(envelope.alg) != v.alg {
		return nil, verificationError(KindUnsupportedAlgorithm, ErrUnsupportedAlg, HeaderAlgorithm,
			"envelope algorithm %q does not match verifier algorithm %q", envelope.alg, v.alg)
	}
	if v.expectedKID != "" && envelope.keyID != v.expectedKID {
		return nil, verificationError(KindKeyIDMismatch, ErrKeyIDMismatch, HeaderKeyID,
			"envelope key id %q does not match expected %q", envelope.keyID, v.expectedKID)
	}

	expectedSigLen := signatureSize(v.alg)
	signature, decodeErr := base64.RawURLEncoding.DecodeString(envelope.signatureB64)
	if decodeErr != nil || len(signature) != expectedSigLen {
		return nil, verificationError(KindMalformedSignature, ErrMalformedSignature, HeaderSignature,
			"signature must be RawURL-base64 of %d bytes: %v", expectedSigLen, decodeErr)
	}

	protectedKeys, err := parseManifest(envelope.protectedKeysRaw)
	if err != nil {
		return nil, err
	}

	message := canonicalMessage(
		envelope.version, envelope.alg, envelope.keyID, envelope.createdRaw,
		envelope.protectedKeysRaw, normalized, protectedKeys,
	)
	if !v.checkSignature(message, signature) {
		return nil, verificationError(KindSignatureMismatch, ErrSignatureInvalid, HeaderSignature,
			"protected segment or envelope was modified, or the signature is invalid")
	}

	if v.maxAge > 0 {
		created := time.Unix(envelope.createdUnix, 0)
		now := v.now()
		if age := now.Sub(created); age > v.maxAge || created.Sub(now) > v.maxAge {
			return nil, verificationError(KindExpired, ErrExpired, HeaderCreated,
				"signing time %s is outside the %s freshness window", created.Format(time.RFC3339), v.maxAge)
		}
	}

	protectedSet := make(map[string]bool, len(protectedKeys))
	result := &Result{
		Protected:  make(metadata.MD, len(protectedKeys)),
		Appendable: make(metadata.MD),
		Sources:    make(map[string]Source, len(normalized)),
		VerifiedAt: v.now(),
	}
	for _, key := range protectedKeys {
		values := normalized[key]
		if len(values) == 0 {
			return nil, verificationError(KindMissingProtectedKey, ErrMissingProtected, key,
				"manifest lists protected key but it is absent from the received metadata")
		}
		result.Protected[key] = append([]string(nil), values...)
		result.Sources[key] = SourceClient
		protectedSet[key] = true
	}
	for key, values := range normalized {
		switch {
		case knownControlHeaders[key]:
			result.Sources[key] = SourceControl
		case protectedSet[key]:
			// Already recorded as SourceClient above.
		default:
			result.Appendable[key] = append([]string(nil), values...)
			result.Sources[key] = SourceProxy
		}
	}

	result.Envelope = Envelope{
		Version:       envelope.version,
		Alg:           Algorithm(envelope.alg),
		KeyID:         envelope.keyID,
		Created:       time.Unix(envelope.createdUnix, 0),
		ProtectedKeys: protectedKeys,
		Signature:     signature,
	}
	return result, nil
}

func (v *Verifier) checkSignature(message, signature []byte) bool {
	switch v.alg {
	case AlgorithmHMACSHA256:
		mac := hmac.New(sha256.New, v.hmacKey)
		_, _ = mac.Write(message)
		expected := mac.Sum(nil)
		return hmac.Equal(expected, signature)
	case AlgorithmEd25519:
		return ed25519.Verify(v.edPublicKey, message, signature)
	default:
		return false
	}
}

// parsedEnvelope holds the exact received control-header strings so the
// canonical message binds the wire representation, not a re-serialization.
type parsedEnvelope struct {
	version          string
	alg              string
	keyID            string
	createdRaw       string
	createdUnix      int64
	protectedKeysRaw string
	signatureB64     string
}

func parseEnvelope(md metadata.MD) (*parsedEnvelope, error) {
	signatureValues, hasSignature := md[HeaderSignature]
	if !hasSignature || len(signatureValues) == 0 || signatureValues[0] == "" {
		return nil, verificationError(KindMissingSignature, ErrMissingSignature, HeaderSignature,
			"metadata carries no "+HeaderSignature+" field")
	}
	if len(signatureValues) != 1 {
		return nil, verificationError(KindMalformedEnvelope, ErrMalformedEnvelope, HeaderSignature,
			"control header must have exactly one value, got %d", len(signatureValues))
	}

	for key := range md {
		if strings.HasPrefix(key, HeaderPrefix) && !knownControlHeaders[key] {
			return nil, verificationError(KindUnknownControlHeader, ErrUnknownControl, key,
				"unrecognized header in the reserved %s namespace", HeaderPrefix)
		}
	}

	version, err := singleControlValue(md, HeaderVersion)
	if err != nil {
		return nil, err
	}
	if version != Version1 {
		return nil, verificationError(KindMalformedEnvelope, ErrMalformedEnvelope, HeaderVersion,
			"unsupported envelope version %q (want %q)", version, Version1)
	}

	alg, err := singleControlValue(md, HeaderAlgorithm)
	if err != nil {
		return nil, err
	}
	if signatureSize(Algorithm(alg)) == 0 {
		return nil, verificationError(KindUnsupportedAlgorithm, ErrUnsupportedAlg, HeaderAlgorithm,
			"unknown algorithm %q", alg)
	}

	keyID, err := optionalControlValue(md, HeaderKeyID)
	if err != nil {
		return nil, err
	}

	createdRaw, err := singleControlValue(md, HeaderCreated)
	if err != nil {
		return nil, err
	}
	createdUnix, parseErr := strconv.ParseInt(createdRaw, 10, 64)
	if parseErr != nil {
		return nil, verificationError(KindMalformedEnvelope, ErrMalformedEnvelope, HeaderCreated,
			"invalid unix timestamp %q: %v", createdRaw, parseErr)
	}

	protectedKeysRaw, err := singleControlValue(md, HeaderProtectedKeys)
	if err != nil {
		return nil, err
	}

	return &parsedEnvelope{
		version:          version,
		alg:              alg,
		keyID:            keyID,
		createdRaw:       createdRaw,
		createdUnix:      createdUnix,
		protectedKeysRaw: protectedKeysRaw,
		signatureB64:     signatureValues[0],
	}, nil
}

// singleControlValue returns the exactly-one value of a required control
// header. A missing header or a multi-valued header is a malformed envelope.
func singleControlValue(md metadata.MD, key string) (string, error) {
	values, ok := md[key]
	if !ok || len(values) == 0 {
		return "", verificationError(KindMalformedEnvelope, ErrMalformedEnvelope, key,
			"required control header is missing")
	}
	if len(values) != 1 {
		return "", verificationError(KindMalformedEnvelope, ErrMalformedEnvelope, key,
			"control header must have exactly one value, got %d", len(values))
	}
	return values[0], nil
}

// optionalControlValue returns the value of an optional control header. A
// present-but-multi-valued header is still malformed.
func optionalControlValue(md metadata.MD, key string) (string, error) {
	values, ok := md[key]
	if !ok || len(values) == 0 {
		return "", nil
	}
	if len(values) != 1 {
		return "", verificationError(KindMalformedEnvelope, ErrMalformedEnvelope, key,
			"control header must have exactly one value, got %d", len(values))
	}
	return values[0], nil
}

// parseManifest splits and validates the x-msig-pkeys manifest and returns the
// sorted unique key list. An empty manifest is valid and signs an empty
// protected segment.
func parseManifest(raw string) ([]string, error) {
	if raw == "" {
		return []string{}, nil
	}
	parts := strings.Split(raw, ",")
	keys := make([]string, 0, len(parts))
	for _, part := range parts {
		if !validMetadataKey(part) {
			return nil, verificationError(KindMalformedEnvelope, ErrMalformedEnvelope, HeaderProtectedKeys,
				"manifest entry %q is not a valid metadata key", part)
		}
		if isControlHeader(part) {
			return nil, verificationError(KindMalformedEnvelope, ErrMalformedEnvelope, HeaderProtectedKeys,
				"protected manifest must not list control header %q", part)
		}
		keys = append(keys, part)
	}
	sort.Strings(keys)
	for i := 1; i < len(keys); i++ {
		if keys[i] == keys[i-1] {
			return nil, verificationError(KindMalformedEnvelope, ErrMalformedEnvelope, HeaderProtectedKeys,
				"duplicate protected key %q in manifest", keys[i])
		}
	}
	return keys, nil
}

// validMetadataKey reports whether key uses only the characters allowed in
// canonical gRPC metadata keys (lowercase digits, letters, '-', '_', '.').
func validMetadataKey(key string) bool {
	if key == "" || len(key) > 256 {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
		case c == '-' || c == '_' || c == '.':
		default:
			return false
		}
	}
	return true
}

func isControlHeader(key string) bool {
	return strings.HasPrefix(key, HeaderPrefix)
}

// normalizeMetadata returns a fresh map with lowercase keys and copied value
// slices. It never touches the input map.
func normalizeMetadata(md metadata.MD) metadata.MD {
	out := make(metadata.MD, len(md))
	for key, values := range md {
		canonicalKey := strings.ToLower(key)
		out[canonicalKey] = append(out[canonicalKey], values...)
	}
	return out
}

// normalizeForVerify returns md unchanged when every key already uses the
// canonical lowercase metadata form (the common path for metadata received
// through gRPC). Otherwise it returns a lowercase copied map. Verification
// only reads the map and copies values into Result, so aliasing the input on
// the fast path is safe and keeps the hot path allocation-free.
func normalizeForVerify(md metadata.MD) metadata.MD {
	for key := range md {
		for i := 0; i < len(key); i++ {
			if key[i] >= 'A' && key[i] <= 'Z' {
				return normalizeMetadata(md)
			}
		}
	}
	return md
}

// normalizeSegment validates a segment map and returns a lowercase copied map
// plus the sorted list of its keys.
func normalizeSegment(segment metadata.MD, label string) (metadata.MD, []string, error) {
	normalized := make(metadata.MD, len(segment))
	keys := make([]string, 0, len(segment))
	for key, values := range segment {
		canonicalKey := strings.ToLower(key)
		if isControlHeader(canonicalKey) {
			return nil, nil, fmt.Errorf("%w: %s segment must not contain control header %q", ErrInvalidInput, label, key)
		}
		if !validMetadataKey(canonicalKey) {
			return nil, nil, fmt.Errorf("%w: %s metadata key %q is not a valid gRPC metadata key", ErrInvalidInput, label, key)
		}
		normalized[canonicalKey] = append([]string(nil), values...)
		keys = append(keys, canonicalKey)
	}
	sort.Strings(keys)
	return normalized, keys, nil
}

// canonicalMessage builds the deterministic byte string covered by the
// signature.
//
// The envelope lines carry only restricted tokens. Each segment value is
// length-prefixed, so repeated values for one key, empty values and arbitrary
// byte content cannot be re-interpreted as a different sequence. Signing and
// verification regenerate this exact layout from structured data.
func canonicalMessage(version, alg, keyID, createdUnix, manifest string, md metadata.MD, protectedKeys []string) []byte {
	capacityHint := len("GRPC-METASIGN-V1\n") +
		len("v=\n") + len(version) +
		len("alg=\n") + len(alg) +
		len("kid=\n") + len(keyID) +
		len("ts=\n") + len(createdUnix) +
		len("pkeys=\n") + len(manifest)
	for _, key := range protectedKeys {
		capacityHint += len(key) + 2
		for _, value := range md[key] {
			// Decimal length prefix plus ':' and trailing newline; +8 covers
			// the maximum width of an int length prefix.
			capacityHint += len(value) + 10
		}
		capacityHint++
	}
	message := make([]byte, 0, capacityHint)
	message = append(message, "GRPC-METASIGN-V1\n"...)
	message = append(message, "v="...)
	message = append(message, version...)
	message = append(message, '\n')
	message = append(message, "alg="...)
	message = append(message, alg...)
	message = append(message, '\n')
	message = append(message, "kid="...)
	message = append(message, keyID...)
	message = append(message, '\n')
	message = append(message, "ts="...)
	message = append(message, createdUnix...)
	message = append(message, '\n')
	message = append(message, "pkeys="...)
	message = append(message, manifest...)
	message = append(message, '\n')

	for _, key := range protectedKeys {
		message = append(message, key...)
		message = append(message, '\n')
		for _, value := range md[key] {
			message = strconv.AppendInt(message, int64(len(value)), 10)
			message = append(message, ':')
			message = append(message, value...)
			message = append(message, '\n')
		}
		message = append(message, '\n')
	}
	return message
}

// SplitSegments structurally partitions a signed metadata set into the
// protected and appendable segments and returns the parsed envelope. It does
// not verify the signature; use Verifier.Verify for authentication and
// tamper detection.
func SplitSegments(md metadata.MD) (protected metadata.MD, appendable metadata.MD, envelope *Envelope, err error) {
	normalized := normalizeMetadata(md)
	parsed, err := parseEnvelope(normalized)
	if err != nil {
		return nil, nil, nil, err
	}
	protectedKeys, err := parseManifest(parsed.protectedKeysRaw)
	if err != nil {
		return nil, nil, nil, err
	}
	protectedSet := make(map[string]bool, len(protectedKeys))
	protected = make(metadata.MD, len(protectedKeys))
	for _, key := range protectedKeys {
		protected[key] = append([]string(nil), normalized[key]...)
		protectedSet[key] = true
	}
	appendable = make(metadata.MD)
	for key, values := range normalized {
		if knownControlHeaders[key] || protectedSet[key] {
			continue
		}
		appendable[key] = append([]string(nil), values...)
	}
	createdUnix, _ := strconv.ParseInt(parsed.createdRaw, 10, 64)
	envelope = &Envelope{
		Version:       parsed.version,
		Alg:           Algorithm(parsed.alg),
		KeyID:         parsed.keyID,
		Created:       time.Unix(createdUnix, 0),
		ProtectedKeys: append([]string(nil), protectedKeys...),
	}
	return protected, appendable, envelope, nil
}

// ProxyAppend returns a copy of md with pairs appended to the appendable
// segment. It enforces the proxy rule structurally: pairs may only introduce
// new non-control keys; targeting a protected key or any x-msig-* control
// header returns ErrProxyAppendProtected. The input md is not modified.
//
// A proxy that manipulates metadata without this helper is still constrained
// by the signature: any change to the protected segment is rejected by
// Verifier.Verify.
func ProxyAppend(md metadata.MD, pairs ...string) (metadata.MD, error) {
	if len(pairs)%2 == 1 {
		return nil, fmt.Errorf("%w: ProxyAppend requires key/value pairs", ErrInvalidInput)
	}
	out := md.Copy()

	var protectedSet map[string]bool
	if manifestValues, ok := out[HeaderProtectedKeys]; ok {
		if len(manifestValues) != 1 {
			return nil, verificationError(KindMalformedEnvelope, ErrMalformedEnvelope, HeaderProtectedKeys,
				"control header must have exactly one value, got %d", len(manifestValues))
		}
		protectedKeys, err := parseManifest(manifestValues[0])
		if err != nil {
			return nil, err
		}
		protectedSet = make(map[string]bool, len(protectedKeys))
		for _, key := range protectedKeys {
			protectedSet[key] = true
		}
	} else if _, hasSignature := out[HeaderSignature]; hasSignature {
		return nil, verificationError(KindMalformedEnvelope, ErrMalformedEnvelope, HeaderProtectedKeys,
			"signed metadata is missing the protected-key manifest")
	}

	for i := 0; i < len(pairs); i += 2 {
		key := strings.ToLower(pairs[i])
		value := pairs[i+1]
		if !validMetadataKey(key) {
			return nil, fmt.Errorf("%w: metadata key %q is not a valid gRPC metadata key", ErrInvalidInput, pairs[i])
		}
		if knownControlHeaders[key] || isControlHeader(key) {
			return nil, fmt.Errorf("%w: %s is a reserved control header", ErrProxyAppendProtected, key)
		}
		if protectedSet != nil && protectedSet[key] {
			return nil, fmt.Errorf("%w: key %q is in the protected segment and cannot be appended to", ErrProxyAppendProtected, key)
		}
		out[key] = append(out[key], value)
	}
	return out, nil
}
