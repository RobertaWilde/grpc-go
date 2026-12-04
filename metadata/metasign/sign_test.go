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
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/grpc/metadata"
)

// testHMACSecret is exactly 32 bytes, matching a recommended HMAC-SHA256 key.
const testHMACSecret = "0123456789abcdef0123456789abcdef"

func newTestSigner(tb testing.TB, opts ...SignerOption) *Signer {
	tb.Helper()
	signer, err := NewHMACSigner([]byte(testHMACSecret), opts...)
	if err != nil {
		tb.Fatalf("NewHMACSigner failed: %v", err)
	}
	return signer
}

func newTestVerifier(tb testing.TB, opts ...VerifierOption) *Verifier {
	tb.Helper()
	verifier, err := NewHMACVerifier([]byte(testHMACSecret), opts...)
	if err != nil {
		tb.Fatalf("NewHMACVerifier failed: %v", err)
	}
	return verifier
}

// fixtureMD is the representative client metadata: several keys, a key with
// three ordered values (same key, multiple values), and an explicit empty
// value.
func fixtureMD() metadata.MD {
	return metadata.Pairs(
		"x-tenant", "acme",
		"x-user-id", "u-42",
		"x-role", "admin",
		"x-tags", "alpha",
		"x-tags", "beta",
		"x-tags", "gamma",
		"x-empty", "",
	)
}

func signFixture(t *testing.T, signer *Signer) metadata.MD {
	t.Helper()
	signed, err := signer.Sign(fixtureMD())
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	return signed
}

func asVerificationError(t *testing.T, err error) *VerificationError {
	t.Helper()
	var verificationErr *VerificationError
	if !errors.As(err, &verificationErr) {
		t.Fatalf("expected *VerificationError, got %T: %v", err, err)
	}
	return verificationErr
}

func TestHMACRoundTrip(t *testing.T) {
	signer := newTestSigner(t, WithSignerKeyID("key-1"))
	verifier := newTestVerifier(t)

	signed := signFixture(t, signer)

	if got := signed.Get(HeaderVersion); len(got) != 1 || got[0] != Version1 {
		t.Fatalf("version header = %v, want [%s]", got, Version1)
	}
	if got := signed.Get(HeaderAlgorithm); len(got) != 1 || got[0] != string(AlgorithmHMACSHA256) {
		t.Fatalf("algorithm header = %v", got)
	}
	if got := signed.Get(HeaderKeyID); len(got) != 1 || got[0] != "key-1" {
		t.Fatalf("key id header = %v, want [key-1]", got)
	}
	if got := signed.Get(HeaderProtectedKeys); len(got) != 1 {
		t.Fatalf("pkeys header = %v", got)
	}
	if sig := signed.Get(HeaderSignature); len(sig) != 1 || len(sig[0]) == 0 {
		t.Fatalf("signature header missing or empty: %v", sig)
	}

	result, err := verifier.Verify(signed)
	if err != nil {
		t.Fatalf("Verify failed for valid signed metadata: %v", err)
	}
	if diff := cmp.Diff(fixtureMD(), result.Protected); diff != "" {
		t.Errorf("Protected segment mismatch (-want +got):\n%s", diff)
	}
	if len(result.Appendable) != 0 {
		t.Errorf("Appendable segment = %v, want empty", result.Appendable)
	}
	for key := range fixtureMD() {
		if got := result.Source(key); got != SourceClient {
			t.Errorf("Source(%q) = %s, want client", key, got)
		}
	}
	if result.Envelope.Alg != AlgorithmHMACSHA256 {
		t.Errorf("Envelope.Alg = %q", result.Envelope.Alg)
	}
	if result.Envelope.KeyID != "key-1" {
		t.Errorf("Envelope.KeyID = %q", result.Envelope.KeyID)
	}
	wantKeys := []string{"x-empty", "x-role", "x-tags", "x-tenant", "x-user-id"}
	if diff := cmp.Diff(wantKeys, result.Envelope.ProtectedKeys); diff != "" {
		t.Errorf("ProtectedKeys mismatch (-want +got):\n%s", diff)
	}
}

// TestBoundaryMissingSignature covers the required boundary "metadata missing
// the signature field": completely unsigned metadata, a signed envelope with
// the signature header deleted, and an empty signature value are all rejected.
func TestBoundaryMissingSignature(t *testing.T) {
	verifier := newTestVerifier(t)

	t.Run("no envelope at all", func(t *testing.T) {
		_, err := verifier.Verify(fixtureMD())
		ve := asVerificationError(t, err)
		if ve.Kind != KindMissingSignature {
			t.Errorf("Kind = %s, want %s", ve.Kind, KindMissingSignature)
		}
		if !errors.Is(err, ErrMissingSignature) {
			t.Errorf("error %v does not wrap ErrMissingSignature", err)
		}
	})

	t.Run("signature header deleted after signing", func(t *testing.T) {
		signed := signFixture(t, newTestSigner(t))
		tampered := signed.Copy()
		tampered.Delete(HeaderSignature)
		_, err := verifier.Verify(tampered)
		ve := asVerificationError(t, err)
		if ve.Kind != KindMissingSignature {
			t.Errorf("Kind = %s, want %s", ve.Kind, KindMissingSignature)
		}
	})

	t.Run("empty signature value", func(t *testing.T) {
		signed := signFixture(t, newTestSigner(t))
		tampered := signed.Copy()
		tampered.Set(HeaderSignature, "")
		_, err := verifier.Verify(tampered)
		if err == nil {
			t.Fatal("Verify succeeded with empty signature")
		}
		if !errors.Is(err, ErrMissingSignature) {
			t.Errorf("error %v does not wrap ErrMissingSignature", err)
		}
	})

	t.Run("nil metadata", func(t *testing.T) {
		_, err := verifier.Verify(nil)
		if err == nil || !errors.Is(err, ErrMissingSignature) {
			t.Fatalf("Verify(nil) error = %v, want ErrMissingSignature", err)
		}
	})
}

// TestBoundaryProxyAppend covers "verify after the proxy appends metadata":
// a proxy using the ordinary metadata API adds new keys; verification still
// succeeds and the appended entries are classified as the proxy segment.
func TestBoundaryProxyAppend(t *testing.T) {
	signer := newTestSigner(t)
	verifier := newTestVerifier(t)
	signed := signFixture(t, signer)

	// A real proxy manipulates the flat MD through the public API. It adds
	// routing/source markers under fresh keys and never touches client keys.
	forwarded := signed.Copy()
	forwarded.Append("x-proxy-id", "edge-shanghai-1")
	forwarded.Append("x-trace-id", "4bf92f3577b34da6a3ce929d0e0e4736")
	forwarded.Append("x-forwarded-for", "203.0.113.7")

	result, err := verifier.Verify(forwarded)
	if err != nil {
		t.Fatalf("Verify after proxy append failed: %v", err)
	}
	if diff := cmp.Diff(fixtureMD(), result.Protected); diff != "" {
		t.Errorf("protected segment changed after proxy append (-want +got):\n%s", diff)
	}
	wantAppendable := metadata.Pairs(
		"x-proxy-id", "edge-shanghai-1",
		"x-trace-id", "4bf92f3577b34da6a3ce929d0e0e4736",
		"x-forwarded-for", "203.0.113.7",
	)
	if diff := cmp.Diff(wantAppendable, result.Appendable); diff != "" {
		t.Errorf("appendable segment mismatch (-want +got):\n%s", diff)
	}
	for key := range wantAppendable {
		if got := result.Source(key); got != SourceProxy {
			t.Errorf("Source(%q) = %s, want proxy", key, got)
		}
	}
	if got := result.Source("x-user-id"); got != SourceClient {
		t.Errorf("Source(x-user-id) = %s, want client", got)
	}

	// The dedicated ProxyAppend helper expresses the same policy and also
	// returns a verifiable envelope.
	viaHelper, err := ProxyAppend(signed, "x-proxy-id", "edge-helper")
	if err != nil {
		t.Fatalf("ProxyAppend failed: %v", err)
	}
	helperResult, err := verifier.Verify(viaHelper)
	if err != nil {
		t.Fatalf("Verify after ProxyAppend failed: %v", err)
	}
	if got := helperResult.Appendable.Get("x-proxy-id"); len(got) != 1 || got[0] != "edge-helper" {
		t.Errorf("ProxyAppend value = %v", got)
	}
}

// TestBoundarySameKeyMultipleValues covers "same key, multiple values": all
// values are signed in transmission order and every structural change to the
// value list is detected.
func TestBoundarySameKeyMultipleValues(t *testing.T) {
	signer := newTestSigner(t)
	verifier := newTestVerifier(t)

	t.Run("ordered values preserved", func(t *testing.T) {
		signed := signFixture(t, signer)
		result, err := verifier.Verify(signed)
		if err != nil {
			t.Fatalf("Verify failed: %v", err)
		}
		want := []string{"alpha", "beta", "gamma"}
		if got := result.Protected.Get("x-tags"); !cmp.Equal(got, want) {
			t.Errorf("x-tags = %v, want %v", got, want)
		}
	})

	mutations := map[string]func(metadata.MD){
		"change one value": func(md metadata.MD) {
			md["x-tags"][1] = "BETA"
		},
		"append value to protected key": func(md metadata.MD) {
			md.Append("x-tags", "delta")
		},
		"reorder values": func(md metadata.MD) {
			md["x-tags"] = []string{"gamma", "beta", "alpha"}
		},
		"drop one value": func(md metadata.MD) {
			md["x-tags"] = []string{"alpha", "gamma"}
		},
		"change another key value": func(md metadata.MD) {
			md["x-user-id"][0] = "u-999"
		},
		"append to single-value protected key": func(md metadata.MD) {
			md.Append("x-role", "superuser")
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			signed := signFixture(t, signer)
			tampered := signed.Copy()
			mutate(tampered)
			_, err := verifier.Verify(tampered)
			if err == nil {
				t.Fatalf("Verify accepted mutated metadata: %s", name)
			}
			ve := asVerificationError(t, err)
			if ve.Kind != KindSignatureMismatch {
				t.Errorf("Kind = %s, want %s (error: %v)", ve.Kind, KindSignatureMismatch, err)
			}
			if !errors.Is(err, ErrSignatureInvalid) {
				t.Errorf("error %v does not wrap ErrSignatureInvalid", err)
			}
		})
	}

	t.Run("delete whole protected key", func(t *testing.T) {
		signed := signFixture(t, signer)
		tampered := signed.Copy()
		tampered.Delete("x-tags")
		_, err := verifier.Verify(tampered)
		ve := asVerificationError(t, err)
		if ve.Kind != KindMissingProtectedKey && ve.Kind != KindSignatureMismatch {
			t.Errorf("Kind = %s, want MissingProtectedKey or SignatureMismatch", ve.Kind)
		}
	})
}

// TestBoundaryTruncatedSignature covers "signature truncated": shortened or
// length-invalid signature values must be rejected, never accepted.
func TestBoundaryTruncatedSignature(t *testing.T) {
	signer := newTestSigner(t)
	verifier := newTestVerifier(t)
	signed := signFixture(t, signer)
	fullSig := signed.Get(HeaderSignature)[0]

	for _, cut := range []int{0, 1, 5, 10, 20, len(fullSig) / 2, len(fullSig) - 1} {
		if cut > len(fullSig) {
			continue
		}
		t.Run(fmt.Sprintf("truncate_%d", cut), func(t *testing.T) {
			tampered := signed.Copy()
			tampered.Set(HeaderSignature, fullSig[:cut])
			_, err := verifier.Verify(tampered)
			if err == nil {
				t.Fatalf("Verify accepted truncated signature %q (cut=%d)", fullSig[:cut], cut)
			}
			ve := asVerificationError(t, err)
			if ve.Kind != KindMalformedSignature && ve.Kind != KindSignatureMismatch && ve.Kind != KindMissingSignature {
				t.Errorf("Kind = %s, want a signature rejection kind", ve.Kind)
			}
		})
	}

	t.Run("corrupt one signature character", func(t *testing.T) {
		corrupt := []byte(fullSig)
		if corrupt[len(corrupt)-1] == 'A' {
			corrupt[len(corrupt)-1] = 'B'
		} else {
			corrupt[len(corrupt)-1] = 'A'
		}
		tampered := signed.Copy()
		tampered.Set(HeaderSignature, string(corrupt))
		_, err := verifier.Verify(tampered)
		ve := asVerificationError(t, err)
		if ve.Kind != KindSignatureMismatch {
			t.Errorf("Kind = %s, want SignatureMismatch", ve.Kind)
		}
	})

	t.Run("decodes but wrong length", func(t *testing.T) {
		shortBytes := make([]byte, 16)
		tampered := signed.Copy()
		tampered.Set(HeaderSignature, base64.RawURLEncoding.EncodeToString(shortBytes))
		_, err := verifier.Verify(tampered)
		ve := asVerificationError(t, err)
		if ve.Kind != KindMalformedSignature {
			t.Errorf("Kind = %s, want MalformedSignature", ve.Kind)
		}
	})
}

// TestEnvelopeTamperDetection verifies that the envelope control fields are
// themselves bound by the signature and that the reserved namespace is
// fail-closed.
func TestEnvelopeTamperDetection(t *testing.T) {
	signer := newTestSigner(t, WithSignerKeyID("k1"))
	verifier := newTestVerifier(t)
	signed := signFixture(t, signer)

	cases := map[string]func(metadata.MD){
		"version changed":   func(md metadata.MD) { md.Set(HeaderVersion, "2") },
		"algorithm changed": func(md metadata.MD) { md.Set(HeaderAlgorithm, string(AlgorithmEd25519)) },
		"key id changed":    func(md metadata.MD) { md.Set(HeaderKeyID, "attacker-key") },
		"timestamp changed": func(md metadata.MD) { md.Set(HeaderCreated, "1700000000") },
		"manifest key added": func(md metadata.MD) {
			md.Set(HeaderProtectedKeys, "x-empty,x-extra,x-role,x-tags,x-tenant,x-user-id")
			md.Set("x-extra", "evil")
		},
		"manifest reordered": func(md metadata.MD) {
			md.Set(HeaderProtectedKeys, "x-user-id,x-tenant,x-tags,x-role,x-empty")
		},
		"unknown control header": func(md metadata.MD) { md.Set("x-msig-rogue", "hidden") },
		"duplicate signature values": func(md metadata.MD) {
			signatureValue := md[HeaderSignature][0]
			md[HeaderSignature] = []string{signatureValue, signatureValue}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			tampered := signed.Copy()
			mutate(tampered)
			_, err := verifier.Verify(tampered)
			if err == nil {
				t.Fatalf("Verify accepted tampered envelope: %s", name)
			}
			t.Logf("rejected %s: %v", name, err)
		})
	}

	// A verifier pinned to a key id rejects a mismatched envelope key id even
	// before the cryptographic check.
	pinned := newTestVerifier(t, WithExpectedKeyID("k1"))
	otherKID := signFixture(t, newTestSigner(t, WithSignerKeyID("k2")))
	_, err := pinned.Verify(otherKID)
	ve := asVerificationError(t, err)
	if ve.Kind != KindKeyIDMismatch {
		t.Errorf("pinned key id Kind = %s, want KeyIDMismatch", ve.Kind)
	}
}

func TestWrongSecretRejected(t *testing.T) {
	signed := signFixture(t, newTestSigner(t))
	other, err := NewHMACVerifier([]byte("ffffffffffffffffffffffffffffffff"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = other.Verify(signed)
	ve := asVerificationError(t, err)
	if ve.Kind != KindSignatureMismatch {
		t.Fatalf("Kind = %s, want SignatureMismatch", ve.Kind)
	}
}

func TestEd25519RoundTripAndTamper(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := NewEd25519Signer(privateKey, WithSignerKeyID("ed-k1"))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewEd25519Verifier(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	signed := signFixture(t, signer)
	result, err := verifier.Verify(signed)
	if err != nil {
		t.Fatalf("Ed25519 Verify failed: %v", err)
	}
	if result.Envelope.Alg != AlgorithmEd25519 {
		t.Errorf("alg = %q", result.Envelope.Alg)
	}

	tampered := signed.Copy()
	tampered.Set("x-user-id", "forged")
	if _, err := verifier.Verify(tampered); err == nil {
		t.Fatal("Ed25519 Verify accepted tampered metadata")
	}

	truncated := signed.Copy()
	sig := truncated.Get(HeaderSignature)[0]
	truncated.Set(HeaderSignature, sig[:len(sig)/2])
	if _, err := verifier.Verify(truncated); err == nil {
		t.Fatal("Ed25519 Verify accepted truncated signature")
	}

	// A verifier configured for HMAC must not accept an Ed25519 envelope.
	hmacVerifier := newTestVerifier(t)
	if _, err := hmacVerifier.Verify(signed); err == nil {
		t.Fatal("HMAC verifier accepted Ed25519 envelope")
	}
}

func TestFreshnessWindow(t *testing.T) {
	fixed := time.Unix(1_800_000_000, 0).UTC()
	signer := newTestSigner(t, withSignerClock(func() time.Time { return fixed }))
	signed := signFixture(t, signer)

	verifier := newTestVerifier(t,
		WithMaxAge(time.Minute),
		WithVerifierClock(func() time.Time { return fixed.Add(30 * time.Second) }),
	)
	if _, err := verifier.Verify(signed); err != nil {
		t.Errorf("fresh metadata rejected: %v", err)
	}

	expired := newTestVerifier(t,
		WithMaxAge(time.Minute),
		WithVerifierClock(func() time.Time { return fixed.Add(2 * time.Minute) }),
	)
	_, err := expired.Verify(signed)
	ve := asVerificationError(t, err)
	if ve.Kind != KindExpired {
		t.Errorf("expired Kind = %s, want Expired", ve.Kind)
	}

	futureSkew := newTestVerifier(t,
		WithMaxAge(time.Minute),
		WithVerifierClock(func() time.Time { return fixed.Add(-2 * time.Minute) }),
	)
	if _, err := futureSkew.Verify(signed); err == nil {
		t.Error("future-dated metadata outside window was accepted")
	}

	// Disabled window (default) never enforces freshness.
	noWindow := newTestVerifier(t, WithVerifierClock(func() time.Time { return fixed.Add(24 * time.Hour) }))
	if _, err := noWindow.Verify(signed); err != nil {
		t.Errorf("default (no max age) verification failed far in the future: %v", err)
	}
}

func TestSignSegmentsExplicitTwoSegments(t *testing.T) {
	signer := newTestSigner(t)
	verifier := newTestVerifier(t)

	protected := metadata.Pairs("x-client-key", "client-value", "x-shared", "p1", "x-shared", "p2")
	appendable := metadata.Pairs("x-proxy-key", "proxy-value")
	signed, err := signer.SignSegments(protected, appendable)
	if err != nil {
		t.Fatalf("SignSegments: %v", err)
	}
	result, err := verifier.Verify(signed)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if diff := cmp.Diff(protected, result.Protected); diff != "" {
		t.Errorf("protected mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(appendable, result.Appendable); diff != "" {
		t.Errorf("appendable mismatch (-want +got):\n%s", diff)
	}

	// The appendable segment is unsigned by design: changing it after signing
	// does not invalidate the client signature; the server attributes it to
	// the proxy segment.
	mutated := signed.Copy()
	mutated.Set("x-proxy-key", "changed-by-proxy")
	result2, err := verifier.Verify(mutated)
	if err != nil {
		t.Fatalf("Verify after append-segment change failed: %v", err)
	}
	if got := result2.Appendable.Get("x-proxy-key"); len(got) != 1 || got[0] != "changed-by-proxy" {
		t.Errorf("appendable value = %v", got)
	}

	// A key cannot be declared in both segments.
	if _, err := signer.SignSegments(metadata.Pairs("x-shared", "a"), metadata.Pairs("x-shared", "b")); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("overlapping segments error = %v, want ErrInvalidInput", err)
	}
}

func TestProxyAppendPolicy(t *testing.T) {
	signed := signFixture(t, newTestSigner(t))

	if _, err := ProxyAppend(signed, "x-proxy-id", "edge-1"); err != nil {
		t.Errorf("ProxyAppend new key failed: %v", err)
	}
	if _, err := ProxyAppend(signed, "x-odd"); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("odd pairs error = %v, want ErrInvalidInput", err)
	}
	_, err := ProxyAppend(signed, "x-user-id", "attacker")
	if !errors.Is(err, ErrProxyAppendProtected) {
		t.Errorf("append to protected key error = %v, want ErrProxyAppendProtected", err)
	}
	_, err = ProxyAppend(signed, HeaderSignature, "forged")
	if !errors.Is(err, ErrProxyAppendProtected) {
		t.Errorf("append control header error = %v, want ErrProxyAppendProtected", err)
	}
	_, err = ProxyAppend(signed, "bad:key", "v")
	if !errors.Is(err, ErrInvalidInput) {
		t.Errorf("invalid key error = %v, want ErrInvalidInput", err)
	}

	// The helper must not mutate its input.
	before := signed.Copy()
	if _, err := ProxyAppend(signed, "x-proxy-id", "edge-1"); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(before, signed); diff != "" {
		t.Errorf("ProxyAppend mutated input (-before +after):\n%s", diff)
	}
}

func TestSplitSegments(t *testing.T) {
	signed := signFixture(t, newTestSigner(t))
	forwarded := signed.Copy()
	forwarded.Append("x-proxy-id", "edge-1")

	protected, appendable, envelope, err := SplitSegments(forwarded)
	if err != nil {
		t.Fatalf("SplitSegments: %v", err)
	}
	if diff := cmp.Diff(fixtureMD(), protected); diff != "" {
		t.Errorf("protected split mismatch (-want +got):\n%s", diff)
	}
	if got := appendable.Get("x-proxy-id"); len(got) != 1 || got[0] != "edge-1" {
		t.Errorf("appendable split = %v", appendable)
	}
	wantKeys := []string{"x-empty", "x-role", "x-tags", "x-tenant", "x-user-id"}
	if diff := cmp.Diff(wantKeys, envelope.ProtectedKeys); diff != "" {
		t.Errorf("envelope keys mismatch (-want +got):\n%s", diff)
	}
	if envelope.Alg != AlgorithmHMACSHA256 {
		t.Errorf("envelope alg = %q", envelope.Alg)
	}

	if _, _, _, err := SplitSegments(fixtureMD()); !errors.Is(err, ErrMissingSignature) {
		t.Errorf("SplitSegments unsigned error = %v, want ErrMissingSignature", err)
	}
}

func TestVerifyDoesNotMutateInput(t *testing.T) {
	signed := signFixture(t, newTestSigner(t))
	before := signed.Copy()
	verifier := newTestVerifier(t)
	if _, err := verifier.Verify(signed); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(before, signed); diff != "" {
		t.Errorf("Verify mutated input (-before +after):\n%s", diff)
	}
}

func TestSignIsIdempotent(t *testing.T) {
	signer := newTestSigner(t)
	verifier := newTestVerifier(t)
	signed := signFixture(t, signer)
	again, err := signer.Sign(signed)
	if err != nil {
		t.Fatalf("re-sign failed: %v", err)
	}
	result, err := verifier.Verify(again)
	if err != nil {
		t.Fatalf("Verify re-signed metadata failed: %v", err)
	}
	if diff := cmp.Diff(fixtureMD(), result.Protected); diff != "" {
		t.Errorf("re-signed protected mismatch (-want +got):\n%s", diff)
	}
}

func TestConcurrentVerify(t *testing.T) {
	signed := signFixture(t, newTestSigner(t))
	verifier := newTestVerifier(t)

	const goroutines = 32
	const iterations = 100
	var wg sync.WaitGroup
	errCh := make(chan error, goroutines*iterations)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				result, err := verifier.Verify(signed)
				if err != nil {
					errCh <- err
					return
				}
				if result.Source("x-user-id") != SourceClient {
					errCh <- fmt.Errorf("unexpected source")
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent Verify error: %v", err)
	}
}

func TestConstructorValidation(t *testing.T) {
	if _, err := NewHMACSigner(nil); err == nil {
		t.Error("NewHMACSigner(nil) expected error")
	}
	if _, err := NewHMACVerifier([]byte{}); err == nil {
		t.Error("NewHMACVerifier(empty) expected error")
	}
	if _, err := NewEd25519Signer(ed25519.PrivateKey(make([]byte, 10))); err == nil {
		t.Error("NewEd25519Signer(short) expected error")
	}
	if _, err := NewEd25519Verifier(ed25519.PublicKey(make([]byte, 10))); err == nil {
		t.Error("NewEd25519Verifier(short) expected error")
	}
	if _, err := NewHMACSigner([]byte(testHMACSecret), WithSignerKeyID("bad id!")); err == nil {
		t.Error("invalid key id expected error")
	}
}

// TestCanonicalMessageIsStable guards the canonical encoding against
// accidental changes that would break interoperability between signer and
// verifier builds.
func TestCanonicalMessageIsStable(t *testing.T) {
	md := metadata.Pairs("x-b", "v2", "x-a", "v1", "x-a", "v3")
	keys := []string{"x-a", "x-b"}
	first := canonicalMessage(Version1, string(AlgorithmHMACSHA256), "kid", "1700000000", "x-a,x-b", md, keys)
	second := canonicalMessage(Version1, string(AlgorithmHMACSHA256), "kid", "1700000000", "x-a,x-b", md, keys)
	if !bytesEqual(first, second) {
		t.Fatal("canonical message not deterministic")
	}
	if !strings.Contains(string(first), "x-a\n2:v1\n2:v3\n") {
		t.Errorf("canonical message does not preserve ordered multi-values: %q", first)
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
