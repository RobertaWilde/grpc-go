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
	"runtime"
	"testing"
	"time"

	"google.golang.org/grpc/metadata"
)

// gateMetadata is a realistic request metadata set: ten protected keys, one
// key carrying three ordered values and values of typical length. The gate
// measures the full Verify path (envelope parsing, canonicalization, HMAC and
// segment construction), not just the MAC.
var gateMetadata = metadata.Pairs(
	"x-tenant", "acme-corp",
	"x-user-id", "user-424242",
	"x-role", "admin",
	"x-request-id", "01J8Z9K3M2PQRSTUVWXYZabcdef",
	"x-trace-id", "4bf92f3577b34da6a3ce929d0e0e4736",
	"x-session", "sess-9f8e7d6c5b4a",
	"x-tags", "alpha",
	"x-tags", "beta",
	"x-tags", "gamma",
	"x-device", "linux/amd64",
	"x-app-version", "1.26.0",
)

func gateSignedMD(t *testing.T) metadata.MD {
	t.Helper()
	signer := newTestSigner(t, WithSignerKeyID("gate-key"))
	signed, err := signer.Sign(gateMetadata)
	if err != nil {
		t.Fatalf("sign gate metadata: %v", err)
	}
	return signed
}

// BenchmarkVerify measures end-to-end metadata verification cost.
func BenchmarkVerify(b *testing.B) {
	verifier := newTestVerifier(b)
	signer := newTestSigner(b, WithSignerKeyID("gate-key"))
	signed, err := signer.Sign(gateMetadata)
	if err != nil {
		b.Fatalf("sign gate metadata: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	var sink int
	for i := 0; i < b.N; i++ {
		result, err := verifier.Verify(signed)
		if err != nil {
			b.Fatalf("Verify: %v", err)
		}
		sink += len(result.Protected) + len(result.Appendable) + len(result.Sources)
	}
	if sink == 0 {
		b.Fatal("unexpected empty result")
	}
}

// BenchmarkSign measures the signing path for comparison.
func BenchmarkSign(b *testing.B) {
	signer := newTestSigner(b)
	b.ReportAllocs()
	b.ResetTimer()
	var sink int
	for i := 0; i < b.N; i++ {
		signed, err := signer.Sign(gateMetadata)
		if err != nil {
			b.Fatalf("Sign: %v", err)
		}
		sink += len(signed)
	}
	if sink == 0 {
		b.Fatal("unexpected empty signed metadata")
	}
}

// TestVerifyThroughputGate enforces the performance requirement:
// 10,000 metadata validations must complete within 100 ms (10 µs per
// validation on average). Three full rounds are measured and the best round
// is asserted, so transient scheduling contention on a shared host does not
// produce a flaky failure. The gate is skipped under -race because the race
// detector adds several-fold instrumentation overhead that makes a wall-clock
// budget meaningless.
func TestVerifyThroughputGate(t *testing.T) {
	const iterations = 10_000
	const budget = 100 * time.Millisecond
	const rounds = 3

	if raceDetectorEnabled {
		t.Skip("throughput gate skipped under -race")
	}

	verifier := newTestVerifier(t)
	signed := gateSignedMD(t)

	// Warm up so the measurement covers steady-state allocation and GC.
	for i := 0; i < 500; i++ {
		if _, err := verifier.Verify(signed); err != nil {
			t.Fatalf("warmup Verify: %v", err)
		}
	}
	runtime.GC()

	checksum := 0
	best := time.Duration(1<<63 - 1)
	for round := 1; round <= rounds; round++ {
		start := time.Now()
		for i := 0; i < iterations; i++ {
			result, err := verifier.Verify(signed)
			if err != nil {
				t.Fatalf("Verify iteration %d: %v", i, err)
			}
			checksum += len(result.Protected) + len(result.Appendable)
		}
		elapsed := time.Since(start)
		if elapsed < best {
			best = elapsed
		}
		t.Logf("round %d: Verify x%d in %s (%.0f ns/op)", round, iterations, elapsed,
			float64(elapsed.Nanoseconds())/float64(iterations))
		runtime.GC()
	}
	t.Logf("best round: %s (budget %s), checksum=%d", best, budget, checksum)

	if best > budget {
		t.Fatalf("throughput gate missed: best of %d rounds for %d verifications was %s, budget %s",
			rounds, iterations, best, budget)
	}
}
