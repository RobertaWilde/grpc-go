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

// Package metasign provides cryptographic signing and source segmentation
// for gRPC metadata.
//
// The problem this package solves is that metadata crossing a proxy cannot
// otherwise be attributed: the server sees one flat map and cannot tell which
// entries the original client set and which entries an intermediary appended.
// metasign divides every signed metadata set into two structural segments:
//
//   - The protected segment contains the client-owned entries named by the
//     signed manifest header x-msig-pkeys. Every key and every value (including
//     repeated values for the same key, in wire order) is covered by a
//     signature. Any addition, deletion, value change, reordering or manifest
//     change in this segment makes Verify fail.
//   - The appendable segment contains every other non-control header. A proxy
//     may add new keys (for example x-proxy-id or x-trace-id) freely; those
//     entries are not covered by the client signature and Verify keeps
//     accepting the request while reporting them with SourceProxy. A proxy
//     cannot append a value to a protected key without breaking the signature.
//
// The envelope is carried in reserved x-msig-* metadata headers:
//
//	x-msig-v      format version (currently "1")
//	x-msig-alg    "hmac-sha256" or "ed25519"
//	x-msig-kid    optional key identifier
//	x-msig-ts     signing time as unix seconds
//	x-msig-pkeys  comma-separated, sorted list of protected keys
//	x-msig-sig    RawURL-base64 signature over the canonical message
//
// HMAC-SHA256 is the default and models the deployment where the client and
// server share a secret that the proxy does not hold. Ed25519 is available for
// asymmetric deployments where only the server holds the public key.
//
// Integration with gRPC interceptors is additive: the package exposes
// grpc.UnaryServerInterceptor and grpc.StreamServerInterceptor constructors
// that verify incoming metadata before the downstream chain runs, and client
// interceptors that sign outgoing metadata. The verification result (the two
// segments and per-key source) is attached to the context with
// ContextWithResult and retrieved with ResultFromContext. Existing
// interceptors keep reading metadata.MD through metadata.FromIncomingContext
// exactly as before; the verifier never mutates the incoming metadata.
//
// Server wiring (verifier first so tampered requests are rejected before any
// other interceptor or handler runs):
//
//	v, err := metasign.NewHMACVerifier(secret)
//	if err != nil { log.Fatal(err) }
//	srv := grpc.NewServer(grpc.ChainUnaryInterceptor(
//	    metasign.ServerUnaryInterceptor(v),
//	    loggingInterceptor,
//	))
//
// Client wiring (the signing interceptor is registered last in the chain so
// it signs metadata added by every outer interceptor):
//
//	signer, _ := metasign.NewHMACSigner(secret)
//	conn, err := grpc.NewClient(
//	    target,
//	    grpc.WithTransportCredentials(insecure.NewCredentials()),
//	    grpc.WithChainUnaryInterceptor(
//	        tracingInterceptor,
//	        metasign.ClientUnaryInterceptor(signer),
//	    ),
//	)
//
// A standalone proxy that only appends routing metadata can use ProxyAppend,
// which refuses writes into protected keys or the control namespace. A proxy
// using the ordinary metadata.MD.Append API is still safe: any modification
// of the protected segment is detected by the server.
package metasign
