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

package metasign_test

import (
	"fmt"

	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/metadata/metasign"
)

// Example shows the end-to-end metadata signing flow: the client signs its
// protected segment, a proxy appends routing metadata to the appendable
// segment, and the server verifies the signature and attributes sources.
func Example() {
	secret := []byte("client-and-server-shared-secret-32b!")
	signer, err := metasign.NewHMACSigner(secret, metasign.WithSignerKeyID("client-1"))
	if err != nil {
		panic(err)
	}
	verifier, err := metasign.NewHMACVerifier(secret)
	if err != nil {
		panic(err)
	}

	clientMD := metadata.Pairs(
		"x-user-id", "u-42",
		"x-tenant", "acme",
	)
	signed, err := signer.Sign(clientMD)
	if err != nil {
		panic(err)
	}

	// The proxy only appends new keys; it never touches the signed keys.
	forwarded, err := metasign.ProxyAppend(signed,
		"x-proxy-id", "edge-1",
		"x-trace-id", "trace-abc",
	)
	if err != nil {
		panic(err)
	}

	result, err := verifier.Verify(forwarded)
	if err != nil {
		panic(err)
	}

	fmt.Println("user:", result.Source("x-user-id"))
	fmt.Println("proxy:", result.Source("x-proxy-id"))

	// Any change to a protected value fails verification.
	tampered := forwarded.Copy()
	tampered.Set("x-user-id", "u-attacker")
	if _, err := verifier.Verify(tampered); err != nil {
		fmt.Println("tampered: rejected")
	}

	// Output:
	// user: client
	// proxy: proxy
	// tampered: rejected
}
