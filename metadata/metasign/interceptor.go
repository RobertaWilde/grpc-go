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
	"context"
	"errors"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type resultContextKey struct{}

// ContextWithResult returns a context carrying the verification result so
// downstream interceptors and handlers can inspect the segmented sources.
func ContextWithResult(ctx context.Context, result *Result) context.Context {
	return context.WithValue(ctx, resultContextKey{}, result)
}

// ResultFromContext returns the verification result attached by a server
// interceptor, if any.
func ResultFromContext(ctx context.Context) (*Result, bool) {
	result, ok := ctx.Value(resultContextKey{}).(*Result)
	return result, ok
}

// ServerOption configures the server-side verification interceptors.
type ServerOption func(*serverConfig)

type serverConfig struct {
	// optional allows requests without any signature envelope to pass through
	// with no Result attached. A request that carries a malformed or invalid
	// signature is always rejected.
	optional bool
}

// WithOptionalVerification switches the server interceptors to migration
// mode: metadata without the signature header is forwarded to the chain
// instead of being rejected. Tampered or malformed signed metadata is still
// rejected.
func WithOptionalVerification() ServerOption {
	return func(cfg *serverConfig) { cfg.optional = true }
}

// ServerUnaryInterceptor returns a grpc.UnaryServerInterceptor that verifies
// the incoming metadata before invoking the rest of the chain. Register it
// first in grpc.ChainUnaryInterceptor so rejection happens before other
// interceptors and the handler run. A successful verification attaches the
// Result to the context passed downstream; existing interceptors still read
// the original metadata via metadata.FromIncomingContext.
func ServerUnaryInterceptor(verifier *Verifier, opts ...ServerOption) grpc.UnaryServerInterceptor {
	cfg := &serverConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		md, _ := metadata.FromIncomingContext(ctx)
		result, err := verifier.Verify(md)
		if err != nil {
			if cfg.optional && errors.Is(err, ErrMissingSignature) {
				return handler(ctx, req)
			}
			return nil, ToStatusError(err)
		}
		return handler(ContextWithResult(ctx, result), req)
	}
}

// ServerStreamInterceptor returns a grpc.StreamServerInterceptor that verifies
// the metadata attached to the stream context before the stream handler runs.
// On success the wrapped ServerStream exposes the verified context through
// Context; all other ServerStream methods are delegated unchanged.
func ServerStreamInterceptor(verifier *Verifier, opts ...ServerOption) grpc.StreamServerInterceptor {
	cfg := &serverConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	return func(srv any, stream grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx := stream.Context()
		md, _ := metadata.FromIncomingContext(ctx)
		result, err := verifier.Verify(md)
		if err != nil {
			if cfg.optional && errors.Is(err, ErrMissingSignature) {
				return handler(srv, stream)
			}
			return ToStatusError(err)
		}
		wrapped := &resultServerStream{ServerStream: stream, ctx: ContextWithResult(ctx, result)}
		return handler(srv, wrapped)
	}
}

// resultServerStream overrides only Context so the verification result is
// visible to the stream handler while preserving every other stream operation.
type resultServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *resultServerStream) Context() context.Context { return s.ctx }

// ClientUnaryInterceptor returns a grpc.UnaryClientInterceptor that signs the
// outgoing metadata on every call. Register it last in
// grpc.WithChainUnaryInterceptor so it signs metadata appended by outer
// interceptors as well.
func ClientUnaryInterceptor(signer *Signer) grpc.UnaryClientInterceptor {
	return func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		signedCtx, err := SignOutgoingContext(ctx, signer)
		if err != nil {
			return status.Errorf(codes.InvalidArgument, "metasign: %v", err)
		}
		return invoker(signedCtx, method, req, reply, cc, opts...)
	}
}

// ClientStreamInterceptor returns a grpc.StreamClientInterceptor that signs
// the outgoing metadata before the stream is created. Register it last in
// grpc.WithChainStreamInterceptor for the same reason as the unary variant.
func ClientStreamInterceptor(signer *Signer) grpc.StreamClientInterceptor {
	return func(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
		signedCtx, err := SignOutgoingContext(ctx, signer)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "metasign: %v", err)
		}
		return streamer(signedCtx, desc, cc, method, opts...)
	}
}

// SignOutgoingContext returns a context whose outgoing metadata is the signed
// form of the metadata currently attached to ctx. All existing outgoing
// metadata (including values accumulated through
// metadata.AppendToOutgoingContext) is merged and signed as the protected
// segment.
func SignOutgoingContext(ctx context.Context, signer *Signer) (context.Context, error) {
	md, _ := metadata.FromOutgoingContext(ctx)
	signed, err := signer.Sign(md)
	if err != nil {
		return ctx, err
	}
	return metadata.NewOutgoingContext(ctx, signed), nil
}

// ToStatusError maps a VerificationError to a gRPC status error. Tampering
// with the protected segment is PermissionDenied; missing or malformed
// credentials/envelope are Unauthenticated.
func ToStatusError(err error) error {
	code := codes.Unauthenticated
	var verificationErr *VerificationError
	if errors.As(err, &verificationErr) {
		switch verificationErr.Kind {
		case KindSignatureMismatch, KindMissingProtectedKey:
			code = codes.PermissionDenied
		}
	}
	return status.Error(code, "metasign: "+err.Error())
}

// ServerInterceptors returns the unary and stream server interceptors wired to
// verifier with the given options.
func ServerInterceptors(verifier *Verifier, opts ...ServerOption) (grpc.UnaryServerInterceptor, grpc.StreamServerInterceptor) {
	return ServerUnaryInterceptor(verifier, opts...), ServerStreamInterceptor(verifier, opts...)
}

// ClientInterceptors returns the unary and stream client interceptors wired to
// signer.
func ClientInterceptors(signer *Signer) (grpc.UnaryClientInterceptor, grpc.StreamClientInterceptor) {
	return ClientUnaryInterceptor(signer), ClientStreamInterceptor(signer)
}
