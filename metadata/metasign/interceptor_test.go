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
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/metadata/metasign"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/emptypb"
)

const e2eSecret = "e2e-secret-key-0123456789abcdef0123" // 36 bytes

func e2eMD() metadata.MD {
	return metadata.Pairs(
		"x-tenant", "acme",
		"x-user-id", "u-e2e",
		"x-tags", "one",
		"x-tags", "two",
		"x-tags", "three",
	)
}

type recordingService struct {
	calls      atomic.Int32
	mu         sync.Mutex
	lastMD     metadata.MD
	lastResult *metasign.Result
	resultOK   bool
}

// testService is the service interface whose pointer is used as ServiceDesc.HandlerType,
// matching what generated gRPC code emits.
type testService interface {
	Echo(ctx context.Context, req *emptypb.Empty) (*emptypb.Empty, error)
	Watch(stream grpc.ServerStream) error
}

func (s *recordingService) Echo(ctx context.Context, _ *emptypb.Empty) (*emptypb.Empty, error) {
	s.calls.Add(1)
	md, _ := metadata.FromIncomingContext(ctx)
	result, ok := metasign.ResultFromContext(ctx)
	s.mu.Lock()
	s.lastMD = md
	s.lastResult = result
	s.resultOK = ok
	s.mu.Unlock()
	return &emptypb.Empty{}, nil
}

func (s *recordingService) Watch(stream grpc.ServerStream) error {
	s.calls.Add(1)
	result, ok := metasign.ResultFromContext(stream.Context())
	s.mu.Lock()
	s.lastResult = result
	s.resultOK = ok
	s.mu.Unlock()
	return stream.SendMsg(&emptypb.Empty{})
}

func (s *recordingService) desc() *grpc.ServiceDesc {
	return &grpc.ServiceDesc{
		ServiceName: "metasigntest.Test",
		HandlerType: (*testService)(nil),
		Methods: []grpc.MethodDesc{{
			MethodName: "Echo",
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				in := new(emptypb.Empty)
				if err := dec(in); err != nil {
					return nil, err
				}
				return interceptor(ctx, in,
					&grpc.UnaryServerInfo{Server: srv, FullMethod: "/metasigntest.Test/Echo"},
					func(ctx context.Context, _ any) (any, error) {
						return srv.(*recordingService).Echo(ctx, in)
					})
			},
		}},
		Streams: []grpc.StreamDesc{{
			StreamName:    "Watch",
			Handler:       func(srv any, stream grpc.ServerStream) error { return srv.(*recordingService).Watch(stream) },
			ServerStreams: true,
		}},
	}
}

type harness struct {
	lis  *bufconn.Listener
	srv  *grpc.Server
	conn *grpc.ClientConn
	svc  *recordingService
}

func newHarness(t *testing.T, serverOpts []grpc.ServerOption, dialOpts ...grpc.DialOption) *harness {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	svc := &recordingService{}
	srv := grpc.NewServer(serverOpts...)
	srv.RegisterService(svc.desc(), svc)
	go func() { _ = srv.Serve(lis) }()

	opts := []grpc.DialOption{
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	}
	opts = append(opts, dialOpts...)
	conn, err := grpc.NewClient("passthrough:///bufconn", opts...)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		srv.Stop()
		_ = lis.Close()
	})
	return &harness{lis: lis, srv: srv, conn: conn, svc: svc}
}

func newE2ESigner(t *testing.T) *metasign.Signer {
	t.Helper()
	signer, err := metasign.NewHMACSigner([]byte(e2eSecret), metasign.WithSignerKeyID("e2e-key"))
	if err != nil {
		t.Fatalf("NewHMACSigner: %v", err)
	}
	return signer
}

func newE2EVerifier(t *testing.T) *metasign.Verifier {
	t.Helper()
	verifier, err := metasign.NewHMACVerifier([]byte(e2eSecret))
	if err != nil {
		t.Fatalf("NewHMACVerifier: %v", err)
	}
	return verifier
}

func invokeEcho(ctx context.Context, t *testing.T, conn *grpc.ClientConn) error {
	t.Helper()
	return conn.Invoke(ctx, "/metasigntest.Test/Echo", &emptypb.Empty{}, &emptypb.Empty{})
}

// TestEndToEndProxyAppend runs the real gRPC stack over bufconn: the client
// sends signed metadata, a proxy appends routing headers, and the server
// interceptor verifies the protected segment and exposes source marking.
func TestEndToEndProxyAppend(t *testing.T) {
	verifier := newE2EVerifier(t)
	signer := newE2ESigner(t)

	var otherInterceptorSawMetadata atomic.Int32
	existingLoggingInterceptor := func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		md, ok := metadata.FromIncomingContext(ctx)
		if !ok {
			t.Error("existing interceptor did not see incoming metadata")
		}
		otherInterceptorSawMetadata.Store(int32(len(md)))
		return handler(ctx, req)
	}

	h := newHarness(t, []grpc.ServerOption{
		grpc.ChainUnaryInterceptor(
			metasign.ServerUnaryInterceptor(verifier),
			existingLoggingInterceptor,
		),
	})

	signed, err := signer.Sign(e2eMD())
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a proxy that appends source/routing headers after the client
	// signed the request.
	forwarded := signed.Copy()
	forwarded.Append("x-proxy-id", "edge-e2e-1")
	forwarded.Append("x-trace-id", "trace-e2e")

	ctx := metadata.NewOutgoingContext(context.Background(), forwarded)
	if err := invokeEcho(ctx, t, h.conn); err != nil {
		t.Fatalf("Echo after proxy append failed: %v", err)
	}

	if h.svc.calls.Load() != 1 {
		t.Errorf("handler calls = %d, want 1", h.svc.calls.Load())
	}
	if otherInterceptorSawMetadata.Load() == 0 {
		t.Error("the chained existing interceptor never observed metadata")
	}
	h.svc.mu.Lock()
	defer h.svc.mu.Unlock()
	if !h.svc.resultOK || h.svc.lastResult == nil {
		t.Fatal("handler did not receive the verification result in context")
	}
	if got := h.svc.lastResult.Source("x-user-id"); got != metasign.SourceClient {
		t.Errorf("Source(x-user-id) = %s, want client", got)
	}
	if got := h.svc.lastResult.Source("x-proxy-id"); got != metasign.SourceProxy {
		t.Errorf("Source(x-proxy-id) = %s, want proxy", got)
	}
	// Same-key multi-values survive the HTTP/2 metadata round trip in order.
	if got := h.svc.lastMD.Get("x-tags"); len(got) != 3 || got[0] != "one" || got[1] != "two" || got[2] != "three" {
		t.Errorf("wire multi-value x-tags = %v", got)
	}
	if got := h.svc.lastResult.Protected.Get("x-tags"); len(got) != 3 {
		t.Errorf("protected x-tags = %v", got)
	}
	if got := h.svc.lastResult.Appendable.Get("x-proxy-id"); len(got) != 1 || got[0] != "edge-e2e-1" {
		t.Errorf("appendable x-proxy-id = %v", got)
	}
}

// TestEndToEndTamperedRejected proves unauthorized rewriting of the protected
// segment is rejected at the server interceptor with PermissionDenied and
// the business handler never runs.
func TestEndToEndTamperedRejected(t *testing.T) {
	verifier := newE2EVerifier(t)
	signer := newE2ESigner(t)
	h := newHarness(t, []grpc.ServerOption{
		grpc.ChainUnaryInterceptor(metasign.ServerUnaryInterceptor(verifier)),
	})

	signed, err := signer.Sign(e2eMD())
	if err != nil {
		t.Fatal(err)
	}
	tampered := signed.Copy()
	tampered.Set("x-user-id", "attacker-uid")

	ctx := metadata.NewOutgoingContext(context.Background(), tampered)
	err = invokeEcho(ctx, t, h.conn)
	if err == nil {
		t.Fatal("expected tampered request to be rejected")
	}
	if code := status.Code(err); code != codes.PermissionDenied {
		t.Errorf("status code = %s, want PermissionDenied (err: %v)", code, err)
	}
	if h.svc.calls.Load() != 0 {
		t.Errorf("handler ran %d times for tampered request, want 0", h.svc.calls.Load())
	}
}

// TestEndToEndMissingSignature maps the missing-signature boundary to
// Unauthenticated over the wire.
func TestEndToEndMissingSignature(t *testing.T) {
	verifier := newE2EVerifier(t)
	h := newHarness(t, []grpc.ServerOption{
		grpc.ChainUnaryInterceptor(metasign.ServerUnaryInterceptor(verifier)),
	})

	ctx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("x-user-id", "unsigned"))
	err := invokeEcho(ctx, t, h.conn)
	if code := status.Code(err); code != codes.Unauthenticated {
		t.Errorf("status code = %s, want Unauthenticated (err: %v)", code, err)
	}
	if h.svc.calls.Load() != 0 {
		t.Errorf("handler ran for unsigned request")
	}
}

// TestEndToEndOptionalMode checks migration mode: unsigned traffic passes,
// while signed-but-tampered traffic is still rejected.
func TestEndToEndOptionalMode(t *testing.T) {
	verifier := newE2EVerifier(t)
	signer := newE2ESigner(t)
	h := newHarness(t, []grpc.ServerOption{
		grpc.ChainUnaryInterceptor(metasign.ServerUnaryInterceptor(verifier, metasign.WithOptionalVerification())),
	})

	unsignedCtx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("x-user-id", "legacy"))
	if err := invokeEcho(unsignedCtx, t, h.conn); err != nil {
		t.Fatalf("optional mode rejected unsigned traffic: %v", err)
	}
	h.svc.mu.Lock()
	ok := h.svc.resultOK
	h.svc.mu.Unlock()
	if ok {
		t.Error("unsigned request should not carry a verification result")
	}
	if h.svc.calls.Load() != 1 {
		t.Errorf("calls = %d, want 1", h.svc.calls.Load())
	}

	signed, _ := signer.Sign(e2eMD())
	tampered := signed.Copy()
	tampered.Set("x-tenant", "evil")
	err := invokeEcho(metadata.NewOutgoingContext(context.Background(), tampered), t, h.conn)
	if code := status.Code(err); code != codes.PermissionDenied {
		t.Errorf("optional mode accepted tampered signed request: code=%s err=%v", code, err)
	}
}

// TestClientInterceptorSignsChainedMetadata verifies interceptor-chain
// compatibility on the client: an outer interceptor appends metadata and the
// signing interceptor registered last signs the complete outgoing set.
func TestClientInterceptorSignsChainedMetadata(t *testing.T) {
	verifier := newE2EVerifier(t)
	signer := newE2ESigner(t)

	outerAppend := func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		ctx = metadata.AppendToOutgoingContext(ctx, "x-client-trace", "trace-from-outer-interceptor")
		return invoker(ctx, method, req, reply, cc, opts...)
	}

	h := newHarness(t,
		[]grpc.ServerOption{grpc.ChainUnaryInterceptor(metasign.ServerUnaryInterceptor(verifier))},
		grpc.WithChainUnaryInterceptor(outerAppend, metasign.ClientUnaryInterceptor(signer)),
	)

	ctx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("x-user-id", "u-chain", "x-role", "viewer"))
	if err := invokeEcho(ctx, t, h.conn); err != nil {
		t.Fatalf("chained client interceptors call failed: %v", err)
	}
	h.svc.mu.Lock()
	defer h.svc.mu.Unlock()
	if !h.svc.resultOK || h.svc.lastResult == nil {
		t.Fatal("server did not verify the chained-signed metadata")
	}
	if got := h.svc.lastResult.Protected.Get("x-client-trace"); len(got) != 1 || got[0] != "trace-from-outer-interceptor" {
		t.Errorf("outer-interceptor metadata not covered by signature: %v", got)
	}
	if got := h.svc.lastResult.Protected.Get("x-user-id"); len(got) != 1 || got[0] != "u-chain" {
		t.Errorf("original client metadata missing from protected segment: %v", got)
	}
}

// TestStreamInterceptorEndToEnd covers the streaming interceptor path for a
// successful signed stream and a tampered stream.
func TestStreamInterceptorEndToEnd(t *testing.T) {
	verifier := newE2EVerifier(t)
	signer := newE2ESigner(t)

	t.Run("signed stream accepted", func(t *testing.T) {
		h := newHarness(t,
			[]grpc.ServerOption{grpc.ChainStreamInterceptor(metasign.ServerStreamInterceptor(verifier))},
			grpc.WithChainStreamInterceptor(metasign.ClientStreamInterceptor(signer)),
		)
		ctx := metadata.NewOutgoingContext(context.Background(), e2eMD())
		stream, err := h.conn.NewStream(ctx, &grpc.StreamDesc{StreamName: "Watch", ServerStreams: true}, "/metasigntest.Test/Watch")
		if err != nil {
			t.Fatalf("NewStream: %v", err)
		}
		if err := stream.RecvMsg(&emptypb.Empty{}); err != nil {
			t.Fatalf("RecvMsg: %v", err)
		}
		if h.svc.calls.Load() != 1 {
			t.Errorf("stream handler calls = %d, want 1", h.svc.calls.Load())
		}
		h.svc.mu.Lock()
		ok := h.svc.resultOK
		h.svc.mu.Unlock()
		if !ok {
			t.Error("stream handler did not see verification result")
		}
	})

	t.Run("tampered stream rejected", func(t *testing.T) {
		h := newHarness(t,
			[]grpc.ServerOption{grpc.ChainStreamInterceptor(metasign.ServerStreamInterceptor(verifier))},
		)
		signed, err := signer.Sign(e2eMD())
		if err != nil {
			t.Fatal(err)
		}
		tampered := signed.Copy()
		tampered.Set("x-user-id", "stream-attacker")
		ctx := metadata.NewOutgoingContext(context.Background(), tampered)
		stream, err := h.conn.NewStream(ctx, &grpc.StreamDesc{StreamName: "Watch", ServerStreams: true}, "/metasigntest.Test/Watch")
		if err != nil {
			t.Fatalf("NewStream: %v", err)
		}
		err = stream.RecvMsg(&emptypb.Empty{})
		if err == nil {
			t.Fatal("expected tampered stream to be rejected")
		}
		if code := status.Code(err); code != codes.PermissionDenied {
			t.Errorf("stream status code = %s, want PermissionDenied (err: %v)", code, err)
		}
		if h.svc.calls.Load() != 0 {
			t.Errorf("stream handler ran for tampered stream")
		}
	})
}

// fakeServerStream is a minimal grpc.ServerStream for direct interceptor tests.
type fakeServerStream struct {
	ctx      context.Context
	header   metadata.MD
	trailer  metadata.MD
	messages []any
}

func (f *fakeServerStream) SetHeader(md metadata.MD) error  { f.header = md; return nil }
func (f *fakeServerStream) SendHeader(md metadata.MD) error { f.header = md; return nil }
func (f *fakeServerStream) SetTrailer(md metadata.MD)       { f.trailer = md }
func (f *fakeServerStream) SendMsg(m any) error             { f.messages = append(f.messages, m); return nil }
func (f *fakeServerStream) RecvMsg(any) error               { return io.EOF }
func (f *fakeServerStream) Context() context.Context        { return f.ctx }

// TestServerStreamInterceptorDirect exercises the stream interceptor with a
// fake stream to verify context injection and rejection without the network.
func TestServerStreamInterceptorDirect(t *testing.T) {
	verifier := newE2EVerifier(t)
	signer := newE2ESigner(t)
	interceptor := metasign.ServerStreamInterceptor(verifier)
	info := &grpc.StreamServerInfo{FullMethod: "/metasigntest.Test/Watch", IsServerStream: true}

	t.Run("valid injects result", func(t *testing.T) {
		signed, err := signer.Sign(e2eMD())
		if err != nil {
			t.Fatal(err)
		}
		fs := &fakeServerStream{ctx: metadata.NewIncomingContext(context.Background(), signed)}
		handlerCalled := false
		handler := func(_ any, stream grpc.ServerStream) error {
			handlerCalled = true
			result, ok := metasign.ResultFromContext(stream.Context())
			if !ok || result == nil {
				t.Error("handler stream context lacks result")
			}
			return nil
		}
		if err := interceptor(nil, fs, info, handler); err != nil {
			t.Fatalf("interceptor returned error: %v", err)
		}
		if !handlerCalled {
			t.Error("stream handler not called")
		}
	})

	t.Run("missing signature rejected", func(t *testing.T) {
		fs := &fakeServerStream{ctx: metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-a", "b"))}
		handlerCalled := false
		handler := func(_ any, _ grpc.ServerStream) error {
			handlerCalled = true
			return nil
		}
		err := interceptor(nil, fs, info, handler)
		if code := status.Code(err); code != codes.Unauthenticated {
			t.Errorf("code = %s, want Unauthenticated; err=%v", code, err)
		}
		if handlerCalled {
			t.Error("handler called despite verification failure")
		}
	})
}

// TestClientInterceptorSignOutgoingContext checks the context helper directly,
// including merging metadata appended via AppendToOutgoingContext.
func TestClientInterceptorSignOutgoingContext(t *testing.T) {
	signer := newE2ESigner(t)
	ctx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("x-a", "1"))
	ctx = metadata.AppendToOutgoingContext(ctx, "x-b", "2")
	signedCtx, err := metasign.SignOutgoingContext(ctx, signer)
	if err != nil {
		t.Fatal(err)
	}
	md, ok := metadata.FromOutgoingContext(signedCtx)
	if !ok {
		t.Fatal("signed context has no outgoing metadata")
	}
	if got := md.Get("x-a"); len(got) != 1 || got[0] != "1" {
		t.Errorf("x-a = %v", got)
	}
	if got := md.Get("x-b"); len(got) != 1 || got[0] != "2" {
		t.Errorf("x-b = %v", got)
	}
	if len(md.Get(metasign.HeaderSignature)) != 1 {
		t.Error("signed context missing signature header")
	}

	// The client interceptor maps a signing failure to a status error; with a
	// valid signer and normal metadata it invokes the next invoker.
	called := false
	invoker := func(_ context.Context, _ string, _, _ any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
		called = true
		return nil
	}
	ci := metasign.ClientUnaryInterceptor(signer)
	if err := ci(signedCtx, "/x/Y", &emptypb.Empty{}, &emptypb.Empty{}, nil, invoker); err != nil {
		t.Fatalf("client interceptor: %v", err)
	}
	if !called {
		t.Error("invoker not called")
	}
}

// TestInterceptorContextRoundTrip ensures ContextWithResult/ResultFromContext
// behave as expected with a deadline-bearing parent context.
func TestInterceptorContextRoundTrip(t *testing.T) {
	type key struct{}
	base, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result := &metasign.Result{}
	ctx := metasign.ContextWithResult(base, result)
	if got, ok := metasign.ResultFromContext(ctx); !ok || got != result {
		t.Fatal("ResultFromContext did not return the attached result")
	}
	if _, ok := metasign.ResultFromContext(context.WithValue(base, key{}, 1)); ok {
		t.Fatal("unrelated context reported a result")
	}
}
