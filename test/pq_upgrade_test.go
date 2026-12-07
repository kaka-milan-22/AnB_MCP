//go:build go1.27

package test

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	mcpIdentity  = "fixture-mcp"
	testPassword = "temporary-pq-integration-password"
	allowedValue = "fixture-allowed-value-311"
	deniedValue  = "fixture-denied-value-509"
)

// Both binary directories must come from builds of the indicated AnB tags.
func TestMCPPQUpgrade(t *testing.T) {
	if os.Getenv("ANB_PQ_TEST") != "1" {
		t.Skip("set ANB_PQ_TEST=1 and provide both fixture binary directories")
	}
	legacy := fixtureBinaries(t, "ANB_V350_BIN_DIR")
	current := fixtureBinaries(t, "ANB_V360_BIN_DIR")
	server := buildServer(t)

	root := t.TempDir()
	home := fixtureDir(t, root, "home")
	bob := fixtureDir(t, root, "bob")
	operator := fixtureDir(t, root, "operator")
	alice := fixtureDir(t, root, "alice-mcp")
	stale := fixtureDir(t, root, "alice-stale")
	render := fixtureDir(t, root, "renders")
	env := []string{"HOME=" + home, "PATH=/usr/bin:/bin", "TMPDIR=" + root}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)

	run := func(bin, input string, extra []string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env = append(append([]string{}, env...), extra...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %s failed: %v", filepath.Base(bin), args[0], err)
		}
		return out
	}
	password := []string{"ANB_BOB_PASSWORD=" + testPassword}
	port, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := port.Addr().String()
	if err := port.Close(); err != nil {
		t.Fatal(err)
	}

	probe := filepath.Join(root, "verify-injection")
	marker := filepath.Join(root, "child-ran")
	writeFixture(t, probe, []byte("#!/bin/sh\nprintf '%s\\n' invoked > \"$1\"\n"+
		"[ \"$FIXTURE_SECRET\" = '"+allowedValue+"' ] || exit 23\nprintf '%s\\n' \"$FIXTURE_SECRET\"\nprintf '%s\\n' \"$FIXTURE_SECRET\" >&2\n"), 0700)
	pattern := regexp.QuoteMeta(probe + " " + marker)
	mcpRule := "^" + pattern + "$\tFIXTURE_SECRET\t# fixture\tmcp\n"
	cliRule := "^" + pattern + "$\tFIXTURE_SECRET\t# fixture\n"
	rulesPath := filepath.Join(alice, "exec-allowlist.rules")
	writeFixture(t, rulesPath, []byte(mcpRule), 0600)
	authz := filepath.Join(bob, "authz.json")
	writeFixture(t, authz, []byte(`{"rules":{"fixture-operator":["fixture-"],"fixture-mcp":["fixture-allowed"]}}`), 0600)
	caFile := filepath.Join(bob, "ca.crt")
	enroll := func(bins anbBinaries, dir, identity string) {
		t.Helper()
		run(bins.alice, "", nil, "enroll", "--dir", dir, "--identity", identity, "--bob", addr, "--server-name", "localhost", "--ca", caFile)
		cert := filepath.Join(dir, "signed.crt")
		csrPath := filepath.Join(dir, "client.csr")
		csrPEM, _ := pem.Decode(readFixture(t, csrPath))
		if csrPEM == nil {
			t.Fatal("missing fixture CSR PEM")
		}
		csr, err := x509.ParseCertificateRequest(csrPEM.Bytes)
		if err != nil || csr.CheckSignature() != nil || csr.Subject.CommonName != identity {
			t.Fatal("fixture CSR failed identity or signature validation")
		}
		signed := run(bins.bob, "y\n", nil, "sign-csr", "--dir", bob, "--out", cert, csrPath)
		certPEM, _ := pem.Decode(readFixture(t, cert))
		if certPEM == nil {
			t.Fatal("missing signed fixture certificate PEM")
		}
		issued, err := x509.ParseCertificate(certPEM.Bytes)
		if err != nil || issued.Subject.CommonName != identity ||
			!bytes.Equal(issued.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
			t.Fatal("fixture certificate does not match the confirmed CSR")
		}
		code := regexp.MustCompile(`Pairing code:\s+([0-9]{8})`).FindSubmatch(signed)
		if len(code) != 2 {
			t.Fatal("sign-csr did not return a fixture pairing code")
		}
		run(bins.alice, "", []string{"ANB_PAIR_CODE=" + string(code[1])}, "install-cert", "--dir", dir, cert)
	}

	run(legacy.bob, "", nil, "ca", "init", "--dir", bob)
	run(legacy.bob, "", password, "init", "--dir", bob, "--host", "localhost,127.0.0.1")
	enroll(legacy, operator, "fixture-operator")
	enroll(legacy, alice, mcpIdentity)
	stopLegacy := startFixtureBob(t, ctx, legacy.bob, bob, addr, append(append([]string{}, env...), password...))
	run(legacy.alice, allowedValue, nil, "set", "--dir", alice, "--stdin", "fixture-allowed")
	run(legacy.alice, deniedValue, nil, "set", "--dir", operator, "--stdin", "fixture-denied")
	for _, name := range []string{"ca.crt", "config.json", "client.crt", "client.key", "vault.json", "exec-allowlist.rules"} {
		writeFixture(t, filepath.Join(stale, name), readFixture(t, filepath.Join(alice, name)), 0600)
	}

	connectFixture := func(bin, dir string) *mcp.ClientSession {
		t.Helper()
		return openFixtureMCP(t, ctx, server, append(append([]string{}, env...),
			"ANB_ALICE_BIN="+bin, "ANB_MCP_ALICE_DIR="+dir, "ANB_MCP_RENDER_DIR="+render))
	}
	oldSession := connectFixture(legacy.alice, alice)
	assertFixtureStatus(t, ctx, oldSession, addr, true)
	assertFixtureAuthorization(t, ctx, oldSession, probe, marker, alice, operator)
	_ = oldSession.Close()
	stopLegacy()

	snapshots := map[string][]byte{}
	for _, path := range []string{filepath.Join(bob, "envelope.json"), authz, filepath.Join(alice, "vault.json"), rulesPath, filepath.Join(operator, "vault.json")} {
		snapshots[path] = readFixture(t, path)
	}

	run(current.bob, "", nil, "ca", "init", "--dir", bob, "--force")
	run(current.bob, "", nil, "init", "--dir", bob, "--server-cert-only", "--host", "localhost,127.0.0.1")
	enroll(current, operator, "fixture-operator")
	enroll(current, alice, mcpIdentity)
	startFixtureBob(t, ctx, current.bob, bob, addr, append(append([]string{}, env...), password...))

	assertFixtureTLS(t, ctx, alice, addr)
	pqSession := connectFixture(current.alice, alice)
	assertFixtureStatus(t, ctx, pqSession, addr, true)
	assertFixtureAuthorization(t, ctx, pqSession, probe, marker, alice, operator)

	staleSession := connectFixture(current.alice, stale)
	assertFixtureStatus(t, ctx, staleSession, addr, false)
	callFixtureExec(t, ctx, staleSession, probe, marker, "fixture-allowed", false, "ML-DSA")

	// Keep Bob authz and the placeholder identical, then remove the MCP scope
	// from the local rule to prove the caller cannot use an operator-only rule.
	writeFixture(t, rulesPath, []byte(cliRule), 0600)
	callFixtureExec(t, ctx, pqSession, probe, marker, "fixture-allowed", false, "not in allowlist")
	writeFixture(t, rulesPath, []byte(mcpRule), 0600)

	for path, before := range snapshots {
		if !bytes.Equal(before, readFixture(t, path)) {
			t.Errorf("upgrade modified %s", filepath.Base(path))
		}
	}
}

type anbBinaries struct{ alice, bob string }

func fixtureBinaries(t *testing.T, env string) anbBinaries {
	t.Helper()
	dir := os.Getenv(env)
	if !filepath.IsAbs(dir) {
		t.Fatalf("%s must point to an absolute directory of pinned test binaries", env)
	}
	bins := anbBinaries{filepath.Join(dir, "alice"), filepath.Join(dir, "bob")}
	for _, bin := range []string{bins.alice, bins.bob} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Fatal(err)
		}
	}
	return bins
}

func fixtureDir(t *testing.T, root, name string) string {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeFixture(t *testing.T, path string, value []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, value, mode); err != nil {
		t.Fatal(err)
	}
}

func readFixture(t *testing.T, path string) []byte {
	t.Helper()
	value, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func mergeFixtureVault(t *testing.T, target, source string) {
	t.Helper()
	type fixtureVault struct {
		Version int                        `json:"version"`
		Secrets map[string]json.RawMessage `json:"secrets"`
	}
	load := func(dir string) fixtureVault {
		t.Helper()
		var vault fixtureVault
		if err := json.Unmarshal(readFixture(t, filepath.Join(dir, "vault.json")), &vault); err != nil {
			t.Fatal(err)
		}
		if len(vault.Secrets) != 1 {
			t.Fatal("expected one ciphertext in each fixture vault")
		}
		return vault
	}
	dst := load(target)
	for key, entry := range load(source).Secrets {
		dst.Secrets[key] = entry
	}
	raw, err := json.Marshal(dst)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(target, "vault.json"), raw, 0600)
}

func startFixtureBob(t *testing.T, ctx context.Context, bin, dir, addr string, env []string) func() {
	t.Helper()
	cmd := exec.CommandContext(ctx, bin, "serve", "--dir", dir, "--addr", addr)
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stopped := false
	stop := func() {
		t.Helper()
		if stopped {
			return
		}
		stopped = true
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("fixture Bob shutdown: %v", err)
			}
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Error("fixture Bob did not shut down after interrupt")
		}
	}
	t.Cleanup(stop)
	deadline := time.After(15 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp4", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return stop
		}
		select {
		case err := <-done:
			stopped = true
			t.Fatalf("fixture Bob exited before readiness: %v", err)
		case <-deadline:
			t.Fatal("fixture Bob readiness timeout")
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func openFixtureMCP(t *testing.T, ctx context.Context, bin string, env []string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "pq-upgrade-test", Version: "0"}, nil)
	cmd := exec.CommandContext(ctx, bin)
	cmd.Env = env
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("connect fixture MCP: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func callFixtureTool(t *testing.T, ctx context.Context, session *mcp.ClientSession, tool string, args map[string]any, out any) string {
	t.Helper()
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil || result == nil {
		t.Fatalf("%s failed at the MCP layer", tool)
	}
	wire, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{allowedValue, deniedValue, testPassword} {
		if bytes.Contains(wire, []byte(secret)) {
			t.Fatalf("%s exposed fixture plaintext", tool)
		}
	}
	if result.IsError {
		return string(wire)
	}
	data, err := json.Marshal(result.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, out); err != nil {
		t.Fatalf("invalid %s structured content: %v", tool, err)
	}
	return ""
}

func assertFixtureStatus(t *testing.T, ctx context.Context, session *mcp.ClientSession, addr string, usable bool) {
	t.Helper()
	var status struct {
		Enrolled   bool   `json:"enrolled"`
		ClientCert bool   `json:"client_cert"`
		Reachable  bool   `json:"bob_reachable"`
		Unlocked   bool   `json:"bob_unlocked"`
		Identity   string `json:"identity"`
		Addr       string `json:"bob_addr"`
		ServerName string `json:"server_name"`
		Error      string `json:"error"`
	}
	if toolErr := callFixtureTool(t, ctx, session, "anb_status", nil, &status); toolErr != "" {
		t.Fatalf("unexpected status tool error: %s", toolErr)
	}
	if !status.Enrolled || !status.ClientCert || status.Identity != mcpIdentity || status.Addr != addr || status.ServerName != "localhost" {
		t.Fatalf("unexpected fixture identity state: %+v", status)
	}
	if status.Reachable != usable || status.Unlocked != usable ||
		(usable && status.Error != "") || (!usable && !strings.Contains(status.Error, "ML-DSA")) {
		t.Fatalf("unexpected fixture Bob status: %+v", status)
	}
}

func assertFixtureAuthorization(t *testing.T, ctx context.Context, session *mcp.ClientSession, probe, marker, alice, operator string) {
	t.Helper()
	callFixtureExec(t, ctx, session, probe, marker, "fixture-allowed", true, "")
	// Make the forbidden ciphertext available locally. Alice's redact
	// command also fails closed if its batch includes this unauthorized key.
	vault := filepath.Join(alice, "vault.json")
	before := readFixture(t, vault)
	mergeFixtureVault(t, alice, operator)
	defer writeFixture(t, vault, before, 0600)
	callFixtureExec(t, ctx, session, probe, marker, "fixture-denied", false, "not authorized")
}

func callFixtureExec(t *testing.T, ctx context.Context, session *mcp.ClientSession, probe, marker, key string, allowed bool, reason string) {
	t.Helper()
	if err := os.Remove(marker); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var result execOut
	placeholder := "<agent-vault:" + key + ">"
	toolErr := callFixtureTool(t, ctx, session, "anb_exec", map[string]any{
		"command": probe, "args": []string{marker}, "env": []string{"FIXTURE_SECRET=" + placeholder},
	}, &result)
	if allowed {
		if toolErr != "" {
			t.Fatalf("injection tool error: %s", toolErr)
		}
		if result.ExitCode != 0 || !strings.Contains(result.StdoutRedacted, placeholder) || !strings.Contains(result.StderrRedacted, placeholder) {
			t.Fatalf("expected successful injection with redaction, got exit %d and stderr %q", result.ExitCode, result.StderrRedacted)
		}
		if string(readFixture(t, marker)) != "invoked\n" {
			t.Fatal("fixture child did not validate the injected value")
		}
		return
	}
	if toolErr != "" {
		if !strings.Contains(toolErr, reason) {
			t.Fatalf("expected refusal containing %q, got %s", reason, toolErr)
		}
	} else if result.ExitCode == 0 || !strings.Contains(result.StderrRedacted, reason) {
		t.Fatalf("expected refusal containing %q, got exit %d and stderr %q", reason, result.ExitCode, result.StderrRedacted)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("refused invocation reached the fixture child")
	}
}

func assertFixtureTLS(t *testing.T, ctx context.Context, alice, addr string) {
	t.Helper()
	caPEM := readFixture(t, filepath.Join(alice, "ca.crt"))
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("invalid fixture CA")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(alice, "client.crt"), filepath.Join(alice, "client.key"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(caPEM)
	if block == nil {
		t.Fatal("missing fixture CA certificate PEM")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	dialer := tls.Dialer{Config: &tls.Config{
		RootCAs: roots, ServerName: "localhost", Certificates: []tls.Certificate{cert},
		MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}}
	conn, err := dialer.DialContext(ctx, "tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("unexpected fixture TLS version %#x and curve %v", state.Version, state.CurveID)
	}
	if cert.Leaf.Subject.CommonName != mcpIdentity || len(state.VerifiedChains) == 0 {
		t.Fatal("missing fixture identity or verified peer chain")
	}
	for _, chain := range append(state.VerifiedChains, []*x509.Certificate{cert.Leaf, ca}) {
		for _, peer := range chain {
			pub, ok := peer.PublicKey.(*mldsa.PublicKey)
			if !ok || pub.Parameters() != mldsa.MLDSA65() || peer.SignatureAlgorithm != x509.MLDSA65 {
				t.Fatalf("unexpected algorithms on fixture certificate %q", peer.Subject.CommonName)
			}
		}
	}
}
