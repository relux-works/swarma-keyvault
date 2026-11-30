package main

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/relux-works/swarma-keyvault/internal/keyvault"
	"github.com/relux-works/swarma-keyvault/internal/seallinkauth"
)

const (
	saIssued  = 1795220010
	saExpires = 1795220070
	saNonce   = "3a92673deee38274cdbab2af9350b01ba69f21c5f9d51ec99bfdb6adc77f75fc"
	saGenesis = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
)

// saDraft is a pretty-printed challenge draft as a service would return it.
func saDraft(name string) string {
	nameLine := ""
	if name != "" {
		nameLine = `  "name": "` + name + `",` + "\n"
	}
	return "{\n" + `  "network": "main",` + "\n" + `  "genesis": "` + saGenesis + `",` + "\n" +
		`  "service_id": "sso.example.org",` + "\n" + nameLine + `  "nonce": "` + saNonce + `",` + "\n" +
		`  "issued_at": 1795220010,` + "\n" + `  "expires_at": 1795220070` + "\n}\n"
}

// saClock pins the CLI clock inside the challenge window.
func saClock(t *testing.T, unix int64) {
	t.Helper()
	previous := now
	now = func() time.Time { return time.Unix(unix, 0) }
	t.Cleanup(func() { now = previous })
}

func saInit(t *testing.T, purpose string, meta ...string) {
	t.Helper()
	args := initArgs(purpose)
	for _, m := range meta {
		args = append(args, "--meta", m)
	}
	if code, resp, raw := runJSON(t, args...); code != exitOK || !resp.OK {
		t.Fatalf("init %s: %s", purpose, raw)
	}
}

func saStdin(t *testing.T, data string) {
	t.Helper()
	previous := stdinReader
	stdinReader = strings.NewReader(data)
	t.Cleanup(func() { stdinReader = previous })
}

func saCompressed(pub *ecdsa.PublicKey) string {
	out := make([]byte, 33)
	out[0] = 0x02 | byte(pub.Y.Bit(0))
	pub.X.FillBytes(out[1:])
	return hex.EncodeToString(out)
}

// pub exports the compressed key of a dedicated auth key (JSON and text);
// keys of other roles refuse with exit 3 seallink_role_refused and an
// address mistake is a usage error; nothing is ever signed.
func TestSeallinkAuthCLIPub(t *testing.T) {
	store := newMemStore()
	useStore(t, store)
	saInit(t, "seallink-auth", "seallink_role=auth", "seallink_name=id/a1exis")
	saInit(t, "grant", "seallink_role=auth")
	saInit(t, "nostr")
	label := tl("seallink-auth", 1)
	want := saCompressed(&signerFor(store.keys[label].SPKI).PublicKey)

	code, resp, raw := runJSON(t, "seallink-auth", "pub", "test/seallink-auth")
	if code != exitOK || resultMap(t, resp)["auth_pubkey"] != want || resultMap(t, resp)["label"] != label || resp.Command != "seallink-auth pub" {
		t.Fatalf("pub: %s", raw)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"seallink-auth", "pub", "test/seallink-auth"}, &stdout, &stderr); code != exitOK || stdout.String() != want+"\n" {
		t.Fatalf("text pub: %d %q %q", code, stdout.String(), stderr.String())
	}
	for _, address := range []string{"test/grant", "test/nostr"} {
		code, resp, raw := runJSON(t, "seallink-auth", "pub", address)
		if code != exitRefused || resp.Error == nil || resp.Error.Code != seallinkauth.CodeRoleRefused {
			t.Fatalf("pub %s: %s", address, raw)
		}
	}
	if code, resp, _ := runJSON(t, "seallink-auth", "pub"); code != exitUsage || resp.Error.Hint != seallinkAuthPubUsage {
		t.Fatalf("pub without address: %d %+v", code, resp.Error)
	}
	if code, _, _ := runJSON(t, "seallink-auth", "bogus"); code != exitUsage {
		t.Fatal("unknown subcommand is not a usage error")
	}
	if len(store.signs) != 0 {
		t.Fatalf("pub signed: %v", store.signs)
	}
}

// sign turns a challenge file, stdin plus --name, or inline flags into a
// canonical envelope that verifies offline under the key; JSON mode
// returns the envelope, digest and key, text mode prints exactly the JCS
// plus LF, --out writes exactly the JCS as a new 0600 file and refuses an
// existing or symlinked path before signing. Each success signs once.
func TestSeallinkAuthCLISign(t *testing.T) {
	store := newMemStore()
	useStore(t, store)
	saClock(t, saIssued+5)
	saInit(t, "seallink-auth", "seallink_role=auth", "seallink_name=id/a1exis")
	label := tl("seallink-auth", 1)
	pub := saCompressed(&signerFor(store.keys[label].SPKI).PublicKey)
	dir := t.TempDir()
	named := filepath.Join(dir, "named.json")
	mustWrite(t, named, saDraft("id/a1exis"))

	verifyEnvelope := func(t *testing.T, envelope []byte, name string) {
		t.Helper()
		result, err := seallinkauth.VerifyChallenge(envelope, seallinkauth.VerifyOptions{ExpectedPubkey: pub, ExpectedServiceID: "sso.example.org", ExpectedName: name, HasNow: true, Now: saIssued + 5})
		if err != nil || result.Payload.Name != name {
			t.Fatalf("envelope does not verify: %v\n%s", err, envelope)
		}
	}

	code, resp, raw := runJSON(t, "seallink-auth", "sign", "test/seallink-auth", "--challenge", named)
	if code != exitOK || resp.Command != "seallink-auth sign" {
		t.Fatalf("sign file: %s", raw)
	}
	result := resultMap(t, resp)
	envelope := []byte(result["envelope_jcs"].(string))
	verifyEnvelope(t, envelope, "id/a1exis")
	var embedded map[string]any
	if b, _ := json.Marshal(result["envelope"]); json.Unmarshal(b, &embedded) != nil || embedded["payload"] == nil {
		t.Fatalf("envelope is not embedded JSON: %s", raw)
	}
	verified, _ := seallinkauth.VerifyChallenge(envelope, seallinkauth.VerifyOptions{})
	if result["digest"] != hex.EncodeToString(verified.Digest[:]) || result["auth_pubkey"] != pub || result["auth_alg"] != "p256" ||
		result["label"] != label || result["description"] != "seallink-auth sso.example.org (id/a1exis) 3a92673d" || len(store.signs) != 1 {
		t.Fatalf("sign result: %s", raw)
	}

	saStdin(t, saDraft(""))
	code, resp, raw = runJSON(t, "seallink-auth", "sign", "test/seallink-auth", "--stdin", "--name", "id/a1exis")
	if code != exitOK {
		t.Fatalf("sign stdin --name: %s", raw)
	}
	verifyEnvelope(t, []byte(resultMap(t, resp)["envelope_jcs"].(string)), "id/a1exis")

	var stdout, stderr bytes.Buffer
	inline := []string{"seallink-auth", "sign", "test/seallink-auth", "--network", "main", "--genesis", saGenesis, "--service-id", "sso.example.org",
		"--nonce", saNonce, "--issued-at", "1795220010", "--expires-at", "1795220070", "--name", "id/a1exis", "--audience", "https://app.example.org/<oidc>&x",
		"--channel-binding", strings.Repeat("cd", 32)}
	if code := run(inline, &stdout, &stderr); code != exitOK || stderr.Len() != 0 || !strings.HasSuffix(stdout.String(), "}\n") {
		t.Fatalf("inline text: %d %q", code, stderr.String())
	}
	textEnvelope := bytes.TrimSuffix(stdout.Bytes(), []byte("\n"))
	verifyEnvelope(t, textEnvelope, "id/a1exis")
	if !bytes.Contains(textEnvelope, []byte(`"audience":"https://app.example.org/<oidc>&x"`)) {
		t.Fatalf("audience not literal: %s", textEnvelope)
	}

	outPath := filepath.Join(dir, "signed.json")
	code, resp, raw = runJSON(t, "seallink-auth", "sign", "test/seallink-auth", "--challenge", named, "--out", outPath)
	if code != exitOK || resultMap(t, resp)["out"] != outPath {
		t.Fatalf("out: %s", raw)
	}
	written, err := os.ReadFile(outPath)
	if err != nil || !bytes.Equal(written, []byte(resultMap(t, resp)["envelope_jcs"].(string))) {
		t.Fatalf("out file differs from envelope_jcs: %v", err)
	}
	verifyEnvelope(t, written, "id/a1exis")
	if info, _ := os.Lstat(outPath); info.Mode().Perm() != 0o600 {
		t.Fatalf("out mode %v", info.Mode())
	}
	signsBefore := len(store.signs)
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(named, link); err != nil {
		t.Fatal(err)
	}
	for _, existing := range []string{outPath, link} {
		if code, _, raw := runJSON(t, "seallink-auth", "sign", "test/seallink-auth", "--challenge", named, "--out", existing); code != exitUsage {
			t.Fatalf("--out %s: %s", existing, raw)
		}
	}
	if len(store.signs) != signsBefore || len(store.signs) != 4 {
		t.Fatalf("refused --out signed anyway: %d", len(store.signs))
	}
	if data, _ := os.ReadFile(named); string(data) != saDraft("id/a1exis") {
		t.Fatal("symlink target changed")
	}
}

// Before any store call: a missing or doubled challenge source, an
// incomplete inline challenge and a malformed number are usage errors
// (exit 2); a malformed draft is challenge_invalid and a clock at or past
// expires_at is challenge_expired (exit 3). Nothing is listed or signed.
func TestSeallinkAuthCLISignEarlyRefusals(t *testing.T) {
	store := newMemStore()
	useStore(t, store)
	saClock(t, saIssued+5)
	dir := t.TempDir()
	named := filepath.Join(dir, "named.json")
	mustWrite(t, named, saDraft("id/a1exis"))
	dup := filepath.Join(dir, "dup.json")
	mustWrite(t, dup, strings.Replace(saDraft("id/a1exis"), `"network": "main",`, `"network": "main", "network": "main",`, 1))
	rpID := filepath.Join(dir, "rpid.json")
	mustWrite(t, rpID, strings.Replace(saDraft("id/a1exis"), `"network": "main",`, `"network": "main", "rp_id": "sso.example.org",`, 1))
	for name, tc := range map[string]struct {
		args  []string
		code  int
		error string
	}{
		"no source":        {[]string{"test/seallink-auth"}, exitUsage, "usage"},
		"two sources":      {[]string{"test/seallink-auth", "--challenge", named, "--stdin"}, exitUsage, "usage"},
		"file and inline":  {[]string{"test/seallink-auth", "--challenge", named, "--nonce", saNonce}, exitUsage, "usage"},
		"inline no nonce":  {[]string{"test/seallink-auth", "--network", "main", "--genesis", saGenesis, "--service-id", "s", "--issued-at", "1", "--expires-at", "2"}, exitUsage, "usage"},
		"bad issued-at":    {[]string{"test/seallink-auth", "--network", "main", "--genesis", saGenesis, "--service-id", "s", "--nonce", saNonce, "--issued-at", "-1", "--expires-at", "2"}, exitUsage, "usage"},
		"no address":       {[]string{"--challenge", named}, exitUsage, "usage"},
		"missing file":     {[]string{"test/seallink-auth", "--challenge", filepath.Join(dir, "none.json")}, exitUsage, "usage"},
		"duplicate member": {[]string{"test/seallink-auth", "--challenge", dup}, exitRefused, seallinkauth.CodeChallengeInvalid},
		"rp_id":            {[]string{"test/seallink-auth", "--challenge", rpID}, exitRefused, seallinkauth.CodeChallengeInvalid},
		"name conflict":    {[]string{"test/seallink-auth", "--challenge", named, "--name", "id/other"}, exitRefused, seallinkauth.CodeIdentityMismatch},
		"empty name":       {[]string{"test/seallink-auth", "--challenge", named, "--name", ""}, exitRefused, seallinkauth.CodeChallengeInvalid},
		"inline 121s": {[]string{"test/seallink-auth", "--network", "main", "--genesis", saGenesis, "--service-id", "s", "--nonce", saNonce,
			"--issued-at", "1795220010", "--expires-at", "1795220131"}, exitRefused, seallinkauth.CodeChallengeExpired},
	} {
		code, resp, raw := runJSON(t, append([]string{"seallink-auth", "sign"}, tc.args...)...)
		if code != tc.code || resp.Error == nil || resp.Error.Code != tc.error {
			t.Errorf("%s: %s", name, raw)
		}
	}
	saClock(t, saExpires)
	if code, resp, raw := runJSON(t, "seallink-auth", "sign", "test/seallink-auth", "--challenge", named); code != exitRefused || resp.Error.Code != seallinkauth.CodeChallengeExpired {
		t.Fatalf("expired by clock: %s", raw)
	}
	if store.touched() {
		t.Fatalf("an early refusal reached the store: lists=%d signs=%v", store.lists, store.signs)
	}
}

// Every key that is not a dedicated auth key refuses sign with exit 3
// seallink_role_refused and zero signatures; a pinned identity or derived
// public key that the challenge contradicts refuses with its own code.
// The neighbouring valid auth key signs (positive control).
func TestSeallinkAuthCLISignRefusals(t *testing.T) {
	store := newMemStore()
	useStore(t, store)
	saClock(t, saIssued+5)
	saInit(t, "grant", "seallink_role=auth")
	saInit(t, "owner-presence", "seallink_role=auth")
	saInit(t, "nostr")
	saInit(t, "device", "seallink_role=device")
	saInit(t, "seallink-auth-grant", "seallink_role=grant")
	saInit(t, "seallink-auth-bare")
	saInit(t, "seallink-auth", "seallink_role=auth", "seallink_name=id/a1exis")
	saInit(t, "seallink-auth-other", "seallink_role=auth")
	dir := t.TempDir()
	named := filepath.Join(dir, "named.json")
	mustWrite(t, named, saDraft("id/a1exis"))
	for _, address := range []string{"test/grant", "test/owner-presence", "test/nostr", "test/device", "test/seallink-auth-grant", "test/seallink-auth-bare"} {
		code, resp, raw := runJSON(t, "seallink-auth", "sign", address, "--challenge", named)
		if code != exitRefused || resp.Error.Code != seallinkauth.CodeRoleRefused {
			t.Errorf("%s: %s", address, raw)
		}
	}
	otherPub := saCompressed(&signerFor(store.keys[tl("seallink-auth-other", 1)].SPKI).PublicKey)
	withPub := filepath.Join(dir, "withpub.json")
	mustWrite(t, withPub, strings.Replace(saDraft("id/a1exis"), `"network": "main",`, `"network": "main", "auth_pubkey": "`+otherPub+`",`, 1))
	other := filepath.Join(dir, "other.json")
	mustWrite(t, other, saDraft("id/other"))
	provisional := filepath.Join(dir, "provisional.json")
	mustWrite(t, provisional, saDraft(""))
	for name, tc := range map[string]struct {
		file, code string
	}{
		"other name":     {other, seallinkauth.CodeIdentityMismatch},
		"no name":        {provisional, seallinkauth.CodeIdentityMismatch},
		"foreign pubkey": {withPub, seallinkauth.CodePubkeyMismatch},
	} {
		code, resp, raw := runJSON(t, "seallink-auth", "sign", "test/seallink-auth", "--challenge", tc.file)
		if code != exitRefused || resp.Error.Code != tc.code {
			t.Errorf("%s: %s", name, raw)
		}
	}
	if len(store.signs) != 0 {
		t.Fatalf("a refused key signed: %v", store.signs)
	}
	if code, _, raw := runJSON(t, "seallink-auth", "sign", "test/seallink-auth", "--challenge", named); code != exitOK || len(store.signs) != 1 {
		t.Fatalf("positive control: %s", raw)
	}
}

// On a Touch ID/password enclave key the presence prompt names the
// challenge (service, identity, nonce prefix) for its exact digest, and
// signDescription is cleared after a success and after a failure that
// happens once it was bound (a store error during Sign).
func TestSeallinkAuthCLIPromptBinding(t *testing.T) {
	helper := &promptHelper{keys: map[string]*ecdsa.PrivateKey{}}
	enclave := describedEnclave(keyvault.NewEnclaveStore(filepath.Join(t.TempDir(), "enclave"), helper))
	keychain := newMemStore()
	useStore(t, keyvault.RoutedBackend{Keychain: keychain, Enclave: enclave})
	saClock(t, saIssued+5)
	if code, resp, _ := runJSON(t, initArgs("seallink-auth", "--enclave", "--user-presence", "--meta", "seallink_role=auth", "--meta", "seallink_name=id/a1exis")...); code != exitOK {
		t.Fatalf("init enclave: %+v", resp)
	}
	named := filepath.Join(t.TempDir(), "named.json")
	mustWrite(t, named, saDraft("id/a1exis"))
	code, resp, raw := runJSON(t, "seallink-auth", "sign", "test/seallink-auth", "--challenge", named)
	if code != exitOK {
		t.Fatalf("enclave sign: %s", raw)
	}
	want := "mac-keyvault: seallink-auth sso.example.org (id/a1exis) 3a92673d with test/seallink-auth v1"
	if len(helper.reasons) != 1 || helper.reasons[0] != want {
		t.Fatalf("prompt %q, want %q", helper.reasons, want)
	}
	if signDescription != nil {
		t.Fatal("a successful sign left signDescription set")
	}
	if _, err := seallinkauth.VerifyChallenge([]byte(resultMap(t, resp)["envelope_jcs"].(string)), seallinkauth.VerifyOptions{ExpectedName: "id/a1exis"}); err != nil {
		t.Fatalf("enclave envelope: %v", err)
	}

	// A keychain auth key whose store fails at Sign: the description was
	// bound by then and must still be cleared.
	if code, _, raw := runJSON(t, initArgs("seallink-auth-fail", "--meta", "seallink_role=auth")...); code != exitOK {
		t.Fatalf("init keychain: %s", raw)
	}
	keychain.signE = errors.New("store failure fixture")
	code, _, raw = runJSON(t, "seallink-auth", "sign", "test/seallink-auth-fail", "--challenge", writeTemp(t, "p.json", []byte(saDraft("id/a1exis"))))
	if code == exitOK || len(keychain.signs) != 1 {
		t.Fatalf("failing store: %s signs=%d", raw, len(keychain.signs))
	}
	if signDescription != nil {
		t.Fatal("a failed sign left signDescription set")
	}
}

func saGolden(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "internal", "seallinkauth", "testdata", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		EnvelopeJCS string `json:"envelope_jcs"`
	}
	if err := json.Unmarshal(data, &golden); err != nil {
		t.Fatal(err)
	}
	return []byte(golden.EnvelopeJCS)
}

// verify is offline: the backend constructor and the vault lock are never
// called. The upstream golden envelope verifies (file, stdin, one framing
// LF, matching expectations, clock inside the window: exit 0); a clock at
// expires_at, a tampered signature, an unexpected name, a second LF or a
// CRLF refuse with exit 3 and verified false; flag mistakes exit 2.
func TestSeallinkAuthCLIVerifyOffline(t *testing.T) {
	previousBackend, previousLock := newBackend, vaultLock
	opened := 0
	newBackend = func() keyvault.Backend { opened++; return newMemStore() }
	vaultLock = func() (keyvault.FileLock, error) {
		opened++
		return keyvault.FileLock{}, errors.New("verify must not open the vault lock")
	}
	t.Cleanup(func() { newBackend, vaultLock = previousBackend, previousLock })

	golden := saGolden(t)
	dir := t.TempDir()
	file := writeTemp(t, "golden.json", golden)
	framed := writeTemp(t, "framed.json", append(bytes.Clone(golden), '\n'))
	doubled := writeTemp(t, "doubled.json", append(bytes.Clone(golden), '\n', '\n'))
	crlf := writeTemp(t, "crlf.json", append(bytes.Clone(golden), '\r', '\n'))
	tampered := bytes.Replace(golden, []byte(`"sig":"9a`), []byte(`"sig":"9b`), 1)
	tamperedFile := writeTemp(t, "tampered.json", tampered)
	pub := "0399e8c3c36081473b5d4e2400d426f5e375769905abe04cb46a48295e685386b6"
	for name, args := range map[string][]string{
		"file":         {"--envelope", file},
		"framed":       {"--envelope", framed},
		"expectations": {"--envelope", file, "--expected-pubkey", pub, "--expected-service-id", "sso.example.org", "--expected-name", "id/alice", "--now", "1795220020"},
	} {
		code, resp, raw := runJSON(t, append([]string{"seallink-auth", "verify"}, args...)...)
		if code != exitOK || resultMap(t, resp)["verified"] != true || resultMap(t, resp)["auth_pubkey"] != pub || resultMap(t, resp)["name"] != "id/alice" {
			t.Errorf("%s: %s", name, raw)
		}
	}
	saStdin(t, string(golden))
	if code, _, raw := runJSON(t, "seallink-auth", "verify", "--stdin"); code != exitOK {
		t.Fatalf("stdin: %s", raw)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"seallink-auth", "verify", "--envelope", file}, &stdout, &stderr); code != exitOK || !strings.HasPrefix(stdout.String(), "verified: true ") {
		t.Fatalf("text verify: %d %q %q", code, stdout.String(), stderr.String())
	}
	for name, tc := range map[string]struct {
		args []string
		code string
	}{
		"expired":       {[]string{"--envelope", file, "--now", "1795220070"}, seallinkauth.CodeChallengeExpired},
		"before issue":  {[]string{"--envelope", file, "--now", "1795220009"}, seallinkauth.CodeChallengeExpired},
		"tampered":      {[]string{"--envelope", tamperedFile}, seallinkauth.CodeSignatureInvalid},
		"other name":    {[]string{"--envelope", file, "--expected-name", "id/mallory"}, seallinkauth.CodeIdentityMismatch},
		"other service": {[]string{"--envelope", file, "--expected-service-id", "evil.example.org"}, seallinkauth.CodeChallengeInvalid},
		"other pubkey":  {[]string{"--envelope", file, "--expected-pubkey", "02" + pub[2:]}, seallinkauth.CodePubkeyMismatch},
		"two LF":        {[]string{"--envelope", doubled}, seallinkauth.CodeChallengeInvalid},
		"CRLF":          {[]string{"--envelope", crlf}, seallinkauth.CodeChallengeInvalid},
	} {
		code, resp, raw := runJSON(t, append([]string{"seallink-auth", "verify"}, tc.args...)...)
		if code != exitRefused || resp.Error == nil || resp.Error.Code != tc.code || resultMap(t, resp)["verified"] != false {
			t.Errorf("%s: %s", name, raw)
		}
	}
	for name, args := range map[string][]string{
		"no source":    {},
		"two sources":  {"--envelope", file, "--stdin"},
		"negative now": {"--envelope", file, "--now", "-1"},
		"bad pubkey":   {"--envelope", file, "--expected-pubkey", "zz"},
		"positional":   {"test/seallink-auth", "--envelope", file},
		"missing file": {"--envelope", filepath.Join(dir, "none.json")},
	} {
		if code, _, raw := runJSON(t, append([]string{"seallink-auth", "verify"}, args...)...); code != exitUsage {
			t.Errorf("%s: %s", name, raw)
		}
	}
	if opened != 0 {
		t.Fatalf("verify opened the vault %d times", opened)
	}
}

const (
	siIat = saIssued
	siExp = saIssued + 3600
)

// siDraft is a pretty-printed invite draft for iss id/a1exis; target "" is
// an open invite and extra lines are spliced in before iat.
func siDraft(target string, extra ...string) string {
	lines := []string{`  "network": "main"`, `  "iss": "id/a1exis"`, `  "aud": "axiloom.relux.works"`, `  "project_id": "proj_123"`, `  "level": "write"`}
	if target != "" {
		lines = append(lines, `  "target_name": "`+target+`"`)
	}
	for _, e := range extra {
		lines = append(lines, "  "+e)
	}
	lines = append(lines, `  "iat": 1795220010`, `  "exp": 1795223610`)
	return "{\n" + strings.Join(lines, ",\n") + "\n}\n"
}

// sign-invite turns an invite file or stdin into a compact token that
// verifies offline under the key with the expected iss, aud, project and
// target; JSON mode returns token, both JCS forms, digest, jti, kid,
// signature, label and description; text mode prints exactly the token
// plus LF; --out writes exactly the token as a new 0600 file and refuses an
// existing or symlinked path before signing. Each success signs once.
func TestSeallinkAuthCLISignInvite(t *testing.T) {
	store := newMemStore()
	useStore(t, store)
	saClock(t, siIat+5)
	saInit(t, "seallink-auth", "seallink_role=auth", "seallink_name=id/a1exis")
	label := tl("seallink-auth", 1)
	pub := saCompressed(&signerFor(store.keys[label].SPKI).PublicKey)
	dir := t.TempDir()
	targeted := filepath.Join(dir, "targeted.json")
	mustWrite(t, targeted, siDraft("id/a1exis.axiloom-lead"))
	verifyToken := func(t *testing.T, token, target string) seallinkauth.InviteVerifyResult {
		t.Helper()
		result, err := seallinkauth.VerifyInvite([]byte(token), seallinkauth.InviteVerifyOptions{ExpectedPubkey: pub, ExpectedIss: "id/a1exis",
			ExpectedAud: "axiloom.relux.works", ExpectedProject: "proj_123", ExpectedTarget: target, HasNow: true, Now: siIat + 5})
		if err != nil || result.Payload.TargetName != target {
			t.Fatalf("token does not verify: %v\n%s", err, token)
		}
		return result
	}

	code, resp, raw := runJSON(t, "seallink-auth", "sign-invite", "test/seallink-auth", "--invite", targeted)
	if code != exitOK || resp.Command != "seallink-auth sign-invite" {
		t.Fatalf("sign-invite file: %s", raw)
	}
	result := resultMap(t, resp)
	verified := verifyToken(t, result["token"].(string), "id/a1exis.axiloom-lead")
	if result["digest"] != hex.EncodeToString(verified.Digest[:]) || result["auth_pubkey"] != pub || result["auth_alg"] != "p256" ||
		result["signature"] != verified.Signature || result["jti"] != verified.Payload.JTI || result["header_jcs"] != string(verified.HeaderJCS) ||
		result["payload_jcs"] != string(verified.PayloadJCS) || result["label"] != label || result["normalized"] != false || result["fingerprint"] == "" ||
		result["description"] != "seallink-invite id/a1exis.axiloom-lead -> axiloom.relux.works/proj_123 [write] 1h" || len(store.signs) != 1 {
		t.Fatalf("sign-invite result: %s", raw)
	}
	if _, present := result["out"]; present {
		t.Fatalf("out reported without --out: %s", raw)
	}

	saStdin(t, siDraft("", `"role": "admin"`, `"dimensions": ["knowledge", "taskboard"]`))
	code, resp, raw = runJSON(t, "seallink-auth", "sign-invite", "test/seallink-auth", "--stdin")
	if code != exitOK || !strings.Contains(resultMap(t, resp)["description"].(string), "seallink-invite open -> ") {
		t.Fatalf("sign-invite stdin: %s", raw)
	}
	if v := verifyToken(t, resultMap(t, resp)["token"].(string), ""); v.Payload.Role != "admin" || len(v.Payload.Dimensions) != 2 {
		t.Fatalf("stdin payload: %+v", v.Payload)
	}

	// Declarative role preset slugs round-trip cleanly with [<level>+<role>].
	presetDraft := strings.Replace(siDraft("id/a1exis.axiloom-lead", `"role": "project_maintainer"`), `"level": "write"`, `"level": "contributor"`, 1)
	saStdin(t, presetDraft)
	code, resp, raw = runJSON(t, "seallink-auth", "sign-invite", "test/seallink-auth", "--stdin")
	if code != exitOK || resultMap(t, resp)["description"] != "seallink-invite id/a1exis.axiloom-lead -> axiloom.relux.works/proj_123 [contributor+project_maintainer] 1h" {
		t.Fatalf("sign-invite preset: %s", raw)
	}
	if v := verifyToken(t, resultMap(t, resp)["token"].(string), "id/a1exis.axiloom-lead"); v.Payload.Level != "contributor" || v.Payload.Role != "project_maintainer" {
		t.Fatalf("preset payload: %+v", v.Payload)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"seallink-auth", "sign-invite", "test/seallink-auth", "--invite", targeted}, &stdout, &stderr); code != exitOK || stderr.Len() != 0 ||
		strings.Count(stdout.String(), "\n") != 1 || !strings.HasSuffix(stdout.String(), "\n") {
		t.Fatalf("text: %d %q %q", code, stdout.String(), stderr.String())
	}
	verifyToken(t, strings.TrimSuffix(stdout.String(), "\n"), "id/a1exis.axiloom-lead")

	outPath := filepath.Join(dir, "invite.token")
	code, resp, raw = runJSON(t, "seallink-auth", "sign-invite", "test/seallink-auth", "--invite", targeted, "--out", outPath)
	if code != exitOK || resultMap(t, resp)["out"] != outPath {
		t.Fatalf("out: %s", raw)
	}
	written, err := os.ReadFile(outPath)
	if err != nil || string(written) != resultMap(t, resp)["token"].(string) {
		t.Fatalf("out file differs from token: %v", err)
	}
	verifyToken(t, string(written), "id/a1exis.axiloom-lead")
	if info, _ := os.Lstat(outPath); info.Mode().Perm() != 0o600 {
		t.Fatalf("out mode %v", info.Mode())
	}
	textOut := filepath.Join(dir, "text.token")
	stdout.Reset()
	if code := run([]string{"seallink-auth", "sign-invite", "test/seallink-auth", "--invite", targeted, "--out", textOut}, &stdout, &stderr); code != exitOK ||
		!strings.HasPrefix(stdout.String(), "signed seallink-invite/1 ") || !strings.HasSuffix(stdout.String(), " with "+label+": wrote "+
		fmt.Sprint(len(mustRead(t, textOut)))+" bytes to "+textOut+"\n") {
		t.Fatalf("text --out: %d %q", code, stdout.String())
	}
	signsBefore := len(store.signs)
	link := filepath.Join(dir, "link.token")
	if err := os.Symlink(targeted, link); err != nil {
		t.Fatal(err)
	}
	for _, existing := range []string{outPath, link} {
		if code, _, raw := runJSON(t, "seallink-auth", "sign-invite", "test/seallink-auth", "--invite", targeted, "--out", existing); code != exitUsage {
			t.Fatalf("--out %s: %s", existing, raw)
		}
	}
	if len(store.signs) != signsBefore || len(store.signs) != 6 {
		t.Fatalf("refused --out signed anyway: %d", len(store.signs))
	}
	if data, _ := os.ReadFile(targeted); string(data) != siDraft("id/a1exis.axiloom-lead") {
		t.Fatal("symlink target changed")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Before any store call: a missing or doubled source, a missing file, an
// out-of-range --max-ttl and a missing address are usage errors (exit 2);
// single_use false, an unsorted or empty dimensions list, an unknown role
// or member are challenge_invalid; a window over --max-ttl and a clock at
// exp are challenge_expired (exit 3). Nothing is listed or signed.
func TestSeallinkAuthCLISignInviteEarlyRefusals(t *testing.T) {
	store := newMemStore()
	useStore(t, store)
	saClock(t, siIat+5)
	dir := t.TempDir()
	good := writeTemp(t, "good.json", []byte(siDraft("id/a1exis.axiloom-lead")))
	draft := func(name string, extra ...string) string {
		return writeTemp(t, name, []byte(siDraft("id/a1exis.axiloom-lead", extra...)))
	}
	for name, tc := range map[string]struct {
		args  []string
		code  int
		error string
	}{
		"no source":                {[]string{"test/seallink-auth"}, exitUsage, "usage"},
		"two sources":              {[]string{"test/seallink-auth", "--invite", good, "--stdin"}, exitUsage, "usage"},
		"missing file":             {[]string{"test/seallink-auth", "--invite", filepath.Join(dir, "none.json")}, exitUsage, "usage"},
		"no address":               {[]string{"--invite", good}, exitUsage, "usage"},
		"max-ttl 0":                {[]string{"test/seallink-auth", "--invite", good, "--max-ttl", "0"}, exitUsage, "usage"},
		"max-ttl 86401":            {[]string{"test/seallink-auth", "--invite", good, "--max-ttl", "86401"}, exitUsage, "usage"},
		"max-ttl negative":         {[]string{"test/seallink-auth", "--invite", good, "--max-ttl", "-5"}, exitUsage, "usage"},
		"single_use false":         {[]string{"test/seallink-auth", "--invite", draft("su.json", `"single_use": false`)}, exitRefused, seallinkauth.CodeChallengeInvalid},
		"unsorted dims":            {[]string{"test/seallink-auth", "--invite", draft("dims.json", `"dimensions": ["taskboard", "knowledge"]`)}, exitRefused, seallinkauth.CodeChallengeInvalid},
		"empty dims":               {[]string{"test/seallink-auth", "--invite", draft("empty.json", `"dimensions": []`)}, exitRefused, seallinkauth.CodeChallengeInvalid},
		"role guest":               {[]string{"test/seallink-auth", "--invite", draft("role.json", `"role": "guest"`)}, exitRefused, seallinkauth.CodeChallengeInvalid},
		"role guest allow-super":   {[]string{"test/seallink-auth", "--invite", draft("role-gs.json", `"role": "guest"`), "--allow-superadmin"}, exitRefused, seallinkauth.CodeChallengeInvalid},
		"role superadmin default":  {[]string{"test/seallink-auth", "--invite", draft("role-sa.json", `"role": "superadmin"`)}, exitRefused, seallinkauth.CodeChallengeInvalid},
		"level superadmin default": {[]string{"test/seallink-auth", "--invite", writeTemp(t, "lvl-sa.json", []byte(strings.Replace(siDraft("id/a1exis.axiloom-lead"), `"write"`, `"superadmin"`, 1)))}, exitRefused, seallinkauth.CodeChallengeInvalid},
		"level bad slug":           {[]string{"test/seallink-auth", "--invite", writeTemp(t, "lvl-bad.json", []byte(strings.Replace(siDraft("id/a1exis.axiloom-lead"), `"write"`, `"Owner"`, 1)))}, exitRefused, seallinkauth.CodeChallengeInvalid},
		"unknown member":           {[]string{"test/seallink-auth", "--invite", draft("extra.json", `"scope": "all"`)}, exitRefused, seallinkauth.CodeChallengeInvalid},
		"window over max":          {[]string{"test/seallink-auth", "--invite", good, "--max-ttl", "3599"}, exitRefused, seallinkauth.CodeChallengeExpired},
		"challenge not invite":     {[]string{"test/seallink-auth", "--invite", writeTemp(t, "challenge.json", []byte(saDraft("id/a1exis")))}, exitRefused, seallinkauth.CodeChallengeInvalid},
	} {
		code, resp, raw := runJSON(t, append([]string{"seallink-auth", "sign-invite"}, tc.args...)...)
		if code != tc.code || resp.Error == nil || resp.Error.Code != tc.error {
			t.Errorf("%s: %s", name, raw)
		}
		if tc.code == exitUsage && resp.Error != nil && resp.Error.Hint != seallinkAuthSignInviteUsage {
			t.Errorf("%s: usage hint %q", name, resp.Error.Hint)
		}
	}
	saClock(t, siExp)
	if code, resp, raw := runJSON(t, "seallink-auth", "sign-invite", "test/seallink-auth", "--invite", good); code != exitRefused || resp.Error.Code != seallinkauth.CodeChallengeExpired {
		t.Fatalf("expired by clock: %s", raw)
	}
	if store.touched() {
		t.Fatalf("an early refusal reached the store: lists=%d signs=%v", store.lists, store.signs)
	}
}

// Every key that is not a dedicated auth key refuses sign-invite with exit
// 3 seallink_role_refused and zero signatures; a pinned key refuses an
// invite whose iss differs with seallink_identity_mismatch. The pinned auth
// key signs the matching iss (positive control).
func TestSeallinkAuthCLISignInviteRefusals(t *testing.T) {
	store := newMemStore()
	useStore(t, store)
	saClock(t, siIat+5)
	for _, k := range [][]string{{"grant", "seallink_role=auth"}, {"grants-owner-v1", "seallink_role=auth"}, {"owner-presence", "seallink_role=auth"},
		{"nostr"}, {"device", "seallink_role=device"}, {"seallink-auth-grant", "seallink_role=grant"}, {"seallink-auth-bare"},
		{"seallink-auth", "seallink_role=auth", "seallink_name=id/a1exis"}} {
		saInit(t, k[0], k[1:]...)
	}
	invite := writeTemp(t, "invite.json", []byte(siDraft("id/a1exis.axiloom-lead")))
	for _, address := range []string{"test/grant", "test/grants-owner-v1", "test/owner-presence", "test/nostr", "test/device", "test/seallink-auth-grant", "test/seallink-auth-bare"} {
		code, resp, raw := runJSON(t, "seallink-auth", "sign-invite", address, "--invite", invite)
		if code != exitRefused || resp.Error.Code != seallinkauth.CodeRoleRefused {
			t.Errorf("%s: %s", address, raw)
		}
	}
	other := writeTemp(t, "other.json", []byte(strings.Replace(siDraft("id/a1exis.axiloom-lead"), `"iss": "id/a1exis"`, `"iss": "id/other"`, 1)))
	if code, resp, raw := runJSON(t, "seallink-auth", "sign-invite", "test/seallink-auth", "--invite", other); code != exitRefused || resp.Error.Code != seallinkauth.CodeIdentityMismatch {
		t.Errorf("other iss: %s", raw)
	}
	if len(store.signs) != 0 {
		t.Fatalf("a refused key signed: %v", store.signs)
	}
	if code, _, raw := runJSON(t, "seallink-auth", "sign-invite", "test/seallink-auth", "--invite", invite); code != exitOK || len(store.signs) != 1 {
		t.Fatalf("positive control: %s", raw)
	}
}

// On a Touch ID/password enclave key the presence prompt shows exactly what
// the invite grants (target, aud/project_id, level, TTL) for its exact
// digest; signDescription is cleared after a success, after a role refusal
// (no prompt at all) and after a store failure once it was bound.
func TestSeallinkAuthCLIInvitePromptBinding(t *testing.T) {
	helper := &promptHelper{keys: map[string]*ecdsa.PrivateKey{}}
	enclave := describedEnclave(keyvault.NewEnclaveStore(filepath.Join(t.TempDir(), "enclave"), helper))
	keychain := newMemStore()
	useStore(t, keyvault.RoutedBackend{Keychain: keychain, Enclave: enclave})
	saClock(t, siIat+5)
	if code, resp, _ := runJSON(t, initArgs("seallink-auth", "--enclave", "--user-presence", "--meta", "seallink_role=auth", "--meta", "seallink_name=id/a1exis")...); code != exitOK {
		t.Fatalf("init enclave: %+v", resp)
	}
	invite := writeTemp(t, "invite.json", []byte(siDraft("id/a1exis.axiloom-lead")))
	code, resp, raw := runJSON(t, "seallink-auth", "sign-invite", "test/seallink-auth", "--invite", invite)
	if code != exitOK {
		t.Fatalf("enclave sign-invite: %s", raw)
	}
	want := "mac-keyvault: seallink-invite id/a1exis.axiloom-lead -> axiloom.relux.works/proj_123 [write] 1h with test/seallink-auth v1"
	if len(helper.reasons) != 1 || helper.reasons[0] != want {
		t.Fatalf("prompt %q, want %q", helper.reasons, want)
	}
	if signDescription != nil {
		t.Fatal("a successful sign-invite left signDescription set")
	}
	if _, err := seallinkauth.VerifyInvite([]byte(resultMap(t, resp)["token"].(string)), seallinkauth.InviteVerifyOptions{ExpectedIss: "id/a1exis"}); err != nil {
		t.Fatalf("enclave token: %v", err)
	}

	// Superadmin opt-in surfaces +superadmin in the Touch ID prompt and
	// verifies only when AllowSuperadmin is set.
	superInvite := writeTemp(t, "super.json", []byte(strings.Replace(siDraft("id/a1exis.axiloom-lead", `"role": "superadmin"`), `"write"`, `"admin"`, 1)))
	code, resp, raw = runJSON(t, "seallink-auth", "sign-invite", "test/seallink-auth", "--invite", superInvite, "--allow-superadmin")
	if code != exitOK {
		t.Fatalf("enclave sign-invite --allow-superadmin: %s", raw)
	}
	wantSuper := "mac-keyvault: seallink-invite id/a1exis.axiloom-lead -> axiloom.relux.works/proj_123 [admin+superadmin] 1h with test/seallink-auth v1"
	if len(helper.reasons) != 2 || helper.reasons[1] != wantSuper {
		t.Fatalf("superadmin prompt %q, want %q", helper.reasons, wantSuper)
	}
	if _, err := seallinkauth.VerifyInvite([]byte(resultMap(t, resp)["token"].(string)), seallinkauth.InviteVerifyOptions{}); err == nil {
		t.Fatal("superadmin token verified without AllowSuperadmin")
	}
	if _, err := seallinkauth.VerifyInvite([]byte(resultMap(t, resp)["token"].(string)), seallinkauth.InviteVerifyOptions{ExpectedIss: "id/a1exis", AllowSuperadmin: true}); err != nil {
		t.Fatalf("superadmin token verify: %v", err)
	}

	// A foreign enclave key refuses before any prompt.
	if code, _, raw := runJSON(t, initArgs("grant", "--enclave", "--user-presence", "--meta", "seallink_role=grant")...); code != exitOK {
		t.Fatalf("init grant: %s", raw)
	}
	if code, resp, raw := runJSON(t, "seallink-auth", "sign-invite", "test/grant", "--invite", invite); code != exitRefused || resp.Error.Code != seallinkauth.CodeRoleRefused ||
		len(helper.reasons) != 2 || signDescription != nil {
		t.Fatalf("foreign enclave key: %s reasons=%d", raw, len(helper.reasons))
	}

	// A keychain auth key whose store fails at Sign: the description was
	// bound by then and must still be cleared.
	if code, _, raw := runJSON(t, initArgs("seallink-auth-fail", "--meta", "seallink_role=auth")...); code != exitOK {
		t.Fatalf("init keychain: %s", raw)
	}
	keychain.signE = errors.New("store failure fixture")
	code, _, raw = runJSON(t, "seallink-auth", "sign-invite", "test/seallink-auth-fail", "--invite", invite)
	if code == exitOK || len(keychain.signs) != 1 {
		t.Fatalf("failing store: %s signs=%d", raw, len(keychain.signs))
	}
	if signDescription != nil {
		t.Fatal("a failed sign-invite left signDescription set")
	}
}

type siVectors struct {
	Token      string `json:"token"`
	AuthPubkey string `json:"auth_pubkey"`
	Negative   []struct {
		Case  string `json:"case"`
		Token string `json:"token"`
	} `json:"negative"`
}

func siGolden(t *testing.T) siVectors {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "internal", "seallinkauth", "testdata", "invite_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v siVectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (v siVectors) negative(t *testing.T, name string) string {
	t.Helper()
	for _, n := range v.Negative {
		if n.Case == name {
			return n.Token
		}
	}
	t.Fatalf("no negative vector %s", name)
	return ""
}

// verify-invite is offline: the backend constructor and the vault lock are
// never called. The golden token verifies (file, stdin, one framing LF,
// matching expectations, clock inside the window, --max-ttl equal to the
// window: exit 0, exact text line); a clock at exp or before iat, a
// flipped or high-S signature, single_use false, any differing
// expectation, a second LF, a CRLF and a window over --max-ttl refuse with
// exit 3 and verified false; flag mistakes exit 2.
func TestSeallinkAuthCLIVerifyInviteOffline(t *testing.T) {
	previousBackend, previousLock := newBackend, vaultLock
	opened := 0
	newBackend = func() keyvault.Backend { opened++; return newMemStore() }
	vaultLock = func() (keyvault.FileLock, error) {
		opened++
		return keyvault.FileLock{}, errors.New("verify-invite must not open the vault lock")
	}
	t.Cleanup(func() { newBackend, vaultLock = previousBackend, previousLock })

	v := siGolden(t)
	golden := []byte(v.Token)
	dir := t.TempDir()
	file := writeTemp(t, "golden.token", golden)
	framed := writeTemp(t, "framed.token", append(bytes.Clone(golden), '\n'))
	doubled := writeTemp(t, "doubled.token", append(bytes.Clone(golden), '\n', '\n'))
	crlf := writeTemp(t, "crlf.token", append(bytes.Clone(golden), '\r', '\n'))
	flipped := writeTemp(t, "flipped.token", []byte(v.negative(t, "flipped-bit")))
	highS := writeTemp(t, "highs.token", []byte(v.negative(t, "high-s-twin")))
	singleUse := writeTemp(t, "su.token", []byte(v.negative(t, "single-use-false")))
	roleSuper := writeTemp(t, "role-super.token", []byte(v.negative(t, "role-superadmin")))
	levelSuper := writeTemp(t, "level-super.token", []byte(v.negative(t, "level-superadmin")))
	roleGuest := writeTemp(t, "role-guest.token", []byte(v.negative(t, "role-guest")))
	pub := v.AuthPubkey
	for name, args := range map[string][]string{
		"file":   {"--token", file},
		"framed": {"--token", framed},
		"expectations": {"--token", file, "--expected-pubkey", pub, "--expected-iss", "id/a1exis", "--expected-aud", "axiloom.relux.works",
			"--expected-project", "proj_123", "--expected-target", "id/a1exis.axiloom-lead", "--now", "1795220010", "--max-ttl", "3600"},
		"last second": {"--token", file, "--now", "1795223609"},
	} {
		code, resp, raw := runJSON(t, append([]string{"seallink-auth", "verify-invite"}, args...)...)
		r := resultMap(t, resp)
		dims, _ := r["dimensions"].([]any)
		if code != exitOK || resp.Command != "seallink-auth verify-invite" || r["verified"] != true || r["auth_pubkey"] != pub || r["auth_alg"] != "p256" ||
			r["iss"] != "id/a1exis" || r["target_name"] != "id/a1exis.axiloom-lead" || r["aud"] != "axiloom.relux.works" || r["project_id"] != "proj_123" ||
			r["level"] != "write" || r["role"] != "user" || r["single_use"] != true || r["iat"] != float64(siIat) || r["exp"] != float64(siExp) ||
			r["network"] != "main" || len(dims) != 2 || r["jti"] == nil || r["digest"] == nil || r["signature"] == nil {
			t.Errorf("%s: %s", name, raw)
		}
		if _, present := r["iss_sub"]; present {
			t.Errorf("%s: absent iss_sub reported: %s", name, raw)
		}
	}
	saStdin(t, string(golden)+"\n")
	if code, _, raw := runJSON(t, "seallink-auth", "verify-invite", "--stdin"); code != exitOK {
		t.Fatalf("stdin: %s", raw)
	}
	var stdout, stderr bytes.Buffer
	wantText := `verified: true iss=id/a1exis target=id/a1exis.axiloom-lead aud="axiloom.relux.works" project_id="proj_123" level=write role=user auth_pubkey=` + pub + "\n"
	if code := run([]string{"seallink-auth", "verify-invite", "--token", file}, &stdout, &stderr); code != exitOK || stdout.String() != wantText {
		t.Fatalf("text verify-invite: %d %q %q", code, stdout.String(), stderr.String())
	}
	other := "02" + pub[2:]
	if other == pub {
		other = "03" + pub[2:]
	}
	for name, tc := range map[string]struct {
		args []string
		code string
	}{
		"expired":             {[]string{"--token", file, "--now", "1795223610"}, seallinkauth.CodeChallengeExpired},
		"before iat":          {[]string{"--token", file, "--now", "1795220009"}, seallinkauth.CodeChallengeExpired},
		"max-ttl 3599":        {[]string{"--token", file, "--max-ttl", "3599"}, seallinkauth.CodeChallengeExpired},
		"flipped":             {[]string{"--token", flipped}, seallinkauth.CodeSignatureInvalid},
		"high-s":              {[]string{"--token", highS}, seallinkauth.CodeSignatureInvalid},
		"single_use":          {[]string{"--token", singleUse}, seallinkauth.CodeChallengeInvalid},
		"role super default":  {[]string{"--token", roleSuper}, seallinkauth.CodeChallengeInvalid},
		"level super default": {[]string{"--token", levelSuper}, seallinkauth.CodeChallengeInvalid},
		"role guest opt-in":   {[]string{"--token", roleGuest, "--allow-superadmin"}, seallinkauth.CodeChallengeInvalid},
		"other iss":           {[]string{"--token", file, "--expected-iss", "id/mallory"}, seallinkauth.CodeIdentityMismatch},
		"other target":        {[]string{"--token", file, "--expected-target", "id/mallory"}, seallinkauth.CodeIdentityMismatch},
		"other aud":           {[]string{"--token", file, "--expected-aud", "evil.example.org"}, seallinkauth.CodeChallengeInvalid},
		"other project":       {[]string{"--token", file, "--expected-project", "proj_999"}, seallinkauth.CodeChallengeInvalid},
		"other pubkey":        {[]string{"--token", file, "--expected-pubkey", other}, seallinkauth.CodePubkeyMismatch},
		"two LF":              {[]string{"--token", doubled}, seallinkauth.CodeChallengeInvalid},
		"CRLF":                {[]string{"--token", crlf}, seallinkauth.CodeChallengeInvalid},
	} {
		code, resp, raw := runJSON(t, append([]string{"seallink-auth", "verify-invite"}, tc.args...)...)
		if code != exitRefused || resp.Error == nil || resp.Error.Code != tc.code || resultMap(t, resp)["verified"] != false {
			t.Errorf("%s: %s", name, raw)
		}
	}
	for name, args := range map[string][]string{
		"role super opt-in":  {"--token", roleSuper, "--allow-superadmin"},
		"level super opt-in": {"--token", levelSuper, "--allow-superadmin"},
	} {
		code, resp, raw := runJSON(t, append([]string{"seallink-auth", "verify-invite"}, args...)...)
		if code != exitOK || resultMap(t, resp)["verified"] != true {
			t.Errorf("%s: %s", name, raw)
		}
	}
	for name, args := range map[string][]string{
		"no source":     {},
		"two sources":   {"--token", file, "--stdin"},
		"negative now":  {"--token", file, "--now", "-1"},
		"bad pubkey":    {"--token", file, "--expected-pubkey", "zz"},
		"positional":    {"test/seallink-auth", "--token", file},
		"missing file":  {"--token", filepath.Join(dir, "none.token")},
		"max-ttl 0":     {"--token", file, "--max-ttl", "0"},
		"max-ttl 86401": {"--token", file, "--max-ttl", "86401"},
		"empty aud":     {"--token", file, "--expected-aud", ""},
		"empty target":  {"--token", file, "--expected-target", ""},
	} {
		code, resp, raw := runJSON(t, append([]string{"seallink-auth", "verify-invite"}, args...)...)
		if code != exitUsage || resp.Error.Hint != seallinkAuthVerifyInviteUsage {
			t.Errorf("%s: %s", name, raw)
		}
	}
	if opened != 0 {
		t.Fatalf("verify-invite opened the vault %d times", opened)
	}
}
