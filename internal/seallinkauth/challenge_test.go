package seallinkauth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/relux-works/swarma-keyvault/internal/keyvault"
)

// fakeBackend is an in-memory keyvault.Backend with ephemeral P-256 keys.
// It counts List and Sign calls; afterList, when set, may rewrite the items
// once a given List call has been counted (TOCTOU fixtures).
type fakeBackend struct {
	items     map[string]keyvault.Item
	priv      map[string]*ecdsa.PrivateKey
	signs     int
	lists     int
	afterList func(call int)
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{items: map[string]keyvault.Item{}, priv: map[string]*ecdsa.PrivateKey{}}
}

func (b *fakeBackend) Create(keyvault.CreateOptions) (keyvault.Item, error) {
	return keyvault.Item{}, errors.New("fake backend: create is not used")
}

func (b *fakeBackend) List() ([]keyvault.Item, error) {
	b.lists++
	if b.afterList != nil {
		b.afterList(b.lists)
	}
	out := make([]keyvault.Item, 0, len(b.items))
	for _, item := range b.items {
		out = append(out, item)
	}
	return out, nil
}

func (b *fakeBackend) Delete(string) error { return errors.New("fake backend: delete is not used") }
func (b *fakeBackend) UpdateTag(string, []byte) error {
	return errors.New("fake backend: update is not used")
}

func (b *fakeBackend) Sign(label string, digest []byte) ([]byte, error) {
	b.signs++
	priv, ok := b.priv[label]
	if !ok {
		return nil, keyvault.ErrNotFound
	}
	return ecdsa.SignASN1(rand.Reader, priv, digest)
}

func spkiOf(t *testing.T, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// compressed is an independent SEC 1 compression of pub for cross-checks.
func compressed(pub *ecdsa.PublicKey) string {
	out := make([]byte, 33)
	out[0] = 0x02 | byte(pub.Y.Bit(0))
	pub.X.FillBytes(out[1:])
	return hex.EncodeToString(out)
}

func keyWithParity(t *testing.T, parity byte) *ecdsa.PrivateKey {
	t.Helper()
	for {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if parity == 0 || byte(priv.Y.Bit(0)) == parity&1 {
			return priv
		}
	}
}

type keySpec struct {
	service, purpose string
	version          int
	meta             map[string]any
	extraction       string
	usages           []string
	parity           byte // 0 any, 2 or 3
}

func authMeta(name string) map[string]any {
	meta := map[string]any{RoleMeta: RoleValue}
	if name != "" {
		meta[NameMeta] = name
	}
	return meta
}

// addKey installs a schema-2 keychain record with an ephemeral private key.
func (b *fakeBackend) addKey(t *testing.T, spec keySpec) (keyvault.Address, *ecdsa.PrivateKey) {
	t.Helper()
	if spec.service == "" {
		spec.service = "a1exis"
	}
	if spec.version == 0 {
		spec.version = 1
	}
	if spec.extraction == "" {
		spec.extraction = keyvault.ExtractionNone
	}
	if spec.usages == nil {
		spec.usages = []string{"sign", "verify"}
	}
	if spec.meta == nil {
		spec.meta = map[string]any{}
	}
	addr := keyvault.Address{Kind: keyvault.KindKey, Service: spec.service, Purpose: spec.purpose, Version: spec.version}
	rec := keyvault.Record{Schema: keyvault.SchemaVersion, Kind: keyvault.KindKey, Service: spec.service, Purpose: spec.purpose, Version: spec.version,
		Algorithm: keyvault.AlgorithmECP256, Store: keyvault.StoreKeychain, Extraction: spec.extraction, Usages: spec.usages,
		Format:  keyvault.Format{Public: keyvault.FormatPublicSPKIDER, Signature: keyvault.FormatSignatureDERLowS},
		Created: keyvault.NewTime(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)), Origin: keyvault.Origin{User: "t", Host: "h", Tool: "t", Source: keyvault.SourceGenerated},
		Meta: spec.meta}
	tag, err := keyvault.EncodeRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	priv := keyWithParity(t, spec.parity)
	b.items[addr.Label()] = keyvault.Item{Label: addr.Label(), Tag: tag, SPKI: spkiOf(t, &priv.PublicKey)}
	b.priv[addr.Label()] = priv
	return addr, priv
}

// setMeta rewrites the meta of an installed item.
func (b *fakeBackend) setMeta(t *testing.T, label string, meta map[string]any) {
	t.Helper()
	item := b.items[label]
	rec, problem := keyvault.DecodeRecord(item.Tag)
	if problem != "" {
		t.Fatal(problem)
	}
	rec.Meta = meta
	item.Tag, _ = keyvault.EncodeRecord(rec)
	b.items[label] = item
}

func testManager(b keyvault.Backend) *keyvault.Manager {
	m := keyvault.NewManager(b, keyvault.NoLock{}, keyvault.Origin{User: "t", Host: "h", Tool: "t"})
	m.SetClock(func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) })
	return m
}

const (
	testIssued  = 1795220010
	testExpires = 1795220070
	testNonce   = "3a92673deee38274cdbab2af9350b01ba69f21c5f9d51ec99bfdb6adc77f75fc"
	testGenesis = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
)

func baseDraft(name string) ChallengeDraft {
	return ChallengeDraft{ChallengePayload: ChallengePayload{Network: "main", Genesis: testGenesis, ServiceID: "sso.example.org",
		Name: name, Nonce: testNonce, IssuedAt: testIssued, ExpiresAt: testExpires}}
}

func refusalCode(err error) string {
	var refusal *keyvault.Refusal
	if errors.As(err, &refusal) {
		if refusal.Failure {
			return "failure:" + refusal.Code
		}
		return refusal.Code
	}
	if err == nil {
		return ""
	}
	return "error:" + err.Error()
}

type goldenFile struct {
	Case        string          `json:"case"`
	EnvelopeJCS string          `json:"envelope_jcs"`
	Envelope    json.RawMessage `json:"envelope"`
}

func loadGolden(t *testing.T) goldenFile {
	t.Helper()
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var golden goldenFile
	if err := json.Unmarshal(data, &golden); err != nil {
		t.Fatal(err)
	}
	return golden
}

// mutateEnvelope re-encodes a canonical envelope after edit, so the result
// is canonical restricted JCS and fails only for the edited property.
func mutateEnvelope(t *testing.T, raw []byte, edit func(env, payload, policy, entry *JSONObject)) []byte {
	t.Helper()
	env, err := ParseWireObject(raw)
	if err != nil {
		t.Fatal(err)
	}
	payloadValue, _ := env.Get("payload")
	sigsValue, _ := env.Get("signatures")
	policyValue, _ := sigsValue.(*JSONObject).Get("policy")
	list, _ := sigsValue.(*JSONObject).Get("sigs")
	edit(env, payloadValue.(*JSONObject), policyValue.(*JSONObject), list.([]any)[0].(*JSONObject))
	out, err := EncodeJCS(env)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The upstream seallink-spec golden p256 challenge (d13-c2-auth-salted-
// p256-admit) verifies offline with and without a clock inside its window
// and with matching expectations; the clock at expires_at and one second
// before issued_at refuse as expired. The pretty fixture re-encodes to the
// exact canonical bytes, so the encoder agrees with the upstream JCS.
func TestVerifyUpstreamGoldenVector(t *testing.T) {
	golden := loadGolden(t)
	raw := []byte(golden.EnvelopeJCS)
	pretty, err := ParseDraftObject(golden.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := EncodeJCS(pretty); err != nil || !bytes.Equal(again, raw) {
		t.Fatalf("pretty fixture does not re-encode to the canonical bytes: %v\n%s", err, again)
	}
	result, err := VerifyChallenge(raw, VerifyOptions{})
	if err != nil {
		t.Fatalf("golden vector: %v", err)
	}
	if result.Payload.Name != "id/alice" || result.AuthPubkey != "0399e8c3c36081473b5d4e2400d426f5e375769905abe04cb46a48295e685386b6" {
		t.Fatalf("golden payload: %+v", result.Payload)
	}
	inWindow := VerifyOptions{HasNow: true, Now: 1795220020, ExpectedPubkey: result.AuthPubkey, ExpectedServiceID: "sso.example.org", ExpectedName: "id/alice"}
	if _, err := VerifyChallenge(raw, inWindow); err != nil {
		t.Fatalf("golden vector at 1795220020: %v", err)
	}
	for _, now := range []int64{1795220070, 1795220009, 1795230000} {
		if _, err := VerifyChallenge(raw, VerifyOptions{HasNow: true, Now: now}); refusalCode(err) != CodeChallengeExpired {
			t.Fatalf("golden vector at %d: %v", now, err)
		}
	}
	// Boundaries inside the window: issued_at and expires_at-1 admit.
	for _, now := range []int64{testIssued, testExpires - 1} {
		if _, err := VerifyChallenge(raw, VerifyOptions{HasNow: true, Now: now}); err != nil {
			t.Fatalf("golden vector at boundary %d: %v", now, err)
		}
	}
}

// Expectations that differ from the envelope refuse with their own code;
// the matching values admit (TestVerifyUpstreamGoldenVector).
func TestVerifyExpectationMismatches(t *testing.T) {
	raw := []byte(loadGolden(t).EnvelopeJCS)
	other := compressed(&keyWithParity(t, 2).PublicKey)
	for name, tc := range map[string]struct {
		opts VerifyOptions
		code string
	}{
		"pubkey":     {VerifyOptions{ExpectedPubkey: other}, CodePubkeyMismatch},
		"service id": {VerifyOptions{ExpectedServiceID: "evil.example.org"}, CodeChallengeInvalid},
		"name":       {VerifyOptions{ExpectedName: "id/mallory"}, CodeIdentityMismatch},
	} {
		if _, err := VerifyChallenge(raw, tc.opts); refusalCode(err) != tc.code {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Signature forgeries of the golden envelope refuse as signature_invalid:
// the high-S twin (r, n-s) of the valid signature, which verifies under
// plain ECDSA, a flipped bit, a zero r, and a valid signature by another
// key over the same digest.
func TestVerifyRefusesForgedSignatures(t *testing.T) {
	raw := []byte(loadGolden(t).EnvelopeJCS)
	good, err := VerifyChallenge(raw, VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := hex.DecodeString(good.Signature)
	n := elliptic.P256().Params().N
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	highS := make([]byte, 64)
	r.FillBytes(highS[:32])
	new(big.Int).Sub(n, s).FillBytes(highS[32:])
	pub, _ := DecompressP256Pubkey(good.AuthPubkey)
	if !ecdsa.Verify(pub, good.Digest[:], r, new(big.Int).Sub(n, s)) {
		t.Fatal("premise: the high-S twin verifies under plain ECDSA")
	}
	flipped := bytes.Clone(sig)
	flipped[40] ^= 0x01
	zeroR := bytes.Clone(sig)
	clear(zeroR[:32])
	otherKey := keyWithParity(t, 0)
	wr, ws, err := ecdsa.Sign(rand.Reader, otherKey, good.Digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if ws.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
		ws.Sub(n, ws)
	}
	wrongKey := make([]byte, 64)
	wr.FillBytes(wrongKey[:32])
	ws.FillBytes(wrongKey[32:])
	for name, forged := range map[string][]byte{"high-s": highS, "flipped bit": flipped, "zero r": zeroR, "wrong key": wrongKey} {
		envelope := mutateEnvelope(t, raw, func(_, _, _, entry *JSONObject) { entry.Set("sig", hex.EncodeToString(forged)) })
		if _, err := VerifyChallenge(envelope, VerifyOptions{}); refusalCode(err) != CodeSignatureInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// offCurvePubkey returns a well-formed 02-prefixed x that has no point on
// P-256 (x^3 - 3x + b is a non-residue).
func offCurvePubkey(t *testing.T) string {
	t.Helper()
	params := elliptic.P256().Params()
	for x := int64(1); x < 1000; x++ {
		bx := big.NewInt(x)
		y2 := new(big.Int).Exp(bx, big.NewInt(3), params.P)
		y2.Sub(y2, new(big.Int).Mul(bx, big.NewInt(3)))
		y2.Add(y2, params.B)
		y2.Mod(y2, params.P)
		if new(big.Int).ModSqrt(y2, params.P) == nil {
			out := make([]byte, 33)
			out[0] = 0x02
			bx.FillBytes(out[1:])
			return hex.EncodeToString(out)
		}
	}
	t.Fatal("no off-curve x found")
	return ""
}

// Canonical envelopes that break the closed schema or signature-set shape
// refuse as challenge_invalid before any signature is judged: each edit
// keeps the bytes canonical so only the named property fails.
func TestVerifyRefusesSchemaViolations(t *testing.T) {
	raw := []byte(loadGolden(t).EnvelopeJCS)
	other := compressed(&keyWithParity(t, 2).PublicKey)
	offCurve := offCurvePubkey(t)
	type edit = func(env, payload, policy, entry *JSONObject)
	for name, mutate := range map[string]edit{
		"rp_id":                 func(_, p, _, _ *JSONObject) { p.Set("rp_id", "sso.example.org") },
		"auth_alg es256":        func(_, p, _, _ *JSONObject) { p.Set("auth_alg", "fido2-es256") },
		"unknown member":        func(_, p, _, _ *JSONObject) { p.Set("extra", "x") },
		"wrong type":            func(_, p, _, _ *JSONObject) { p.Set("type", "seallink-auth-upgrade/1") },
		"missing nonce":         func(_, p, _, _ *JSONObject) { delete(p.values, "nonce"); p.keys = without(p.keys, "nonce") },
		"empty audience":        func(_, p, _, _ *JSONObject) { p.Set("audience", "") },
		"uppercase nonce":       func(_, p, _, _ *JSONObject) { p.Set("nonce", strings.ToUpper(testNonce)) },
		"bad network":           func(_, p, _, _ *JSONObject) { p.Set("network", "Main") },
		"bad name":              func(_, p, _, _ *JSONObject) { p.Set("name", "ID/alice") },
		"bad channel binding":   func(_, p, _, _ *JSONObject) { p.Set("channel_binding", "00") },
		"long service id":       func(_, p, _, _ *JSONObject) { p.Set("service_id", strings.Repeat("s", 256)) },
		"long audience":         func(_, p, _, _ *JSONObject) { p.Set("audience", strings.Repeat("a", 513)) },
		"string issued_at":      func(_, p, _, _ *JSONObject) { p.Set("issued_at", "1795220010") },
		"bool name":             func(_, p, _, _ *JSONObject) { p.Set("name", true) },
		"off-curve auth_pubkey": func(_, p, pol, e *JSONObject) { setPK(p, pol, e, offCurve) },
		"x beyond field prime": func(_, p, pol, e *JSONObject) {
			setPK(p, pol, e, "02"+strings.Repeat("f", 64))
		},
		"uppercase pubkey":   func(_, p, pol, e *JSONObject) { setPK(p, pol, e, strings.ToUpper(other)) },
		"policy m 2":         func(_, _, pol, _ *JSONObject) { pol.Set("m", uint64(2)) },
		"policy m 0":         func(_, _, pol, _ *JSONObject) { pol.Set("m", uint64(0)) },
		"policy alg missing": func(_, _, pol, _ *JSONObject) { delete(pol.values, "alg"); pol.keys = without(pol.keys, "alg") },
		"policy alg bip340":  func(_, _, pol, _ *JSONObject) { pol.Set("alg", "bip340") },
		"policy rp_id":       func(_, _, pol, _ *JSONObject) { pol.Set("rp_id", "sso.example.org") },
		"policy other pk":    func(_, _, pol, _ *JSONObject) { pol.Set("pks", []any{other}) },
		"policy two pks": func(_, p, pol, _ *JSONObject) {
			pk, _ := p.Get("auth_pubkey")
			pol.Set("pks", []any{pk, other})
		},
		"extra sig": func(env, _, _, e *JSONObject) {
			sigs, _ := env.Get("signatures")
			second := NewJSONObject()
			second.Set("pk", other)
			sig, _ := e.Get("sig")
			second.Set("sig", sig)
			sigs.(*JSONObject).Set("sigs", []any{e, second})
		},
		"entry other pk":   func(_, _, _, e *JSONObject) { e.Set("pk", other) },
		"short sig":        func(_, _, _, e *JSONObject) { e.Set("sig", "00") },
		"uppercase sig":    func(_, _, _, e *JSONObject) { s, _ := e.Get("sig"); e.Set("sig", strings.ToUpper(s.(string))) },
		"entry extra":      func(_, _, _, e *JSONObject) { e.Set("label", "x") },
		"envelope extra":   func(env, _, _, _ *JSONObject) { env.Set("guardian_approvals", []any{}) },
		"signatures extra": func(env, _, _, _ *JSONObject) { s, _ := env.Get("signatures"); s.(*JSONObject).Set("x", "y") },
	} {
		envelope := mutateEnvelope(t, raw, mutate)
		if _, err := VerifyChallenge(envelope, VerifyOptions{}); refusalCode(err) != CodeChallengeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func setPK(payload, policy, entry *JSONObject, pk string) {
	payload.Set("auth_pubkey", pk)
	policy.Set("pks", []any{pk})
	entry.Set("pk", pk)
}

func without(keys []string, drop string) []string {
	out := []string{}
	for _, k := range keys {
		if k != drop {
			out = append(out, k)
		}
	}
	return out
}

// A window that is empty, inverted or longer than 120 seconds refuses as
// expired even when the signature is valid (re-signed fixtures); 120
// seconds exactly admits.
func TestVerifyWindowBounds(t *testing.T) {
	backend := newFakeBackend()
	addr, _ := backend.addKey(t, keySpec{purpose: "seallink-auth", meta: authMeta("")})
	manager := testManager(backend)
	sign := func(issued, expires uint64) []byte {
		// Sign a valid window, then splice the window and re-sign the
		// digest directly with the same key to exercise VerifyChallenge.
		out, err := SignChallenge(manager, addr, baseDraft(""), SignOptions{})
		if err != nil {
			t.Fatal(err)
		}
		payload := out.Payload
		payload.IssuedAt, payload.ExpiresAt = issued, expires
		payloadJCS, _ := EncodeJCS(payload.Object())
		digest := TaggedHash(ObjectType, payloadJCS)
		r, s, err := ecdsa.Sign(rand.Reader, backend.priv[addr.Label()], digest[:])
		if err != nil {
			t.Fatal(err)
		}
		n := elliptic.P256().Params().N
		if s.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
			s.Sub(n, s)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		envelope, err := envelopeJCS(payload, hex.EncodeToString(sig))
		if err != nil {
			t.Fatal(err)
		}
		return envelope
	}
	for name, tc := range map[string]struct {
		issued, expires uint64
		code            string
	}{
		"equal":    {testIssued, testIssued, CodeChallengeExpired},
		"inverted": {testIssued, testIssued - 1, CodeChallengeExpired},
		"121s":     {testIssued, testIssued + 121, CodeChallengeExpired},
		"120s":     {testIssued, testIssued + 120, ""},
		"1s":       {testIssued, testIssued + 1, ""},
	} {
		if _, err := VerifyChallenge(sign(tc.issued, tc.expires), VerifyOptions{}); refusalCode(err) != tc.code {
			t.Errorf("%s: got %v want %q", name, err, tc.code)
		}
	}
}

// A dedicated auth key signs a draft into a canonical DeviceSignatureSet
// envelope that verifies offline and independently: the digest is
// SHA256(SHA256(tag)||SHA256(tag)||JCS(payload)) recomputed here, the
// signature is 64-byte low-S r||s verifying under the test's own private
// key, auth_pubkey is the independent SEC 1 compression of that key (both
// parities), OnDigest sees the exact digest once, and one Sign happens.
func TestSignChallengeRoundTrip(t *testing.T) {
	for name, tc := range map[string]struct {
		spec  keySpec
		draft func() ChallengeDraft
	}{
		"named":       {keySpec{purpose: "seallink-auth", meta: authMeta("id/a1exis")}, func() ChallengeDraft { return baseDraft("id/a1exis") }},
		"provisional": {keySpec{purpose: "seallink-auth", meta: authMeta("")}, func() ChallengeDraft { return baseDraft("") }},
		"unpinned key, named payload": {keySpec{purpose: "seallink-auth", meta: authMeta("")}, func() ChallengeDraft {
			return baseDraft("id/bob")
		}},
		"audience and channel binding": {keySpec{purpose: "seallink-auth", meta: authMeta("id/a1exis")}, func() ChallengeDraft {
			d := baseDraft("id/a1exis")
			d.Audience = "https://app.example.org/oidc?a=<b>&c"
			d.ChannelBinding = strings.Repeat("ab", 32)
			return d
		}},
		"purpose suffix": {keySpec{purpose: "seallink-auth-work", meta: authMeta("")}, func() ChallengeDraft { return baseDraft("") }},
		"parity 02":      {keySpec{purpose: "seallink-auth", meta: authMeta(""), parity: 2}, func() ChallengeDraft { return baseDraft("") }},
		"parity 03":      {keySpec{purpose: "seallink-auth", meta: authMeta(""), parity: 3}, func() ChallengeDraft { return baseDraft("") }},
		"explicit type, alg and pubkey": {keySpec{purpose: "seallink-auth", meta: authMeta("")}, func() ChallengeDraft {
			d := baseDraft("")
			d.Type, d.AuthAlg = ObjectType, AuthAlg
			return d
		}},
		"120s window": {keySpec{purpose: "seallink-auth", meta: authMeta("")}, func() ChallengeDraft {
			d := baseDraft("")
			d.ExpiresAt = d.IssuedAt + 120
			return d
		}},
	} {
		t.Run(name, func(t *testing.T) {
			backend := newFakeBackend()
			addr, priv := backend.addKey(t, tc.spec)
			draft := tc.draft()
			wantPub := compressed(&priv.PublicKey)
			if draft.Type != "" {
				draft.AuthPubkey = wantPub
			}
			var seen [][]byte
			var seenDesc string
			out, err := SignChallenge(testManager(backend), addr, draft, SignOptions{HasNow: true, Now: testIssued, OnDigest: func(d []byte, _ ChallengePayload, desc string) {
				seen = append(seen, d)
				seenDesc = desc
			}})
			if err != nil {
				t.Fatal(err)
			}
			if out.AuthPubkey != wantPub || (tc.spec.parity != 0 && wantPub[:2] != fmt.Sprintf("%02x", tc.spec.parity)) {
				t.Fatalf("auth_pubkey %s, want %s", out.AuthPubkey, wantPub)
			}
			tag := sha256.Sum256([]byte("seallink-auth-challenge/1"))
			wantDigest := sha256.Sum256(append(append(append([]byte(nil), tag[:]...), tag[:]...), out.PayloadJCS...))
			if out.Digest != wantDigest || len(seen) != 1 || !bytes.Equal(seen[0], wantDigest[:]) || seenDesc != out.Description {
				t.Fatal("digest is not the tagged hash, or OnDigest saw another digest")
			}
			sig, _ := hex.DecodeString(out.Signature)
			r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
			if len(sig) != 64 || s.Cmp(new(big.Int).Rsh(elliptic.P256().Params().N, 1)) > 0 || !ecdsa.Verify(&priv.PublicKey, wantDigest[:], r, s) {
				t.Fatal("signature is not a low-S r||s under the key")
			}
			if backend.signs != 1 {
				t.Fatalf("signs = %d", backend.signs)
			}
			result, err := VerifyChallenge(out.EnvelopeJCS, VerifyOptions{ExpectedPubkey: wantPub, ExpectedServiceID: draft.ServiceID, ExpectedName: draft.Name, HasNow: true, Now: testIssued})
			if err != nil || result.Payload != out.Payload {
				t.Fatalf("verify: %v", err)
			}
			if again, _ := ParseWireObject(out.EnvelopeJCS); again == nil || len(out.EnvelopeJCS) > MaxWireBytes {
				t.Fatal("envelope is not canonical")
			}
			if draft.Audience != "" && !bytes.Contains(out.EnvelopeJCS, []byte(`"audience":"https://app.example.org/oidc?a=<b>&c"`)) {
				t.Fatalf("HTML characters were escaped: %s", out.EnvelopeJCS)
			}
			if draft.Name == "" && bytes.Contains(out.PayloadJCS, []byte(`"name"`)) {
				t.Fatal("a provisional challenge gained a name")
			}
		})
	}
}

// Every key that is not a dedicated auth key refuses as role_refused before
// OnDigest, a prompt or a Sign: other purposes with an auth role, the auth
// purpose with any other role, missing/non-string role, extractable keys,
// keys without verify usage. PubKey refuses the same keys.
func TestSignChallengeRefusesForeignRoles(t *testing.T) {
	forbidden := []string{"grant", "grants-owner-v1", "root-grants", "owner-presence", "name-owner", "nostr", "recovery",
		"store-kek", "signing", "publisher", "device", "cred", "notary", "release", "seallink-authx", "seallink-auth-"}
	specs := map[string]keySpec{}
	for _, purpose := range forbidden {
		specs["purpose "+purpose] = keySpec{purpose: purpose, meta: authMeta("")}
	}
	for _, role := range []string{"grant", "grants-owner-v1", "root-grants", "owner-presence", "name_owner", "nostr", "recovery",
		"store-kek", "signing", "publisher", "device", "cred", "notary", "release", "Auth", "auth "} {
		specs["role "+role] = keySpec{purpose: "seallink-auth", meta: map[string]any{RoleMeta: role}}
	}
	specs["unlabeled"] = keySpec{purpose: "seallink-auth", meta: map[string]any{}}
	specs["role bool"] = keySpec{purpose: "seallink-auth", meta: map[string]any{RoleMeta: true}}
	specs["extractable"] = keySpec{purpose: "seallink-auth", meta: authMeta(""), extraction: keyvault.ExtractionHuman}
	specs["no verify usage"] = keySpec{purpose: "seallink-auth", meta: authMeta(""), usages: []string{"sign"}}
	for name, spec := range specs {
		t.Run(name, func(t *testing.T) {
			backend := newFakeBackend()
			addr, _ := backend.addKey(t, spec)
			digests := 0
			_, err := SignChallenge(testManager(backend), addr, baseDraft(""), SignOptions{OnDigest: func([]byte, ChallengePayload, string) { digests++ }})
			if refusalCode(err) != CodeRoleRefused || backend.signs != 0 || digests != 0 {
				t.Fatalf("sign: %v signs=%d digests=%d", err, backend.signs, digests)
			}
			if _, err := PubKey(testManager(backend), addr); refusalCode(err) != CodeRoleRefused {
				t.Fatalf("pub: %v", err)
			}
		})
	}
	// Positive control: the same fixture builder with the auth role signs.
	backend := newFakeBackend()
	addr, priv := backend.addKey(t, keySpec{purpose: "seallink-auth", meta: authMeta("")})
	if out, err := PubKey(testManager(backend), addr); err != nil || out.AuthPubkey != compressed(&priv.PublicKey) {
		t.Fatalf("auth key pub: %v", err)
	}
	if _, err := SignChallenge(testManager(backend), addr, baseDraft(""), SignOptions{}); err != nil || backend.signs != 1 {
		t.Fatalf("auth key sign: %v", err)
	}
}

// ValidateAuthKeyRecord refuses records the store fixtures cannot carry:
// a purpose outside the label grammar, a wrong kind, algorithm or schema,
// and an unreadable record.
func TestValidateAuthKeyRecordDirect(t *testing.T) {
	base := keyvault.Record{Schema: keyvault.SchemaVersion, Kind: keyvault.KindKey, Service: "a1exis", Purpose: "seallink-auth", Version: 1,
		Algorithm: keyvault.AlgorithmECP256, Store: keyvault.StoreKeychain, Extraction: keyvault.ExtractionNone, Usages: []string{"sign", "verify"},
		Format:  keyvault.Format{Public: keyvault.FormatPublicSPKIDER, Signature: keyvault.FormatSignatureDERLowS},
		Created: keyvault.NewTime(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)), Origin: keyvault.Origin{User: "t", Host: "h", Tool: "t", Source: keyvault.SourceGenerated},
		Meta: authMeta("")}
	label := base.Label()
	if err := ValidateAuthKeyRecord(keyvault.Key{Label: label, Record: base}); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	for name, mutate := range map[string]func(*keyvault.Record){
		"underscore purpose": func(r *keyvault.Record) { r.Purpose = "seallink-auth_bad" },
		"kind secret":        func(r *keyvault.Record) { r.Kind = keyvault.KindSecret },
		"algorithm p384":     func(r *keyvault.Record) { r.Algorithm = keyvault.AlgorithmECP384 },
		"schema 1":           func(r *keyvault.Record) { r.Schema = 1 },
		"agent extraction":   func(r *keyvault.Record) { r.Extraction = keyvault.ExtractionAgent },
		"label mismatch":     func(r *keyvault.Record) { r.Version = 2 },
	} {
		rec := base
		rec.Meta = authMeta("")
		mutate(&rec)
		if err := ValidateAuthKeyRecord(keyvault.Key{Label: label, Record: rec}); refusalCode(err) != CodeRoleRefused {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := ValidateAuthKeyRecord(keyvault.Key{Label: label, Record: base, RecordProblem: "unreadable"}); refusalCode(err) != CodeRoleRefused {
		t.Errorf("record problem: %v", err)
	}
}

// A pinned identity is enforced, never injected: a missing or different
// payload.name and a pin that is not a NameStr string refuse as
// identity_mismatch with no Sign; the matching name signs
// (TestSignChallengeRoundTrip "named").
func TestSignChallengeIdentityPin(t *testing.T) {
	for name, tc := range map[string]struct {
		meta  map[string]any
		draft string
	}{
		"missing payload name": {authMeta("id/a1exis"), ""},
		"other payload name":   {authMeta("id/a1exis"), "id/other"},
		"invalid pin":          {map[string]any{RoleMeta: RoleValue, NameMeta: "ID/BAD"}, "id/a1exis"},
		"numeric pin":          {map[string]any{RoleMeta: RoleValue, NameMeta: 7}, "id/a1exis"},
		"empty pin":            {map[string]any{RoleMeta: RoleValue, NameMeta: ""}, "id/a1exis"},
	} {
		backend := newFakeBackend()
		addr, _ := backend.addKey(t, keySpec{purpose: "seallink-auth", meta: tc.meta})
		_, err := SignChallenge(testManager(backend), addr, baseDraft(tc.draft), SignOptions{})
		if refusalCode(err) != CodeIdentityMismatch || backend.signs != 0 {
			t.Errorf("%s: %v signs=%d", name, err, backend.signs)
		}
	}
}

// A draft auth_pubkey that is not the selected key's public key refuses as
// pubkey_mismatch with no Sign; a malformed or off-curve one is an invalid
// challenge.
func TestSignChallengePubkeyMismatch(t *testing.T) {
	backend := newFakeBackend()
	addr, _ := backend.addKey(t, keySpec{purpose: "seallink-auth", meta: authMeta("")})
	draft := baseDraft("")
	draft.AuthPubkey = compressed(&keyWithParity(t, 0).PublicKey)
	if _, err := SignChallenge(testManager(backend), addr, draft, SignOptions{}); refusalCode(err) != CodePubkeyMismatch || backend.signs != 0 {
		t.Fatalf("mismatch: %v signs=%d", err, backend.signs)
	}
	for _, bad := range []string{offCurvePubkey(t), "04" + strings.Repeat("a", 64), "02abc"} {
		draft.AuthPubkey = bad
		if _, err := SignChallenge(testManager(backend), addr, draft, SignOptions{}); refusalCode(err) != CodeChallengeInvalid || backend.signs != 0 {
			t.Fatalf("%s: %v", bad, err)
		}
	}
}

// Drafts whose window is empty, inverted or longer than 120 seconds, or
// that a supplied clock has reached, refuse as expired before the key is
// even described; field violations refuse as invalid.
func TestSignChallengeDraftRefusals(t *testing.T) {
	backend := newFakeBackend()
	addr, _ := backend.addKey(t, keySpec{purpose: "seallink-auth", meta: authMeta("")})
	for name, tc := range map[string]struct {
		edit func(*ChallengeDraft)
		opts SignOptions
		code string
	}{
		"expires == issued": {func(d *ChallengeDraft) { d.ExpiresAt = d.IssuedAt }, SignOptions{}, CodeChallengeExpired},
		"expires < issued":  {func(d *ChallengeDraft) { d.ExpiresAt = d.IssuedAt - 1 }, SignOptions{}, CodeChallengeExpired},
		"121s":              {func(d *ChallengeDraft) { d.ExpiresAt = d.IssuedAt + 121 }, SignOptions{}, CodeChallengeExpired},
		"now == expires":    {func(*ChallengeDraft) {}, SignOptions{HasNow: true, Now: testExpires}, CodeChallengeExpired},
		"now after expires": {func(*ChallengeDraft) {}, SignOptions{HasNow: true, Now: testExpires + 1000}, CodeChallengeExpired},
		"negative now":      {func(*ChallengeDraft) {}, SignOptions{HasNow: true, Now: -1}, CodeChallengeExpired},
		"wrong type":        {func(d *ChallengeDraft) { d.Type = "seallink-auth-upgrade/1" }, SignOptions{}, CodeChallengeInvalid},
		"wrong alg":         {func(d *ChallengeDraft) { d.AuthAlg = "bip340" }, SignOptions{}, CodeChallengeInvalid},
		"newline service":   {func(d *ChallengeDraft) { d.ServiceID = "sso.example.org\nevil" }, SignOptions{}, CodeChallengeInvalid},
		"C1 audience":       {func(d *ChallengeDraft) { d.Audience = "a\u0085b" }, SignOptions{}, CodeChallengeInvalid},
		"empty service":     {func(d *ChallengeDraft) { d.ServiceID = "" }, SignOptions{}, CodeChallengeInvalid},
		"bad genesis":       {func(d *ChallengeDraft) { d.Genesis = "00" }, SignOptions{}, CodeChallengeInvalid},
		"huge issued":       {func(d *ChallengeDraft) { d.IssuedAt = MaxSafeInteger + 1; d.ExpiresAt = d.IssuedAt + 1 }, SignOptions{}, CodeChallengeInvalid},
		"invalid utf8":      {func(d *ChallengeDraft) { d.ServiceID = "a\xffb" }, SignOptions{}, CodeChallengeInvalid},
	} {
		draft := baseDraft("")
		tc.edit(&draft)
		backend.lists = 0
		if _, err := SignChallenge(testManager(backend), addr, draft, tc.opts); refusalCode(err) != tc.code || backend.signs != 0 || backend.lists != 0 {
			t.Errorf("%s: %v signs=%d lists=%d", name, err, backend.signs, backend.lists)
		}
	}
	// Positive control at the last admitted second.
	if _, err := SignChallenge(testManager(backend), addr, baseDraft(""), SignOptions{HasNow: true, Now: testExpires - 1}); err != nil || backend.signs != 1 {
		t.Fatalf("last second: %v", err)
	}
}

// A key that changes between Describe and the SignIfKey resolution \u2014 role
// meta, identity pin, public key, or a record replaced by a non-auth one \u2014
// is caught by the final key-aware gate with zero Sign calls. A newer
// generation appearing meanwhile does not redirect the signature: the
// described generation is pinned and signs.
func TestSignChallengeTOCTOU(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(t *testing.T, b *fakeBackend, addr keyvault.Address)
		code   string
	}{
		"role becomes grant": {func(t *testing.T, b *fakeBackend, addr keyvault.Address) {
			b.setMeta(t, addr.Label(), map[string]any{RoleMeta: "grant", NameMeta: "id/a1exis"})
		}, CodeRoleRefused},
		"pin changes": {func(t *testing.T, b *fakeBackend, addr keyvault.Address) {
			b.setMeta(t, addr.Label(), authMeta("id/other"))
		}, CodeIdentityMismatch},
		"pin removed": {func(t *testing.T, b *fakeBackend, addr keyvault.Address) {
			b.setMeta(t, addr.Label(), authMeta(""))
		}, CodeIdentityMismatch},
		"spki swapped": {func(t *testing.T, b *fakeBackend, addr keyvault.Address) {
			item := b.items[addr.Label()]
			item.SPKI = spkiOf(t, &keyWithParity(t, 0).PublicKey)
			b.items[addr.Label()] = item
		}, CodeRoleRefused},
	} {
		t.Run(name, func(t *testing.T) {
			backend := newFakeBackend()
			addr, _ := backend.addKey(t, keySpec{purpose: "seallink-auth", meta: authMeta("id/a1exis")})
			backend.afterList = func(call int) {
				if call == 2 {
					tc.mutate(t, backend, addr)
				}
			}
			_, err := SignChallenge(testManager(backend), keyvault.Address{Kind: keyvault.KindKey, Service: "a1exis", Purpose: "seallink-auth"}, baseDraft("id/a1exis"), SignOptions{})
			if refusalCode(err) != tc.code || backend.signs != 0 || backend.lists != 2 {
				t.Fatalf("%v signs=%d lists=%d", err, backend.signs, backend.lists)
			}
		})
	}
	t.Run("newer generation appears", func(t *testing.T) {
		backend := newFakeBackend()
		first, priv := backend.addKey(t, keySpec{purpose: "seallink-auth", meta: authMeta("")})
		backend.afterList = func(call int) {
			if call == 2 {
				backend.addKey(t, keySpec{purpose: "seallink-auth", version: 2, meta: map[string]any{RoleMeta: "grant"}})
			}
		}
		out, err := SignChallenge(testManager(backend), keyvault.Address{Kind: keyvault.KindKey, Service: "a1exis", Purpose: "seallink-auth"}, baseDraft(""), SignOptions{})
		if err != nil || out.Key.Label != first.Label() || out.AuthPubkey != compressed(&priv.PublicKey) || backend.signs != 1 {
			t.Fatalf("pinned generation: %v %s", err, out.Key.Label)
		}
	})
}

// Draft parsing: pretty JSON with the optional members omitted is
// accepted; rp_id, unknown members, empty strings, wrong types and every
// reader restriction refuse as invalid.
func TestParseChallengeDraft(t *testing.T) {
	good := `{
  "network": "main",
  "genesis": "` + testGenesis + `",
  "service_id": "sso.example.org",
  "nonce": "` + testNonce + `",
  "issued_at": 1795220010,
  "expires_at": 1795220070
}`
	draft, err := ParseChallengeDraft([]byte(good))
	if err != nil || draft.ServiceID != "sso.example.org" || draft.Type != "" || draft.AuthPubkey != "" || draft.IssuedAt != testIssued {
		t.Fatalf("good draft: %+v %v", draft, err)
	}
	for name, bad := range map[string]string{
		"rp_id":          strings.Replace(good, `"network"`, `"rp_id": "x", "network"`, 1),
		"unknown member": strings.Replace(good, `"network"`, `"extra": "x", "network"`, 1),
		"empty name":     strings.Replace(good, `"network"`, `"name": "", "network"`, 1),
		"duplicate":      strings.Replace(good, `"network": "main"`, `"network": "main", "network": "main"`, 1),
		"null":           strings.Replace(good, `"network"`, `"audience": null, "network"`, 1),
		"float":          strings.Replace(good, "1795220010", "1795220010.0", 1),
		"exponent":       strings.Replace(good, "1795220010", "1e9", 1),
		"negative":       strings.Replace(good, "1795220010", "-1795220010", 1),
		"too large":      strings.Replace(good, "1795220010", "9007199254740992", 1),
		"leading zero":   strings.Replace(good, "1795220010", "01795220010", 1),
		"escaped LF":     strings.Replace(good, "sso.example.org", `sso.example.org\n`, 1),
		"raw tab":        strings.Replace(good, "sso.example.org", "sso\texample.org", 1),
		"raw C1":         strings.Replace(good, "sso.example.org", "sso\u0085example.org", 1),
		"escaped C1":     strings.Replace(good, "sso.example.org", `sso\u0085example.org`, 1),
		"lone high":      strings.Replace(good, "sso.example.org", `sso\ud800`, 1),
		"lone low":       strings.Replace(good, "sso.example.org", `sso\udc00`, 1),
		"high then text": strings.Replace(good, "sso.example.org", `sso\ud800x`, 1),
		"BOM":            "\uFEFF" + good,
		"trailing":       good + " {}",
		"array top":      "[" + good + "]",
		"string issued":  strings.Replace(good, "1795220010", `"1795220010"`, 1),
		"missing nonce":  strings.Replace(good, `"nonce": "`+testNonce+`",`, "", 1),
	} {
		if _, err := ParseChallengeDraft([]byte(bad)); refusalCode(err) != CodeChallengeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A valid surrogate pair decodes to its astral code point.
	paired, err := ParseChallengeDraft([]byte(strings.Replace(good, "sso.example.org", `sso\ud83d\ude00`, 1)))
	if err != nil || paired.ServiceID != "sso\U0001F600" {
		t.Fatalf("surrogate pair: %q %v", paired.ServiceID, err)
	}
}

// Wire parsing admits only the exact canonical bytes: whitespace, member
// order, a needless escape and an oversized or over-deep input refuse,
// each with its own reason, while the canonical form round-trips.
func TestParseWireObjectCanonicalOnly(t *testing.T) {
	canonical := `{"a":"x","b":[1,2],"c":{"d":true}}`
	if _, err := ParseWireObject([]byte(canonical)); err != nil {
		t.Fatalf("canonical: %v", err)
	}
	for name, tc := range map[string]struct{ in, why string }{
		"space":           {`{"a": "x","b":[1,2],"c":{"d":true}}`, "expected"},
		"newline":         {canonical + "\n", "trailing"},
		"order":           {`{"b":[1,2],"a":"x","c":{"d":true}}`, "not canonical"},
		"escaped slash":   {`{"a":"\/","b":[1,2],"c":{"d":true}}`, "not canonical"},
		"escaped letter":  {`{"a":"\u0078","b":[1,2],"c":{"d":true}}`, "not canonical"},
		"duplicate":       {`{"a":"x","a":"x"}`, "duplicate"},
		"null":            {`{"a":null}`, "null"},
		"lone surrogate":  {`{"a":"\ud800"}`, "surrogate"},
		"escaped newline": {`{"a":"\n"}`, "not allowed"},
		"oversize":        {`{"a":"` + strings.Repeat("x", MaxWireBytes) + `"}`, "more than"},
		"depth 17":        {strings.Repeat(`{"a":`, 17) + "1" + strings.Repeat("}", 17), "deeper"},
		"invalid utf8":    {"{\"a\":\"\xff\"}", "UTF-8"},
	} {
		_, err := ParseWireObject([]byte(tc.in))
		if !errors.Is(err, ErrJSON) || !strings.Contains(err.Error(), tc.why) {
			t.Errorf("%s: %v (want %q)", name, err, tc.why)
		}
	}
	// Depth 16 is admitted.
	deep := strings.Repeat(`{"a":`, 16) + "1" + strings.Repeat("}", 16)
	if _, err := ParseWireObject([]byte(deep)); err != nil {
		t.Fatalf("depth 16: %v", err)
	}
}

// EncodeJCS sorts members by UTF-16 code units (U+10000 sorts before
// U+E000, unlike UTF-8 byte order), writes '<', '>' and '&' literally,
// escapes only '"' and '\', and refuses control characters, negative and
// oversized integers and unsupported types instead of encoding them.
func TestEncodeJCS(t *testing.T) {
	out, err := EncodeJCS(map[string]any{"\uE000": 1, "\U00010000": 2, "a": "<>&\"\\é"})
	if err != nil {
		t.Fatal(err)
	}
	want := "{\"a\":\"<>&\\\"\\\\é\",\"\U00010000\":2,\"\uE000\":1}"
	if string(out) != want {
		t.Fatalf("got %s want %s", out, want)
	}
	if !lessUTF16("\U00010000", "\uE000") || "\U00010000" < "\uE000" {
		t.Fatal("premise: UTF-16 and UTF-8 orders differ for this pair")
	}
	for name, v := range map[string]any{
		"control": map[string]any{"a": "x\ny"}, "C1": map[string]any{"a": "x\u0085"}, "negative": map[string]any{"a": -1},
		"too large": map[string]any{"a": uint64(MaxSafeInteger + 1)}, "float": map[string]any{"a": 1.5}, "nil": map[string]any{"a": nil},
		"invalid utf8": map[string]any{"a": "\xff"},
	} {
		if _, err := EncodeJCS(v); !errors.Is(err, ErrJSON) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if out, err := EncodeJCS(map[string]any{"a": uint64(MaxSafeInteger)}); err != nil || string(out) != `{"a":9007199254740991}` {
		t.Fatalf("2^53-1: %s %v", out, err)
	}
}

// The prompt names service, identity (or provisional) and nonce prefix,
// drops control, format and bidi runes, and stays within 200 runes with
// the frame and nonce prefix intact however long service_id and name are.
func TestPresenceDescription(t *testing.T) {
	p := baseDraft("id/a1exis").ChallengePayload
	if got := PresenceDescription(p); got != "seallink-auth sso.example.org (id/a1exis) 3a92673d" {
		t.Fatalf("named: %q", got)
	}
	p.Name = ""
	if got := PresenceDescription(p); got != "seallink-auth sso.example.org (provisional) 3a92673d" {
		t.Fatalf("provisional: %q", got)
	}
	p.ServiceID = "sso\u202E.gro\u200F\u2066\uFEFF\u061C\u200Belpmaxe\x07"
	if got := PresenceDescription(p); got != "seallink-auth sso.groelpmaxe (provisional) 3a92673d" {
		t.Fatalf("bidi: %q", got)
	}
	p.ServiceID = "\u202E\u200F\u2066\uFEFF"
	if got := PresenceDescription(p); got != "seallink-auth <redacted> (provisional) 3a92673d" {
		t.Fatalf("all-bidi: %q", got)
	}
	for name, tc := range map[string]struct{ service, name string }{
		"long service": {strings.Repeat("s", 255), "id/a1exis"},
		"long name":    {"sso.example.org", "id/" + strings.Repeat("n", 250)},
		"both long":    {strings.Repeat("é", 255), strings.Repeat("n", 255)},
	} {
		p := baseDraft(tc.name).ChallengePayload
		p.ServiceID = tc.service
		got := PresenceDescription(p)
		if utf8.RuneCountInString(got) > MaxPromptRunes || !strings.HasPrefix(got, "seallink-auth ") || !strings.HasSuffix(got, ") 3a92673d") ||
			!strings.Contains(got, " (") || !strings.Contains(got, "...") {
			t.Errorf("%s: %d runes %q", name, utf8.RuneCountInString(got), got)
		}
	}
}

// CompressP256SPKI and DecompressP256Pubkey invert each other for both
// parities and agree with the independent compression; a non-P-256 SPKI
// refuses.
func TestPubkeyCompression(t *testing.T) {
	for _, parity := range []byte{2, 3} {
		priv := keyWithParity(t, parity)
		got, err := CompressP256SPKI(spkiOf(t, &priv.PublicKey))
		if err != nil || got != compressed(&priv.PublicKey) || got[:2] != fmt.Sprintf("%02x", parity) {
			t.Fatalf("parity %d: %s %v", parity, got, err)
		}
		pub, err := DecompressP256Pubkey(got)
		if err != nil || pub.X.Cmp(priv.X) != 0 || pub.Y.Cmp(priv.Y) != 0 {
			t.Fatalf("decompress parity %d: %v", parity, err)
		}
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := CompressP256SPKI(spkiOf(t, &p384.PublicKey)); err == nil {
		t.Fatal("P-384 SPKI compressed")
	}
	if _, err := CompressP256SPKI([]byte{0x30}); err == nil {
		t.Fatal("garbage SPKI compressed")
	}
}
