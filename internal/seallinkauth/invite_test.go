package seallinkauth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/relux-works/swarma-keyvault/internal/keyvault"
)

const (
	invIat    = 1795220010
	invExp    = 1795223610 // iat + 1h
	invJTI    = "5f1c0a6e2b9d4c7a8e3f1b2d6c9a0e4f7b1d3c5a9e2f6b8d0c4a7e1f3b5d9c2a"
	invTarget = "id/a1exis.axiloom-lead"
	invAud    = "axiloom.relux.works"
	invProj   = "proj_123"
)

type inviteVectors struct {
	Case        string `json:"case"`
	Token       string `json:"token"`
	HeaderJCS   string `json:"header_jcs"`
	PayloadJCS  string `json:"payload_jcs"`
	Digest      string `json:"digest"`
	AuthPubkey  string `json:"auth_pubkey"`
	Signature   string `json:"signature"`
	Description string `json:"description"`
	Negative    []struct {
		Case  string `json:"case"`
		Why   string `json:"why"`
		Code  string `json:"code"`
		Token string `json:"token"`
	} `json:"negative"`
}

func loadInviteVectors(t *testing.T) inviteVectors {
	t.Helper()
	data, err := os.ReadFile("testdata/invite_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v inviteVectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// baseInvite is a targeted write invite draft for id/a1exis with the
// optional defaults (type, role, single_use) omitted and a fixed jti.
func baseInvite(iss string) InviteDraft {
	return InviteDraft{InvitePayload: InvitePayload{Network: "main", JTI: invJTI, Iss: iss, Aud: invAud, ProjectID: invProj,
		Level: "write", TargetName: invTarget, Iat: invIat, Exp: invExp}}
}

// independentInviteDigest recomputes SHA256(SHA256(tag)||SHA256(tag)||msg)
// without TaggedHash.
func independentInviteDigest(headerB64, payloadB64 string) [32]byte {
	tag := sha256.Sum256([]byte("seallink-invite/1"))
	msg := append(append(append([]byte(nil), tag[:]...), tag[:]...), []byte(headerB64+"."+payloadB64)...)
	return sha256.Sum256(msg)
}

// signInviteParts signs raw header and payload bytes with priv into a
// compact token (low-S r||s), bypassing SignInvite's draft gates.
func signInviteParts(t *testing.T, priv *ecdsa.PrivateKey, header, payload []byte) string {
	t.Helper()
	hb, pb := b64(header), b64(payload)
	digest := InviteDigest(hb, pb)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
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
	return hb + "." + pb + "." + b64(sig)
}

// The golden vector verifies offline: its stored header and payload JCS
// are the decoded segments, the digest is the independently recomputed
// tagged hash over the ASCII segments, signature and kid match, and the
// description is what the presence prompt shows. Clock and max-TTL
// boundaries: iat and exp-1 admit, exp, iat-1 and later refuse as expired;
// --max-ttl equal to exp-iat admits and one second less refuses.
func TestInviteGoldenVector(t *testing.T) {
	v := loadInviteVectors(t)
	result, err := VerifyInvite([]byte(v.Token), InviteVerifyOptions{})
	if err != nil {
		t.Fatalf("golden: %v", err)
	}
	parts := strings.Split(v.Token, ".")
	if string(result.HeaderJCS) != v.HeaderJCS || string(result.PayloadJCS) != v.PayloadJCS || result.AuthPubkey != v.AuthPubkey ||
		result.Signature != v.Signature || hex.EncodeToString(result.Digest[:]) != v.Digest {
		t.Fatalf("golden fields differ: %+v", result)
	}
	if want := independentInviteDigest(parts[0], parts[1]); want != result.Digest {
		t.Fatal("digest is not H_tag(seallink-invite/1, header_b64.payload_b64)")
	}
	if got := InvitePresenceDescription(result.Payload); got != v.Description ||
		got != "seallink-invite id/a1exis.axiloom-lead -> axiloom.relux.works/proj_123 [write] 1h" {
		t.Fatalf("description %q", got)
	}
	p := result.Payload
	if p.Iss != "id/a1exis" || p.TargetName != invTarget || p.Role != InviteRoleUser || !p.SingleUse || p.Iat != invIat || p.Exp != invExp ||
		len(p.Dimensions) != 2 || p.Dimensions[0] != "knowledge" || p.Dimensions[1] != "taskboard" {
		t.Fatalf("golden payload: %+v", p)
	}
	match := InviteVerifyOptions{ExpectedPubkey: v.AuthPubkey, ExpectedIss: "id/a1exis", ExpectedAud: invAud, ExpectedProject: invProj, ExpectedTarget: invTarget}
	for _, now := range []int64{invIat, invIat + 1, invExp - 1} {
		opts := match
		opts.HasNow, opts.Now = true, now
		if _, err := VerifyInvite([]byte(v.Token), opts); err != nil {
			t.Errorf("now %d: %v", now, err)
		}
	}
	for _, now := range []int64{invExp, invIat - 1, invExp + 86400, -1} {
		if _, err := VerifyInvite([]byte(v.Token), InviteVerifyOptions{HasNow: true, Now: now}); refusalCode(err) != CodeChallengeExpired {
			t.Errorf("now %d: %v", now, err)
		}
	}
	if _, err := VerifyInvite([]byte(v.Token), InviteVerifyOptions{MaxTTL: 3600}); err != nil {
		t.Errorf("max ttl 3600: %v", err)
	}
	if _, err := VerifyInvite([]byte(v.Token), InviteVerifyOptions{MaxTTL: 3599}); refusalCode(err) != CodeChallengeExpired {
		t.Errorf("max ttl 3599: %v", err)
	}
	for _, bad := range []int64{-1, MaxInviteTTL + 1} {
		if _, err := VerifyInvite([]byte(v.Token), InviteVerifyOptions{MaxTTL: bad}); refusalCode(err) != CodeChallengeInvalid {
			t.Errorf("max ttl %d: %v", bad, err)
		}
	}
}

// Every documented negative vector (each a correctly signed or minimally
// edited mutation of the golden token) refuses with its documented code;
// the golden token itself admits (TestInviteGoldenVector).
func TestInviteGoldenNegativeVectors(t *testing.T) {
	v := loadInviteVectors(t)
	if len(v.Negative) < 25 {
		t.Fatalf("only %d negative vectors", len(v.Negative))
	}
	for _, n := range v.Negative {
		if _, err := VerifyInvite([]byte(n.Token), InviteVerifyOptions{}); refusalCode(err) != n.Code {
			t.Errorf("%s (%s): got %v want %s", n.Case, n.Why, err, n.Code)
		}
		if n.Case == "role-superadmin" || n.Case == "level-superadmin" {
			if _, err := VerifyInvite([]byte(n.Token), InviteVerifyOptions{AllowSuperadmin: true}); err != nil {
				t.Errorf("%s with AllowSuperadmin: %v", n.Case, err)
			}
		} else if n.Case == "role-guest" || n.Case == "level-bad-slug" || n.Case == "role-bad-slug" {
			if _, err := VerifyInvite([]byte(n.Token), InviteVerifyOptions{AllowSuperadmin: true}); refusalCode(err) != n.Code {
				t.Errorf("%s with AllowSuperadmin: got %v want %s", n.Case, err, n.Code)
			}
		}
	}
}

// Expectations that differ from the token refuse with their own code after
// a valid signature: pubkey -> pubkey_mismatch, iss and target ->
// identity_mismatch (an open invite never matches an expected target),
// aud and project -> challenge_invalid.
func TestVerifyInviteExpectationMismatches(t *testing.T) {
	v := loadInviteVectors(t)
	other := compressed(&keyWithParity(t, 0).PublicKey)
	for name, tc := range map[string]struct {
		opts InviteVerifyOptions
		code string
	}{
		"pubkey":  {InviteVerifyOptions{ExpectedPubkey: other}, CodePubkeyMismatch},
		"iss":     {InviteVerifyOptions{ExpectedIss: "id/other"}, CodeIdentityMismatch},
		"target":  {InviteVerifyOptions{ExpectedTarget: "id/a1exis.other"}, CodeIdentityMismatch},
		"aud":     {InviteVerifyOptions{ExpectedAud: "evil.example.org"}, CodeChallengeInvalid},
		"project": {InviteVerifyOptions{ExpectedProject: "proj_999"}, CodeChallengeInvalid},
	} {
		if _, err := VerifyInvite([]byte(v.Token), tc.opts); refusalCode(err) != tc.code {
			t.Errorf("%s: %v", name, err)
		}
	}
	backend := newFakeBackend()
	addr, _ := backend.addKey(t, keySpec{purpose: "seallink-auth", meta: authMeta("")})
	draft := baseInvite("id/a1exis")
	draft.TargetName = ""
	open, err := SignInvite(testManager(backend), addr, draft, InviteSignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyInvite([]byte(open.Token), InviteVerifyOptions{ExpectedTarget: invTarget}); refusalCode(err) != CodeIdentityMismatch {
		t.Fatalf("open invite with expected target: %v", err)
	}
}

// Token framing refusals beyond the vector file: more than 8192 bytes, an
// embedded LF or CR inside a segment (which Go's base64 decoder would
// otherwise skip), empty segments, two segments and a non-ASCII byte all
// refuse as challenge_invalid; the unframed golden token admits.
func TestVerifyInviteFraming(t *testing.T) {
	v := loadInviteVectors(t)
	parts := strings.Split(v.Token, ".")
	for name, token := range map[string]string{
		"oversize":       v.Token + strings.Repeat("A", MaxInviteTokenBytes),
		"LF in payload":  parts[0] + "." + parts[1][:10] + "\n" + parts[1][10:] + "." + parts[2],
		"CR in sig":      parts[0] + "." + parts[1] + "." + parts[2][:10] + "\r" + parts[2][10:],
		"trailing LF":    v.Token + "\n",
		"empty segments": "..",
		"two segments":   parts[0] + "." + parts[1],
		"std alphabet":   parts[0] + "." + parts[1] + "." + strings.NewReplacer("-", "+", "_", "/").Replace(parts[2]) + "+",
		"non-ascii":      parts[0] + "." + parts[1] + "é." + parts[2],
	} {
		if _, err := VerifyInvite([]byte(token), InviteVerifyOptions{}); refusalCode(err) != CodeChallengeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A token of exactly 8192 bytes is judged on content, not size.
	if _, err := VerifyInvite([]byte(v.Token), InviteVerifyOptions{}); err != nil || len(v.Token) > MaxInviteTokenBytes {
		t.Fatalf("golden: %v", err)
	}
}

// A dedicated auth key signs an invite draft into a compact token that
// verifies offline and independently: the digest is the tagged hash over
// the ASCII segments recomputed here, the signature is a 64-byte low-S
// r||s under the test's own private key, kid is the independent SEC 1
// compression (both parities), omitted type/role/single_use/jti default to
// seallink-invite/1, user, true and 64 random hex, absent optional members
// stay absent, '<>&' stay literal, OnDigest sees the exact digest and
// description once, and exactly one Sign happens.
func TestSignInviteRoundTrip(t *testing.T) {
	for name, tc := range map[string]struct {
		spec  keySpec
		draft func() InviteDraft
	}{
		"targeted pinned": {keySpec{purpose: "seallink-auth", meta: authMeta("id/a1exis")}, func() InviteDraft { return baseInvite("id/a1exis") }},
		"open": {keySpec{purpose: "seallink-auth", meta: authMeta("id/a1exis")}, func() InviteDraft {
			d := baseInvite("id/a1exis")
			d.TargetName = ""
			return d
		}},
		"role admin": {keySpec{purpose: "seallink-auth", meta: authMeta("id/a1exis")}, func() InviteDraft {
			d := baseInvite("id/a1exis")
			d.Role, d.Level = InviteRoleAdmin, "admin"
			return d
		}},
		"named role presets": {keySpec{purpose: "seallink-auth", meta: authMeta("id/a1exis")}, func() InviteDraft {
			d := baseInvite("id/a1exis")
			d.Level, d.Role = "contributor", "project_maintainer"
			return d
		}},
		"viewer preset": {keySpec{purpose: "seallink-auth", meta: authMeta("id/a1exis")}, func() InviteDraft {
			d := baseInvite("id/a1exis")
			d.Level, d.Role = "viewer", "user"
			return d
		}},
		"preset length bounds": {keySpec{purpose: "seallink-auth", meta: authMeta("")}, func() InviteDraft {
			d := baseInvite("id/a1exis")
			d.Level = "a"
			d.Role = "a" + strings.Repeat("b0_-", 7) + "cde" // 32 chars
			return d
		}},
		"dimensions and iss_sub": {keySpec{purpose: "seallink-auth", meta: authMeta("")}, func() InviteDraft {
			d := baseInvite("id/a1exis")
			d.Dimensions = []string{"knowledge", "taskboard"}
			d.IssSub = "sub-7f3a"
			return d
		}},
		"all defaults omitted": {keySpec{purpose: "seallink-auth", meta: authMeta("")}, func() InviteDraft {
			d := baseInvite("id/a1exis")
			d.JTI = ""
			return d
		}},
		"explicit defaults": {keySpec{purpose: "seallink-auth", meta: authMeta("")}, func() InviteDraft {
			d := baseInvite("id/a1exis")
			d.Type, d.Role, d.SingleUse, d.SingleUseSet = InviteType, InviteRoleUser, true, true
			return d
		}},
		"html characters": {keySpec{purpose: "seallink-auth", meta: authMeta("")}, func() InviteDraft {
			d := baseInvite("id/a1exis")
			d.Aud, d.ProjectID = "https://a.example.org/<x>&y", "p<1>&2"
			return d
		}},
		"24h": {keySpec{purpose: "seallink-auth-work", meta: authMeta("")}, func() InviteDraft {
			d := baseInvite("id/a1exis")
			d.Exp = d.Iat + MaxInviteTTL
			return d
		}},
		"parity 02": {keySpec{purpose: "seallink-auth", meta: authMeta(""), parity: 2}, func() InviteDraft { return baseInvite("id/a1exis") }},
		"parity 03": {keySpec{purpose: "seallink-auth", meta: authMeta(""), parity: 3}, func() InviteDraft { return baseInvite("id/a1exis") }},
	} {
		t.Run(name, func(t *testing.T) {
			backend := newFakeBackend()
			addr, priv := backend.addKey(t, tc.spec)
			draft := tc.draft()
			wantPub := compressed(&priv.PublicKey)
			var seen [][]byte
			var seenDesc string
			out, err := SignInvite(testManager(backend), addr, draft, InviteSignOptions{HasNow: true, Now: invIat, OnDigest: func(d []byte, _ InvitePayload, desc string) {
				seen = append(seen, d)
				seenDesc = desc
			}})
			if err != nil {
				t.Fatal(err)
			}
			if out.AuthPubkey != wantPub || out.Header.Kid != wantPub || (tc.spec.parity != 0 && wantPub[:2] != fmt.Sprintf("%02x", tc.spec.parity)) {
				t.Fatalf("kid %s, want %s", out.AuthPubkey, wantPub)
			}
			parts := strings.Split(out.Token, ".")
			if len(parts) != 3 || parts[0] != base64.RawURLEncoding.EncodeToString(out.HeaderJCS) || parts[1] != base64.RawURLEncoding.EncodeToString(out.PayloadJCS) {
				t.Fatalf("token segments: %s", out.Token)
			}
			wantDigest := independentInviteDigest(parts[0], parts[1])
			if out.Digest != wantDigest || len(seen) != 1 || !bytes.Equal(seen[0], wantDigest[:]) || seenDesc != out.Description {
				t.Fatal("digest is not the tagged hash, or OnDigest saw another digest")
			}
			sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
			r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
			if len(sig) != 64 || hex.EncodeToString(sig) != out.Signature || s.Cmp(new(big.Int).Rsh(elliptic.P256().Params().N, 1)) > 0 ||
				!ecdsa.Verify(&priv.PublicKey, wantDigest[:], r, s) {
				t.Fatal("signature is not a low-S r||s under the key")
			}
			if backend.signs != 1 {
				t.Fatalf("signs = %d", backend.signs)
			}
			if string(out.HeaderJCS) != `{"alg":"p256","kid":"`+wantPub+`","typ":"seallink-invite/1"}` {
				t.Fatalf("header %s", out.HeaderJCS)
			}
			p := out.Payload
			wantRole := draft.Role
			if wantRole == "" {
				wantRole = InviteRoleUser
			}
			if p.Type != InviteType || p.Role != wantRole || !p.SingleUse || !hex64Pattern.MatchString(p.JTI) || (draft.JTI != "" && p.JTI != draft.JTI) {
				t.Fatalf("defaults: %+v", p)
			}
			result, err := VerifyInvite([]byte(out.Token), InviteVerifyOptions{ExpectedPubkey: wantPub, ExpectedIss: draft.Iss, ExpectedAud: draft.Aud,
				ExpectedProject: draft.ProjectID, ExpectedTarget: draft.TargetName, HasNow: true, Now: invIat})
			if err != nil || !bytes.Equal(result.PayloadJCS, out.PayloadJCS) || result.Payload.JTI != p.JTI {
				t.Fatalf("verify: %v", err)
			}
			for member, absent := range map[string]bool{`"target_name"`: draft.TargetName == "", `"iss_sub"`: draft.IssSub == "", `"dimensions"`: draft.Dimensions == nil} {
				if bytes.Contains(out.PayloadJCS, []byte(member)) == absent {
					t.Fatalf("member %s presence wrong: %s", member, out.PayloadJCS)
				}
			}
			if strings.Contains(draft.Aud, "<") && !bytes.Contains(out.PayloadJCS, []byte(`"aud":"https://a.example.org/<x>&y"`)) {
				t.Fatalf("HTML characters were escaped: %s", out.PayloadJCS)
			}
			if out.Description != InvitePresenceDescription(p) {
				t.Fatalf("description %q", out.Description)
			}
		})
	}
	// Two signs of a draft without jti draw two different random jti.
	backend := newFakeBackend()
	addr, _ := backend.addKey(t, keySpec{purpose: "seallink-auth", meta: authMeta("")})
	draft := baseInvite("id/a1exis")
	draft.JTI = ""
	first, err1 := SignInvite(testManager(backend), addr, draft, InviteSignOptions{})
	second, err2 := SignInvite(testManager(backend), addr, draft, InviteSignOptions{})
	if err1 != nil || err2 != nil || first.Payload.JTI == second.Payload.JTI {
		t.Fatalf("random jti: %v %v %s", err1, err2, first.Payload.JTI)
	}
}

// Every key that is not a dedicated auth key refuses sign-invite as
// role_refused before OnDigest, a prompt or a Sign: foreign purposes with an
// auth role, the auth purpose with any foreign role, an unlabeled or
// non-string role, an extractable key and a key without verify usage. The
// same builder with the auth role signs (positive control).
func TestSignInviteRefusesForeignRoles(t *testing.T) {
	specs := map[string]keySpec{}
	for _, purpose := range []string{"grant", "grants-owner-v1", "root-grants", "owner-presence", "name-owner", "nostr", "device", "recovery",
		"store-kek", "signing", "publisher", "cred", "notary", "release", "seallink-authx"} {
		specs["purpose "+purpose] = keySpec{purpose: purpose, meta: authMeta("")}
	}
	for _, role := range []string{"grant", "grants-owner-v1", "root-grants", "owner-presence", "name_owner", "nostr", "device", "recovery",
		"store-kek", "signing", "publisher", "cred", "notary", "release", "Auth"} {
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
			_, err := SignInvite(testManager(backend), addr, baseInvite("id/a1exis"), InviteSignOptions{OnDigest: func([]byte, InvitePayload, string) { digests++ }})
			if refusalCode(err) != CodeRoleRefused || backend.signs != 0 || digests != 0 {
				t.Fatalf("%v signs=%d digests=%d", err, backend.signs, digests)
			}
		})
	}
	backend := newFakeBackend()
	addr, _ := backend.addKey(t, keySpec{purpose: "seallink-auth", meta: authMeta("")})
	if _, err := SignInvite(testManager(backend), addr, baseInvite("id/a1exis"), InviteSignOptions{}); err != nil || backend.signs != 1 {
		t.Fatalf("auth key: %v", err)
	}
}

// A pinned identity binds payload.iss: a different iss, and pins that are
// not NameStr strings, refuse as identity_mismatch with no Sign and no
// OnDigest; the matching iss signs (TestSignInviteRoundTrip) and an
// unpinned key signs any iss.
func TestSignInviteIdentityPin(t *testing.T) {
	for name, tc := range map[string]struct {
		meta map[string]any
		iss  string
	}{
		"other iss":   {authMeta("id/a1exis"), "id/other"},
		"prefix iss":  {authMeta("id/a1exis"), "id/a1exis.lead"},
		"invalid pin": {map[string]any{RoleMeta: RoleValue, NameMeta: "ID/BAD"}, "id/a1exis"},
		"numeric pin": {map[string]any{RoleMeta: RoleValue, NameMeta: 7}, "id/a1exis"},
		"empty pin":   {map[string]any{RoleMeta: RoleValue, NameMeta: ""}, "id/a1exis"},
	} {
		backend := newFakeBackend()
		addr, _ := backend.addKey(t, keySpec{purpose: "seallink-auth", meta: tc.meta})
		digests := 0
		_, err := SignInvite(testManager(backend), addr, baseInvite(tc.iss), InviteSignOptions{OnDigest: func([]byte, InvitePayload, string) { digests++ }})
		if refusalCode(err) != CodeIdentityMismatch || backend.signs != 0 || digests != 0 {
			t.Errorf("%s: %v signs=%d digests=%d", name, err, backend.signs, digests)
		}
	}
	backend := newFakeBackend()
	addr, _ := backend.addKey(t, keySpec{purpose: "seallink-auth", meta: authMeta("")})
	if out, err := SignInvite(testManager(backend), addr, baseInvite("id/anyone"), InviteSignOptions{}); err != nil || out.Payload.Iss != "id/anyone" {
		t.Fatalf("unpinned key: %v", err)
	}
}

// A key that changes between Describe and the SignIfKey resolution (role,
// pin changed or removed, public key) is caught by the final gate with zero
// Sign calls; a newer generation appearing meanwhile does not redirect the
// signature, the described v1 signs.
func TestSignInviteTOCTOU(t *testing.T) {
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
			_, err := SignInvite(testManager(backend), keyvault.Address{Kind: keyvault.KindKey, Service: "a1exis", Purpose: "seallink-auth"}, baseInvite("id/a1exis"), InviteSignOptions{})
			if refusalCode(err) != tc.code || backend.signs != 0 || backend.lists != 2 {
				t.Fatalf("%v signs=%d lists=%d", err, backend.signs, backend.lists)
			}
		})
	}
	t.Run("newer generation appears", func(t *testing.T) {
		backend := newFakeBackend()
		first, priv := backend.addKey(t, keySpec{purpose: "seallink-auth", meta: authMeta("id/a1exis")})
		backend.afterList = func(call int) {
			if call == 2 {
				backend.addKey(t, keySpec{purpose: "seallink-auth", version: 2, meta: authMeta("id/a1exis")})
			}
		}
		out, err := SignInvite(testManager(backend), keyvault.Address{Kind: keyvault.KindKey, Service: "a1exis", Purpose: "seallink-auth"}, baseInvite("id/a1exis"), InviteSignOptions{})
		if err != nil || out.Key.Label != first.Label() || out.AuthPubkey != compressed(&priv.PublicKey) || backend.signs != 1 {
			t.Fatalf("pinned generation: %v %s", err, out.Key.Label)
		}
	})
}

// Draft violations refuse before the key is even listed (zero List, zero
// Sign): schema errors as challenge_invalid, window and clock errors as
// challenge_expired, an out-of-range MaxTTL as challenge_invalid. The last
// admitted second and an exactly-24h window sign (positive controls).
func TestSignInviteDraftRefusals(t *testing.T) {
	backend := newFakeBackend()
	addr, _ := backend.addKey(t, keySpec{purpose: "seallink-auth", meta: authMeta("")})
	inv, exp := CodeChallengeInvalid, CodeChallengeExpired
	for name, tc := range map[string]struct {
		edit func(*InviteDraft)
		opts InviteSignOptions
		code string
	}{
		"single_use false":         {func(d *InviteDraft) { d.SingleUse, d.SingleUseSet = false, true }, InviteSignOptions{}, inv},
		"level uppercase":          {func(d *InviteDraft) { d.Level = "Owner" }, InviteSignOptions{}, inv},
		"level starts digit":       {func(d *InviteDraft) { d.Level = "1read" }, InviteSignOptions{}, inv},
		"level starts dash":        {func(d *InviteDraft) { d.Level = "-read" }, InviteSignOptions{}, inv},
		"level starts underscore":  {func(d *InviteDraft) { d.Level = "_read" }, InviteSignOptions{}, inv},
		"level dot":                {func(d *InviteDraft) { d.Level = "read.only" }, InviteSignOptions{}, inv},
		"level slash":              {func(d *InviteDraft) { d.Level = "read/only" }, InviteSignOptions{}, inv},
		"level 33 chars":           {func(d *InviteDraft) { d.Level = "a" + strings.Repeat("b", 32) }, InviteSignOptions{}, inv},
		"role uppercase":           {func(d *InviteDraft) { d.Role = "Admin" }, InviteSignOptions{}, inv},
		"role starts digit":        {func(d *InviteDraft) { d.Role = "1admin" }, InviteSignOptions{}, inv},
		"role 33 chars":            {func(d *InviteDraft) { d.Role = "a" + strings.Repeat("r", 32) }, InviteSignOptions{}, inv},
		"role guest":               {func(d *InviteDraft) { d.Role = "guest" }, InviteSignOptions{}, inv},
		"role guest allow super":   {func(d *InviteDraft) { d.Role = "guest" }, InviteSignOptions{AllowSuperadmin: true}, inv},
		"role superadmin default":  {func(d *InviteDraft) { d.Role = "superadmin" }, InviteSignOptions{}, inv},
		"level superadmin default": {func(d *InviteDraft) { d.Level = "superadmin" }, InviteSignOptions{}, inv},
		"empty dimensions":         {func(d *InviteDraft) { d.Dimensions = []string{} }, InviteSignOptions{}, inv},
		"unsorted dimensions":      {func(d *InviteDraft) { d.Dimensions = []string{"taskboard", "knowledge"} }, InviteSignOptions{}, inv},
		"dup dimensions":           {func(d *InviteDraft) { d.Dimensions = []string{"knowledge", "knowledge"} }, InviteSignOptions{}, inv},
		"65 dimensions": {func(d *InviteDraft) {
			for i := 0; i < 65; i++ {
				d.Dimensions = append(d.Dimensions, fmt.Sprintf("d%03d", i))
			}
		}, InviteSignOptions{}, inv},
		"long dimension":   {func(d *InviteDraft) { d.Dimensions = []string{strings.Repeat("d", 129)} }, InviteSignOptions{}, inv},
		"wrong type":       {func(d *InviteDraft) { d.Type = "seallink-auth-challenge/1" }, InviteSignOptions{}, inv},
		"bad jti":          {func(d *InviteDraft) { d.JTI = strings.ToUpper(invJTI) }, InviteSignOptions{}, inv},
		"bad iss":          {func(d *InviteDraft) { d.Iss = "ID/a1exis" }, InviteSignOptions{}, inv},
		"empty iss":        {func(d *InviteDraft) { d.Iss = "" }, InviteSignOptions{}, inv},
		"bad target":       {func(d *InviteDraft) { d.TargetName = "Id/x" }, InviteSignOptions{}, inv},
		"newline aud":      {func(d *InviteDraft) { d.Aud = "a\nb" }, InviteSignOptions{}, inv},
		"C1 project":       {func(d *InviteDraft) { d.ProjectID = "p\u0085" }, InviteSignOptions{}, inv},
		"long aud":         {func(d *InviteDraft) { d.Aud = strings.Repeat("a", 256) }, InviteSignOptions{}, inv},
		"long project":     {func(d *InviteDraft) { d.ProjectID = strings.Repeat("p", 129) }, InviteSignOptions{}, inv},
		"long iss_sub":     {func(d *InviteDraft) { d.IssSub = strings.Repeat("s", 513) }, InviteSignOptions{}, inv},
		"bad network":      {func(d *InviteDraft) { d.Network = "Main" }, InviteSignOptions{}, inv},
		"huge iat":         {func(d *InviteDraft) { d.Iat = MaxSafeInteger + 1; d.Exp = d.Iat + 1 }, InviteSignOptions{}, inv},
		"max ttl negative": {func(*InviteDraft) {}, InviteSignOptions{MaxTTL: -1}, inv},
		"max ttl 86401":    {func(*InviteDraft) {}, InviteSignOptions{MaxTTL: MaxInviteTTL + 1}, inv},
		"ttl 0":            {func(d *InviteDraft) { d.Exp = d.Iat }, InviteSignOptions{}, exp},
		"ttl inverted":     {func(d *InviteDraft) { d.Exp = d.Iat - 1 }, InviteSignOptions{}, exp},
		"ttl 86401":        {func(d *InviteDraft) { d.Exp = d.Iat + MaxInviteTTL + 1 }, InviteSignOptions{}, exp},
		"ttl over max-ttl": {func(*InviteDraft) {}, InviteSignOptions{MaxTTL: 3599}, exp},
		"now == exp":       {func(*InviteDraft) {}, InviteSignOptions{HasNow: true, Now: invExp}, exp},
		"now after exp":    {func(*InviteDraft) {}, InviteSignOptions{HasNow: true, Now: invExp + 1000}, exp},
		"negative now":     {func(*InviteDraft) {}, InviteSignOptions{HasNow: true, Now: -1}, exp},
	} {
		draft := baseInvite("id/a1exis")
		tc.edit(&draft)
		backend.lists = 0
		digests := 0
		tc.opts.OnDigest = func([]byte, InvitePayload, string) { digests++ }
		if _, err := SignInvite(testManager(backend), addr, draft, tc.opts); refusalCode(err) != tc.code || backend.signs != 0 || backend.lists != 0 || digests != 0 {
			t.Errorf("%s: %v signs=%d lists=%d digests=%d", name, err, backend.signs, backend.lists, digests)
		}
	}
	if _, err := SignInvite(testManager(backend), addr, baseInvite("id/a1exis"), InviteSignOptions{HasNow: true, Now: invExp - 1, MaxTTL: 3600}); err != nil || backend.signs != 1 {
		t.Fatalf("last second at max-ttl 3600: %v", err)
	}
	day := baseInvite("id/a1exis")
	day.Exp = day.Iat + MaxInviteTTL
	if _, err := SignInvite(testManager(backend), addr, day, InviteSignOptions{}); err != nil || backend.signs != 2 {
		t.Fatalf("24h: %v", err)
	}
}

// superadmin in either level or role is refused by default on both sign
// (with zero store calls) and verify; explicit AllowSuperadmin admits both
// and surfaces superadmin clearly in the presence prompt.
func TestSignAndVerifyInviteSuperadminPolicy(t *testing.T) {
	for name, tc := range map[string]struct {
		level, role, wantBracket string
	}{
		"role superadmin":  {"admin", InviteRoleSuperadmin, "[admin+superadmin]"},
		"level superadmin": {InviteRoleSuperadmin, InviteRoleUser, "[superadmin]"},
		"both superadmin":  {InviteRoleSuperadmin, InviteRoleSuperadmin, "[superadmin+superadmin]"},
	} {
		t.Run(name, func(t *testing.T) {
			backend := newFakeBackend()
			addr, _ := backend.addKey(t, keySpec{purpose: "seallink-auth", meta: authMeta("id/a1exis")})
			draft := baseInvite("id/a1exis")
			draft.Level, draft.Role = tc.level, tc.role
			digests := 0
			_, err := SignInvite(testManager(backend), addr, draft, InviteSignOptions{
				OnDigest: func([]byte, InvitePayload, string) { digests++ },
			})
			if refusalCode(err) != CodeChallengeInvalid || backend.lists != 0 || backend.signs != 0 || digests != 0 {
				t.Fatalf("default sign: %v lists=%d signs=%d digests=%d", err, backend.lists, backend.signs, digests)
			}
			out, err := SignInvite(testManager(backend), addr, draft, InviteSignOptions{AllowSuperadmin: true})
			if err != nil || backend.signs != 1 {
				t.Fatalf("opt-in sign: %v signs=%d", err, backend.signs)
			}
			if !strings.Contains(out.Description, " "+tc.wantBracket+" 1h") {
				t.Fatalf("prompt %q missing %s", out.Description, tc.wantBracket)
			}
			if _, err := VerifyInvite([]byte(out.Token), InviteVerifyOptions{}); refusalCode(err) != CodeChallengeInvalid {
				t.Fatalf("default verify: %v", err)
			}
			verified, err := VerifyInvite([]byte(out.Token), InviteVerifyOptions{AllowSuperadmin: true})
			if err != nil || verified.Payload.Level != tc.level || verified.Payload.Role != tc.role {
				t.Fatalf("opt-in verify: %v %+v", err, verified.Payload)
			}
		})
	}
}

// A payload whose token would exceed 8192 bytes refuses as
// challenge_invalid after the key is described but before OnDigest or any
// Sign; a signer whose signature does not verify under the key's public key
// fails closed (failure security) without returning a token.
func TestSignInviteSizeAndSelfVerify(t *testing.T) {
	backend := newFakeBackend()
	addr, _ := backend.addKey(t, keySpec{purpose: "seallink-auth", meta: authMeta("")})
	big := baseInvite("id/a1exis")
	for i := 0; i < 64; i++ {
		big.Dimensions = append(big.Dimensions, fmt.Sprintf("%03d", i)+strings.Repeat("d", 100))
	}
	digests := 0
	if _, err := SignInvite(testManager(backend), addr, big, InviteSignOptions{OnDigest: func([]byte, InvitePayload, string) { digests++ }}); refusalCode(err) != CodeChallengeInvalid ||
		backend.signs != 0 || digests != 0 || !strings.Contains(err.Error(), "8192") {
		t.Fatalf("oversize: %v signs=%d digests=%d", err, backend.signs, digests)
	}
	backend.priv[addr.Label()] = keyWithParity(t, 0) // the store signs with another key
	out, err := SignInvite(testManager(backend), addr, baseInvite("id/a1exis"), InviteSignOptions{})
	if refusalCode(err) != "failure:"+keyvault.CodeSecurity || out.Token != "" || backend.signs != 1 {
		t.Fatalf("foreign signature: %v %q", err, out.Token)
	}
}

// Draft parsing accepts pretty JSON with the optional members omitted and
// records whether single_use was given; it refuses explicit single_use
// false or non-bool, an empty, unsorted or duplicated dimensions list or
// non-string entries, an unknown role, empty optional strings, unknown
// members, null, duplicate keys and missing required members, without
// repairing any of them.
func TestParseInviteDraft(t *testing.T) {
	good := `{
  "network": "main",
  "iss": "id/a1exis",
  "aud": "axiloom.relux.works",
  "project_id": "proj_123",
  "level": "write",
  "target_name": "id/a1exis.axiloom-lead",
  "iat": 1795220010,
  "exp": 1795223610
}`
	draft, err := ParseInviteDraft([]byte(good))
	if err != nil || draft.Type != "" || draft.JTI != "" || draft.Role != "" || draft.SingleUseSet || draft.Dimensions != nil || draft.TargetName != invTarget {
		t.Fatalf("good draft: %+v %v", draft, err)
	}
	with := func(extra string) string {
		return strings.Replace(good, `"network": "main",`, `"network": "main", `+extra+`,`, 1)
	}
	full, err := ParseInviteDraft([]byte(with(`"single_use": true, "role": "admin", "dimensions": ["knowledge", "taskboard"], "jti": "` + invJTI + `", "type": "seallink-invite/1", "iss_sub": "s"`)))
	if err != nil || !full.SingleUseSet || !full.SingleUse || full.Role != "admin" || len(full.Dimensions) != 2 || full.JTI != invJTI || full.IssSub != "s" {
		t.Fatalf("full draft: %+v %v", full, err)
	}
	preset, err := ParseInviteDraft([]byte(strings.Replace(with(`"role": "project_maintainer"`), `"write"`, `"contributor"`, 1)))
	if err != nil || preset.Level != "contributor" || preset.Role != "project_maintainer" {
		t.Fatalf("preset draft: %+v %v", preset, err)
	}
	superDraft, err := ParseInviteDraft([]byte(with(`"role": "superadmin"`)))
	if err != nil || superDraft.Role != InviteRoleSuperadmin {
		t.Fatalf("superadmin draft should parse so SignInvite enforces AllowSuperadmin: %+v %v", superDraft, err)
	}
	for name, bad := range map[string]string{
		"single_use false":    with(`"single_use": false`),
		"single_use string":   with(`"single_use": "true"`),
		"single_use null":     with(`"single_use": null`),
		"empty dimensions":    with(`"dimensions": []`),
		"unsorted dimensions": with(`"dimensions": ["taskboard", "knowledge"]`),
		"dup dimensions":      with(`"dimensions": ["a", "a"]`),
		"dimension number":    with(`"dimensions": [1]`),
		"dimensions string":   with(`"dimensions": "knowledge"`),
		"role guest":          with(`"role": "guest"`),
		"role bad slug":       with(`"role": "1bad"`),
		"role 33 chars":       with(`"role": "` + "a" + strings.Repeat("b", 32) + `"`),
		"empty role":          with(`"role": ""`),
		"empty iss_sub":       with(`"iss_sub": ""`),
		"empty target":        strings.Replace(good, `"id/a1exis.axiloom-lead"`, `""`, 1),
		"unknown member":      with(`"scope": "all"`),
		"duplicate":           with(`"network": "main"`),
		"missing aud":         strings.Replace(good, `"aud": "axiloom.relux.works",`, "", 1),
		"missing iat":         strings.Replace(good, `"iat": 1795220010,`, "", 1),
		"string exp":          strings.Replace(good, "1795223610", `"1795223610"`, 1),
		"level uppercase":     strings.Replace(good, `"write"`, `"Owner"`, 1),
		"level starts dash":   strings.Replace(good, `"write"`, `"-write"`, 1),
		"array top":           "[" + good + "]",
	} {
		if _, err := ParseInviteDraft([]byte(bad)); refusalCode(err) != CodeChallengeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The presence prompt names target (or open), aud/project_id, level (with
// +admin for role admin) and the TTL; one table proves the compact TTL
// spelling, including the zero units between non-zero ones.
func TestInvitePresenceDescription(t *testing.T) {
	p := baseInvite("id/a1exis").InvitePayload
	p.Role = InviteRoleUser
	if got := InvitePresenceDescription(p); got != "seallink-invite id/a1exis.axiloom-lead -> axiloom.relux.works/proj_123 [write] 1h" {
		t.Fatalf("targeted: %q", got)
	}
	open := p
	open.TargetName = ""
	if got := InvitePresenceDescription(open); got != "seallink-invite open -> axiloom.relux.works/proj_123 [write] 1h" {
		t.Fatalf("open: %q", got)
	}
	admin := p
	admin.Role = InviteRoleAdmin
	if got := InvitePresenceDescription(admin); got != "seallink-invite id/a1exis.axiloom-lead -> axiloom.relux.works/proj_123 [write+admin] 1h" {
		t.Fatalf("admin role: %q", got)
	}
	admin.Level = "admin"
	if got := InvitePresenceDescription(admin); !strings.HasSuffix(got, " [admin+admin] 1h") {
		t.Fatalf("admin level and role: %q", got)
	}
	preset := p
	preset.Level, preset.Role = "contributor", "project_maintainer"
	if got := InvitePresenceDescription(preset); got != "seallink-invite id/a1exis.axiloom-lead -> axiloom.relux.works/proj_123 [contributor+project_maintainer] 1h" {
		t.Fatalf("preset role: %q", got)
	}
	super := p
	super.Level, super.Role = "admin", InviteRoleSuperadmin
	if got := InvitePresenceDescription(super); !strings.HasSuffix(got, " [admin+superadmin] 1h") {
		t.Fatalf("superadmin role: %q", got)
	}
	maxSlugs := p
	maxSlugs.Level = "l" + strings.Repeat("a", 31)
	maxSlugs.Role = "r" + strings.Repeat("b", 31)
	maxSlugs.TargetName = "id/" + strings.Repeat("t", 120)
	maxSlugs.Aud = strings.Repeat("h", 120)
	maxSlugs.ProjectID = strings.Repeat("p", 100)
	if got := InvitePresenceDescription(maxSlugs); utf8.RuneCountInString(got) > MaxPromptRunes || !strings.HasSuffix(got, " ["+maxSlugs.Level+"+"+maxSlugs.Role+"] 1h") {
		t.Fatalf("max slug truncation: %d runes %q", utf8.RuneCountInString(got), got)
	}
	for seconds, want := range map[uint64]string{0: "0s", 45: "45s", 60: "1m", 90: "1m30s", 1800: "30m", 3600: "1h", 3601: "1h0m1s",
		3723: "1h2m3s", 5400: "1h30m", 86399: "23h59m59s", 86400: "24h"} {
		if got := FormatInviteTTL(seconds); got != want {
			t.Errorf("ttl %d: %q want %q", seconds, got, want)
		}
		q := p
		q.Exp = q.Iat + seconds
		if got := InvitePresenceDescription(q); !strings.HasSuffix(got, " [write] "+want) {
			t.Errorf("description ttl %d: %q", seconds, got)
		}
	}
}

// Control, format and bidi runes never reach the prompt; a field that
// strips to nothing reads <redacted>; however long target, aud and
// project_id are, the prompt stays within 200 runes and keeps the frame,
// "[level]" and TTL intact, shortening only the long fields with "...".
func TestInvitePresenceDescriptionSanitizeAndTruncate(t *testing.T) {
	p := baseInvite("id/a1exis").InvitePayload
	p.Role = InviteRoleUser
	p.Aud = "axiloom\u202E.relux\u200F\u2066.works\uFEFF\u061C\u200B\x07"
	p.ProjectID = "proj\u2067_123\u200E"
	if got := InvitePresenceDescription(p); got != "seallink-invite id/a1exis.axiloom-lead -> axiloom.relux.works/proj_123 [write] 1h" {
		t.Fatalf("bidi: %q", got)
	}
	p.Aud, p.ProjectID = "\u202E\u200F\u2066\uFEFF", "\u2067\u200E"
	if got := InvitePresenceDescription(p); got != "seallink-invite id/a1exis.axiloom-lead -> <redacted>/<redacted> [write] 1h" {
		t.Fatalf("all-bidi: %q", got)
	}
	for name, tc := range map[string]struct {
		target, aud, project string
		keepWhole            []string
	}{
		"long target":    {"id/" + strings.Repeat("t", 250), invAud, invProj, []string{" -> " + invAud + "/" + invProj + " "}},
		"long aud":       {invTarget, strings.Repeat("a", 255), invProj, []string{"seallink-invite " + invTarget + " -> ", "/" + invProj + " "}},
		"long project":   {invTarget, invAud, strings.Repeat("p", 128), []string{"seallink-invite " + invTarget + " -> " + invAud + "/"}},
		"all long":       {"id/" + strings.Repeat("t", 250), strings.Repeat("é", 255), strings.Repeat("\U0001F600", 128), nil},
		"aud and target": {"id/" + strings.Repeat("t", 250), strings.Repeat("a", 255), invProj, []string{"/" + invProj + " "}},
	} {
		q := p
		q.TargetName, q.Aud, q.ProjectID = tc.target, tc.aud, tc.project
		q.Exp = q.Iat + 86400
		got := InvitePresenceDescription(q)
		if utf8.RuneCountInString(got) > MaxPromptRunes || !strings.HasPrefix(got, "seallink-invite ") || !strings.HasSuffix(got, " [write] 24h") ||
			!strings.Contains(got, " -> ") || !strings.Contains(got, "/") || !strings.Contains(got, "...") {
			t.Errorf("%s: %d runes %q", name, utf8.RuneCountInString(got), got)
		}
		for _, whole := range tc.keepWhole {
			if !strings.Contains(got, whole) {
				t.Errorf("%s: short field %q was shortened: %q", name, whole, got)
			}
		}
		if utf8.RuneCountInString(got) < MaxPromptRunes-2 {
			t.Errorf("%s: budget wasted, %d runes: %q", name, utf8.RuneCountInString(got), got)
		}
	}
}
