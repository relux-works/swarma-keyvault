package seallinkauth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/relux-works/swarma-keyvault/internal/keyvault"
)

const (
	// ObjectType is payload.type and the BIP-340 tag of the signing digest.
	ObjectType = "seallink-auth-challenge/1"
	// AuthAlg is the only auth_alg this signer produces and verifies.
	AuthAlg = "p256"
	// MaxTTL is the largest admitted expires_at - issued_at, in seconds.
	MaxTTL = 120
	// MaxPromptRunes bounds the presence prompt description.
	MaxPromptRunes = 200
	// RoleMeta and NameMeta are the record meta entries that mark a key
	// as a seallink auth key and pin the identity it may sign for.
	RoleMeta  = "seallink_role"
	NameMeta  = "seallink_name"
	RoleValue = "auth"
)

// Refusal codes. Every one is a policy refusal (keyvault.Refusal with
// Failure false, CLI exit 3) raised before any presence prompt or private
// key operation, except where a signature is judged after the fact.
const (
	CodeRoleRefused       = "seallink_role_refused"
	CodeIdentityMismatch  = "seallink_identity_mismatch"
	CodePubkeyMismatch    = "seallink_pubkey_mismatch"
	CodeChallengeInvalid  = "seallink_challenge_invalid"
	CodeChallengeExpired  = "seallink_challenge_expired"
	CodeSignatureInvalid  = "seallink_signature_invalid"
	hintRole              = "only a dedicated auth key signs: kind key, ec-p256, extraction none, usages sign+verify, purpose seallink-auth[-suffix], meta seallink_role=auth"
	hintIdentity          = "payload.name must equal the key's meta seallink_name; pass --name with that identity"
	hintPubkey            = "auth_pubkey must be the compressed public key of the selected auth key; omit it to let the signer derive it"
	hintChallengeInvalid  = "the challenge must be a closed seallink-auth-challenge/1 payload in restricted JCS; see docs/seallink-auth.md"
	hintChallengeExpired  = "request a fresh challenge: issued_at < expires_at <= issued_at + 120 and issued_at <= now < expires_at"
	hintSignatureInvalid  = "the signature must be a 64-byte low-S r||s that verifies under auth_pubkey over the tagged digest"
	hintSelfVerifyFailure = "nothing was emitted; the key or its bridge returned a signature that does not verify, describe and rotate the key"
)

func refuse(code, hint, format string, args ...any) error {
	return &keyvault.Refusal{Code: code, Message: fmt.Sprintf(format, args...), Hint: hint}
}

var (
	purposePattern   = regexp.MustCompile(`^seallink-auth(-[a-z0-9][a-z0-9-]{0,25})?$`)
	namePattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9./_-]{0,254}$`)
	networkPattern   = regexp.MustCompile(`^(main|regtest|[a-z][a-z0-9-]{1,30}:[a-z0-9][a-z0-9._-]{0,31})$`)
	hex64Pattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	pubkeyPattern    = regexp.MustCompile(`^0[23][0-9a-f]{64}$`)
	signaturePattern = regexp.MustCompile(`^[0-9a-f]{128}$`)
)

// ValidName reports whether s is a SealLink NameStr.
func ValidName(s string) bool { return namePattern.MatchString(s) }

// ChallengePayload is the closed seallink-auth-challenge/1 payload. The
// optional members Audience, ChannelBinding and Name are absent when "";
// none of them admits an empty value when present.
type ChallengePayload struct {
	Type           string
	Network        string
	Genesis        string
	ServiceID      string
	Audience       string
	ChannelBinding string
	Name           string
	Nonce          string
	IssuedAt       uint64
	ExpiresAt      uint64
	AuthAlg        string
	AuthPubkey     string
}

// Object returns the payload as a JSON object with exactly its present
// members.
func (p ChallengePayload) Object() *JSONObject {
	obj := NewJSONObject()
	obj.Set("type", p.Type)
	obj.Set("network", p.Network)
	obj.Set("genesis", p.Genesis)
	obj.Set("service_id", p.ServiceID)
	if p.Audience != "" {
		obj.Set("audience", p.Audience)
	}
	if p.ChannelBinding != "" {
		obj.Set("channel_binding", p.ChannelBinding)
	}
	if p.Name != "" {
		obj.Set("name", p.Name)
	}
	obj.Set("nonce", p.Nonce)
	obj.Set("issued_at", p.IssuedAt)
	obj.Set("expires_at", p.ExpiresAt)
	obj.Set("auth_alg", p.AuthAlg)
	obj.Set("auth_pubkey", p.AuthPubkey)
	return obj
}

// ChallengeDraft is the input of SignChallenge: a payload whose Type,
// AuthAlg and AuthPubkey may be omitted (""). When given they must equal
// ObjectType, AuthAlg and the derived public key.
type ChallengeDraft struct {
	ChallengePayload
}

var payloadMembers = map[string]bool{
	"type": true, "network": true, "genesis": true, "service_id": true, "audience": true, "channel_binding": true,
	"name": true, "nonce": true, "issued_at": true, "expires_at": true, "auth_alg": true, "auth_pubkey": true,
}

// extractPayload reads the closed member set of obj with JSON types only;
// content rules are judged by validatePayload. A present string member is
// never empty, so "" in the result always means absent.
func extractPayload(obj *JSONObject, draft bool) (ChallengePayload, error) {
	var p ChallengePayload
	for _, key := range obj.Keys() {
		if key == "rp_id" {
			return p, refuse(CodeChallengeInvalid, hintChallengeInvalid, "payload.rp_id is forbidden for auth_alg p256")
		}
		if !payloadMembers[key] {
			return p, refuse(CodeChallengeInvalid, hintChallengeInvalid, "payload member %q is not in the closed seallink-auth-challenge/1 member set", key)
		}
	}
	str := func(key string, required bool, into *string) error {
		value, ok := obj.Get(key)
		if !ok {
			if required {
				return refuse(CodeChallengeInvalid, hintChallengeInvalid, "payload.%s is required", key)
			}
			return nil
		}
		s, isString := value.(string)
		if !isString || s == "" {
			return refuse(CodeChallengeInvalid, hintChallengeInvalid, "payload.%s must be a non-empty string", key)
		}
		*into = s
		return nil
	}
	num := func(key string, into *uint64) error {
		value, ok := obj.Get(key)
		if !ok {
			return refuse(CodeChallengeInvalid, hintChallengeInvalid, "payload.%s is required", key)
		}
		n, isNumber := value.(uint64)
		if !isNumber {
			return refuse(CodeChallengeInvalid, hintChallengeInvalid, "payload.%s must be a uint53 integer", key)
		}
		*into = n
		return nil
	}
	for _, field := range []struct {
		key      string
		required bool
		into     *string
	}{
		{"type", !draft, &p.Type}, {"network", true, &p.Network}, {"genesis", true, &p.Genesis},
		{"service_id", true, &p.ServiceID}, {"audience", false, &p.Audience}, {"channel_binding", false, &p.ChannelBinding},
		{"name", false, &p.Name}, {"nonce", true, &p.Nonce}, {"auth_alg", !draft, &p.AuthAlg}, {"auth_pubkey", !draft, &p.AuthPubkey},
	} {
		if err := str(field.key, field.required, field.into); err != nil {
			return p, err
		}
	}
	if err := num("issued_at", &p.IssuedAt); err != nil {
		return p, err
	}
	if err := num("expires_at", &p.ExpiresAt); err != nil {
		return p, err
	}
	return p, nil
}

func runeLen(s string, min, max int) bool {
	n := utf8.RuneCountInString(s)
	return n >= min && n <= max
}

// validatePayload judges every member except the time window. With
// requireAll false (a draft), Type, AuthAlg and AuthPubkey may be "".
func validatePayload(p ChallengePayload, requireAll bool) error {
	invalid := func(format string, args ...any) error {
		return refuse(CodeChallengeInvalid, hintChallengeInvalid, format, args...)
	}
	if p.Type != ObjectType && (requireAll || p.Type != "") {
		return invalid("payload.type must be %q", ObjectType)
	}
	if p.AuthAlg != AuthAlg && (requireAll || p.AuthAlg != "") {
		return invalid("payload.auth_alg must be %q", AuthAlg)
	}
	if len(p.Network) < 4 || len(p.Network) > 64 || !networkPattern.MatchString(p.Network) {
		return invalid("payload.network %q is not a SealLink network identifier", p.Network)
	}
	if !hex64Pattern.MatchString(p.Genesis) {
		return invalid("payload.genesis must be 64 lowercase hex")
	}
	if !runeLen(p.ServiceID, 1, 255) || !ValidJCSString(p.ServiceID) {
		return invalid("payload.service_id must be 1..255 characters without control characters")
	}
	if p.Audience != "" && (!runeLen(p.Audience, 1, 512) || !ValidJCSString(p.Audience)) {
		return invalid("payload.audience must be 1..512 characters without control characters")
	}
	if p.ChannelBinding != "" && !hex64Pattern.MatchString(p.ChannelBinding) {
		return invalid("payload.channel_binding must be 64 lowercase hex")
	}
	if p.Name != "" && !ValidName(p.Name) {
		return invalid("payload.name %q is not a SealLink NameStr", p.Name)
	}
	if !hex64Pattern.MatchString(p.Nonce) {
		return invalid("payload.nonce must be 64 lowercase hex")
	}
	if p.IssuedAt > MaxSafeInteger || p.ExpiresAt > MaxSafeInteger {
		return invalid("payload.issued_at and payload.expires_at must be uint53")
	}
	if p.AuthPubkey != "" || requireAll {
		if _, err := DecompressP256Pubkey(p.AuthPubkey); err != nil {
			return invalid("payload.auth_pubkey: %v", err)
		}
	}
	return nil
}

// validateWindow enforces issued_at < expires_at <= issued_at + MaxTTL.
func validateWindow(p ChallengePayload) error {
	if p.IssuedAt >= p.ExpiresAt || p.ExpiresAt-p.IssuedAt > MaxTTL {
		return refuse(CodeChallengeExpired, hintChallengeExpired, "challenge window issued_at=%d expires_at=%d is not 1..%d seconds", p.IssuedAt, p.ExpiresAt, MaxTTL)
	}
	return nil
}

// ParseChallengeDraft reads a challenge draft (pretty-printed JSON is
// accepted) and judges its members; the time window is judged by
// SignChallenge.
func ParseChallengeDraft(raw []byte) (ChallengeDraft, error) {
	obj, err := ParseDraftObject(raw)
	if err != nil {
		return ChallengeDraft{}, refuse(CodeChallengeInvalid, hintChallengeInvalid, "challenge draft: %v", err)
	}
	p, err := extractPayload(obj, true)
	if err != nil {
		return ChallengeDraft{}, err
	}
	if err := validatePayload(p, false); err != nil {
		return ChallengeDraft{}, err
	}
	return ChallengeDraft{ChallengePayload: p}, nil
}

// TaggedHash is the BIP-340 tagged hash SHA256(SHA256(tag) || SHA256(tag) || msg).
func TaggedHash(tag string, msg []byte) [32]byte {
	t := sha256.Sum256([]byte(tag))
	h := sha256.New()
	h.Write(t[:])
	h.Write(t[:])
	h.Write(msg)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// CompressP256SPKI returns the 66-lowercase-hex compressed SEC 1 point of a
// DER SPKI P-256 public key.
func CompressP256SPKI(spki []byte) (string, error) {
	parsed, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return "", fmt.Errorf("public key: %w", err)
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return "", errors.New("public key is not P-256")
	}
	ecdhPub, err := pub.ECDH()
	if err != nil {
		return "", fmt.Errorf("public key: %w", err)
	}
	point := ecdhPub.Bytes() // 0x04 || X || Y
	if len(point) != 65 || point[0] != 0x04 {
		return "", errors.New("public key is not an uncompressed P-256 point")
	}
	compressed := make([]byte, 33)
	compressed[0] = 0x02 | (point[64] & 1)
	copy(compressed[1:], point[1:33])
	return hex.EncodeToString(compressed), nil
}

// DecompressP256Pubkey parses a 66-lowercase-hex compressed P-256 point and
// refuses one that does not decompress to a point on the curve.
func DecompressP256Pubkey(pubHex string) (*ecdsa.PublicKey, error) {
	if !pubkeyPattern.MatchString(pubHex) {
		return nil, errors.New("must be 66 lowercase hex starting with 02 or 03")
	}
	raw, _ := hex.DecodeString(pubHex)
	params := elliptic.P256().Params()
	x := new(big.Int).SetBytes(raw[1:])
	if x.Cmp(params.P) >= 0 {
		return nil, errors.New("x coordinate is not below the field prime")
	}
	// y^2 = x^3 - 3x + b (mod p)
	y2 := new(big.Int).Exp(x, big.NewInt(3), params.P)
	y2.Sub(y2, new(big.Int).Mul(x, big.NewInt(3)))
	y2.Add(y2, params.B)
	y2.Mod(y2, params.P)
	y := new(big.Int).ModSqrt(y2, params.P)
	if y == nil {
		return nil, errors.New("not a point on P-256")
	}
	if y.Bit(0) != uint(raw[0]&1) {
		y.Sub(params.P, y)
	}
	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	x.FillBytes(uncompressed[1:33])
	y.FillBytes(uncompressed[33:])
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
	if err != nil {
		return nil, fmt.Errorf("not a valid P-256 point: %w", err)
	}
	return pub, nil
}

// roleView is the part of a key record the role gate judges; it is filled
// from the described key and again from the resolved key inside SignIfKey.
type roleView struct {
	label      string
	schema     int
	kind       string
	purpose    string
	algorithm  string
	extraction string
	usages     []string
	meta       map[string]any
}

func checkRole(v roleView) error {
	role := func(why string) error {
		return refuse(CodeRoleRefused, hintRole, "%s is not a seallink auth key: %s", orLabel(v.label), why)
	}
	switch {
	case v.schema != keyvault.SchemaVersion:
		return role(fmt.Sprintf("schema %d, want %d", v.schema, keyvault.SchemaVersion))
	case v.kind != keyvault.KindKey:
		return role(fmt.Sprintf("kind %q, want %q", v.kind, keyvault.KindKey))
	case v.algorithm != keyvault.AlgorithmECP256:
		return role(fmt.Sprintf("algorithm %q, want %q", v.algorithm, keyvault.AlgorithmECP256))
	case v.extraction != keyvault.ExtractionNone:
		return role(fmt.Sprintf("extraction %q, want %q", v.extraction, keyvault.ExtractionNone))
	case !contains(v.usages, "sign") || !contains(v.usages, "verify"):
		return role(fmt.Sprintf("usages [%s] lack sign and verify", strings.Join(v.usages, ",")))
	case !purposePattern.MatchString(v.purpose):
		return role(fmt.Sprintf("purpose %q is not seallink-auth[-suffix]", v.purpose))
	}
	value, ok := v.meta[RoleMeta]
	if s, isString := value.(string); !ok || !isString || s != RoleValue {
		return role(fmt.Sprintf("meta %s is not the string %q", RoleMeta, RoleValue))
	}
	return nil
}

// pinnedName returns meta seallink_name when present; a present value that
// is not a NameStr string refuses the key.
func pinnedName(label string, meta map[string]any) (string, bool, error) {
	value, ok := meta[NameMeta]
	if !ok {
		return "", false, nil
	}
	s, isString := value.(string)
	if !isString || !ValidName(s) {
		return "", true, refuse(CodeIdentityMismatch, "set meta seallink_name to a SealLink NameStr such as id/alice, or unset it", "%s carries meta %s that is not a SealLink NameStr", orLabel(label), NameMeta)
	}
	return s, true, nil
}

func orLabel(label string) string {
	if label == "" {
		return "the key"
	}
	return label
}

func contains(set []string, value string) bool {
	for _, item := range set {
		if item == value {
			return true
		}
	}
	return false
}

func viewOfKey(key keyvault.Key) roleView {
	rec := key.Record
	return roleView{label: key.Label, schema: rec.Schema, kind: rec.Kind, purpose: rec.Purpose, algorithm: rec.Algorithm,
		extraction: rec.Extraction, usages: rec.Usages, meta: rec.Meta}
}

func viewOfResolved(key keyvault.ResolvedSigningKey) roleView {
	return roleView{label: key.Label, schema: key.Schema, kind: key.Address.Kind, purpose: key.Address.Purpose, algorithm: key.Algorithm,
		extraction: key.Extraction, usages: key.Usages, meta: key.Meta}
}

// ValidateAuthKeyRecord admits only a dedicated seallink auth key
// (VW-SEALLINK-AUTH-001) whose optional pinned name is a NameStr
// (VW-SEALLINK-AUTH-002).
func ValidateAuthKeyRecord(key keyvault.Key) error {
	if key.RecordProblem != "" {
		return refuse(CodeRoleRefused, hintRole, "%s has an unreadable record: %s", orLabel(key.Label), key.RecordProblem)
	}
	if err := checkRole(viewOfKey(key)); err != nil {
		return err
	}
	if err := keyvault.ValidateStored(key.Label, key.Record); err != nil {
		return refuse(CodeRoleRefused, hintRole, "%s carries a record that does not validate: %v", orLabel(key.Label), err)
	}
	_, _, err := pinnedName(key.Label, key.Record.Meta)
	return err
}

// promptStripped reports runes the presence prompt never shows: controls,
// format characters and the bidi controls named explicitly.
func promptStripped(r rune) bool {
	switch {
	case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
		return true
	case r == 0x061C, r == 0x200E, r == 0x200F, r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0xFEFF:
		return true
	case r == utf8.RuneError:
		return true
	}
	return false
}

func sanitizePrompt(s string) []rune {
	out := []rune{}
	for _, r := range s {
		if !promptStripped(r) {
			out = append(out, r)
		}
	}
	return out
}

func truncateRunes(r []rune, limit int) []rune {
	if len(r) <= limit {
		return r
	}
	if limit <= 0 {
		return nil
	}
	if limit <= 3 {
		return []rune("..."[:limit])
	}
	return append(append([]rune(nil), r[:limit-3]...), []rune("...")...)
}

// PresenceDescription words the presence prompt:
// "seallink-auth <service_id> (<name|provisional>) <nonce[:8]>", stripped of
// control, format and bidi runes and at most MaxPromptRunes runes; a long
// service_id or name is truncated with "...", the frame and nonce prefix
// always survive.
func PresenceDescription(p ChallengePayload) string {
	serviceLabel := sanitizePrompt(p.ServiceID)
	if len(serviceLabel) == 0 {
		serviceLabel = []rune("<redacted>")
	}
	name := sanitizePrompt(p.Name)
	if len(name) == 0 {
		name = []rune("provisional")
	}
	nonce := sanitizePrompt(p.Nonce)
	if len(nonce) > 8 {
		nonce = nonce[:8]
	}
	const prefix = "seallink-auth "
	fixed := utf8.RuneCountInString(prefix) + len(" (") + len(") ") + len(nonce)
	budget := MaxPromptRunes - fixed
	if len(serviceLabel)+len(name) > budget {
		half := budget / 2
		switch {
		case len(name) <= half:
			serviceLabel = truncateRunes(serviceLabel, budget-len(name))
		case len(serviceLabel) <= half:
			name = truncateRunes(name, budget-len(serviceLabel))
		default:
			serviceLabel = truncateRunes(serviceLabel, half)
			name = truncateRunes(name, budget-half)
		}
	}
	return prefix + string(serviceLabel) + " (" + string(name) + ") " + string(nonce)
}

// authGate is a described auth key that passed the role and identity gates
// for one signed name, with the public key derived from its record.
type authGate struct {
	key        keyvault.Key
	spki       []byte
	derived    string
	name       string
	pinned     bool
	signedName string
	hint       string
}

// describeAuthKey describes addr and admits it only as a dedicated auth key
// whose optional pin equals signedName (the payload member named field).
func describeAuthKey(manager *keyvault.Manager, addr keyvault.Address, field, signedName, hint string) (authGate, error) {
	key, err := manager.Describe(addr)
	if err != nil {
		return authGate{}, err
	}
	if err := ValidateAuthKeyRecord(key); err != nil {
		return authGate{}, err
	}
	name, pinned, err := pinnedName(key.Label, key.Record.Meta)
	if err != nil {
		return authGate{}, err
	}
	if pinned && signedName != name {
		return authGate{}, refuse(CodeIdentityMismatch, hint, "%s is pinned to %q; %s is %q", key.Label, name, field, signedName)
	}
	derived, err := CompressP256SPKI(key.SPKI)
	if err != nil {
		return authGate{}, refuse(CodeRoleRefused, hintRole, "%s has no readable P-256 public key: %v", key.Label, err)
	}
	return authGate{key: key, spki: append([]byte(nil), key.SPKI...), derived: derived, name: name, pinned: pinned,
		signedName: signedName, hint: hint}, nil
}

// sign signs digest with exactly the described generation. Inside SignIfKey
// the resolved key must still carry the described label and public key,
// pass the role gate, and keep the identity pin that admitted signedName.
func (g authGate) sign(manager *keyvault.Manager, addr keyvault.Address, digest [32]byte) (keyvault.SignResult, error) {
	exact := addr
	exact.Version = g.key.Record.Version
	return manager.SignIfKey(exact, digest[:], func(resolved keyvault.ResolvedSigningKey) error {
		if resolved.Label != g.key.Label || !bytes.Equal(resolved.SPKI, g.spki) {
			return refuse(CodeRoleRefused, hintRole, "the key changed between describe and sign (%s); nothing was signed", resolved.Label)
		}
		if err := checkRole(viewOfResolved(resolved)); err != nil {
			return err
		}
		resolvedName, resolvedPinned, err := pinnedName(resolved.Label, resolved.Meta)
		if err != nil {
			return err
		}
		if resolvedPinned != g.pinned || resolvedName != g.name || (resolvedPinned && g.signedName != resolvedName) {
			return refuse(CodeIdentityMismatch, g.hint, "the identity pin of %s changed between describe and sign; nothing was signed", resolved.Label)
		}
		if again, err := CompressP256SPKI(resolved.SPKI); err != nil || again != g.derived {
			return refuse(CodePubkeyMismatch, hintPubkey, "the public key of %s changed between describe and sign; nothing was signed", resolved.Label)
		}
		return nil
	})
}

// PubKeyOutcome is the exported compressed public key of an auth key.
type PubKeyOutcome struct {
	Key        keyvault.Key
	AuthPubkey string
}

// PubKey exports the compressed public key of an auth key, refusing any
// other role (VW-SEALLINK-AUTH-007). It never signs.
func PubKey(manager *keyvault.Manager, addr keyvault.Address) (PubKeyOutcome, error) {
	key, err := manager.Describe(addr)
	if err != nil {
		return PubKeyOutcome{}, err
	}
	if err := ValidateAuthKeyRecord(key); err != nil {
		return PubKeyOutcome{}, err
	}
	pub, err := CompressP256SPKI(key.SPKI)
	if err != nil {
		return PubKeyOutcome{}, refuse(CodeRoleRefused, hintRole, "%s has no readable P-256 public key: %v", key.Label, err)
	}
	return PubKeyOutcome{Key: key, AuthPubkey: pub}, nil
}

// SignOptions tune SignChallenge.
type SignOptions struct {
	// HasNow makes a challenge with Now >= expires_at refuse before any
	// prompt.
	HasNow bool
	Now    int64
	// OnDigest, when set, runs once with the exact signing digest, the
	// payload and its presence description, before SignIfKey.
	OnDigest func(digest []byte, payload ChallengePayload, description string)
}

// SignOutcome is a signed, self-verified challenge envelope.
type SignOutcome struct {
	Key         keyvault.Key
	Payload     ChallengePayload
	PayloadJCS  []byte
	Digest      [32]byte
	Description string
	AuthPubkey  string
	Signature   string
	EnvelopeJCS []byte
	Normalized  bool
}

// SignChallenge signs a seallink-auth-challenge/1 draft with a dedicated
// auth key. Every gate runs before the private operation: draft members and
// window, role and identity of the described key, derived auth_pubkey, and
// again role, identity, label and public key of the generation that
// actually signs inside SignIfKey.
func SignChallenge(manager *keyvault.Manager, addr keyvault.Address, draft ChallengeDraft, opts SignOptions) (SignOutcome, error) {
	if err := validatePayload(draft.ChallengePayload, false); err != nil {
		return SignOutcome{}, err
	}
	if err := validateWindow(draft.ChallengePayload); err != nil {
		return SignOutcome{}, err
	}
	if opts.HasNow && (opts.Now < 0 || uint64(opts.Now) >= draft.ExpiresAt) {
		return SignOutcome{}, refuse(CodeChallengeExpired, hintChallengeExpired, "challenge expired at %d (now %d)", draft.ExpiresAt, opts.Now)
	}
	gate, err := describeAuthKey(manager, addr, "payload.name", draft.Name, hintIdentity)
	if err != nil {
		return SignOutcome{}, err
	}
	key, derived := gate.key, gate.derived
	if draft.AuthPubkey != "" && draft.AuthPubkey != derived {
		return SignOutcome{}, refuse(CodePubkeyMismatch, hintPubkey, "draft auth_pubkey %s is not the public key %s of %s", draft.AuthPubkey, derived, key.Label)
	}
	payload := draft.ChallengePayload
	payload.Type, payload.AuthAlg, payload.AuthPubkey = ObjectType, AuthAlg, derived
	payloadJCS, err := EncodeJCS(payload.Object())
	if err != nil {
		return SignOutcome{}, refuse(CodeChallengeInvalid, hintChallengeInvalid, "payload: %v", err)
	}
	if len(payloadJCS) > MaxWireBytes {
		return SignOutcome{}, refuse(CodeChallengeInvalid, hintChallengeInvalid, "payload is %d bytes, more than %d", len(payloadJCS), MaxWireBytes)
	}
	digest := TaggedHash(ObjectType, payloadJCS)
	description := PresenceDescription(payload)
	if opts.OnDigest != nil {
		opts.OnDigest(append([]byte(nil), digest[:]...), payload, description)
	}
	signed, err := gate.sign(manager, addr, digest)
	if err != nil {
		return SignOutcome{}, err
	}
	raw, err := signed.Signature.Encode(keyvault.FormatSignatureRaw)
	if err != nil || len(raw) != 64 || !signed.Signature.IsLowS() {
		return SignOutcome{}, &keyvault.Refusal{Code: keyvault.CodeSecurity, Failure: true, Message: "the signer returned a signature that is not a 64-byte low-S r||s", Hint: hintSelfVerifyFailure}
	}
	sigHex := hex.EncodeToString(raw)
	envelope, err := envelopeJCS(payload, sigHex)
	if err != nil {
		return SignOutcome{}, err
	}
	if _, err := VerifyChallenge(envelope, VerifyOptions{ExpectedPubkey: derived, ExpectedServiceID: payload.ServiceID, ExpectedName: payload.Name}); err != nil {
		return SignOutcome{}, &keyvault.Refusal{Code: keyvault.CodeSecurity, Failure: true, Message: fmt.Sprintf("the signed envelope does not verify: %v", err), Hint: hintSelfVerifyFailure}
	}
	return SignOutcome{Key: signed.Key, Payload: payload, PayloadJCS: payloadJCS, Digest: digest, Description: description,
		AuthPubkey: derived, Signature: sigHex, EnvelopeJCS: envelope, Normalized: signed.Normalized}, nil
}

// envelopeJCS assembles the canonical DeviceSignatureSet envelope.
func envelopeJCS(payload ChallengePayload, sigHex string) ([]byte, error) {
	policy := NewJSONObject()
	policy.Set("alg", AuthAlg)
	policy.Set("m", uint64(1))
	policy.Set("pks", []any{payload.AuthPubkey})
	entry := NewJSONObject()
	entry.Set("pk", payload.AuthPubkey)
	entry.Set("sig", sigHex)
	signatures := NewJSONObject()
	signatures.Set("policy", policy)
	signatures.Set("sigs", []any{entry})
	envelope := NewJSONObject()
	envelope.Set("payload", payload.Object())
	envelope.Set("signatures", signatures)
	out, err := EncodeJCS(envelope)
	if err != nil {
		return nil, refuse(CodeChallengeInvalid, hintChallengeInvalid, "envelope: %v", err)
	}
	if len(out) > MaxWireBytes {
		return nil, refuse(CodeChallengeInvalid, hintChallengeInvalid, "envelope is %d bytes, more than %d", len(out), MaxWireBytes)
	}
	return out, nil
}

// VerifyOptions are the optional expectations of VerifyChallenge.
type VerifyOptions struct {
	ExpectedPubkey    string
	ExpectedServiceID string
	ExpectedName      string
	HasNow            bool
	Now               int64
}

// VerifyResult describes a verified envelope.
type VerifyResult struct {
	Payload    ChallengePayload
	PayloadJCS []byte
	Digest     [32]byte
	AuthPubkey string
	Signature  string
}

func closedObject(value any, what string, members ...string) (*JSONObject, error) {
	obj, ok := value.(*JSONObject)
	if !ok {
		return nil, refuse(CodeChallengeInvalid, hintChallengeInvalid, "%s must be an object", what)
	}
	if obj.Len() != len(members) {
		return nil, refuse(CodeChallengeInvalid, hintChallengeInvalid, "%s must have exactly the members %s", what, strings.Join(members, ", "))
	}
	for _, m := range members {
		if _, ok := obj.Get(m); !ok {
			return nil, refuse(CodeChallengeInvalid, hintChallengeInvalid, "%s must have exactly the members %s", what, strings.Join(members, ", "))
		}
	}
	return obj, nil
}

func singleString(value any, what string) (string, error) {
	list, ok := value.([]any)
	if !ok || len(list) != 1 {
		return "", refuse(CodeChallengeInvalid, hintChallengeInvalid, "%s must hold exactly one entry", what)
	}
	s, ok := list[0].(string)
	if !ok {
		return "", refuse(CodeChallengeInvalid, hintChallengeInvalid, "%s must hold a string", what)
	}
	return s, nil
}

// VerifyChallenge verifies a signed seallink-auth-challenge/1 envelope
// offline: exact canonical restricted JCS, closed payload and signature
// set, window, optional expectations, compressed point, low-S r||s and the
// ECDSA signature over the tagged digest. It touches no key store.
func VerifyChallenge(raw []byte, opts VerifyOptions) (VerifyResult, error) {
	root, err := ParseWireObject(raw)
	if err != nil {
		return VerifyResult{}, refuse(CodeChallengeInvalid, hintChallengeInvalid, "envelope: %v", err)
	}
	if _, err := closedObject(root, "envelope", "payload", "signatures"); err != nil {
		return VerifyResult{}, err
	}
	payloadValue, _ := root.Get("payload")
	payloadObj, ok := payloadValue.(*JSONObject)
	if !ok {
		return VerifyResult{}, refuse(CodeChallengeInvalid, hintChallengeInvalid, "payload must be an object")
	}
	payload, err := extractPayload(payloadObj, false)
	if err != nil {
		return VerifyResult{}, err
	}
	if err := validatePayload(payload, true); err != nil {
		return VerifyResult{}, err
	}
	signaturesValue, _ := root.Get("signatures")
	signatures, err := closedObject(signaturesValue, "signatures", "policy", "sigs")
	if err != nil {
		return VerifyResult{}, err
	}
	policyValue, _ := signatures.Get("policy")
	policy, err := closedObject(policyValue, "signatures.policy", "alg", "m", "pks")
	if err != nil {
		return VerifyResult{}, err
	}
	if alg, _ := policy.Get("alg"); alg != AuthAlg {
		return VerifyResult{}, refuse(CodeChallengeInvalid, hintChallengeInvalid, "signatures.policy.alg must be %q", AuthAlg)
	}
	if m, _ := policy.Get("m"); m != uint64(1) {
		return VerifyResult{}, refuse(CodeChallengeInvalid, hintChallengeInvalid, "signatures.policy.m must be 1")
	}
	pksValue, _ := policy.Get("pks")
	pk, err := singleString(pksValue, "signatures.policy.pks")
	if err != nil {
		return VerifyResult{}, err
	}
	if pk != payload.AuthPubkey {
		return VerifyResult{}, refuse(CodeChallengeInvalid, hintChallengeInvalid, "signatures.policy.pks must be [payload.auth_pubkey]")
	}
	sigsValue, _ := signatures.Get("sigs")
	sigs, ok := sigsValue.([]any)
	if !ok || len(sigs) != 1 {
		return VerifyResult{}, refuse(CodeChallengeInvalid, hintChallengeInvalid, "signatures.sigs must hold exactly one entry")
	}
	entry, err := closedObject(sigs[0], "signatures.sigs[0]", "pk", "sig")
	if err != nil {
		return VerifyResult{}, err
	}
	if entryPK, _ := entry.Get("pk"); entryPK != payload.AuthPubkey {
		return VerifyResult{}, refuse(CodeChallengeInvalid, hintChallengeInvalid, "signatures.sigs[0].pk must be payload.auth_pubkey")
	}
	sigValue, _ := entry.Get("sig")
	sigHex, ok := sigValue.(string)
	if !ok || !signaturePattern.MatchString(sigHex) {
		return VerifyResult{}, refuse(CodeChallengeInvalid, hintChallengeInvalid, "signatures.sigs[0].sig must be 128 lowercase hex")
	}
	pub, err := DecompressP256Pubkey(payload.AuthPubkey)
	if err != nil {
		return VerifyResult{}, refuse(CodeChallengeInvalid, hintChallengeInvalid, "payload.auth_pubkey: %v", err)
	}
	if err := validateWindow(payload); err != nil {
		return VerifyResult{}, err
	}
	payloadJCS, err := EncodeJCS(payloadObj)
	if err != nil {
		return VerifyResult{}, refuse(CodeChallengeInvalid, hintChallengeInvalid, "payload: %v", err)
	}
	digest := TaggedHash(ObjectType, payloadJCS)
	sigBytes, _ := hex.DecodeString(sigHex)
	r, s := new(big.Int).SetBytes(sigBytes[:32]), new(big.Int).SetBytes(sigBytes[32:])
	n := elliptic.P256().Params().N
	halfN := new(big.Int).Rsh(n, 1)
	switch {
	case r.Sign() == 0 || s.Sign() == 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0:
		return VerifyResult{}, refuse(CodeSignatureInvalid, hintSignatureInvalid, "signature r or s is out of range")
	case s.Cmp(halfN) > 0:
		return VerifyResult{}, refuse(CodeSignatureInvalid, hintSignatureInvalid, "signature s is in the high half of the P-256 order")
	case !ecdsa.Verify(pub, digest[:], r, s):
		return VerifyResult{}, refuse(CodeSignatureInvalid, hintSignatureInvalid, "signature does not verify under payload.auth_pubkey")
	}
	if opts.ExpectedPubkey != "" && opts.ExpectedPubkey != payload.AuthPubkey {
		return VerifyResult{}, refuse(CodePubkeyMismatch, hintPubkey, "auth_pubkey %s is not the expected %s", payload.AuthPubkey, opts.ExpectedPubkey)
	}
	if opts.ExpectedServiceID != "" && opts.ExpectedServiceID != payload.ServiceID {
		return VerifyResult{}, refuse(CodeChallengeInvalid, hintChallengeInvalid, "service_id %q is not the expected %q", payload.ServiceID, opts.ExpectedServiceID)
	}
	if opts.ExpectedName != "" && opts.ExpectedName != payload.Name {
		return VerifyResult{}, refuse(CodeIdentityMismatch, hintIdentity, "name %q is not the expected %q", payload.Name, opts.ExpectedName)
	}
	if opts.HasNow && (opts.Now < 0 || uint64(opts.Now) < payload.IssuedAt || uint64(opts.Now) >= payload.ExpiresAt) {
		return VerifyResult{}, refuse(CodeChallengeExpired, hintChallengeExpired, "now %d is outside [issued_at %d, expires_at %d)", opts.Now, payload.IssuedAt, payload.ExpiresAt)
	}
	return VerifyResult{Payload: payload, PayloadJCS: payloadJCS, Digest: digest, AuthPubkey: payload.AuthPubkey, Signature: sigHex}, nil
}
