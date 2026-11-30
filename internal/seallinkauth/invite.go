package seallinkauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/relux-works/swarma-keyvault/internal/keyvault"
)

const (
	// InviteType is header.typ, payload.type and the BIP-340 tag of the
	// invite signing digest.
	InviteType = "seallink-invite/1"
	// MaxInviteTTL is the largest admitted exp - iat, in seconds, and the
	// default and ceiling of every caller-supplied maximum.
	MaxInviteTTL = 86400
	// MaxInviteTokenBytes bounds a compact invite token.
	MaxInviteTokenBytes = 8192
	// InviteRoleUser, InviteRoleAdmin, InviteRoleGuest and
	// InviteRoleSuperadmin name the distinguished role preset slugs.
	InviteRoleUser       = "user"
	InviteRoleAdmin      = "admin"
	InviteRoleGuest      = "guest"
	InviteRoleSuperadmin = "superadmin"

	maxIssSubRunes     = 512
	maxAudRunes        = 255
	maxProjectIDRunes  = 128
	maxDimensions      = 64
	maxDimensionRunes  = 128
	rawSignatureB64Len = 86 // base64url nopad of 64 bytes

	hintInviteInvalid    = "the invite must be a closed seallink-invite/1 header and payload in restricted JCS; see docs/seallink-auth.md"
	hintInviteSuperadmin = "superadmin invites are refused by default; pass --allow-superadmin explicitly to opt in"
	hintInviteExpired    = "issue a fresh invite: iat < exp <= iat + max-ttl (at most 86400) and iat <= now < exp"
	hintInviteIdentity   = "payload.iss must equal the key's meta seallink_name"
)

var rolePresetPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// ValidInviteRolePreset reports whether s is a declarative invite role or
// level preset slug (^[a-z][a-z0-9_-]{0,31}$).
func ValidInviteRolePreset(s string) bool { return rolePresetPattern.MatchString(s) }

// InviteHeader is the closed compact-token header.
type InviteHeader struct {
	Alg string
	Kid string
	Typ string
}

// Object returns the header as a JSON object.
func (h InviteHeader) Object() *JSONObject {
	obj := NewJSONObject()
	obj.Set("alg", h.Alg)
	obj.Set("kid", h.Kid)
	obj.Set("typ", h.Typ)
	return obj
}

// InvitePayload is the closed seallink-invite/1 payload. IssSub and
// TargetName are absent when ""; Dimensions is absent when nil, and a
// present list is never empty.
type InvitePayload struct {
	Type       string
	Network    string
	JTI        string
	Iss        string
	IssSub     string
	Aud        string
	ProjectID  string
	Level      string
	Role       string
	Dimensions []string
	TargetName string
	Iat        uint64
	Exp        uint64
	SingleUse  bool
}

// Object returns the payload as a JSON object with exactly its present
// members.
func (p InvitePayload) Object() *JSONObject {
	obj := NewJSONObject()
	obj.Set("type", p.Type)
	obj.Set("network", p.Network)
	obj.Set("jti", p.JTI)
	obj.Set("iss", p.Iss)
	if p.IssSub != "" {
		obj.Set("iss_sub", p.IssSub)
	}
	obj.Set("aud", p.Aud)
	obj.Set("project_id", p.ProjectID)
	obj.Set("level", p.Level)
	obj.Set("role", p.Role)
	if p.Dimensions != nil {
		obj.Set("dimensions", append([]string(nil), p.Dimensions...))
	}
	if p.TargetName != "" {
		obj.Set("target_name", p.TargetName)
	}
	obj.Set("iat", p.Iat)
	obj.Set("exp", p.Exp)
	obj.Set("single_use", p.SingleUse)
	return obj
}

// InviteDraft is the input of SignInvite. Type, JTI and Role may be ""
// (defaulted to InviteType, 32 random bytes as hex and "user"). SingleUse
// is judged only when SingleUseSet: an explicit false is refused, an
// omitted single_use becomes true. Nothing else is defaulted or repaired.
type InviteDraft struct {
	InvitePayload
	SingleUseSet bool
}

var invitePayloadMembers = map[string]bool{
	"type": true, "network": true, "jti": true, "iss": true, "iss_sub": true, "aud": true, "project_id": true,
	"level": true, "role": true, "dimensions": true, "target_name": true, "iat": true, "exp": true, "single_use": true,
}

func inviteInvalid(format string, args ...any) error {
	return refuse(CodeChallengeInvalid, hintInviteInvalid, format, args...)
}

// extractInvite reads the closed member set of obj with JSON types only;
// content rules are judged by validateInvite. A present string member is
// never empty, so "" in the result always means absent. The second result
// reports whether single_use was present.
func extractInvite(obj *JSONObject, draft bool) (InvitePayload, bool, error) {
	var p InvitePayload
	for _, key := range obj.Keys() {
		if !invitePayloadMembers[key] {
			return p, false, inviteInvalid("payload member %q is not in the closed seallink-invite/1 member set", key)
		}
	}
	str := func(key string, required bool, into *string) error {
		value, ok := obj.Get(key)
		if !ok {
			if required {
				return inviteInvalid("payload.%s is required", key)
			}
			return nil
		}
		s, isString := value.(string)
		if !isString || s == "" {
			return inviteInvalid("payload.%s must be a non-empty string", key)
		}
		*into = s
		return nil
	}
	for _, field := range []struct {
		key      string
		required bool
		into     *string
	}{
		{"type", !draft, &p.Type}, {"network", true, &p.Network}, {"jti", !draft, &p.JTI}, {"iss", true, &p.Iss},
		{"iss_sub", false, &p.IssSub}, {"aud", true, &p.Aud}, {"project_id", true, &p.ProjectID}, {"level", true, &p.Level},
		{"role", !draft, &p.Role}, {"target_name", false, &p.TargetName},
	} {
		if err := str(field.key, field.required, field.into); err != nil {
			return p, false, err
		}
	}
	for _, field := range []struct {
		key  string
		into *uint64
	}{{"iat", &p.Iat}, {"exp", &p.Exp}} {
		value, ok := obj.Get(field.key)
		if !ok {
			return p, false, inviteInvalid("payload.%s is required", field.key)
		}
		n, isNumber := value.(uint64)
		if !isNumber {
			return p, false, inviteInvalid("payload.%s must be a uint53 integer", field.key)
		}
		*field.into = n
	}
	if value, ok := obj.Get("dimensions"); ok {
		list, isList := value.([]any)
		if !isList {
			return p, false, inviteInvalid("payload.dimensions must be an array of strings")
		}
		p.Dimensions = make([]string, 0, len(list))
		for _, item := range list {
			s, isString := item.(string)
			if !isString {
				return p, false, inviteInvalid("payload.dimensions must be an array of strings")
			}
			p.Dimensions = append(p.Dimensions, s)
		}
	}
	value, singleUseSet := obj.Get("single_use")
	if !singleUseSet && !draft {
		return p, false, inviteInvalid("payload.single_use is required")
	}
	if singleUseSet {
		b, isBool := value.(bool)
		if !isBool {
			return p, false, inviteInvalid("payload.single_use must be the boolean true")
		}
		p.SingleUse = b
	}
	return p, singleUseSet, nil
}

func singleLine(s string, maxRunes int) bool {
	return runeLen(s, 1, maxRunes) && ValidJCSString(s)
}

// validateInvite judges every member except the time window. With
// requireAll false (a draft), Type, JTI and Role may be "" and SingleUse is
// not judged. Both level and role accept declarative preset slugs matching
// ^[a-z][a-z0-9_-]{0,31}$; role "guest" is always refused and "superadmin"
// (in either level or role) is refused unless allowSuperadmin is true.
func validateInvite(p InvitePayload, requireAll, allowSuperadmin bool) error {
	if p.Type != InviteType && (requireAll || p.Type != "") {
		return inviteInvalid("payload.type must be %q", InviteType)
	}
	if len(p.Network) < 4 || len(p.Network) > 64 || !networkPattern.MatchString(p.Network) {
		return inviteInvalid("payload.network %q is not a SealLink network identifier", p.Network)
	}
	if !hex64Pattern.MatchString(p.JTI) && (requireAll || p.JTI != "") {
		return inviteInvalid("payload.jti must be 64 lowercase hex")
	}
	if !ValidName(p.Iss) {
		return inviteInvalid("payload.iss %q is not a SealLink NameStr", p.Iss)
	}
	if p.IssSub != "" && !singleLine(p.IssSub, maxIssSubRunes) {
		return inviteInvalid("payload.iss_sub must be 1..%d characters without control characters", maxIssSubRunes)
	}
	if !singleLine(p.Aud, maxAudRunes) {
		return inviteInvalid("payload.aud must be 1..%d characters without control characters", maxAudRunes)
	}
	if !singleLine(p.ProjectID, maxProjectIDRunes) {
		return inviteInvalid("payload.project_id must be 1..%d characters without control characters", maxProjectIDRunes)
	}
	if !ValidInviteRolePreset(p.Level) {
		return inviteInvalid("payload.level %q must match role preset slug ^[a-z][a-z0-9_-]{0,31}$", p.Level)
	}
	if p.Level == InviteRoleSuperadmin && !allowSuperadmin {
		return refuse(CodeChallengeInvalid, hintInviteSuperadmin, "payload.level %q is refused without explicit superadmin opt-in", p.Level)
	}
	if requireAll || p.Role != "" {
		if !ValidInviteRolePreset(p.Role) {
			return inviteInvalid("payload.role %q must match role preset slug ^[a-z][a-z0-9_-]{0,31}$", p.Role)
		}
		if p.Role == InviteRoleGuest {
			return inviteInvalid("payload.role %q is not allowed in invites", InviteRoleGuest)
		}
		if p.Role == InviteRoleSuperadmin && !allowSuperadmin {
			return refuse(CodeChallengeInvalid, hintInviteSuperadmin, "payload.role %q is refused without explicit superadmin opt-in", p.Role)
		}
	}
	if p.Dimensions != nil {
		if len(p.Dimensions) == 0 || len(p.Dimensions) > maxDimensions {
			return inviteInvalid("payload.dimensions must hold 1..%d entries when present", maxDimensions)
		}
		for i, d := range p.Dimensions {
			if !singleLine(d, maxDimensionRunes) {
				return inviteInvalid("payload.dimensions[%d] must be 1..%d characters without control characters", i, maxDimensionRunes)
			}
			if i > 0 && p.Dimensions[i-1] >= d {
				return inviteInvalid("payload.dimensions must be sorted ascending without duplicates")
			}
		}
	}
	if p.TargetName != "" && !ValidName(p.TargetName) {
		return inviteInvalid("payload.target_name %q is not a SealLink NameStr", p.TargetName)
	}
	if p.Iat > MaxSafeInteger || p.Exp > MaxSafeInteger {
		return inviteInvalid("payload.iat and payload.exp must be uint53")
	}
	if requireAll && !p.SingleUse {
		return inviteInvalid("payload.single_use must be true")
	}
	return nil
}

// maxTTLOf resolves a caller maximum: 0 is MaxInviteTTL, anything outside
// 1..MaxInviteTTL is refused.
func maxTTLOf(maxTTL int64) (uint64, error) {
	if maxTTL == 0 {
		return MaxInviteTTL, nil
	}
	if maxTTL < 1 || maxTTL > MaxInviteTTL {
		return 0, inviteInvalid("max ttl %d is not 1..%d seconds", maxTTL, MaxInviteTTL)
	}
	return uint64(maxTTL), nil
}

// validateInviteWindow enforces iat < exp <= iat + maxTTL.
func validateInviteWindow(p InvitePayload, maxTTL uint64) error {
	if p.Iat >= p.Exp || p.Exp-p.Iat > maxTTL {
		return refuse(CodeChallengeExpired, hintInviteExpired, "invite window iat=%d exp=%d is not 1..%d seconds", p.Iat, p.Exp, maxTTL)
	}
	return nil
}

// ParseInviteDraft reads an invite draft (pretty-printed JSON is accepted)
// and judges its members exactly as given: an empty, unsorted or duplicated
// dimensions list, invalid preset slugs, role "guest" and single_use false
// are refused, never repaired. The time window and superadmin opt-in gate
// are judged by SignInvite.
func ParseInviteDraft(raw []byte) (InviteDraft, error) {
	obj, err := ParseDraftObject(raw)
	if err != nil {
		return InviteDraft{}, inviteInvalid("invite draft: %v", err)
	}
	p, singleUseSet, err := extractInvite(obj, true)
	if err != nil {
		return InviteDraft{}, err
	}
	draft := InviteDraft{InvitePayload: p, SingleUseSet: singleUseSet}
	if err := validateDraft(draft, true); err != nil {
		return InviteDraft{}, err
	}
	return draft, nil
}

func validateDraft(draft InviteDraft, allowSuperadmin bool) error {
	if err := validateInvite(draft.InvitePayload, false, allowSuperadmin); err != nil {
		return err
	}
	if draft.SingleUseSet && !draft.SingleUse {
		return inviteInvalid("payload.single_use must be true")
	}
	return nil
}

// InviteDigest is H_tag("seallink-invite/1", ASCII(header_b64 "." payload_b64)).
func InviteDigest(headerB64, payloadB64 string) [32]byte {
	return TaggedHash(InviteType, []byte(headerB64+"."+payloadB64))
}

// FormatInviteTTL renders seconds compactly from the largest to the
// smallest non-zero unit with every unit in between: 45s, 1m30s, 30m, 1h,
// 1h30m, 1h0m1s, 24h.
func FormatInviteTTL(seconds uint64) string {
	units := []struct {
		n      uint64
		suffix string
	}{{seconds / 3600, "h"}, {seconds % 3600 / 60, "m"}, {seconds % 60, "s"}}
	first, last := -1, -1
	for i, u := range units {
		if u.n != 0 {
			if first < 0 {
				first = i
			}
			last = i
		}
	}
	if first < 0 {
		return "0s"
	}
	var b strings.Builder
	for _, u := range units[first : last+1] {
		b.WriteString(strconv.FormatUint(u.n, 10))
		b.WriteString(u.suffix)
	}
	return b.String()
}

// fitRunes shortens fields so their total is at most budget: fields at or
// below their fair share keep every rune, the rest share what remains
// equally and are truncated with "...".
func fitRunes(fields [][]rune, budget int) [][]rune {
	if budget < 0 {
		budget = 0
	}
	total := 0
	for _, f := range fields {
		total += len(f)
	}
	out := make([][]rune, len(fields))
	copy(out, fields)
	if total <= budget {
		return out
	}
	order := make([]int, len(fields))
	for i := range order {
		order[i] = i
	}
	// Ascending length; insertion sort keeps the order stable and small.
	for i := 1; i < len(order); i++ {
		for j := i; j > 0 && len(fields[order[j]]) < len(fields[order[j-1]]); j-- {
			order[j], order[j-1] = order[j-1], order[j]
		}
	}
	remaining := budget
	for k, idx := range order {
		share := remaining / (len(order) - k)
		alloc := len(fields[idx])
		if alloc > share {
			alloc = share
		}
		out[idx] = truncateRunes(fields[idx], alloc)
		remaining -= len(out[idx])
	}
	return out
}

// InvitePresenceDescription words the presence prompt:
// "seallink-invite <target|open> -> <aud>/<project_id> [<level>] <ttl>",
// with "[<level>+<role>]" whenever role is present and differs from "user"
// (e.g. "+admin", "+project_maintainer", "+superadmin"). Control, format
// and bidi runes are stripped; a target, aud or project_id that strips to
// nothing reads "<redacted>". The result is at most MaxPromptRunes runes:
// target, aud and project_id are shortened with "..." while the frame,
// level, role and TTL always survive.
func InvitePresenceDescription(p InvitePayload) string {
	targetLabel := []rune("open")
	if p.TargetName != "" {
		targetLabel = sanitizePrompt(p.TargetName)
		if len(targetLabel) == 0 {
			targetLabel = []rune("<redacted>")
		}
	}
	audLabel := sanitizePrompt(p.Aud)
	if len(audLabel) == 0 {
		audLabel = []rune("<redacted>")
	}
	projectLabel := sanitizePrompt(p.ProjectID)
	if len(projectLabel) == 0 {
		projectLabel = []rune("<redacted>")
	}
	levelLabel := string(sanitizePrompt(p.Level))
	if levelLabel == "" {
		levelLabel = "<redacted>"
	}
	roleLabel := string(sanitizePrompt(p.Role))
	if roleLabel != "" && roleLabel != InviteRoleUser {
		levelLabel += "+" + roleLabel
	}
	var ttl uint64
	if p.Exp > p.Iat {
		ttl = p.Exp - p.Iat
	}
	const prefix = "seallink-invite "
	tail := " [" + levelLabel + "] " + FormatInviteTTL(ttl)
	fixed := utf8.RuneCountInString(prefix) + len(" -> ") + len("/") + utf8.RuneCountInString(tail)
	fitted := fitRunes([][]rune{targetLabel, audLabel, projectLabel}, MaxPromptRunes-fixed)
	return prefix + string(fitted[0]) + " -> " + string(fitted[1]) + "/" + string(fitted[2]) + tail
}

// InviteSignOptions tune SignInvite.
type InviteSignOptions struct {
	// HasNow makes an invite with Now >= exp refuse before any prompt.
	HasNow bool
	Now    int64
	// MaxTTL bounds exp - iat; 0 is MaxInviteTTL, the ceiling.
	MaxTTL int64
	// AllowSuperadmin opts in to signing invites whose level or role is
	// "superadmin". Refused by default.
	AllowSuperadmin bool
	// Rand draws an omitted jti; nil is crypto/rand.
	Rand io.Reader
	// OnDigest, when set, runs once with the exact signing digest, the
	// payload and its presence description, before SignIfKey.
	OnDigest func(digest []byte, payload InvitePayload, description string)
}

// InviteSignOutcome is a signed, self-verified compact invite token.
type InviteSignOutcome struct {
	Key         keyvault.Key
	Header      InviteHeader
	Payload     InvitePayload
	HeaderJCS   []byte
	PayloadJCS  []byte
	Digest      [32]byte
	Description string
	AuthPubkey  string
	Signature   string
	Token       string
	Normalized  bool
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// SignInvite signs a seallink-invite/1 draft with a dedicated auth key.
// Every gate runs before the private operation: draft members, max TTL,
// window and clock, role and identity (payload.iss against the pin) of the
// described key, token size, and again role, identity, label and public
// key of the generation that actually signs inside SignIfKey.
func SignInvite(manager *keyvault.Manager, addr keyvault.Address, draft InviteDraft, opts InviteSignOptions) (InviteSignOutcome, error) {
	maxTTL, err := maxTTLOf(opts.MaxTTL)
	if err != nil {
		return InviteSignOutcome{}, err
	}
	if err := validateDraft(draft, opts.AllowSuperadmin); err != nil {
		return InviteSignOutcome{}, err
	}
	if err := validateInviteWindow(draft.InvitePayload, maxTTL); err != nil {
		return InviteSignOutcome{}, err
	}
	if opts.HasNow && (opts.Now < 0 || uint64(opts.Now) >= draft.Exp) {
		return InviteSignOutcome{}, refuse(CodeChallengeExpired, hintInviteExpired, "invite expired at %d (now %d)", draft.Exp, opts.Now)
	}
	payload := draft.InvitePayload
	payload.Type, payload.SingleUse = InviteType, true
	if payload.Role == "" {
		payload.Role = InviteRoleUser
	}
	if payload.Dimensions != nil {
		payload.Dimensions = append([]string(nil), payload.Dimensions...)
	}
	if payload.JTI == "" {
		source := opts.Rand
		if source == nil {
			source = rand.Reader
		}
		jti := make([]byte, 32)
		if _, err := io.ReadFull(source, jti); err != nil {
			return InviteSignOutcome{}, fmt.Errorf("invite jti: %w", err)
		}
		payload.JTI = hex.EncodeToString(jti)
	}
	if err := validateInvite(payload, true, opts.AllowSuperadmin); err != nil {
		return InviteSignOutcome{}, err
	}
	gate, err := describeAuthKey(manager, addr, "payload.iss", payload.Iss, hintInviteIdentity)
	if err != nil {
		return InviteSignOutcome{}, err
	}
	header := InviteHeader{Alg: AuthAlg, Kid: gate.derived, Typ: InviteType}
	headerJCS, err := EncodeJCS(header.Object())
	if err != nil {
		return InviteSignOutcome{}, inviteInvalid("header: %v", err)
	}
	payloadJCS, err := EncodeJCS(payload.Object())
	if err != nil {
		return InviteSignOutcome{}, inviteInvalid("payload: %v", err)
	}
	headerB64, payloadB64 := b64(headerJCS), b64(payloadJCS)
	if size := len(headerB64) + 1 + len(payloadB64) + 1 + rawSignatureB64Len; size > MaxInviteTokenBytes {
		return InviteSignOutcome{}, inviteInvalid("invite token would be %d bytes, more than %d", size, MaxInviteTokenBytes)
	}
	digest := InviteDigest(headerB64, payloadB64)
	description := InvitePresenceDescription(payload)
	if opts.OnDigest != nil {
		opts.OnDigest(append([]byte(nil), digest[:]...), payload, description)
	}
	signed, err := gate.sign(manager, addr, digest)
	if err != nil {
		return InviteSignOutcome{}, err
	}
	raw, err := signed.Signature.Encode(keyvault.FormatSignatureRaw)
	if err != nil || len(raw) != 64 || !signed.Signature.IsLowS() {
		return InviteSignOutcome{}, &keyvault.Refusal{Code: keyvault.CodeSecurity, Failure: true, Message: "the signer returned a signature that is not a 64-byte low-S r||s", Hint: hintSelfVerifyFailure}
	}
	token := headerB64 + "." + payloadB64 + "." + b64(raw)
	if _, err := VerifyInvite([]byte(token), InviteVerifyOptions{ExpectedPubkey: gate.derived, ExpectedIss: payload.Iss, ExpectedAud: payload.Aud,
		ExpectedProject: payload.ProjectID, ExpectedTarget: payload.TargetName, MaxTTL: int64(maxTTL), AllowSuperadmin: opts.AllowSuperadmin}); err != nil {
		return InviteSignOutcome{}, &keyvault.Refusal{Code: keyvault.CodeSecurity, Failure: true, Message: fmt.Sprintf("the signed invite does not verify: %v", err), Hint: hintSelfVerifyFailure}
	}
	return InviteSignOutcome{Key: signed.Key, Header: header, Payload: payload, HeaderJCS: headerJCS, PayloadJCS: payloadJCS, Digest: digest,
		Description: description, AuthPubkey: gate.derived, Signature: hex.EncodeToString(raw), Token: token, Normalized: signed.Normalized}, nil
}

// InviteVerifyOptions are the optional expectations of VerifyInvite.
type InviteVerifyOptions struct {
	ExpectedPubkey  string
	ExpectedIss     string
	ExpectedAud     string
	ExpectedProject string
	// ExpectedTarget, when set, requires payload.target_name to equal it;
	// an open invite (no target_name) does not match.
	ExpectedTarget string
	HasNow         bool
	Now            int64
	// MaxTTL bounds exp - iat; 0 is MaxInviteTTL, the ceiling.
	MaxTTL int64
	// AllowSuperadmin opts in to verifying invites whose level or role is
	// "superadmin". Refused by default.
	AllowSuperadmin bool
}

// InviteVerifyResult describes a verified invite token.
type InviteVerifyResult struct {
	Header     InviteHeader
	Payload    InvitePayload
	HeaderJCS  []byte
	PayloadJCS []byte
	Digest     [32]byte
	AuthPubkey string
	Signature  string
}

// strictB64 decodes one unpadded base64url segment and admits only its
// canonical spelling: padding, line breaks and non-zero trailing bits are
// refused.
func strictB64(segment, what string) ([]byte, error) {
	out, err := base64.RawURLEncoding.Strict().DecodeString(segment)
	if err != nil || b64(out) != segment {
		return nil, inviteInvalid("token %s segment is not canonical unpadded base64url", what)
	}
	return out, nil
}

// VerifyInvite verifies a compact seallink-invite/1 token offline: size,
// three canonical base64url segments, exact canonical restricted JCS and
// closed schemas for header and payload, alg p256 with an on-curve
// compressed kid, single_use true, the window, a 64-byte low-S r||s ECDSA
// signature over the tagged digest, then the optional expectations and
// clock. It touches no key store.
func VerifyInvite(token []byte, opts InviteVerifyOptions) (InviteVerifyResult, error) {
	maxTTL, err := maxTTLOf(opts.MaxTTL)
	if err != nil {
		return InviteVerifyResult{}, err
	}
	if len(token) > MaxInviteTokenBytes {
		return InviteVerifyResult{}, inviteInvalid("invite token is %d bytes, more than %d", len(token), MaxInviteTokenBytes)
	}
	parts := strings.Split(string(token), ".")
	if len(parts) != 3 {
		return InviteVerifyResult{}, inviteInvalid("invite token must have exactly 3 dot-separated segments")
	}
	headerJCS, err := strictB64(parts[0], "header")
	if err != nil {
		return InviteVerifyResult{}, err
	}
	payloadJCS, err := strictB64(parts[1], "payload")
	if err != nil {
		return InviteVerifyResult{}, err
	}
	sig, err := strictB64(parts[2], "signature")
	if err != nil {
		return InviteVerifyResult{}, err
	}
	headerObj, err := ParseWireObject(headerJCS)
	if err != nil {
		return InviteVerifyResult{}, inviteInvalid("header: %v", err)
	}
	if headerObj.Len() != 3 {
		return InviteVerifyResult{}, inviteInvalid("header must have exactly the members alg, kid, typ")
	}
	var header InviteHeader
	for _, field := range []struct {
		key  string
		into *string
	}{{"alg", &header.Alg}, {"kid", &header.Kid}, {"typ", &header.Typ}} {
		value, present := headerObj.Get(field.key)
		if !present {
			return InviteVerifyResult{}, inviteInvalid("header must have exactly the members alg, kid, typ")
		}
		s, ok := value.(string)
		if !ok {
			return InviteVerifyResult{}, inviteInvalid("header.%s must be a string", field.key)
		}
		*field.into = s
	}
	if header.Typ != InviteType {
		return InviteVerifyResult{}, inviteInvalid("header.typ must be %q", InviteType)
	}
	if header.Alg != AuthAlg {
		return InviteVerifyResult{}, inviteInvalid("header.alg must be %q", AuthAlg)
	}
	pub, err := DecompressP256Pubkey(header.Kid)
	if err != nil {
		return InviteVerifyResult{}, inviteInvalid("header.kid: %v", err)
	}
	payloadObj, err := ParseWireObject(payloadJCS)
	if err != nil {
		return InviteVerifyResult{}, inviteInvalid("payload: %v", err)
	}
	payload, _, err := extractInvite(payloadObj, false)
	if err != nil {
		return InviteVerifyResult{}, err
	}
	if err := validateInvite(payload, true, opts.AllowSuperadmin); err != nil {
		return InviteVerifyResult{}, err
	}
	if len(sig) != 64 {
		return InviteVerifyResult{}, refuse(CodeSignatureInvalid, hintSignatureInvalid, "invite signature is %d bytes, want 64", len(sig))
	}
	if err := validateInviteWindow(payload, maxTTL); err != nil {
		return InviteVerifyResult{}, err
	}
	digest := InviteDigest(parts[0], parts[1])
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	n := elliptic.P256().Params().N
	switch {
	case r.Sign() == 0 || s.Sign() == 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0:
		return InviteVerifyResult{}, refuse(CodeSignatureInvalid, hintSignatureInvalid, "signature r or s is out of range")
	case s.Cmp(new(big.Int).Rsh(n, 1)) > 0:
		return InviteVerifyResult{}, refuse(CodeSignatureInvalid, hintSignatureInvalid, "signature s is in the high half of the P-256 order")
	case !ecdsa.Verify(pub, digest[:], r, s):
		return InviteVerifyResult{}, refuse(CodeSignatureInvalid, hintSignatureInvalid, "signature does not verify under header.kid")
	}
	if opts.ExpectedPubkey != "" && opts.ExpectedPubkey != header.Kid {
		return InviteVerifyResult{}, refuse(CodePubkeyMismatch, hintPubkey, "kid %s is not the expected %s", header.Kid, opts.ExpectedPubkey)
	}
	if opts.ExpectedIss != "" && opts.ExpectedIss != payload.Iss {
		return InviteVerifyResult{}, refuse(CodeIdentityMismatch, hintInviteIdentity, "iss %q is not the expected %q", payload.Iss, opts.ExpectedIss)
	}
	if opts.ExpectedTarget != "" && opts.ExpectedTarget != payload.TargetName {
		return InviteVerifyResult{}, refuse(CodeIdentityMismatch, hintInviteIdentity, "target_name %q is not the expected %q", payload.TargetName, opts.ExpectedTarget)
	}
	if opts.ExpectedAud != "" && opts.ExpectedAud != payload.Aud {
		return InviteVerifyResult{}, inviteInvalid("aud %q is not the expected %q", payload.Aud, opts.ExpectedAud)
	}
	if opts.ExpectedProject != "" && opts.ExpectedProject != payload.ProjectID {
		return InviteVerifyResult{}, inviteInvalid("project_id %q is not the expected %q", payload.ProjectID, opts.ExpectedProject)
	}
	if opts.HasNow && (opts.Now < 0 || uint64(opts.Now) < payload.Iat || uint64(opts.Now) >= payload.Exp) {
		return InviteVerifyResult{}, refuse(CodeChallengeExpired, hintInviteExpired, "now %d is outside [iat %d, exp %d)", opts.Now, payload.Iat, payload.Exp)
	}
	return InviteVerifyResult{Header: header, Payload: payload, HeaderJCS: headerJCS, PayloadJCS: payloadJCS, Digest: digest,
		AuthPubkey: header.Kid, Signature: hex.EncodeToString(sig)}, nil
}
