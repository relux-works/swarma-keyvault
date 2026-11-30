package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/relux-works/swarma-keyvault/internal/keyvault"
	"github.com/relux-works/swarma-keyvault/internal/seallinkauth"
)

const (
	seallinkAuthPubUsage    = "mac-keyvault [--json] seallink-auth pub <service>/<purpose> [--version N]"
	seallinkAuthSignUsage   = "mac-keyvault [--json] seallink-auth sign <service>/<purpose> (--challenge FILE | --stdin | --network N --genesis HEX --service-id S --nonce HEX --issued-at UNIX --expires-at UNIX [--audience AUD] [--channel-binding HEX]) [--name NAME] [--version N] [--out FILE]"
	seallinkAuthVerifyUsage = "mac-keyvault [--json] seallink-auth verify (--envelope FILE | --stdin) [--expected-pubkey HEX66] [--expected-service-id S] [--expected-name NAME] [--now UNIX]"
	seallinkAuthUsage       = "mac-keyvault [--json] seallink-auth pub|sign|verify ...   (seallink-auth-challenge/1 with a dedicated auth key; see docs/seallink-auth.md)"
)

// runSeallinkAuth dispatches seallink-auth pub, sign and verify.
func runSeallinkAuth(args []string, out output) int {
	if len(args) == 0 {
		return out.fail(usagef("seallink-auth requires pub, sign or verify"))
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "pub":
		out.command = "seallink-auth pub"
		return runSeallinkAuthPub(rest, out)
	case "sign":
		out.command = "seallink-auth sign"
		return runSeallinkAuthSign(rest, out)
	case "verify":
		out.command = "seallink-auth verify"
		return runSeallinkAuthVerify(rest, out)
	default:
		return out.fail(usagef("unknown seallink-auth command %q; use pub, sign or verify", sub))
	}
}

func setFlags(fs *flag.FlagSet) map[string]bool {
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	return set
}

func runSeallinkAuthPub(args []string, out output) int {
	fs := flag.NewFlagSet("seallink-auth pub", flag.ContinueOnError)
	version := fs.Int("version", 0, "one generation; 0 selects the newest")
	positional, err := parseFlags(fs, args)
	if err != nil {
		return out.fail(err)
	}
	addr, err := singleAddress(fs, positional, keyvault.KindKey, *version)
	if err != nil {
		return out.fail(err)
	}
	manager, err := newManager()
	if err != nil {
		return out.fail(err)
	}
	exported, err := seallinkauth.PubKey(manager, addr)
	if err != nil {
		return out.fail(err)
	}
	result := map[string]any{
		"label": exported.Key.Label, "fingerprint": exported.Key.Fingerprint(), "version": exported.Key.Record.Version,
		"store": exported.Key.Record.Store, "user_presence": exported.Key.Record.UserPresence,
		"seallink_role": seallinkauth.RoleValue, "auth_alg": seallinkauth.AuthAlg, "auth_pubkey": exported.AuthPubkey,
	}
	if pinned, ok := exported.Key.Record.Meta[seallinkauth.NameMeta].(string); ok && pinned != "" {
		result["seallink_name"] = pinned
	}
	return out.success(result, func(w io.Writer) { fmt.Fprintln(w, exported.AuthPubkey) })
}

// readBounded reads at most limit+1 bytes so an oversized input is judged
// by the size gate without being read whole.
func readBounded(r io.Reader, limit int) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, int64(limit)+1))
}

func readChallengeInput(path string, stdin bool) ([]byte, error) {
	if stdin {
		data, err := readBounded(stdinReader, seallinkauth.MaxWireBytes+1)
		if err != nil {
			return nil, fmt.Errorf("stdin: %w", err)
		}
		return data, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, usagef("%v", err)
	}
	defer file.Close()
	data, err := readBounded(file, seallinkauth.MaxWireBytes+1)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return data, nil
}

func parseUnix(flagName, value string) (uint64, error) {
	n, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, usagef("%s must be a non-negative integer of Unix seconds, got %q", flagName, value)
	}
	return n, nil
}

func runSeallinkAuthSign(args []string, out output) int {
	fs := flag.NewFlagSet("seallink-auth sign", flag.ContinueOnError)
	version := fs.Int("version", 0, "one generation; 0 selects the newest")
	challenge := fs.String("challenge", "", "challenge draft JSON file")
	stdin := fs.Bool("stdin", false, "read the challenge draft JSON from stdin")
	network := fs.String("network", "", "inline: payload.network")
	genesis := fs.String("genesis", "", "inline: payload.genesis (64 hex)")
	serviceID := fs.String("service-id", "", "inline: payload.service_id")
	nonce := fs.String("nonce", "", "inline: payload.nonce (64 hex)")
	issuedAt := fs.String("issued-at", "", "inline: payload.issued_at (Unix seconds)")
	expiresAt := fs.String("expires-at", "", "inline: payload.expires_at (Unix seconds)")
	audience := fs.String("audience", "", "inline: optional payload.audience")
	channelBinding := fs.String("channel-binding", "", "inline: optional payload.channel_binding (64 hex)")
	name := fs.String("name", "", "payload.name; must equal the draft's name when it has one")
	outPath := fs.String("out", "", "write the canonical envelope to a new file PATH")
	positional, err := parseFlags(fs, args)
	if err != nil {
		return out.fail(err)
	}
	set := setFlags(fs)
	inline := false
	for _, f := range []string{"network", "genesis", "service-id", "nonce", "issued-at", "expires-at", "audience", "channel-binding"} {
		inline = inline || set[f]
	}
	sources := 0
	for _, given := range []bool{set["challenge"], *stdin, inline} {
		if given {
			sources++
		}
	}
	if sources != 1 {
		return out.fail(usagef("exactly one of --challenge FILE, --stdin or the inline challenge flags is required"))
	}
	addr, err := singleAddress(fs, positional, keyvault.KindKey, *version)
	if err != nil {
		return out.fail(err)
	}
	var draft seallinkauth.ChallengeDraft
	if inline {
		for _, f := range []string{"network", "genesis", "service-id", "nonce", "issued-at", "expires-at"} {
			if !set[f] {
				return out.fail(usagef("inline challenge requires --%s", f))
			}
		}
		issued, err := parseUnix("--issued-at", *issuedAt)
		if err != nil {
			return out.fail(err)
		}
		expires, err := parseUnix("--expires-at", *expiresAt)
		if err != nil {
			return out.fail(err)
		}
		draft.ChallengePayload = seallinkauth.ChallengePayload{Network: *network, Genesis: *genesis, ServiceID: *serviceID,
			Audience: *audience, ChannelBinding: *channelBinding, Name: *name, Nonce: *nonce, IssuedAt: issued, ExpiresAt: expires}
		// An explicitly empty optional flag is a present empty member,
		// which the closed schema refuses rather than dropping it.
		for flagName, value := range map[string]string{"audience": *audience, "channel-binding": *channelBinding, "name": *name} {
			if set[flagName] && value == "" {
				return out.fail(&keyvault.Refusal{Code: seallinkauth.CodeChallengeInvalid, Message: fmt.Sprintf("--%s must not be empty", flagName), Hint: "omit the flag for an absent member"})
			}
		}
	} else {
		raw, err := readChallengeInput(*challenge, *stdin)
		if err != nil {
			return out.fail(err)
		}
		draft, err = seallinkauth.ParseChallengeDraft(raw)
		if err != nil {
			return out.fail(err)
		}
		if set["name"] {
			switch {
			case *name == "":
				return out.fail(&keyvault.Refusal{Code: seallinkauth.CodeChallengeInvalid, Message: "--name must not be empty", Hint: "omit --name for a provisional challenge"})
			case draft.Name == "":
				draft.Name = *name
			case draft.Name != *name:
				return out.fail(&keyvault.Refusal{Code: seallinkauth.CodeIdentityMismatch, Message: fmt.Sprintf("--name %q contradicts the challenge name %q", *name, draft.Name), Hint: "pass the identity the challenge names, or omit --name"})
			}
		}
	}
	// An --out path that already exists is refused before the presence
	// prompt; writeOutFile still creates the file exclusively afterwards.
	if *outPath != "" {
		if _, err := os.Lstat(*outPath); err == nil {
			return out.fail(usagef("--out %s already exists; choose a new path", *outPath))
		}
	}
	manager, err := newManager()
	if err != nil {
		return out.fail(err)
	}
	// The presence prompt names the challenge only for its exact digest;
	// nothing is left behind for a later sign, success or failure.
	defer func() { signDescription = nil }()
	signed, err := seallinkauth.SignChallenge(manager, addr, draft, seallinkauth.SignOptions{
		HasNow: true, Now: now().Unix(),
		OnDigest: func(digest []byte, _ seallinkauth.ChallengePayload, description string) {
			bound := append([]byte(nil), digest...)
			signDescription = func(d []byte) string {
				if bytes.Equal(d, bound) {
					return description
				}
				return ""
			}
		},
	})
	if err != nil {
		return out.fail(err)
	}
	result := map[string]any{
		"envelope": json.RawMessage(signed.EnvelopeJCS), "envelope_jcs": string(signed.EnvelopeJCS),
		"digest": hex.EncodeToString(signed.Digest[:]), "auth_alg": seallinkauth.AuthAlg, "auth_pubkey": signed.AuthPubkey,
		"signature": signed.Signature, "label": signed.Key.Label, "fingerprint": signed.Key.Fingerprint(),
		"description": signed.Description, "normalized": signed.Normalized,
	}
	if *outPath != "" {
		if err := writeOutFile(*outPath, signed.EnvelopeJCS); err != nil {
			return out.fail(err)
		}
		result["out"] = *outPath
		return out.success(result, func(w io.Writer) {
			fmt.Fprintf(w, "signed %s %s with %s: wrote %d bytes to %s\n", seallinkauth.ObjectType, hex.EncodeToString(signed.Digest[:]), signed.Key.Label, len(signed.EnvelopeJCS), *outPath)
		})
	}
	return out.success(result, func(w io.Writer) {
		w.Write(signed.EnvelopeJCS)
		io.WriteString(w, "\n")
	})
}

// runSeallinkAuthVerify judges an envelope offline: it never opens the
// vault, its lock or any store.
func runSeallinkAuthVerify(args []string, out output) int {
	fs := flag.NewFlagSet("seallink-auth verify", flag.ContinueOnError)
	envelopePath := fs.String("envelope", "", "signed envelope file")
	stdin := fs.Bool("stdin", false, "read the signed envelope from stdin")
	expectedPubkey := fs.String("expected-pubkey", "", "require this 66-hex compressed auth_pubkey")
	expectedServiceID := fs.String("expected-service-id", "", "require this service_id")
	expectedName := fs.String("expected-name", "", "require this name")
	nowFlag := fs.Int64("now", 0, "Unix seconds; require issued_at <= now < expires_at")
	positional, err := parseFlags(fs, args)
	if err != nil {
		return out.fail(err)
	}
	set := setFlags(fs)
	switch {
	case len(positional) != 0:
		return out.fail(usagef("seallink-auth verify takes no positional arguments (got %q)", positional[0]))
	case set["envelope"] == *stdin:
		return out.fail(usagef("exactly one of --envelope FILE or --stdin is required"))
	case set["now"] && *nowFlag < 0:
		return out.fail(usagef("--now must be non-negative Unix seconds"))
	case set["expected-pubkey"]:
		if _, err := seallinkauth.DecompressP256Pubkey(*expectedPubkey); err != nil {
			return out.fail(usagef("--expected-pubkey: %v", err))
		}
	}
	for _, f := range []string{"expected-service-id", "expected-name"} {
		if set[f] && fs.Lookup(f).Value.String() == "" {
			return out.fail(usagef("--%s must not be empty", f))
		}
	}
	raw, err := readChallengeInput(*envelopePath, *stdin)
	if err != nil {
		return out.fail(err)
	}
	// One trailing LF is file framing (sign prints the envelope with one);
	// the envelope itself must be the exact canonical bytes.
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	verified, err := seallinkauth.VerifyChallenge(raw, seallinkauth.VerifyOptions{
		ExpectedPubkey: *expectedPubkey, ExpectedServiceID: *expectedServiceID, ExpectedName: *expectedName,
		HasNow: set["now"], Now: *nowFlag,
	})
	if err != nil {
		return out.failWith(map[string]any{"verified": false}, err)
	}
	p := verified.Payload
	result := map[string]any{
		"verified": true, "auth_alg": seallinkauth.AuthAlg, "auth_pubkey": verified.AuthPubkey, "service_id": p.ServiceID,
		"network": p.Network, "nonce": p.Nonce, "issued_at": p.IssuedAt, "expires_at": p.ExpiresAt,
		"digest": hex.EncodeToString(verified.Digest[:]), "signature": verified.Signature,
	}
	if p.Name != "" {
		result["name"] = p.Name
	}
	if p.Audience != "" {
		result["audience"] = p.Audience
	}
	if p.ChannelBinding != "" {
		result["channel_binding"] = p.ChannelBinding
	}
	nameText := p.Name
	if nameText == "" {
		nameText = "provisional"
	}
	return out.success(result, func(w io.Writer) {
		fmt.Fprintf(w, "verified: true service_id=%s name=%s auth_pubkey=%s\n", strconv.Quote(p.ServiceID), nameText, verified.AuthPubkey)
	})
}
