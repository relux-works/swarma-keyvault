package keyvault

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
)

// The final policy sees the actual resolved generation and an owned public-key
// snapshot. Its rejection reaches no private call; the valid neighbor signs.
func TestSignIfKeyResolvedGate(t *testing.T) {
	for _, reject := range []bool{false, true} {
		t.Run(map[bool]string{false: "accept", true: "refuse"}[reject], func(t *testing.T) {
			address := addr("resolved-gate", 1)
			store := newFakeStore(address.Label())
			store.installSigner(t, address.Label())
			manager := newTestManager(t, store)
			want := bytes.Clone(store.keys[address.Label()].SPKI)
			digest := sha256.Sum256([]byte("resolved gate fixture"))
			denied := errors.New("fixture gate denied")
			gates := 0
			result, err := manager.SignIfKey(address, digest[:], func(key ResolvedSigningKey) error {
				gates++
				if key.Address != address || key.Store != StoreKeychain || key.UserPresence || !bytes.Equal(key.SPKI, want) {
					t.Fatal("gate did not see the resolved key")
				}
				key.SPKI[0] ^= 1
				if reject {
					return denied
				}
				return nil
			})
			if gates != 1 || !bytes.Equal(store.keys[address.Label()].SPKI, want) {
				t.Fatal("gate count or public-key alias")
			}
			if reject {
				if !errors.Is(err, denied) || len(store.signs) != 0 || result.Key.Label != "" {
					t.Fatal("gate refusal performed a private operation", err)
				}
			} else if err != nil || len(store.signs) != 1 {
				t.Fatal("valid gate did not sign once", err)
			}
		})
	}
}

// A newest-generation address is resolved once before the key-aware gate; an
// earlier generation cannot be reported to the gate while a newer one signs.
func TestSignIfKeyNewestGeneration(t *testing.T) {
	first, newest := addr("resolved-generation", 1), addr("resolved-generation", 2)
	store := newFakeStore(first.Label(), newest.Label())
	store.installSigner(t, first.Label())
	store.installSigner(t, newest.Label())
	manager := newTestManager(t, store)
	digest := sha256.Sum256([]byte("resolved generation fixture"))
	requested := addr("resolved-generation", 0)
	denied := errors.New("generation gate refused")
	_, err := manager.SignIfKey(requested, digest[:], func(key ResolvedSigningKey) error {
		if key.Address != newest {
			t.Fatal("gate did not observe actual newest generation")
		}
		return denied
	})
	if !errors.Is(err, denied) || len(store.signs) != 0 {
		t.Fatal("generation gate was bypassed", err)
	}
}

// The key-aware gate sees the resolved label, schema, algorithm, usages and
// meta of the generation that signs, and mutating its usages, meta (nested
// values included) or SPKI cannot alias the stored record: a second gate
// observes the original values and the record still decodes unchanged.
func TestSignIfKeyRoleSnapshotDoesNotAlias(t *testing.T) {
	address := addr("resolved-role", 1)
	store := newFakeStore(address.Label())
	item := store.keys[address.Label()]
	rec, problem := DecodeRecord(item.Tag)
	if problem != "" {
		t.Fatal(problem)
	}
	rec.Meta = map[string]any{"seallink_role": "auth", "seallink_name": "id/a1exis"}
	item.Tag, _ = EncodeRecord(rec)
	store.keys[address.Label()] = item
	store.installSigner(t, address.Label())
	manager := newTestManager(t, store)
	digest := sha256.Sum256([]byte("resolved role fixture"))
	check := func(key ResolvedSigningKey) {
		t.Helper()
		if key.Label != address.Label() || key.Schema != SchemaVersion || key.Algorithm != AlgorithmECP256 ||
			len(key.Usages) != 2 || key.Usages[0] != "sign" || key.Usages[1] != "verify" ||
			key.Meta["seallink_role"] != "auth" || key.Meta["seallink_name"] != "id/a1exis" || len(key.Meta) != 2 {
			t.Fatalf("gate snapshot: %+v", key)
		}
	}
	for round := 0; round < 2; round++ {
		if _, err := manager.SignIfKey(address, digest[:], func(key ResolvedSigningKey) error {
			check(key)
			key.Usages[0] = "encrypt"
			key.Meta["seallink_role"] = "grant"
			key.Meta["injected"] = true
			key.SPKI[0] ^= 1
			return nil
		}); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
	}
	stored, _ := DecodeRecord(store.keys[address.Label()].Tag)
	if stored.Meta["seallink_role"] != "auth" || len(stored.Meta) != 2 || stored.Usages[0] != "sign" || len(store.signs) != 2 {
		t.Fatalf("stored record aliased by the gate: %+v signs=%d", stored, len(store.signs))
	}
}

// cloneMeta copies nested objects and arrays, so even a nested meta value
// mutated through the gate snapshot leaves the source map untouched.
func TestCloneMetaDeep(t *testing.T) {
	source := map[string]any{"a": map[string]any{"b": "c"}, "l": []any{"x", map[string]any{"y": "z"}}}
	clone := cloneMeta(source)
	clone["a"].(map[string]any)["b"] = "mutated"
	clone["l"].([]any)[0] = "mutated"
	clone["l"].([]any)[1].(map[string]any)["y"] = "mutated"
	if source["a"].(map[string]any)["b"] != "c" || source["l"].([]any)[0] != "x" || source["l"].([]any)[1].(map[string]any)["y"] != "z" {
		t.Fatalf("cloneMeta aliased its source: %+v", source)
	}
	if cloneMeta(nil) != nil {
		t.Fatal("nil meta must stay nil")
	}
}
