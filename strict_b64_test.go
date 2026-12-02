package paseto

import (
	"crypto/rand"
	"testing"
)

func TestV2StrictBase64RejectsNonCanonicalTrailingBits(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	v2 := NewV2()
	// Payload length chosen so raw body length (24-byte nonce + 3-byte JSON + 16-byte tag = 43) is 1 mod 3,
	// leaving 4 unused trailing Base64url bits.
	token, err := v2.Encrypt(key, "h", "")
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	// Mutate the last Base64url character by flipping an unused trailing bit (RFC 4648 §3.5).
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := token[len(token)-1]
	idx := -1
	for i := 0; i < len(alphabet); i++ {
		if alphabet[i] == last {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.Fatalf("unexpected trailing token char %q", last)
	}
	// Flip the least-significant unused bit (XOR 1) when payload length mod 3 != 0.
	nonCanonical := token[:len(token)-1] + string(alphabet[idx^1])
	if nonCanonical == token {
		t.Fatal("failed to construct non-canonical token")
	}

	var out string
	if err := v2.Decrypt(nonCanonical, key, &out, nil); err == nil {
		t.Fatalf("expected non-canonical Base64url token to be rejected, got nil error and payload %q", out)
	}
}
