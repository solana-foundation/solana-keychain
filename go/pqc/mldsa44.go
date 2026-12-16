package pqc

import (
	"errors"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

type mldsa44Key struct {
	secret *mldsa44.PrivateKey
	public *mldsa44.PublicKey
}

func mldsa44FromSeed(seed []byte) (schemeKey, error) {
	var buf [SeedLen]byte
	copy(buf[:], seed)
	public, secret := mldsa44.NewKeyFromSeed(&buf)
	return &mldsa44Key{secret: secret, public: public}, nil
}

// mldsa44FromSecretKey decodes a FIPS 204 secret key. The public key is
// recomputed from the key's own seed and secret vectors, so a key whose parts
// disagree decodes but fails the caller's probe signature.
func mldsa44FromSecretKey(secretKey []byte) (schemeKey, error) {
	secret := new(mldsa44.PrivateKey)
	if err := secret.UnmarshalBinary(secretKey); err != nil {
		return nil, err
	}
	derived, ok := secret.Public().(*mldsa44.PublicKey)
	if !ok {
		return nil, errors.New("unexpected ML-DSA-44 public key type")
	}
	// circl copies the secret key's tr, the hash of the public key, into the
	// key it derives. Decode the derived key from its bytes instead, which
	// hashes them again, so that verify sees what any other verifier sees.
	public := new(mldsa44.PublicKey)
	if err := public.UnmarshalBinary(derived.Bytes()); err != nil {
		return nil, err
	}
	return &mldsa44Key{secret: secret, public: public}, nil
}

func (k *mldsa44Key) publicKey() []byte { return k.public.Bytes() }
func (k *mldsa44Key) secretKey() []byte { return k.secret.Bytes() }

func (k *mldsa44Key) sign(message []byte, randomized bool) ([]byte, error) {
	signature := make([]byte, MLDSA44SignatureLen)
	if err := mldsa44.SignTo(k.secret, message, nil, randomized, signature); err != nil {
		return nil, err
	}
	return signature, nil
}

func (k *mldsa44Key) verify(message, signature []byte) bool {
	return mldsa44.Verify(k.public, message, nil, signature)
}
