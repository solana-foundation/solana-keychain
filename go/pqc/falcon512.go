package pqc

import (
	"bytes"
	"crypto"
	"errors"
	"math"

	"github.com/pornin/go-fn-dsa/fndsa"
)

const (
	falconLogN = 9
	falconN    = 1 << falconLogN
	falconQ    = 12289
	// falconPsi is a primitive 2n-th root of unity modulo q: psi^n = -1.
	falconPsi = 49

	falconSecretKeyHeader = 0x50 + falconLogN
	falconPublicKeyHeader = 0x00 + falconLogN
	falconSmallBits       = 6  // width of an f or g coefficient in a secret key
	falconCapitalFBits    = 8  // width of an F coefficient in a secret key
	falconPublicBits      = 14 // width of an h coefficient in a public key
	// falconMaxNormFactor bounds the squared Gram-Schmidt norm of the basis, in
	// units of q, the way Falcon keygen does.
	falconMaxNormFactor = 1.17 * 1.17

	// originalFalcon selects go-fn-dsa's original-Falcon mode: the message is
	// hashed as nonce || message, with no domain context and no key hash.
	originalFalcon = crypto.Hash(0xFFFFFFFF)
)

type falcon512Key struct {
	secret []byte
	public []byte
}

// falcon512FromSeed expands seed the way go-fn-dsa v0.2.0 and the Rust fn-dsa
// 0.3 crate do. Other Falcon implementations derive a different key from the
// same bytes.
func falcon512FromSeed(seed []byte) (schemeKey, error) {
	secret, public, err := fndsa.KeyGen(falconLogN, bytes.NewReader(seed))
	if err != nil {
		return nil, err
	}
	return &falcon512Key{secret: secret, public: public}, nil
}

// falcon512FromSecretKey checks an encoded secret key and recomputes its public
// key.
func falcon512FromSecretKey(secretKey []byte) (schemeKey, error) {
	public, err := falcon512PublicKey(secretKey)
	if err != nil {
		return nil, err
	}
	return &falcon512Key{secret: bytes.Clone(secretKey), public: public}, nil
}

func (k *falcon512Key) publicKey() []byte { return bytes.Clone(k.public) }
func (k *falcon512Key) secretKey() []byte { return bytes.Clone(k.secret) }

// sign ignores randomized: a Falcon signature always carries a fresh nonce.
func (k *falcon512Key) sign(message []byte, _ bool) ([]byte, error) {
	return fndsa.Sign(nil, k.secret, fndsa.DOMAIN_NONE, originalFalcon, message)
}

func (k *falcon512Key) verify(message, signature []byte) bool {
	return fndsa.Verify(k.public, fndsa.DOMAIN_NONE, originalFalcon, message, signature)
}

type falconPoly [falconN]int64

// falcon512PublicKey derives the encoded public key h = g/f mod q from an
// encoded secret key, after checking that the key is a short NTRU basis.
//
// The encoding stores f, g and F only, so any buffer of the right length
// decodes. go-fn-dsa v0.2.0 does not check the basis and can loop forever
// signing with a corrupted key, as the Rust fn-dsa 0.3 crate does. This is the
// check of the Rust crate's falcon512::key_check: recompute G = g*F/f mod q,
// then check the NTRU equation f*G - g*F = q and the basis-length bound that
// keygen enforces. Keys from a seed are always valid and skip it.
//
// It is not constant-time: it runs once per imported key.
func falcon512PublicKey(secretKey []byte) ([]byte, error) {
	if len(secretKey) != Falcon512SecretKeyLen || secretKey[0] != falconSecretKeyHeader {
		return nil, errors.New("not a Falcon-512 secret key encoding")
	}
	f := falconSignedCoefficients(secretKey[1:], 0, falconSmallBits)
	g := falconSignedCoefficients(secretKey[1:], falconN*falconSmallBits, falconSmallBits)
	capitalF := falconSignedCoefficients(secretKey[1:], 2*falconN*falconSmallBits, falconCapitalFBits)
	if falconGramSchmidtNormSquared(&f, &g) > falconMaxNormFactor*falconQ {
		return nil, errors.New("Falcon-512 secret key basis is too long")
	}

	// The roots of x^n + 1 modulo q are the odd powers of psi.
	var roots falconPoly
	for k := range roots {
		roots[k] = falconModPow(falconPsi, int64(2*k+1))
	}
	fValues, gValues, capitalFValues := falconEvaluate(&f, &roots), falconEvaluate(&g, &roots), falconEvaluate(&capitalF, &roots)
	var hValues, capitalGValues falconPoly
	for i, fValue := range fValues {
		if fValue == 0 {
			return nil, errors.New("Falcon-512 secret key has a non-invertible f")
		}
		gOverF := gValues[i] * falconModPow(fValue, falconQ-2) % falconQ
		hValues[i] = gOverF
		capitalGValues[i] = gOverF * capitalFValues[i] % falconQ
	}

	capitalG := falconInterpolate(&capitalGValues, &roots)
	for i := range capitalG {
		if capitalG[i] > falconQ/2 {
			capitalG[i] -= falconQ
		}
	}
	left, right := falconNegacyclicMul(&f, &capitalG), falconNegacyclicMul(&g, &capitalF)
	for i := range left {
		want := int64(0)
		if i == 0 {
			want = falconQ
		}
		if left[i]-right[i] != want {
			return nil, errors.New("Falcon-512 secret key does not satisfy the NTRU equation")
		}
	}

	h := falconInterpolate(&hValues, &roots)
	public := make([]byte, Falcon512PublicKeyLen)
	public[0] = falconPublicKeyHeader
	bit := 8
	for _, coefficient := range h {
		for shift := falconPublicBits - 1; shift >= 0; shift-- {
			public[bit/8] |= byte(coefficient>>shift&1) << (7 - bit%8)
			bit++
		}
	}
	return public, nil
}

// falconSignedCoefficients reads n two's-complement coefficients of width bits
// each, most significant bit first, starting at bit offset start.
func falconSignedCoefficients(encoded []byte, start, width int) falconPoly {
	var coefficients falconPoly
	bit := start
	for i := range coefficients {
		var raw int64
		for range width {
			raw = raw<<1 | int64(encoded[bit/8]>>(7-bit%8)&1)
			bit++
		}
		if raw >= 1<<(width-1) {
			raw -= 1 << width
		}
		coefficients[i] = raw
	}
	return coefficients
}

// falconEvaluate evaluates poly at each root modulo q, into [0, q).
func falconEvaluate(poly, roots *falconPoly) falconPoly {
	var values falconPoly
	for k, root := range roots {
		var value int64
		for i := falconN - 1; i >= 0; i-- {
			value = ((value*root+poly[i])%falconQ + falconQ) % falconQ
		}
		values[k] = value
	}
	return values
}

// falconInterpolate is the inverse of falconEvaluate: it returns the
// polynomial, with coefficients in [0, q), that takes values at roots.
func falconInterpolate(values, roots *falconPoly) falconPoly {
	inverseN := falconModPow(falconN, falconQ-2)
	var rootInverses, powers, coefficients falconPoly
	for k, root := range roots {
		rootInverses[k] = falconModPow(root, falconQ-2)
		powers[k] = 1
	}
	for j := range coefficients {
		var sum int64
		for k, value := range values {
			sum = (sum + value*powers[k]) % falconQ
			powers[k] = powers[k] * rootInverses[k] % falconQ
		}
		coefficients[j] = sum * inverseN % falconQ
	}
	return coefficients
}

// falconNegacyclicMul multiplies two polynomials modulo x^n + 1 over the
// integers.
func falconNegacyclicMul(a, b *falconPoly) falconPoly {
	var product falconPoly
	for i, x := range a {
		for j, y := range b {
			if i+j < falconN {
				product[i+j] += x * y
			} else {
				product[i+j-falconN] -= x * y
			}
		}
	}
	return product
}

// falconGramSchmidtNormSquared is the squared Gram-Schmidt norm of
// [[g, -f], [G, -F]] (Falcon specification, algorithm 5, line 9):
// max(||(g, -f)||^2, sum q^2 / (|f(z)|^2 + |g(z)|^2) / n) over the complex
// roots z of x^n + 1.
func falconGramSchmidtNormSquared(f, g *falconPoly) float64 {
	squaredModulus := func(poly *falconPoly, re, im float64) float64 {
		var valueRe, valueIm float64
		for i := falconN - 1; i >= 0; i-- {
			valueRe, valueIm = valueRe*re-valueIm*im+float64(poly[i]), valueRe*im+valueIm*re
		}
		return valueRe*valueRe + valueIm*valueIm
	}
	var coefficients, dual float64
	for i := range f {
		coefficients += float64(f[i]*f[i] + g[i]*g[i])
	}
	for k := range falconN {
		sin, cos := math.Sincos(math.Pi * float64(2*k+1) / falconN)
		dual += falconQ * falconQ / (squaredModulus(f, cos, sin) + squaredModulus(g, cos, sin))
	}
	return math.Max(coefficients, dual/falconN)
}

func falconModPow(base, exponent int64) int64 {
	result := int64(1)
	for base = (base%falconQ + falconQ) % falconQ; exponent > 0; exponent >>= 1 {
		if exponent&1 == 1 {
			result = result * base % falconQ
		}
		base = base * base % falconQ
	}
	return result
}
