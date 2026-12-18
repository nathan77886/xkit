package xmoney

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
)

const bpsDenominator = 10000

var (
	ErrOverflow        = errors.New("xmoney: int64 overflow")
	ErrInvalidDecimal  = errors.New("xmoney: invalid decimal format")
	ErrInvalidDecimals = errors.New("xmoney: decimals must be between 0 and 18")
)

// RoundingMode defines how fractional remainders are rounded.
type RoundingMode int

const (
	RoundHalfUp RoundingMode = iota
	RoundFloor
	RoundCeil
)

// Amount represents a monetary quantity in integer minor units (e.g. cents).
type Amount int64

// Add returns a + b with overflow detection.
func (a Amount) Add(b Amount) (Amount, error) {
	if (b > 0 && a > Amount(math.MaxInt64)-b) || (b < 0 && a < Amount(math.MinInt64)-b) {
		return 0, ErrOverflow
	}
	return a + b, nil
}

// Sub returns a - b with overflow detection.
func (a Amount) Sub(b Amount) (Amount, error) {
	if (b < 0 && a > Amount(math.MaxInt64)+b) || (b > 0 && a < Amount(math.MinInt64)+b) {
		return 0, ErrOverflow
	}
	return a - b, nil
}

// MulInt returns a * n with overflow detection.
func (a Amount) MulInt(n int64) (Amount, error) {
	if a == 0 || n == 0 {
		return 0, nil
	}
	res := new(big.Int).Mul(big.NewInt(int64(a)), big.NewInt(n))
	if !res.IsInt64() {
		return 0, ErrOverflow
	}
	return Amount(res.Int64()), nil
}

// MulBPS calculates (a * bps) / 10000 using arbitrary-precision intermediates
// and explicit rounding mode, checking for int64 overflow on the result.
func (a Amount) MulBPS(bps int64, mode RoundingMode) (Amount, error) {
	num := new(big.Int).Mul(big.NewInt(int64(a)), big.NewInt(bps))
	den := big.NewInt(bpsDenominator)
	q, r := new(big.Int).QuoRem(num, den, new(big.Int))

	if r.Sign() != 0 {
		switch mode {
		case RoundFloor:
			if r.Sign() < 0 {
				q.Sub(q, big.NewInt(1))
			}
		case RoundCeil:
			if r.Sign() > 0 {
				q.Add(q, big.NewInt(1))
			}
		case RoundHalfUp:
			absR := new(big.Int).Abs(r)
			twiceR := new(big.Int).Lsh(absR, 1)
			if twiceR.Cmp(den) >= 0 {
				if num.Sign() >= 0 {
					q.Add(q, big.NewInt(1))
				} else {
					q.Sub(q, big.NewInt(1))
				}
			}
		default:
			return 0, fmt.Errorf("xmoney: unknown rounding mode %d", mode)
		}
	}

	if !q.IsInt64() {
		return 0, ErrOverflow
	}
	return Amount(q.Int64()), nil
}

// FormatDecimal formats Amount as a fixed-point decimal string with the given decimal places.
func (a Amount) FormatDecimal(decimals int) (string, error) {
	if decimals < 0 || decimals > 18 {
		return "", ErrInvalidDecimals
	}
	if decimals == 0 {
		return strconv.FormatInt(int64(a), 10), nil
	}

	neg := a < 0
	absVal := new(big.Int).Abs(big.NewInt(int64(a)))
	scale := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(decimals)), nil)
	whole, frac := new(big.Int).QuoRem(absVal, scale, new(big.Int))

	fracStr := frac.String()
	if len(fracStr) < decimals {
		fracStr = strings.Repeat("0", decimals-len(fracStr)) + fracStr
	}
	if neg {
		return "-" + whole.String() + "." + fracStr, nil
	}
	return whole.String() + "." + fracStr, nil
}

// ParseDecimal parses a decimal string (e.g. "12.34") into minor-unit Amount
// with exact precision up to decimals digits (rejects extra fractional digits).
func ParseDecimal(s string, decimals int) (Amount, error) {
	if decimals < 0 || decimals > 18 {
		return 0, ErrInvalidDecimals
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, ErrInvalidDecimal
	}

	neg := false
	switch s[0] {
	case '-':
		neg = true
		s = s[1:]
	case '+':
		s = s[1:]
	}
	if s == "" {
		return 0, ErrInvalidDecimal
	}

	parts := strings.Split(s, ".")
	if len(parts) > 2 {
		return 0, ErrInvalidDecimal
	}
	wholePart := parts[0]
	fracPart := ""
	if len(parts) == 2 {
		fracPart = parts[1]
	}
	if wholePart == "" && fracPart == "" {
		return 0, ErrInvalidDecimal
	}
	if wholePart == "" {
		wholePart = "0"
	}
	if len(fracPart) > decimals {
		return 0, fmt.Errorf("%w: too many fractional digits", ErrInvalidDecimal)
	}
	if !isAllDigits(wholePart) || !isAllDigits(fracPart) {
		return 0, ErrInvalidDecimal
	}

	paddedFrac := fracPart + strings.Repeat("0", decimals-len(fracPart))
	combined := wholePart + paddedFrac
	val, ok := new(big.Int).SetString(combined, 10)
	if !ok {
		return 0, ErrInvalidDecimal
	}
	if neg {
		val.Neg(val)
	}
	if !val.IsInt64() {
		return 0, ErrOverflow
	}
	return Amount(val.Int64()), nil
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
