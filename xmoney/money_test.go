package xmoney

import (
	"errors"
	"math"
	"testing"
)

func TestArithmeticAndOverflow(t *testing.T) {
	sum, err := Amount(100).Add(250)
	if err != nil || sum != 350 {
		t.Fatalf("Add: %d %v", sum, err)
	}
	if _, err := Amount(math.MaxInt64).Add(1); !errors.Is(err, ErrOverflow) {
		t.Fatalf("expected Add overflow, got %v", err)
	}
	if _, err := Amount(math.MinInt64).Sub(1); !errors.Is(err, ErrOverflow) {
		t.Fatalf("expected Sub overflow, got %v", err)
	}
	if _, err := Amount(math.MaxInt64).MulInt(2); !errors.Is(err, ErrOverflow) {
		t.Fatalf("expected MulInt overflow, got %v", err)
	}
}

func TestMulBPSRounding(t *testing.T) {
	// 100 * 155 / 10000 = 1.55
	halfUp, err := Amount(100).MulBPS(155, RoundHalfUp)
	if err != nil || halfUp != 2 {
		t.Fatalf("RoundHalfUp=%d err=%v", halfUp, err)
	}
	floorVal, err := Amount(100).MulBPS(155, RoundFloor)
	if err != nil || floorVal != 1 {
		t.Fatalf("RoundFloor=%d err=%v", floorVal, err)
	}
	ceilVal, err := Amount(100).MulBPS(101, RoundCeil)
	if err != nil || ceilVal != 2 {
		t.Fatalf("RoundCeil=%d err=%v", ceilVal, err)
	}
	// Negative floor: -1.55 -> -2
	negFloor, err := Amount(-100).MulBPS(155, RoundFloor)
	if err != nil || negFloor != -2 {
		t.Fatalf("neg RoundFloor=%d err=%v", negFloor, err)
	}
}

func TestDecimalFormatAndParse(t *testing.T) {
	amt, err := ParseDecimal("-12.3", 2)
	if err != nil || amt != -1230 {
		t.Fatalf("ParseDecimal=-12.3 got %d err=%v", amt, err)
	}
	s, err := amt.FormatDecimal(2)
	if err != nil || s != "-12.30" {
		t.Fatalf("FormatDecimal got %q err=%v", s, err)
	}
	if _, err := ParseDecimal("1.234", 2); !errors.Is(err, ErrInvalidDecimal) {
		t.Fatalf("expected invalid decimal for extra precision, got %v", err)
	}
}
