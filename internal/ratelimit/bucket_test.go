package ratelimit

import (
	"math"
	"math/big"
	"testing"
)

func TestBucketFractionalRefill(t *testing.T) {
	s := Spec{PerSecond: 7, Burst: 3}
	b := Bucket{}
	want := new(big.Rat)
	for now := Tick(1); now < 1000000000; now += 7919 {
		var e error
		b, e = b.refill(s, now)
		if e != nil {
			t.Fatal(e)
		}
		want.SetFrac(big.NewInt(int64(now)*7), big.NewInt(1000000000))
		got := new(big.Rat).SetFrac(new(big.Int).SetUint64(b.available), big.NewInt(1000000000))
		if got.Cmp(want) != 0 && b.available != 3*scale {
			t.Fatal(now, got, want)
		}
	}
	if _, e := b.refill(s, 0); e == nil {
		t.Fatal("clock")
	}
	b = Bucket{last: Tick(math.MaxInt64 - 1)}
	if b.availability(s, b.last, 1).Status != NoRepresentableTick {
		t.Fatal("deadline overflow")
	}
	if b.availability(s, b.last, 4).Status != Impossible {
		t.Fatal("impossible")
	}
}
