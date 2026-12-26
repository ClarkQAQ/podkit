package main

import (
	"bytes"
	"slices"
	"testing"
)

func TestDataset(t *testing.T) {
	input, expected := dataset()
	second, _ := dataset()
	if bytes.Equal(input, expected) || !bytes.Equal(input, second) || len(input) != items*6 {
		t.Fatal("expected reproducibly shuffled fixed-width integers")
	}
	rows := bytes.Split(bytes.TrimSuffix(input, []byte("\n")), []byte("\n"))
	slices.SortFunc(rows, func(a, b []byte) int { return bytes.Compare(b, a) })
	if !bytes.Equal(append(bytes.Join(rows, []byte("\n")), '\n'), expected) {
		t.Fatal("incorrect reference order")
	}
}

func TestPairedBootstrap(t *testing.T) {
	pairs := make([]pair, 16)
	for i := range pairs {
		pairs[i].JIT.Sort.MS = float64(i + 1)
		pairs[i].Interpreter.Sort.MS = float64(i+1) * 3
	}
	got := statistics(pairs, func(m measurements) float64 { return m.Sort.MS })
	if got.JITMS != 8.5 || got.InterpreterMS != 25.5 || got.Speedup != 3 || got.CI95 != [2]float64{3, 3} {
		t.Fatalf("lost pairing: %+v", got)
	}
}
