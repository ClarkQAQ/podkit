package x86

import (
	"encoding/hex"
	"testing"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

func TestBatchedREP(t *testing.T) {
	for _, code := range []string{"f3aa", "f3ab", "f348ab", "f366ab", "f3a4", "f3a5", "f348a5", "f366a5"} {
		for _, dst := range []uint64{4112, 4313, 8111} {
			raw, err := hex.DecodeString(code)
			if err != nil {
				t.Fatal(err)
			}
			m := memory.New(1)
			m.Map(0, 4096, 5, false)
			m.Load(0, raw)
			m.Map(4096, 4096, 3, false)
			for i := uint64(4096); i < 8192; i += 8 {
				m.Put64(i, i*0x304aab37f)
			}
			ref := m.Fork()
			var cpu CPU
			cpu.R[ax], cpu.R[di], cpu.R[si], cpu.R[cx] = 0xaa12cc3433792f89, dst, 4096, 18
			want := cpu
			for cpu.RIP == 0 && cpu.R[cx] > 0 {
				n, got := cpu.StepBudget(m, 10)
				var expected error
				for range n {
					expected = want.Step(ref)
				}
				if got != expected || cpu.R != want.R || cpu.RIP != want.RIP || *m.PageAt(4096).Data != *ref.PageAt(4096).Data {
					t.Fatalf("code=%s dst=%d n=%d got=%v want=%v", code, dst, n, got, expected)
				}
				if got != nil {
					break
				}
			}
			ref.Release()
			m.Release()
		}
	}
}
