package podkit_test

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit"
)

func TestPTYUTF8(t *testing.T) {
	vm := open(t, podkit.Config{})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p, err := vm.Spawn(ctx, podkit.Command{
		PTY: true, Path: "sh",
		Args: []string{"-ec", `stty raw -echo; printf '>'; cat >/tmp/笔记; echo "$LANG"; cat /tmp/笔记`},
	})
	if err != nil {
		t.Fatal(err)
	}
	var prompt [1]byte
	if _, err := io.ReadFull(p.Stdout, prompt[:]); err != nil || prompt[0] != '>' {
		t.Fatalf("terminal prompt %q: %v", prompt, err)
	}
	const text = "中文编辑测试\r\n"
	if _, err := io.WriteString(p.Stdin, text); err != nil {
		t.Fatal(err)
	}
	p.Stdin.Close()
	exit, err := p.Wait()
	out, stderr := p.Output()
	if err != nil || exit.ExitCode != 0 || string(out) != "C.UTF-8\n"+text {
		t.Fatalf("exit %+v, %v, stdout %q, stderr %q", exit, err, out, stderr)
	}
}
