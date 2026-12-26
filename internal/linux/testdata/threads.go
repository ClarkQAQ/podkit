// Linux guest for TestGuestThreads.
package main

import (
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// Both processes wait at the same virtual address in separate address spaces.
var gate uint32

func futex(op, value uintptr) uintptr {
	for {
		n, _, err := syscall.Syscall6(syscall.SYS_FUTEX, uintptr(unsafe.Pointer(&gate)), op, value, 0, 0, 0)
		if err == syscall.EINTR {
			continue
		}
		if err != 0 {
			panic(err)
		}
		return n
	}
}

func main() {
	const waitPrivate, wakePrivate = 128, 129
	pid := syscall.Getpid()
	// Exercise the guest signal frame even when Go's preemption timer
	// does not happen to fire during startup.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGUSR1)
	if err := syscall.Kill(pid, syscall.SIGUSR1); err != nil {
		panic(err)
	}
	if <-signals != syscall.SIGUSR1 {
		panic("unexpected signal")
	}
	signal.Stop(signals)
	var ids [2]int
	var ready, done sync.WaitGroup
	var mu sync.Mutex
	var total int
	var counter atomic.Uint64
	start := make(chan struct{})
	ready.Add(len(ids))
	for i := range ids {
		done.Go(func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			ids[i] = syscall.Gettid()
			ready.Done()
			if i == 0 {
				if futex(waitPrivate, 0) != 0 {
					panic("unexpected futex wait result")
				}
			} else {
				<-start
				for futex(wakePrivate, 1) == 0 {
					time.Sleep(time.Millisecond)
				}
			}
			for j := range 100 {
				counter.Add(1)
				mu.Lock()
				n := total
				if j == 0 {
					before := time.Now()
					time.Sleep(2 * time.Millisecond)
					if time.Since(before) < 2*time.Millisecond {
						panic("early timer")
					}
				}
				total = n + 1
				mu.Unlock()
			}
			if syscall.Getpid() != pid || syscall.Gettid() != ids[i] {
				panic("thread identity changed")
			}
		})
	}
	ready.Wait()
	if ids[0] == ids[1] || ids[0] <= 0 || ids[1] <= 0 {
		panic("invalid thread IDs")
	}
	fmt.Println("ready", pid)
	var token [1]byte
	if _, err := os.Stdin.Read(token[:]); err != nil || token[0] != '+' {
		panic("missing start token")
	}
	close(start)
	done.Wait()
	fmt.Println(total, counter.Load())
}
