// The Go program of the AArch64 benchmark (`tests/bench/aarch64_exe.py`): what Go code spends
// its time on, a case each. Built for `linux/arm64`, it runs natively on an arm64 Linux host
// and through the kernel's translator; there is no wasm64 build of a Go program to compare.
//
//	gobench calls | runtime | library
//
// Each case prints one line, `case=<name> ns=<time> check=<value>`, as `bench.c` does: the
// time is measured in the program around the work alone, and `check` is the same everywhere.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

func report(name string, start time.Time, check uint64) {
	fmt.Printf("case=%s ns=%d check=%d\n", name, time.Since(start).Nanoseconds(), check)
}

// --- calls: direct, through an interface, through a closure ---

//go:noinline
func fib(n uint32) uint64 {
	if n < 2 {
		return uint64(n)
	}
	return fib(n-1) + fib(n-2)
}

type op interface{ apply(a, b uint64) uint64 }
type (
	opAdd struct{}
	opXor struct{}
	opMul struct{}
	opSub struct{}
)

//go:noinline
func (opAdd) apply(a, b uint64) uint64 { return a + b }

//go:noinline
func (opXor) apply(a, b uint64) uint64 { return a ^ (b << 1) }

//go:noinline
func (opMul) apply(a, b uint64) uint64 { return a * (b | 1) }

//go:noinline
func (opSub) apply(a, b uint64) uint64 { return a - (b >> 1) }

func caseFib() {
	start := time.Now()
	report("go-fib", start, fib(38))
}

func caseIface() {
	ops := [4]op{opAdd{}, opXor{}, opMul{}, opSub{}}
	acc := uint64(1)
	start := time.Now()
	for i := uint64(0); i < 160000000; i++ {
		acc = ops[i&3].apply(acc, i)
	}
	report("go-iface", start, acc)
}

func caseSort() {
	n := 1 << 20
	v := make([]uint32, n)
	seed := uint32(12345)
	for i := range v {
		seed = seed*1103515245 + 12345
		v[i] = seed >> 1
	}
	start := time.Now()
	sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
	report("go-sort", start, uint64(v[0])+uint64(v[n/2])+uint64(v[n-1]))
}

// --- runtime: the allocator and collector, maps, goroutines ---

type node struct{ left, right *node }

func build(depth int) *node {
	if depth == 0 {
		return &node{}
	}
	return &node{build(depth - 1), build(depth - 1)}
}

func (n *node) count() uint64 {
	if n.left == nil {
		return 1
	}
	return 1 + n.left.count() + n.right.count()
}

// The binary-trees program of the Computer Language Benchmarks Game: short-lived objects.
func caseTrees() {
	start := time.Now()
	long := build(16)
	total := uint64(0)
	for depth := 4; depth <= 16; depth += 4 {
		for i := 0; i < 1<<(18-depth); i++ {
			total += build(depth).count()
		}
	}
	report("go-trees", start, total+long.count())
}

func caseMap() {
	start := time.Now()
	m := make(map[uint64]uint64)
	x := uint64(88172645463325252)
	sum := uint64(0)
	for i := 0; i < 4000000; i++ {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		key := x & 0xfffff
		m[key] += x >> 40
		sum += m[key^1]
	}
	report("go-map", start, sum+uint64(len(m)))
}

// Two goroutines passing a value back and forth: a switch of goroutine per message.
func caseChan() {
	ping, pong := make(chan uint64), make(chan uint64)
	go func() {
		for v := range ping {
			pong <- v + 1
		}
		close(pong)
	}()
	start := time.Now()
	v := uint64(0)
	for i := 0; i < 1000000; i++ {
		ping <- v
		v = <-pong
	}
	close(ping)
	report("go-chan", start, v)
}

// --- library: what a service does with text ---

type record struct {
	ID    int               `json:"id"`
	Name  string            `json:"name"`
	Tags  []string          `json:"tags"`
	Score float64           `json:"score"`
	Attrs map[string]string `json:"attrs"`
}

func caseJSON() {
	records := make([]record, 200)
	for i := range records {
		records[i] = record{
			ID: i, Name: fmt.Sprintf("record-%d", i), Tags: []string{"a", "bb", "ccc"},
			Score: float64(i) * 1.5, Attrs: map[string]string{"k": "v", "n": fmt.Sprint(i)},
		}
	}
	start := time.Now()
	total := uint64(0)
	for round := 0; round < 200; round++ {
		data, err := json.Marshal(records)
		if err != nil {
			panic(err)
		}
		var back []record
		if err := json.Unmarshal(data, &back); err != nil {
			panic(err)
		}
		total += uint64(len(data)) + uint64(back[round].ID)
	}
	report("go-json", start, total)
}

// Searching and counting in bytes, which the standard library does with Advanced SIMD.
func caseText() {
	buf := make([]byte, 1<<20)
	for i := range buf {
		buf[i] = byte('a' + (i*131+(i>>9))%23)
	}
	copy(buf[len(buf)-6:], "needle")
	text := string(buf)
	start := time.Now()
	total := uint64(0)
	for round := 0; round < 64; round++ {
		total += uint64(bytes.Count(buf, []byte{byte('a' + round%23)}))
		total += uint64(strings.Index(text, "needle"))
		total += uint64(bytes.IndexByte(buf, 'z'+1) + 1)
		total += uint64(len(strings.Fields(text[:1<<14])))
	}
	report("go-text", start, total)
}

func main() {
	mode := ""
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	switch mode {
	case "calls":
		caseFib()
		caseIface()
		caseSort()
	case "runtime":
		caseTrees()
		caseMap()
		caseChan()
	case "library":
		caseJSON()
		caseText()
	default:
		fmt.Fprintln(os.Stderr, "usage: gobench calls | runtime | library")
		os.Exit(2)
	}
}
