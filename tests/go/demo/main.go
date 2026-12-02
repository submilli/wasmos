// A program that starts goroutines and a child process: what `go build` produces and the
// kernel then runs (`docs/arch-plan.md` M4-25). The child is the program itself, so the image
// needs nothing but the Go package.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"sync"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "child" {
		fmt.Println("child", os.Args[2])
		return
	}
	var wg sync.WaitGroup
	results := make([]int, 4)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100000; j++ {
				results[i] += j % (i + 2)
			}
		}()
	}
	wg.Wait()
	fmt.Println("goroutines", results)
	out, err := exec.Command(os.Args[0], "child", "ok").CombinedOutput()
	fmt.Printf("child process: %q %v\n", out, err)
}
