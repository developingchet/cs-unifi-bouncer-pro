package main

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func TestShutdownWaitsForAllDrains(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var workers sync.WaitGroup
	flushed := make(chan struct{})
	workers.Go(func() { <-ctx.Done(); time.Sleep(20 * time.Millisecond); close(flushed) })
	recorder := make(chan struct{})
	go func() { <-flushed; time.Sleep(20 * time.Millisecond); close(recorder) }()
	saved := false
	save := func() error {
		select {
		case <-recorder:
			saved = true
		default:
			t.Error("saved before drain")
		}
		return nil
	}
	if !stopWorkers(cancel, &workers, nil, recorder, save, 5*time.Second, zerolog.Nop()) || !saved {
		t.Fatal("missing final save")
	}
}

func TestShutdownBoundsSave(t *testing.T) {
	var workers sync.WaitGroup
	release := make(chan struct{})
	defer close(release)
	if stopWorkers(func() {}, &workers, nil, nil, func() error { <-release; return nil }, 20*time.Millisecond, zerolog.Nop()) {
		t.Fatal("slow save exceeded deadline")
	}
}
