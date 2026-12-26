package main

import (
	"os"
	"os/signal"
	"syscall"
)

// saveOnStop: this server is stopped or updated.
func saveOnStop() {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGTERM, syscall.SIGINT)
	<-c
	saveStamps()
	os.Exit(0)
}
