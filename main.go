package main

import (
	"fmt"
	"os"

	"xrayctl/internal/app"
)

func main() {
	if err := app.Run(os.Args[1:], defaultCore); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
