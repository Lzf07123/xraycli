//go:build !externalcore

package main

import (
	_ "embed"

	"xrayctl/internal/core"
)

//go:embed bin/Xray-linux-64.zip
var embeddedArchive []byte

func defaultCore(a core.Asset) ([]byte, error) { return a.Unpack(embeddedArchive) }
