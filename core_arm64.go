//go:build !externalcore

package main

import _ "embed"

//go:embed bin/Xray-linux-arm64-v8a.zip
var embeddedArchive []byte

func (a asset) defaultCore() ([]byte, error) { return a.unpack(embeddedArchive) }
