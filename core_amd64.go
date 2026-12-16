//go:build !externalcore

package main

import _ "embed"

//go:embed bin/Xray-linux-64.zip
var embeddedArchive []byte

func (a asset) defaultCore() ([]byte, error) { return a.unpack(embeddedArchive) }
