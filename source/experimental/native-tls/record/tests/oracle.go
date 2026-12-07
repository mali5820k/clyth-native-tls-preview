// SPDX-FileCopyrightText: 2022 Muhammad H. Ali (mali5820k)
// SPDX-License-Identifier: MIT
// Independent, test-only standard-library reference.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"os"
)

func input(path string) []byte {
	b, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	return b
}
func main() {
	block, err := aes.NewCipher(input("key"))
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	result := gcm.Seal(nil, input("iv"), input("plain"), input("aad"))
	if err := os.WriteFile("reference", result, 0600); err != nil {
		panic(err)
	}
}
