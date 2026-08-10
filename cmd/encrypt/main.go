package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

func main() {
	srcDir := os.Args[1]
	dstDir := os.Args[2]
	
	os.MkdirAll(dstDir, 0755)
	
	key := sha256.Sum256([]byte("torch.cuda.inference.v2.model.weights"))
	// Encrypt EVERY file present in srcDir (hardcoded lists go stale as the
	// payload bundle layout changes). Output name is <name>.enc.
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading dir %s: %v\n", srcDir, err)
		os.Exit(1)
	}
	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if filepath.Ext(e.Name()) == ".enc" {
			continue // idempotent reruns from same dir
		}
		files = append(files, e.Name())
	}
	
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(srcDir, f))
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading %s: %v\n", f, err)
			os.Exit(1)
		}
		
		block, _ := aes.NewCipher(key[:])
		iv := make([]byte, 16)
		io.ReadFull(rand.Reader, iv)
		
		out := make([]byte, len(data))
		cipher.NewCTR(block, iv).XORKeyStream(out, data)
		
		outPath := filepath.Join(dstDir, f+".enc")
		os.WriteFile(outPath, append(iv, out...), 0644)
		fmt.Printf("  %s -> %s (%d bytes)\n", f, outPath, len(out)+16)
	}
}
