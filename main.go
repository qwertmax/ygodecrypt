package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"fmt"
	"log"
)

// ENCRYPTION_KEK=hHC8LThG+U6ZelUA5hgRqsugWr+PbcdsBsqcV3/GE9M=

func main() {
	// Your KEK (base64 encoded, 32 bytes when decoded)
	kekBase64 := "hHC8LThG+U6ZelUA5hgRqsugWr+PbcdsBsqcV3/GE9M="

	// The encrypted DEK from project.Settings.EncryptionKey
	encryptedDEK := "uMgFMOeAEKcM6uREo8TTR9lJ5QAgkTJDcbr6kX/X9bb2T89KUDY66tHTSDoM2E0GBeF0yHCv9/nB7arYPKfXQ/IbH0jI6sIOFsVX0qH1oAk3CXmI6cJM4NLY5YI="

	// The encrypted credential you want to decrypt
	// encryptedCredential := "JJRiKTFoW95zf0ALOyRPAJHy55jRns0a2u7LxFANuIkGBa1HAK+uYkXqikHV8RJelowmIUwfoLV1dxIWPVOWc2jglyuovr13bfmW6bwL5sMz+Uc2DMfF4qBo/dA="
	encryptedCredential := "hgZkNJ9NSKzMenohYOH9GZ9aSXTevlV30xu30QL3wKmZh+TFKMVsGX9TJdvUFsYvS07hQd8eRrt93B2thYqOiIhuYqawJuVkWCHjjkB2jVk3tXKzRMtsuaQldrI="

	// Step 1: Decode KEK
	kek, err := base64.StdEncoding.DecodeString(kekBase64)
	if err != nil {
		log.Fatal("Failed to decode KEK:", err)
	}

	// Step 2: Decrypt DEK using KEK
	dekBase64, err := decrypt(kek, encryptedDEK)
	if err != nil {
		log.Fatal("Failed to decrypt DEK:", err)
	}

	dek, err := base64.StdEncoding.DecodeString(dekBase64)
	if err != nil {
		log.Fatal("Failed to decode DEK:", err)
	}

	// Step 3: Decrypt the actual credential using DEK
	plaintext, err := decrypt(dek, encryptedCredential)
	if err != nil {
		log.Fatal("Failed to decrypt credential:", err)
	}

	fmt.Println("Decrypted value:", plaintext)
}

func decrypt(key []byte, ciphertextB64 string) (string, error) {
	if ciphertextB64 == "" {
		return "", nil
	}

	ciphertext, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonceSize := gcm.NonceSize() // 12 bytes
	if len(ciphertext) < nonceSize {
		return "", fmt.Errorf("ciphertext too short")
	}

	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	paddedPlaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}

	// Remove PKCS#7 padding
	plaintext, err := removePadding(paddedPlaintext)
	if err != nil {
		return "", err
	}

	return string(plaintext), nil
}

func removePadding(padded []byte) ([]byte, error) {
	if len(padded) == 0 {
		return padded, nil
	}

	paddingLen := int(padded[len(padded)-1])
	if paddingLen == 0 || paddingLen > 64 || paddingLen > len(padded) {
		return nil, fmt.Errorf("invalid padding")
	}

	// Verify padding bytes
	for i := len(padded) - paddingLen; i < len(padded); i++ {
		if padded[i] != byte(paddingLen) {
			return nil, fmt.Errorf("invalid padding bytes")
		}
	}

	return padded[:len(padded)-paddingLen], nil
}
