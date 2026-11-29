package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// The archive format is OpenSSL's own, so any computer with OpenSSL opens a
// vault without KACU:
//
//	openssl enc -d -aes-256-cbc -pbkdf2 -iter N -md sha256 -in ARCHIVE -out vault.tar
//
// "Salted__", an 8-byte random salt, then AES-256-CBC with PKCS#7 padding;
// key and IV are the 48 bytes PBKDF2-HMAC-SHA256 makes from the password and
// the salt.
const saltMagic = "Salted__"

var errBadPassword = errors.New("wrong password, or the archive is damaged")

func deriveKey(password string, salt []byte, iter int) (key, iv []byte, err error) {
	if iter < 1 {
		return nil, nil, errors.New("iterations must be 1 or more")
	}
	kv, err := pbkdf2.Key(sha256.New, password, salt, iter, 48)
	if err != nil {
		return nil, nil, err
	}
	return kv[:32], kv[32:], nil
}

func encrypt(plain []byte, password string, iter int) ([]byte, error) {
	salt := make([]byte, 8)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key, iv, err := deriveKey(password, salt, iter)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	padded := make([]byte, len(plain)+pad)
	copy(padded, plain)
	for i := len(plain); i < len(padded); i++ {
		padded[i] = byte(pad)
	}
	out := make([]byte, 16+len(padded))
	copy(out, saltMagic)
	copy(out[8:16], salt)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out[16:], padded)
	return out, nil
}

func decrypt(data []byte, password string, iter int) ([]byte, error) {
	if len(data) < 32 || string(data[:8]) != saltMagic || (len(data)-16)%aes.BlockSize != 0 {
		return nil, errors.New("not a KACU archive: no OpenSSL salt header, or a cut-off file")
	}
	key, iv, err := deriveKey(password, data[8:16], iter)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(data)-16)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, data[16:])
	pad := int(plain[len(plain)-1])
	if pad < 1 || pad > aes.BlockSize {
		return nil, errBadPassword
	}
	for _, b := range plain[len(plain)-pad:] {
		if int(b) != pad {
			return nil, errBadPassword
		}
	}
	return plain[:len(plain)-pad], nil
}
