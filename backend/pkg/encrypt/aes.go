/*
 * Copyright 2025 coze-dev Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package encrypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
)

// GenerateDeterministicNonce 从密钥和明文生成确定性nonce
func GenerateDeterministicNonce(key []byte, plaintext []byte) []byte {
	// 使用密钥和明文的哈希前12字节作为nonce
	// 这样可以确保相同的密钥和明文总是生成相同的nonce
	hashInput := append(key, plaintext...)
	hash := sha256.Sum256(hashInput)
	return hash[:12] // 取前12字节作为GCM模式的nonce
}

// 注意：使用确定性nonce会降低安全性，特别是GCM模式
// 同一个密钥和明文重复使用相同的nonce可能导致安全问题
func GenerateAESKeyFromCustomString(seed string) []byte {
	// 对自定义字符串做SHA-256哈希，得到32字节结果
	hash := sha256.Sum256([]byte(seed))
	return hash[:] // 直接返回32字节哈希结果作为密钥
}

// AesEncryptDeterministic 使用确定性加密（每次加密相同明文得到相同密文）
func AesEncryptDeterministic(plaintext []byte, key []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	// 使用确定性方法生成nonce（非随机）
	nonce := GenerateDeterministicNonce(key, plaintext)

	// 创建GCM加密器
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	// 加密：输出 = nonce + 密文 + 认证标签
	ciphertext := aesGCM.Seal(nil, nonce, plaintext, nil)
	// 将nonce和密文拼接后转十六进制字符串（方便存储）
	return hex.EncodeToString(append(nonce, ciphertext...)), nil
}

// AesDecryptDeterministic 解密由AesEncryptDeterministic加密的密文
func AesDecryptDeterministic(ciphertextHex string, key []byte) (string, error) {
	// 解码十六进制字符串为字节
	data, err := hex.DecodeString(ciphertextHex)
	if err != nil {
		return "", err
	}

	// 分离nonce（前12字节）和实际密文
	if len(data) < 12 {
		return "", fmt.Errorf("invalid ciphertext")
	}
	nonce := data[:12]
	ciphertext := data[12:]

	// 创建解密器
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	// 解密
	plaintext, err := aesGCM.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

// 保留原来的随机加密函数，但重命名
func AesEncryptRandom(plaintext []byte, key []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	// GCM模式需要一个随机的nonce（12字节推荐）
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	// 创建GCM加密器
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	// 加密：输出 = nonce + 密文 + 认证标签
	ciphertext := aesGCM.Seal(nil, nonce, plaintext, nil)
	// 将nonce和密文拼接后转十六进制字符串（方便存储）
	return hex.EncodeToString(append(nonce, ciphertext...)), nil
}

func EncryptAesAPIKey(apiKey string) string {
	apiKeyAesSeed := os.Getenv("API_KEY_ENCRYPT_SEED")
	aesKey := GenerateAESKeyFromCustomString(apiKeyAesSeed)
	aesEncryptApiKey, err := AesEncryptDeterministic([]byte(apiKey), aesKey)
	if err != nil {
		return ""
	}
	return aesEncryptApiKey
}

func DecryptAesAPIKey(aesEncryptApiKey string) string {
	apiKeyAesSeed := os.Getenv("API_KEY_ENCRYPT_SEED")
	if apiKeyAesSeed == "" {
		return ""
	}
	aesKey := GenerateAESKeyFromCustomString(apiKeyAesSeed)
	apiKey, err := AesDecryptDeterministic(aesEncryptApiKey, aesKey)
	if err != nil {
		return ""
	}
	return apiKey
}
