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
)

func GenerateAESKeyFromCustomString(seed string) []byte {
	// 对自定义字符串做SHA-256哈希，得到32字节结果
	hash := sha256.Sum256([]byte(seed))
	return hash[:] // 直接返回32字节哈希结果作为密钥
}

func AesEncrypt(plaintext []byte, key []byte) (string, error) {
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

// aesDecrypt 用AES-256-GCM解密密文
func AesDecrypt(ciphertextHex string, key []byte) (string, error) {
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
