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

package dal

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"testing"

	"github.com/coze-dev/coze-studio/backend/infra/impl/cache/redis"
	"github.com/coze-dev/coze-studio/backend/infra/impl/idgen"
)

func TestMd5ForApikey(t *testing.T) {
	cacheCli := redis.New()
	idGenSVC, err := idgen.New(cacheCli)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id, err := idGenSVC.GenID(ctx)
	if err != nil {
		t.Fatal(err)
	}

	hash := sha256.Sum256([]byte(fmt.Sprintf("%d", id)))
	apiKey := "pat_" + hex.EncodeToString(hash[:])

	md5Hash := md5.Sum([]byte(apiKey))
	md5Key := hex.EncodeToString(md5Hash[:])

	fmt.Println("apiKey:", apiKey)
	fmt.Println("md5Key:", md5Key)

	// Output:
	//apiKey: pat_e098498856d18a2f45c76c36f743193b707d792a366eda79e8da127042bba845
	//md5Key: 48ff0b3ef6730ac65625b2b72e02d737
}

// 生成AES-256密钥（32字节），实际使用中应从安全存储（如密钥管理服务）获取
func generateAESKey() ([]byte, error) {
	key := make([]byte, 32) // AES-256需要32字节密钥
	_, err := rand.Read(key)
	if err != nil {
		return nil, err
	}
	return key, nil
}

// 从自定义字符串生成AES-256密钥（32字节）
// 原理：用SHA-256哈希处理字符串，生成固定32字节的密钥
func generateAESKeyFromCustomString(seed string) []byte {
	// 对自定义字符串做SHA-256哈希，得到32字节结果
	hash := sha256.Sum256([]byte(seed))
	return hash[:] // 直接返回32字节哈希结果作为密钥
}

// aesEncrypt 用AES-256-GCM加密数据
func aesEncrypt(plaintext []byte, key []byte) (string, error) {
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
func aesDecrypt(ciphertextHex string, key []byte) (string, error) {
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

func TestAPIKeyEncryptDecrypt(t *testing.T) {
	// 初始化依赖
	cacheCli := redis.New()
	idGenSVC, err := idgen.New(cacheCli)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 生成原始apiKey（逻辑不变）
	id, err := idGenSVC.GenID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte(fmt.Sprintf("%d", id)))
	apiKey := "pat_" + hex.EncodeToString(hash[:])
	fmt.Println("原始apiKey:", apiKey)

	// 生成AES密钥（实际使用中应提前生成并安全存储，不要每次动态生成）
	/*aesKey, err := generateAESKey()
	if err != nil {
		t.Fatal("生成AES密钥失败:", err)
	}
	fmt.Println("AES密钥（十六进制）:", hex.EncodeToString(aesKey))*/

	// 自定义密钥种子（实际项目中应使用更复杂的字符串，并安全存储）
	customSeed := "aes-coze-bonc"
	// 从种子生成AES-256密钥（32字节）
	aesKey := generateAESKeyFromCustomString(customSeed)
	fmt.Println("从自定义字符串生成的AES密钥（十六进制）:", hex.EncodeToString(aesKey))

	// 加密apiKey
	encrypted, err := aesEncrypt([]byte(apiKey), aesKey)
	if err != nil {
		t.Fatal("加密失败:", err)
	}
	fmt.Println("加密后的apiKey:", encrypted)

	// 解密验证
	decrypted, err := aesDecrypt(encrypted, aesKey)
	if err != nil {
		t.Fatal("解密失败:", err)
	}
	fmt.Println("解密后的apiKey:", decrypted)

	// 验证解密结果是否与原始一致
	if decrypted != apiKey {
		t.Error("解密结果与原始apiKey不一致")
	}

	// Output:
	//原始apiKey: pat_0f0258e68db303299e0cb5a6d0efdbf207c8c33d4715702c9d039701f6cf574e
	//从自定义字符串生成的AES密钥（十六进制）: dcd38109e60af712887369f6982144d396ac633151d906520dd8caea76c2cbf0
	//加密后的apiKey: 1e94cc66711792926171f8c8b85268c597db67731d872dbe6e4c09ae89343e4c38ca5f8926e3ef536a71b4eb3877fa7aa962b1475ecae6dedf707b59b282792ec3a9680c9af3264c7708952ea666f0fd01150a44eb6d344b59195650c6fbdc24
	//解密后的apiKey: pat_0f0258e68db303299e0cb5a6d0efdbf207c8c33d4715702c9d039701f6cf574e
}

func TestGenerateAESKeyFor100(t *testing.T) {
	customSeed := "aes-coze-bonc"
	for i := 0; i < 100; i++ {
		aesKey := generateAESKeyFromCustomString(customSeed)
		fmt.Printf("自定义字符串: %s -> AES密钥（十六进制）: %s\n", customSeed, hex.EncodeToString(aesKey))
	}
}
