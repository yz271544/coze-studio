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
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/coze-dev/coze-studio/backend/infra/impl/cache/redis"
	"github.com/coze-dev/coze-studio/backend/infra/impl/idgen"
)

func TestName(t *testing.T) {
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
