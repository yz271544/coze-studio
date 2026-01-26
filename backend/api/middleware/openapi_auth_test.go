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

package middleware

import (
	"fmt"
	"os"
	"regexp"
	"testing"

	"github.com/coze-dev/coze-studio/backend/pkg/encrypt"
)

func TestCheckApiKey(t *testing.T) {
	os.Setenv("API_KEY_ENCRYPT_SEED", "Crmmw@B!H4g$N&uk")
	apiKey1 := "pat_dd16134c44e5426ae65bf3a15f052d0be52bdec36093272b8e9953d0e2e5a452"
	decryptAesAPIKey := encrypt.EncryptAesAPIKey(apiKey1)
	fmt.Println(decryptAesAPIKey)

}

func TestMatchPath(t *testing.T) {
	path := "/api/common/upload/apply_upload_action"
	
	rule := "/api/common/upload/*"

	if regexp.MustCompile(rule).MatchString(string(path)) {
		fmt.Println("match")
	} else {
		fmt.Println("not match")
	}

}
