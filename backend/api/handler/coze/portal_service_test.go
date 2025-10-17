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

package coze

import (
	"encoding/json"
	"strings"
	"testing"
)

type PortalAccessAuth1 struct {
	Code             int32   `json:"code"`
	Msg              string  `json:"msg"`
	Data             *string `json:"data"`
	TokenType        string  `json:"token_type"`
	AccessToken      string  `json:"access_token"`
	RefreshToken     string  `json:"refresh_token"`
	ExpiresIn        int64   `json:"expires_in"`
	RefreshExpiresIn int64   `json:"refresh_expires_in"`
	ClientId         string  `json:"client_id"`
	Scope            *string `json:"scope"`
}

func TestDeserializePortalToken(t *testing.T) {
	tok := "{\n  \"code\": 200,\n  \"msg\": \"ok\",\n  \"data\": null,\n  \"token_type\": \"bearer\",\n  \"access_token\": \"TRo2QQUMQzJ8WH776AHiTKysaSRKgEgHORVEcTAlqVII7jWlRRKJ0BRuMwI9\",\n  \"refresh_token\": \"27i0DXEKKsQb90MZdW751E5h2Exv2hZtQ3DkjVNbxl38k3P6NYpjuZsyqBdO\",\n  \"expires_in\": 1799,\n  \"refresh_expires_in\": 3599,\n  \"client_id\": \"46a951a73ceecc092fbd381d3ed1a5b1\",\n  \"scope\": \"\"\n}"

	var result PortalAccessAuth1

	err := json.NewDecoder(strings.NewReader(tok)).Decode(&result)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Deserialized token: %+v", result)
}
