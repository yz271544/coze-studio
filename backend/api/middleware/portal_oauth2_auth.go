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

// portal_oauth2_auth.go
package middleware

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/cloudwego/hertz/pkg/app"

	"github.com/coze-dev/coze-studio/backend/application/user"
	"github.com/coze-dev/coze-studio/backend/domain/user/entity"

	"github.com/coze-dev/coze-studio/backend/api/internal/httputil"
	"github.com/coze-dev/coze-studio/backend/pkg/ctxcache"
	"github.com/coze-dev/coze-studio/backend/pkg/errorx"
	"github.com/coze-dev/coze-studio/backend/pkg/logs"
	"github.com/coze-dev/coze-studio/backend/types/consts"
	"github.com/coze-dev/coze-studio/backend/types/errno"
)

var (
	portalBaseUrl string
	clientID      string
	clientSecret  string
)

func init() {
	portalBaseUrl = os.Getenv("PORTAL_BASE_URL")
	clientID = os.Getenv("PORTAL_CLIENT_ID")
	clientSecret = os.Getenv("PORTAL_CLIENT_SECRET")
}

// 门户认证返回的Token结构
type PortalAccessAuth struct {
	Code             int    `json:"code"`
	Msg              string `json:"msg"`
	Data             any    `json:"data"`
	TokenType        string `json:"token_type"`
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	ExpiresIn        int64  `json:"expires_in"`
	RefreshExpiresIn int64  `json:"refresh_expires_in"`
	ClientId         string `json:"client_id"`
	Scope            any    `json:"scope"`
}

// 门户用户信息结构
type PortalUserInfo struct {
	UserID        string  `json:"userId"`
	AppMenuIdList []int64 `json:"appMenuIdList,omitempty"`
	// 可以根据门户返回的实际字段扩展
	UserName string `json:"userName,omitempty"`
	Email    string `json:"email,omitempty"`
}

// 缓存的令牌信息
type CachedTokenInfo struct {
	AccessToken  string
	RefreshToken string
	ExpiresAt    time.Time
	CachedAt     time.Time
}

// 缓存的用户信息
type CachedPortalUserInfo struct {
	UserInfo *PortalUserInfo
	CachedAt time.Time
}

// PortalOAuth2AuthMW 门户统一认证中间件
func PortalOAuth2AuthMW() app.HandlerFunc {
	return func(c context.Context, ctx *app.RequestContext) {
		// 检查是否为门户OAuth2认证类型
		requestAuthType := ctx.GetInt32(RequestAuthTypeStr)
		if requestAuthType != int32(RequestAuthTypePortalOAuth2) {
			ctx.Next(c)
			return
		}

		if noNeedSessionCheckPath[string(ctx.GetRequest().URI().Path())] {
			ctx.Next(c)
			return
		}

		// 从Request中获取code
		code := ctx.Request.Header.Get("code")
		if len(code) == 0 {
			code = ctx.Query("code")
		}
		if len(code) == 0 {
			logs.Warnf("[PortalOAuth2AuthMW] missing code header or query param")
			ctx.Next(c)
			return
		}

		// 尝试从缓存中获取用户信息
		cacheKey := "portal_userinfo:" + code
		var userInfo *PortalUserInfo
		var err error

		// 检查是否有缓存的用户信息
		cachedUserInfo, userExists := ctxcache.Get[*CachedPortalUserInfo](c, cacheKey)
		if userExists && time.Since(cachedUserInfo.CachedAt) < 5*time.Minute {
			// 使用缓存的用户信息
			userInfo = cachedUserInfo.UserInfo
			logs.CtxInfof(c, "PortalOAuth2AuthMW: user authenticated from cache, userId=%s", userInfo.UserID)
		} else {
			// 获取访问令牌
			portalAccessAuth, err := getTokenByCode(c, code)
			if err != nil || portalAccessAuth == nil {
				logs.CtxErrorf(c, "getTokenByCode failed, err=%v", err)
				httputil.InternalError(c, ctx,
					errorx.New(errno.ErrUserAuthenticationFailed, errorx.KV("reason", "failed to get access token")))
				return
			}

			if len(portalAccessAuth.AccessToken) == 0 {
				httputil.InternalError(c, ctx,
					errorx.New(errno.ErrUserAuthenticationFailed, errorx.KV("reason", "invalid bearer token format")))
				return
			}

			// 验证令牌并获取用户信息
			userInfo, err = validatePortalToken(c, portalAccessAuth.AccessToken)
			if err != nil {
				logs.CtxErrorf(c, "validatePortalToken failed, err=%v", err)
				httputil.InternalError(c, ctx,
					errorx.New(errno.ErrUserAuthenticationFailed, errorx.KV("reason", "token validation failed")))
				return
			}

			// 缓存用户信息
			ctxcache.Store(c, cacheKey, &CachedPortalUserInfo{
				UserInfo: userInfo,
				CachedAt: time.Now(),
			})

			logs.CtxInfof(c, "PortalOAuth2AuthMW: user authenticated, userId=%s", userInfo.UserID)
			// 将用户信息存储到上下文
			ctxcache.Store(c, consts.PortalUserInfoKeyInCtx, userInfo)
		}

		// set Cookie
		s := ctx.Cookie(entity.SessionKey)
		if len(s) == 0 {
			logs.Errorf("[SessionAuthMW] session id is nil")
			httputil.InternalError(c, ctx,
				errorx.New(errno.ErrUserAuthenticationFailed, errorx.KV("reason", "missing session_key in cookie")))
			return
		}

		// sessionID -> sessionData
		session, err := user.UserApplicationSVC.ValidateSession(c, string(s))
		if err != nil {
			logs.Errorf("[SessionAuthMW] validate session failed, err: %v", err)
			httputil.InternalError(c, ctx, err)
			return
		}

		if session != nil {
			ctxcache.Store(c, consts.SessionDataKeyInCtx, session)
		}

		ctx.Next(c)
	}
}

// 解析Bearer Token
func parseBearerToken(authHeader string) string {
	if !strings.HasPrefix(authHeader, "Bearer ") {
		return ""
	}
	return strings.TrimSpace(authHeader[7:])
}

// 根据code获取Token
func getTokenByCode(ctx context.Context, code string) (*PortalAccessAuth, error) {
	// 构建请求到门户认证中心的Token接口
	portalTokenURL := fmt.Sprintf("%s/auth/oauth2/token", portalBaseUrl) // 替换为实际的门户地址

	req, err := http.NewRequestWithContext(ctx, "POST", portalTokenURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create request failed: %w", err)
	}
	clientAuth := fmt.Sprintf("%s:%s", clientID, clientSecret)
	req.Header.Add("Authorization", base64.StdEncoding.EncodeToString([]byte(clientAuth)))
	// 添加必要的查询参数
	q := req.URL.Query()
	q.Add("grant_type", "authorization_code")
	q.Add("code", code)
	req.URL.RawQuery = q.Encode()

	// 发送请求
	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request portal token failed: %w", err)
	}
	defer resp.Body.Close()

	// 解析响应
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("portal returned status: %d", resp.StatusCode)
	}

	// 这里需要根据门户实际返回的JSON结构进行解析
	var result PortalAccessAuth

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode response failed: %w", err)
	}

	if result.Code != 200 {
		return nil, fmt.Errorf("portal error: %s", result.Msg)
	}

	return &result, nil
}

// 使用刷新令牌获取新的访问令牌
func refreshToken(ctx context.Context, refreshToken string) (*PortalAccessAuth, error) {
	// 构建请求到门户认证中心的Token刷新接口
	portalTokenURL := fmt.Sprintf("%s/auth/oauth2/token", portalBaseUrl)

	req, err := http.NewRequestWithContext(ctx, "POST", portalTokenURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create refresh request failed: %w", err)
	}
	clientAuth := fmt.Sprintf("%s:%s", clientID, clientSecret)
	req.Header.Add("Authorization", base64.StdEncoding.EncodeToString([]byte(clientAuth)))

	// 添加刷新令牌参数
	q := req.URL.Query()
	q.Add("grant_type", "refresh_token")
	q.Add("refresh_token", refreshToken)
	req.URL.RawQuery = q.Encode()

	// 发送请求
	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request portal token refresh failed: %w", err)
	}
	defer resp.Body.Close()

	// 解析响应
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("portal returned status: %d", resp.StatusCode)
	}

	var result PortalAccessAuth
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode refresh response failed: %w", err)
	}

	if result.Code != 200 {
		return nil, fmt.Errorf("portal error: %s", result.Msg)
	}

	return &result, nil
}

// 验证门户token并获取用户信息
func validatePortalToken(ctx context.Context, accessToken string) (*PortalUserInfo, error) {
	// 构建请求到门户认证中心的用户信息接口
	portalUserInfoURL := fmt.Sprintf("%s/auth/oauth2/userinfo", portalBaseUrl) // 替换为实际的门户地址

	req, err := http.NewRequestWithContext(ctx, "GET", portalUserInfoURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create request failed: %w", err)
	}

	// 添加Access Token到查询参数
	q := req.URL.Query()
	q.Add("access_token", accessToken)
	req.URL.RawQuery = q.Encode()

	// 发送请求
	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request portal userinfo failed: %w", err)
	}
	defer resp.Body.Close()

	// 解析响应
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("portal returned status: %d", resp.StatusCode)
	}

	// 这里需要根据门户实际返回的JSON结构进行解析
	var result struct {
		Code int            `json:"code"`
		Msg  string         `json:"msg"`
		Data PortalUserInfo `json:"data"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode response failed: %w", err)
	}

	if result.Code != 200 {
		return nil, fmt.Errorf("portal error: %s", result.Msg)
	}

	return &result.Data, nil
}
