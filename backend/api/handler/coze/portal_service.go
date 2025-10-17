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
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/protocol"
	"github.com/coze-dev/coze-studio/backend/api/internal/httputil"
	"github.com/coze-dev/coze-studio/backend/api/model/base"
	"github.com/coze-dev/coze-studio/backend/api/model/passport"
	"github.com/coze-dev/coze-studio/backend/api/model/portal"
	"github.com/coze-dev/coze-studio/backend/application/user"
	"github.com/coze-dev/coze-studio/backend/domain/user/entity"
	"github.com/coze-dev/coze-studio/backend/pkg/ctxcache"
	"github.com/coze-dev/coze-studio/backend/pkg/errorx"
	"github.com/coze-dev/coze-studio/backend/pkg/hertzutil/domain"
	"github.com/coze-dev/coze-studio/backend/pkg/i18n"
	"github.com/coze-dev/coze-studio/backend/pkg/logs"
	"github.com/coze-dev/coze-studio/backend/types/consts"
	"github.com/coze-dev/coze-studio/backend/types/errno"
)

// 门户认证返回的Token结构
type PortalAccessAuth struct {
	Code             int32          `json:"code"`
	Msg              string         `json:"msg"`
	Data             *base.AnyValue `json:"data"`
	TokenType        string         `json:"token_type"`
	AccessToken      string         `json:"access_token"`
	RefreshToken     string         `json:"refresh_token"`
	ExpiresIn        int64          `json:"expires_in"`
	RefreshExpiresIn int64          `json:"refresh_expires_in"`
	ClientId         string         `json:"client_id"`
	Scope            *base.AnyValue `json:"scope"`
}

// 门户用户信息结构
type PortalUserInfo struct {
	UserID      string `json:"userId"`
	UserName    string `json:"userName,omitempty"`
	NickName    string `json:"nickName,omitempty"`
	Email       string `json:"email,omitempty"`
	PhoneNumber string `json:"phonenumber,omitempty"`
}

type PortalUserInfoWithMenus struct {
	UserInfo      PortalUserInfo `json:"userInfo"`
	AppMenuIdList []int64        `json:"appMenuIdList,omitempty"`
}

// ExchangeToken 交换授权码获取访问令牌
func ExchangeToken(ctx context.Context, c *app.RequestContext) {
	// 解析请求参数
	var req portal.ExchangeTokenRequest
	if err := c.BindAndValidate(&req); err != nil {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("reason", err.Error())))
		return
	}

	if req.Code == "" {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("reason", "missing code")))
		return
	}
	// 根据code获取Token
	portalAccessAuth, err := getTokenByCode(ctx, req.Code)
	if err != nil {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("reason", fmt.Sprintf("decode response failed: %v", err))))
		return
	}

	// 验证令牌并获取用户信息
	userInfo, err := validatePortalToken(ctx, portalAccessAuth.AccessToken)
	if err != nil {
		logs.CtxErrorf(ctx, "validatePortalToken failed, err=%v", err)
		httputil.InternalError(ctx, c,
			errorx.New(errno.ErrUserAuthenticationFailed, errorx.KV("reason", "token validation failed")))
		return
	}

	passportReq := passport.PassportWebUniqNameLoginPostRequest{
		UniqName: userInfo.UserName,
		Password: nil,
	}

	var cozeUserInfo *passport.User
	var cozeSessionKey string

	// auto login and register
	passportResp, sessionKey, err := user.UserApplicationSVC.PassportWebUniqNameLoginPost(ctx, &passportReq)
	if err != nil {
		var customErr errorx.StatusError
		if errors.As(err, &customErr) && customErr.Code() == errno.ErrUserInfoNotExistCode {
			logs.CtxWarnf(ctx, "not has user info yet, user=%v, prepare to auto register", userInfo.UserName)
			uniqNameRegReq := passport.NewPassportWebUniqNameRegisterV2PostRequest()
			uniqNameRegReq.UserUniqueName = userInfo.UserName
			uniqNameRegReq.Name = &userInfo.NickName
			uniqNameRegReq.Email = &userInfo.Email
			passportRegResp, sessionKey, err := user.UserApplicationSVC.PassportWebUniqNameRegisterV2(ctx, string(i18n.LocaleZH), uniqNameRegReq)
			if err != nil {
				logs.CtxErrorf(ctx, "auto register user %v failed, err=%v", userInfo.UserName, err)
				httputil.InternalError(ctx, c,
					errorx.New(errno.ErrUserAuthenticationFailed, errorx.KV("reason", "token validation failed")))
				return
			}
			cozeUserInfo = passportRegResp.Data
			cozeSessionKey = sessionKey
		}
	} else {
		cozeUserInfo = passportResp.Data
		cozeSessionKey = sessionKey
	}

	logs.Infof("[PassportWebUniqNameLoginPost] sessionKey: %s", sessionKey)
	// set Cookie
	c.SetCookie(entity.SessionKey,
		cozeSessionKey,
		consts.SessionMaxAgeSecond,
		"/", domain.GetOriginHost(c),
		protocol.CookieSameSiteDefaultMode,
		false, true)

	s := c.Cookie(entity.SessionKey)
	if len(s) == 0 {
		logs.Errorf("[SessionAuthMW] session id is nil")
		httputil.InternalError(ctx, c,
			errorx.New(errno.ErrUserAuthenticationFailed, errorx.KV("reason", "missing session_key in cookie")))
		return
	}
	// save to server
	// sessionID -> sessionData
	session, err := user.UserApplicationSVC.ValidateSession(ctx, string(s))
	if err != nil {
		logs.Errorf("[SessionAuthMW] validate session failed, err: %v", err)
		httputil.InternalError(ctx, c, err)
		return
	}

	if session != nil {
		ctxcache.Store(ctx, consts.SessionDataKeyInCtx, session)
	}

	if cozeUserInfo == nil {
		httputil.InternalError(ctx, c,
			errorx.New(errno.ErrUserResourceNotFound, errorx.KV("reason", "portal login or register failed")))
		return
	}

	appUserInfo := &portal.AppUserInfo{
		UserUniqueName: cozeUserInfo.AppUserInfo.UserUniqueName,
	}

	data := &portal.ExchangeTokenResponse{
		Code: 200,
		Msg:  "ok",
		Data: &portal.User{
			UserIDStr:      cozeUserInfo.UserIDStr,
			Name:           cozeUserInfo.Name,
			UserUniqueName: cozeUserInfo.UserUniqueName,
			Email:          cozeUserInfo.Email,
			Description:    cozeUserInfo.Description,
			AvatarURL:      cozeUserInfo.AvatarURL,
			ScreenName:     cozeUserInfo.ScreenName,
			AppUserInfo:    appUserInfo,
			Locale:         cozeUserInfo.Locale,
			UserCreateTime: cozeUserInfo.UserCreateTime,
		},
	}

	// 返回成功响应
	c.JSON(http.StatusOK, data)
}

// RefreshToken 刷新访问令牌
func RefreshToken(ctx context.Context, c *app.RequestContext) {
	// 解析请求参数
	var req portal.RefreshTokenRequest
	if err := c.BindAndValidate(&req); err != nil {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("reason", err.Error())))
		return
	}

	if req.RefreshToken == "" {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("reason", "missing refresh_token")))
		return
	}

	// 构建请求到门户认证中心的Token刷新接口
	portalTokenURL := fmt.Sprintf("%s/auth/oauth2/token", os.Getenv("PORTAL_BASE_URL"))

	httpReq, err := http.NewRequestWithContext(ctx, "POST", portalTokenURL, nil)
	if err != nil {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("reason", fmt.Sprintf("create refresh request failed: %v", err))))
		return
	}

	clientAuth := fmt.Sprintf("%s:%s", os.Getenv("PORTAL_CLIENT_ID"), os.Getenv("PORTAL_CLIENT_ID"))
	httpReq.Header.Add("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(clientAuth)))

	// 添加刷新令牌参数
	q := httpReq.URL.Query()
	q.Add("grant_type", "refresh_token")
	q.Add("refresh_token", req.RefreshToken)
	httpReq.URL.RawQuery = q.Encode()

	// 发送请求
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("reason", fmt.Sprintf("request portal token refresh failed: %v", err))))
		return
	}
	defer resp.Body.Close()

	// 解析响应
	if resp.StatusCode != http.StatusOK {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("reason", fmt.Sprintf("portal returned status: %d", resp.StatusCode))))
		return
	}

	var result PortalAccessAuth
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("reason", fmt.Sprintf("decode refresh response failed: %v", err))))
		return
	}

	if result.Code != 200 {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("reason", fmt.Sprintf("portal error: %s", result.Msg))))
		return
	}

	// 构造返回数据
	data := &portal.PortalAccessAuth{
		Code:             result.Code,
		Msg:              result.Msg,
		Data:             result.Data,
		TokenType:        result.TokenType,
		AccessToken:      result.AccessToken,
		RefreshToken:     result.RefreshToken,
		ExpiresIn:        result.ExpiresIn,
		RefreshExpiresIn: result.RefreshExpiresIn,
		ClientID:         result.ClientId,
		Scope:            result.Scope,
	}

	// 返回成功响应
	c.JSON(http.StatusOK, &portal.RefreshTokenResponse{
		Code: 200,
		Msg:  "ok",
		Data: data,
	})
}

// GetUserInfo 获取用户信息
func GetUserInfo(ctx context.Context, c *app.RequestContext) {
	// 从Authorization头获取访问令牌
	authHeader := c.GetHeader("Authorization")
	if len(authHeader) == 0 {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserAuthenticationFailed, errorx.KV("reason", "missing Authorization header")))
		return
	}

	accessToken := parseBearerToken(string(authHeader))
	if accessToken == "" {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserAuthenticationFailed, errorx.KV("reason", "invalid bearer token format")))
		return
	}

	// 构建请求到门户认证中心的用户信息接口
	portalUserInfoURL := fmt.Sprintf("%s/auth/oauth2/userinfo", os.Getenv("PORTAL_BASE_URL"))

	httpReq, err := http.NewRequestWithContext(ctx, "GET", portalUserInfoURL, nil)
	if err != nil {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("reason", fmt.Sprintf("create request failed: %v", err))))
		return
	}

	// 添加Access Token到查询参数
	q := httpReq.URL.Query()
	q.Add("access_token", accessToken)
	httpReq.URL.RawQuery = q.Encode()

	// 发送请求
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("reason", fmt.Sprintf("request portal userinfo failed: %v", err))))
		return
	}
	defer resp.Body.Close()

	// 解析响应
	if resp.StatusCode != http.StatusOK {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("reason", fmt.Sprintf("portal returned status: %d", resp.StatusCode))))
		return
	}

	// 解析门户返回的JSON结构
	var result struct {
		Code int                     `json:"code"`
		Msg  string                  `json:"msg"`
		Data PortalUserInfoWithMenus `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("reason", fmt.Sprintf("decode response failed: %v", err))))
		return
	}

	if result.Code != 200 {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("reason", fmt.Sprintf("portal error: %s", result.Msg))))
		return
	}

	// 构造返回数据
	portalUserInfo := &portal.PortalUserInfo{
		UserId:      result.Data.UserInfo.UserID,
		UserName:    result.Data.UserInfo.UserName,
		NickName:    result.Data.UserInfo.NickName,
		Email:       result.Data.UserInfo.Email,
		Phonenumber: result.Data.UserInfo.PhoneNumber,
	}

	data := &portal.PortalUserInfoWithMenus{
		UserInfo:      portalUserInfo,
		AppMenuIdList: result.Data.AppMenuIdList,
	}

	// 返回成功响应
	c.JSON(http.StatusOK, &portal.GetUserInfoResponse{
		Code: 200,
		Msg:  "ok",
		Data: data,
	})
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
	portalTokenURL := fmt.Sprintf("%s/auth/oauth2/token", os.Getenv("PORTAL_BASE_URL")) // 替换为实际的门户地址

	req, err := http.NewRequestWithContext(ctx, "POST", portalTokenURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create request failed: %w", err)
	}
	clientAuth := fmt.Sprintf("%s:%s", os.Getenv("PORTAL_CLIENT_ID"), os.Getenv("PORTAL_CLIENT_ID"))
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

// 验证门户token并获取用户信息
func validatePortalToken(ctx context.Context, accessToken string) (*PortalUserInfo, error) {
	// 构建请求到门户认证中心的用户信息接口
	portalUserInfoURL := fmt.Sprintf("%s/auth/oauth2/userinfo", os.Getenv("PORTAL_BASE_URL")) // 替换为实际的门户地址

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
