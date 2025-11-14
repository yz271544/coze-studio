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
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/protocol"
	"github.com/coze-dev/coze-studio/backend/api/internal/httputil"
	"github.com/coze-dev/coze-studio/backend/api/model/passport"
	"github.com/coze-dev/coze-studio/backend/api/model/portal"
	"github.com/coze-dev/coze-studio/backend/application/user"
	"github.com/coze-dev/coze-studio/backend/domain/user/entity"
	"github.com/coze-dev/coze-studio/backend/pkg/ctxcache"
	"github.com/coze-dev/coze-studio/backend/pkg/errorx"
	"github.com/coze-dev/coze-studio/backend/pkg/hertzutil/domain"
	"github.com/coze-dev/coze-studio/backend/pkg/i18n"
	"github.com/coze-dev/coze-studio/backend/pkg/lang/ternary"
	"github.com/coze-dev/coze-studio/backend/pkg/logs"
	"github.com/coze-dev/coze-studio/backend/types/consts"
	"github.com/coze-dev/coze-studio/backend/types/errno"
)

// 门户认证返回的Token结构
type PortalAccessAuth struct {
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
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("msg", err.Error())))
		return
	}

	logs.Infof("[ExchangeToken] code: %s", req.GetCode())

	if req.Code == "" {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("msg", "code is empty")))
		return
	}
	// 根据code获取Token
	portalAccessAuth, err := getTokenByCode(ctx, req.Code)
	if err != nil {
		logs.CtxErrorf(ctx, "getTokenByCode failed, err=%v", err)
		httputil.InternalError(ctx, c, errorx.New(errno.ErrInternalErrorCode, errorx.KV("msg", err.Error())))
		return
	}
	logs.Infof("get token by code from portal: %s", portalAccessAuth.AccessToken)
	// 验证令牌并获取用户信息
	userInfo, err := validatePortalToken(ctx, portalAccessAuth.AccessToken)
	if err != nil {
		logs.CtxErrorf(ctx, "validatePortalToken failed, err=%v", err)
		httputil.InternalError(ctx, c,
			errorx.New(errno.ErrUserAuthenticationFailed, errorx.KV("reason", "token validation failed, "+err.Error())))
		return
	}

	logs.Infof("userInfo: %v, menus: %v", userInfo.UserInfo, userInfo.AppMenuIdList)

	passportReq := passport.PassportWebUniqNameLoginPostRequest{
		UniqName: userInfo.UserInfo.UserName,
		Password: nil,
	}

	var cozeUserInfo *passport.User
	var cozeSessionKey string

	// auto login and register
	passportResp, sessionKey, err := user.UserApplicationSVC.PassportWebUniqNameLoginPost(ctx, &passportReq)
	if err != nil {
		var customErr errorx.StatusError
		if errors.As(err, &customErr) && customErr.Code() == errno.ErrUserInfoNotExistCode {
			logs.CtxWarnf(ctx, "not has user info yet, user=%v, prepare to auto register", userInfo.UserInfo.UserName)
			uniqNameRegReq := passport.NewPassportWebUniqNameRegisterV2PostRequest()
			uniqNameRegReq.UserUniqueName = userInfo.UserInfo.UserName
			uniqNameRegReq.Name = &userInfo.UserInfo.NickName
			uniqNameRegReq.Email = &userInfo.UserInfo.Email
			passportRegResp, sessionKey, err := user.UserApplicationSVC.PassportWebUniqNameRegisterV2(ctx, string(i18n.LocaleZH), uniqNameRegReq)
			if err != nil {
				logs.CtxErrorf(ctx, "auto register user %v failed, err=%v", userInfo.UserInfo.UserName, err)
				httputil.InternalError(ctx, c,
					errorx.New(errno.ErrUserAuthenticationFailed, errorx.KV("reason", "auto register user failed: "+err.Error())))
				return
			}
			cozeUserInfo = passportRegResp.Data
			cozeSessionKey = sessionKey
		}
	} else {
		cozeUserInfo = passportResp.Data
		cozeSessionKey = sessionKey
		logs.Infof("[PassportWebUniqNameLoginPost] uniqName: %s", cozeUserInfo.GetUserUniqueName())
	}

	logs.Infof("[PassportWebUniqNameLoginPost] sessionKey: %s", sessionKey)
	debugDomain := os.Getenv("COZE_DEBUG_DOMAIN")
	setDomain := ternary.IFElse(debugDomain != "", debugDomain, domain.GetOriginHost(c))
	logs.Infof("setCookie setDomain: %s, cozeSessionKey: %s", setDomain, cozeSessionKey)

	sameSiteOpt := os.Getenv("SAME_SITE_OPTION")
	cookieSameSite := protocol.CookieSameSiteDefaultMode
	switch sameSiteOpt {
	case "0":
		cookieSameSite = protocol.CookieSameSiteDisabled
	case "1":
		cookieSameSite = protocol.CookieSameSiteDefaultMode
	case "2":
		cookieSameSite = protocol.CookieSameSiteLaxMode
	case "3":
		cookieSameSite = protocol.CookieSameSiteStrictMode
	case "4":
		cookieSameSite = protocol.CookieSameSiteNoneMode
	default:
		cookieSameSite = protocol.CookieSameSiteDefaultMode
	}

	// set Cookie
	c.SetCookie(entity.SessionKey,
		cozeSessionKey,
		consts.SessionMaxAgeSecond,
		"/", setDomain,
		cookieSameSite,
		false, true)

	if cozeUserInfo == nil {
		httputil.InternalError(ctx, c,
			errorx.New(errno.ErrUserResourceNotFound, errorx.KV("reason", "portal login or register failed")))
		return
	}

	accessToken := portalAccessAuth.AccessToken
	if accessToken != "" {
		// 缓存门户访问令牌与Coze会话的映射关系
		userAccessTokenKey := fmt.Sprintf("%s%s", consts.PortalAccessTokenPrefix, accessToken)
		accessTokenToSessionKey := fmt.Sprintf("%s:%s", cozeUserInfo.UserIDStr, cozeSessionKey)
		logs.Infof(", set portal access token cache, key=%s, value=%s, ttl=%v", userAccessTokenKey, accessTokenToSessionKey, portalAccessAuth.ExpiresIn)
		err = user.UserApplicationSVC.SetCacheUserPortalAccessToken(ctx, userAccessTokenKey, accessTokenToSessionKey, time.Duration(portalAccessAuth.ExpiresIn)*time.Second)
		if err != nil {
			logs.CtxErrorf(ctx, "SetCacheUserPortalAccessToken failed, err=%v", err)
		}

		// 缓存Coze用户ID与门户访问令牌的映射关系
		sessionKeyUserIdKey := fmt.Sprintf("%s%d", consts.PortalSessionKeyPrefix, cozeUserInfo.UserIDStr)
		logs.Infof(", set portal access token cache, key=%s, value=%s, ttl=%v", sessionKeyUserIdKey, accessToken, portalAccessAuth.ExpiresIn)
		err = user.UserApplicationSVC.SetCacheUserPortalAccessToken(ctx, sessionKeyUserIdKey, accessToken, time.Duration(portalAccessAuth.ExpiresIn)*time.Second)
		if err != nil {
			logs.CtxErrorf(ctx, "SetCacheUserPortalAccessToken failed, err=%v", err)
		}
	} else {
		logs.Warnf("accessToken is none")
	}

	appUserInfo := &portal.AppUserInfo{
		UserUniqueName: cozeUserInfo.AppUserInfo.UserUniqueName,
	}

	data := &portal.ExchangeTokenResponse{
		Code: 0,
		Msg:  "",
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
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("msg", err.Error())))
		return
	}

	if req.RefreshToken == "" {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrUserInvalidParamCode, errorx.KV("msg", "missing refresh_token")))
		return
	}

	portalBaseUrl := os.Getenv("PORTAL_BASE_URL")
	portalTokenPath := os.Getenv("PORTAL_TOKEN_PATH")
	if portalBaseUrl == "" || portalTokenPath == "" {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrInternalErrorCode, errorx.KV("msg", "portal base url or token path is not configured")))
	}
	// 构建请求到门户认证中心的Token刷新接口
	portalTokenURL := fmt.Sprintf("%s%s", portalBaseUrl, portalTokenPath)

	httpReq, err := http.NewRequestWithContext(ctx, "POST", portalTokenURL, nil)
	if err != nil {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrInternalErrorCode, errorx.KV("msg", fmt.Sprintf("create refresh request failed: %v", err))))
		return
	}

	clientAuth := fmt.Sprintf("%s:%s", os.Getenv("PORTAL_CLIENT_ID"), os.Getenv("PORTAL_CLIENT_SECRET"))
	clientInfo := base64.StdEncoding.EncodeToString([]byte(clientAuth))
	logs.CtxInfof(ctx, "ClientInfo: %s", clientInfo)
	httpReq.Header.Add("Authorization", "Basic "+clientInfo)

	// 添加刷新令牌参数
	q := httpReq.URL.Query()
	q.Add("grant_type", "refresh_token")
	q.Add("refresh_token", req.RefreshToken)
	httpReq.URL.RawQuery = q.Encode()

	// 发送请求
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrInternalErrorCode, errorx.KV("msg", fmt.Sprintf("request portal token refresh failed: %v", err))))
		return
	}
	defer resp.Body.Close()

	// 解析响应
	if resp.StatusCode != http.StatusOK {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrInternalErrorCode, errorx.KV("msg", fmt.Sprintf("portal returned status: %d", resp.StatusCode))))
		return
	}

	var result PortalAccessAuth
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrInternalErrorCode, errorx.KV("msg", fmt.Sprintf("decode refresh response failed: %v", err))))
		return
	}

	if result.Code != 200 {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrInternalErrorCode, errorx.KV("msg", fmt.Sprintf("portal error: %s", result.Msg))))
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

	portalBaseUrl := os.Getenv("PORTAL_BASE_URL")
	portalUserInfoPath := os.Getenv("PORTAL_USERINFO_PATH")
	if portalBaseUrl == "" || portalUserInfoPath == "" {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrInternalErrorCode, errorx.KV("msg", "portal base url or userinfo path is not configured")))
	}
	// 构建请求到门户认证中心的用户信息接口
	portalUserInfoURL := fmt.Sprintf("%s%s", portalBaseUrl, portalUserInfoPath)

	httpReq, err := http.NewRequestWithContext(ctx, "GET", portalUserInfoURL, nil)
	if err != nil {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrInternalErrorCode, errorx.KV("msg", fmt.Sprintf("create request failed: %v", err))))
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
		httputil.InternalError(ctx, c, errorx.New(errno.ErrInternalErrorCode, errorx.KV("msg", fmt.Sprintf("request portal userinfo failed: %v", err))))
		return
	}
	defer resp.Body.Close()

	// 解析响应
	if resp.StatusCode != http.StatusOK {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrInternalErrorCode, errorx.KV("msg", fmt.Sprintf("portal returned status: %d", resp.StatusCode))))
		return
	}

	// 解析门户返回的JSON结构
	var result struct {
		Code int                     `json:"code"`
		Msg  string                  `json:"msg"`
		Data PortalUserInfoWithMenus `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrInternalErrorCode, errorx.KV("msg", fmt.Sprintf("decode response failed: %v", err))))
		return
	}

	if result.Code != 200 {
		httputil.InternalError(ctx, c, errorx.New(errno.ErrInternalErrorCode, errorx.KV("msg", fmt.Sprintf("portal error: %s", result.Msg))))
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
	portalBaseUrl := os.Getenv("PORTAL_BASE_URL")
	portalTokenPath := os.Getenv("PORTAL_TOKEN_PATH")
	if portalBaseUrl == "" || portalTokenPath == "" {
		return nil, fmt.Errorf("portal base url or token path is not configured")
	}
	portalTokenURL := fmt.Sprintf("%s%s", portalBaseUrl, portalTokenPath)

	req, err := http.NewRequestWithContext(ctx, "POST", portalTokenURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create request failed: %w", err)
	}
	portalClientId := os.Getenv("PORTAL_CLIENT_ID")
	portalClientSecret := os.Getenv("PORTAL_CLIENT_SECRET")
	logs.CtxDebugf(ctx, "get portal token url: %s, portal_client_id: %s, portal_client_secret: %s", portalTokenURL, portalClientId, portalClientSecret)
	clientAuth := fmt.Sprintf("%s:%s", portalClientId, portalClientSecret)
	logs.CtxDebugf(ctx, "get portal clientAuth: %s", clientAuth)
	clientInfo := base64.StdEncoding.EncodeToString([]byte(clientAuth))
	logs.CtxDebugf(ctx, "ClientInfo: %s", clientInfo)
	req.Header.Add("Authorization", "Basic "+clientInfo)
	// 添加必要的查询参数
	q := req.URL.Query()
	q.Add("grant_type", "authorization_code")
	q.Add("code", code)
	req.URL.RawQuery = q.Encode()

	// 发送请求
	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		logs.CtxErrorf(ctx, "request portal token failed:, err=%v", err)
		return nil, fmt.Errorf("request portal token failed: %w", err)
	}
	defer func(Body io.ReadCloser) {
		err := Body.Close()
		if err != nil {
			logs.CtxErrorf(ctx, "close response body failed:, err=%v", err)
		}
	}(resp.Body)

	// 解析响应
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("portal returned status: %d", resp.StatusCode)
	}
	logs.CtxDebugf(ctx, "request portal token success, status code=%v", resp.StatusCode)

	// 这里需要根据门户实际返回的JSON结构进行解析
	var result PortalAccessAuth

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode response failed: %w", err)
	}

	if result.Code != 200 {
		return nil, fmt.Errorf("portal error: %s", result.Msg)
	}

	logs.CtxDebugf(ctx, "request portal accessToken: %v", result.AccessToken)

	return &result, nil
}

// 验证门户token并获取用户信息
func validatePortalToken(ctx context.Context, accessToken string) (*PortalUserInfoWithMenus, error) {
	// 构建请求到门户认证中心的用户信息接口
	portalBaseUrl := os.Getenv("PORTAL_BASE_URL")
	portalUserInfoPath := os.Getenv("PORTAL_USERINFO_PATH")
	if portalBaseUrl == "" || portalUserInfoPath == "" {
		return nil, fmt.Errorf("portal base url or userinfo path is not configured")
	}
	portalUserInfoURL := fmt.Sprintf("%s%s", portalBaseUrl, portalUserInfoPath) // 替换为实际的门户地址

	req, err := http.NewRequestWithContext(ctx, "GET", portalUserInfoURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create request failed: %w", err)
	}

	// 添加Access Token到查询参数
	q := req.URL.Query()
	q.Add("access_token", accessToken)
	req.URL.RawQuery = q.Encode()
	logs.CtxDebugf(ctx, "get portal userinfo: %s, accessToken: %s", portalUserInfoURL, accessToken)
	// 发送请求
	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request portal userinfo failed: %w", err)
	}
	defer func(Body io.ReadCloser) {
		err := Body.Close()
		if err != nil {

		}
	}(resp.Body)

	// 解析响应
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("portal returned status: %d", resp.StatusCode)
	}

	// 这里需要根据门户实际返回的JSON结构进行解析
	var result struct {
		Code int                     `json:"code"`
		Msg  string                  `json:"msg"`
		Data PortalUserInfoWithMenus `json:"data"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode response failed: %w", err)
	}

	if result.Code != 200 {
		return nil, fmt.Errorf("portal error: %s", result.Msg)
	}

	return &result.Data, nil
}

// Logout from portal oauth2
// @router /api/oauth2/logout [GET]
func Logout(ctx context.Context, c *app.RequestContext) {
	var err error
	var req portal.PortalLogoutRequest
	err = c.BindAndValidate(&req)
	if err != nil {
		c.String(http.StatusBadRequest, err.Error())
		return
	}

	// logout portal
	userAccessTokenKey := fmt.Sprintf("%s%s", consts.PortalAccessTokenPrefix, req.AccessToken)
	logs.Infof("logout portal, accessTokenKey=%s", userAccessTokenKey)
	accessTokenToSessionKey, err := user.UserApplicationSVC.GetCachedUserPortalAccessToken(ctx, userAccessTokenKey)
	if err != nil {
		logs.CtxErrorf(ctx, "GetCachedUserPortalAccessToken failed, err=%v", err)
	}

	if accessTokenToSessionKey != "" {
		accessTokenToSessionKeySplitArr := strings.Split(accessTokenToSessionKey, ":")
		if len(accessTokenToSessionKeySplitArr) == 2 {
			userId := accessTokenToSessionKeySplitArr[0]
			cozeSessionKey := accessTokenToSessionKeySplitArr[1]
			logs.Infof("logout portal, userId=%s, cozeSessionKey=%s", userId, cozeSessionKey)
			portalLogoutGet(ctx, req.AccessToken)
			// delete cache
			err = user.UserApplicationSVC.DeleteCachedUserPortalAccessToken(ctx, userAccessTokenKey)
			if err != nil {
				logs.CtxErrorf(ctx, "DeleteCacheUserPortalAccessToken failed, err=%v", err)
			}

			// Validate the session and put it into context for logout
			session, exist, err := user.UserApplicationSVC.DomainSVC.ValidateSession(ctx, cozeSessionKey)
			if err != nil {
				logs.CtxErrorf(ctx, "ValidateSession failed, err=%v", err)
				internalServerErrorResponse(ctx, c, err)
				return
			}

			if !exist {
				logs.CtxWarnf(ctx, "Session not exist for key: %s", cozeSessionKey)
				httputil.InternalError(ctx, c,
					errorx.New(errno.ErrInternalErrorCode, errorx.KV("msg", fmt.Sprintf("%s: %s", "Session not exist, for access_token", userAccessTokenKey))))
			} else {
				// Put session into context so PassportWebLogoutGet can access it
				logs.Debugf("Put session into context, userId: %d, locale: %s, create_at: %v, expire_at: %v", session.UserID, session.Locale, session.CreatedAt, session.ExpiresAt)
				ctxcache.Store(ctx, consts.SessionDataKeyInCtx, session)
			}
		}
	}

	// logout coze session
	logoutReq := new(passport.PassportWebLogoutGetRequest)
	logoutResp, err := user.UserApplicationSVC.PassportWebLogoutGet(ctx, logoutReq)
	if err != nil {
		internalServerErrorResponse(ctx, c, err)
		return
	}

	resp := new(portal.PortalLogoutResponse)
	resp.Code = logoutResp.Code
	resp.Msg = logoutResp.Msg
	resp.RedirectURL = logoutResp.RedirectURL

	c.JSON(http.StatusOK, resp)
}
