include "../base.thrift"

namespace go portal

// 门户认证返回的Token结构
struct PortalAccessAuth {
    1: i32 code,
    2: string msg,
    3: optional string data,
    4: string token_type,
    5: string access_token,
    6: string refresh_token,
    7: i64 expires_in,
    8: i64 refresh_expires_in,
    9: string client_id,
    10: optional string scope,
}

struct PortalUserInfo {
    1: string userId,
    2: string userName,
    3: string nickName,
    4: string email,
    5: string phonenumber,
}

// 门户用户信息结构
struct PortalUserInfoWithMenus {
    1: PortalUserInfo userInfo,
    2: list<i64> appMenuIdList,
}

// 交换授权码请求
struct ExchangeTokenRequest {
    1: string code (api.query="code"), // 授权码
}

// 刷新令牌请求
struct RefreshTokenRequest {
    1: string refresh_token (api.query="refresh_token"), // 刷新令牌
}

// 刷新令牌响应
struct RefreshTokenResponse {
    1: i32 code,
    2: string msg,
    3: PortalAccessAuth data,
}

// 获取用户信息响应
struct GetUserInfoResponse {
    1: i32 code,
    2: string msg,
    3: PortalUserInfoWithMenus data,
}

// portal oauth2 logout request
struct PortalLogoutRequest {
    1: string access_token
}

// portal oauth2 logout response
struct PortalLogoutResponse {
    1: i32 code,
    2: string msg,
    3: string redirect_url
}


struct AppUserInfo {
    1: required string user_unique_name
}

struct User {
    // Align with the original interface field name
    1: required i64 user_id_str (agw.js_conv="str", api.js_conv="true")
    2: required string name
    3: required string user_unique_name
    4: required string email
    5: required string description
    6: required string avatar_url
    7: optional string screen_name
    8: optional AppUserInfo app_user_info
    9: optional string locale

    10: i64 user_create_time // unix timestamp in seconds
}

struct ExchangeTokenResponse {
    1: required User data

    253: required i32            code
    254: required string         msg
}

// 门户认证服务
service PortalService {
    // 交换授权码获取访问令牌
    ExchangeTokenResponse ExchangeToken(1: ExchangeTokenRequest req) (api.get="/api/oauth2/token"),
    
    // 刷新访问令牌
    RefreshTokenResponse RefreshToken(1: RefreshTokenRequest req) (api.post="/api/oauth2/refresh"),
    
    // 获取用户信息
    GetUserInfoResponse GetUserInfo(1: string access_token) (api.get="/api/oauth2/userinfo"),

    // 注销用户登录
    PortalLogoutResponse Logout(1: PortalLogoutRequest req) (api.get="/api/oauth2/logout"),
}