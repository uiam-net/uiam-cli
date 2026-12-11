package cli

import (
	"context"
	"fmt"

	uiam "github.com/uiam-net/uiam-sdk-go"
	"github.com/uiam-net/uiam-sdk-go/account"
	"github.com/uiam-net/uiam-sdk-go/authentication"

	"github.com/spf13/cobra"
)

func newAuthCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "auth", Short: "认证与令牌"}
	cmd.AddCommand(newLoginCmd(), newRefreshCmd(), newVerifyMfaCmd(), newSelectTenantCmd(),
		newLogoutCmd(), newLogoutAllCmd())
	return cmd
}

// emitAuthResult 登录类结果统一出口（P1：登录中间态不再当作成功）——
// 拿到完整令牌 → stdout JSON + 退出码 0；待 MFA/租户/空间选择 → 可续接
// JSON（标志位、候选项与续接凭据原样保留）+ 退出码 1。续接命令：
// auth verify-mfa / auth select-tenant（两棵树同构）。
func emitAuthResult(resp *authentication.LoginResponse) error {
	if resp.RequiresMfa || resp.RequiresTenantSelection || resp.RequiresSpaceSelection {
		return semanticFail(resp)
	}
	return emit(resp)
}

// ---- 认证命令的受众入口（登录/续接类无令牌：只用自己的输入，不读机器凭证）----

func authLogin(ctx context.Context, req *authentication.LoginRequest) (*authentication.LoginResponse, error) {
	if active == User {
		c, err := newUserClient(ctx, "")
		if err != nil {
			return nil, err
		}
		return c.Authentication.Login(ctx, req)
	}
	c, err := newAdminSession(ctx, "")
	if err != nil {
		return nil, err
	}
	return c.Authentication.Login(ctx, req)
}

func authRefresh(ctx context.Context, refreshToken string) (*authentication.LoginResponse, error) {
	if active == User {
		c, err := newUserClient(ctx, "")
		if err != nil {
			return nil, err
		}
		return c.Authentication.Refresh(ctx, refreshToken)
	}
	c, err := newAdminSession(ctx, "")
	if err != nil {
		return nil, err
	}
	return c.Authentication.Refresh(ctx, refreshToken)
}

func authVerifyMFA(ctx context.Context, req *authentication.MfaVerifyRequest) (*authentication.LoginResponse, error) {
	if active == User {
		c, err := newUserClient(ctx, "")
		if err != nil {
			return nil, err
		}
		return c.Authentication.VerifyMFA(ctx, req)
	}
	c, err := newAdminSession(ctx, "")
	if err != nil {
		return nil, err
	}
	return c.Authentication.VerifyMFA(ctx, req)
}

func authSelectTenant(ctx context.Context, req *authentication.SelectTenantRequest) (*authentication.LoginResponse, error) {
	if active == User {
		c, err := newUserClient(ctx, "")
		if err != nil {
			return nil, err
		}
		return c.Authentication.SelectTenant(ctx, req)
	}
	c, err := newAdminSession(ctx, "")
	if err != nil {
		return nil, err
	}
	return c.Authentication.SelectTenant(ctx, req)
}

// newLoginCmd 登录：待 MFA/租户/空间 → 退出码 1 + 可续接 JSON。
func newLoginCmd() *cobra.Command {
	var identifier, password, tenantCode string
	cmd := &cobra.Command{
		Use:   "login",
		Short: "密码登录（/v1/login；完整令牌退出码 0，待续接退出码 1 并携带续接凭据）",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := authLogin(cmd.Context(), &authentication.LoginRequest{
				Identifier: identifier, Password: password, TenantCode: tenantCode,
			})
			if err != nil {
				return fmt.Errorf("login: %w", err)
			}
			return emitAuthResult(resp)
		},
	}
	cmd.Flags().StringVar(&identifier, "identifier", "", "用户名/邮箱/手机号（必填）")
	cmd.Flags().StringVar(&password, "password", "", "密码（必填）")
	cmd.Flags().StringVar(&tenantCode, "tenant-code", "", "租户 code（可选）")
	_ = cmd.MarkFlagRequired("identifier")
	_ = cmd.MarkFlagRequired("password")
	return cmd
}

// newVerifyMfaCmd 登录 MFA 续接（两棵树同构）。
func newVerifyMfaCmd() *cobra.Command {
	var mfaToken, code string
	cmd := &cobra.Command{
		Use:   "verify-mfa",
		Short: "MFA 续接（接 login 退出码 1 的 mfa_token；成功换回完整令牌）",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := authVerifyMFA(cmd.Context(), &authentication.MfaVerifyRequest{
				MfaToken: mfaToken, Code: code,
			})
			if err != nil {
				return fmt.Errorf("auth verify-mfa: %w", err)
			}
			return emitAuthResult(resp)
		},
	}
	cmd.Flags().StringVar(&mfaToken, "mfa-token", "", "login 待定态返回的 mfa_token（必填）")
	cmd.Flags().StringVar(&code, "code", "", "验证码（必填）")
	_ = cmd.MarkFlagRequired("mfa-token")
	_ = cmd.MarkFlagRequired("code")
	return cmd
}

// newSelectTenantCmd 登录期租户/空间选择续接（两棵树同构）。
// 服务端契约（POST /v1/login/select-tenant）：selection-token 免密路径必带
// identifier；缺 selection-token 的完整重登路径 identifier+password 缺一不可。
// 参数面先行校验（零请求即参数错 exit 2），live 独立验收实证过缺 identifier
// 打到服务端才得 400 validation_error 的漂移。
func newSelectTenantCmd() *cobra.Command {
	var tenantCode, spaceCode, selectionToken, identifier, password string
	cmd := &cobra.Command{
		Use:   "select-tenant",
		Short: "租户/空间选择续接（接 login 退出码 1 的 selection_token；重签完整令牌）",
		RunE: func(cmd *cobra.Command, args []string) error {
			switch {
			case selectionToken != "" && identifier == "":
				return fmt.Errorf("auth select-tenant: --selection-token 续接路径必须携带 --identifier（服务端校验，2026-12-11 契约对齐）")
			case selectionToken == "" && identifier == "":
				return fmt.Errorf("auth select-tenant: 缺少 --selection-token 时走完整重登路径，必须携带 --identifier 与 --password")
			case selectionToken == "" && password == "":
				return fmt.Errorf("auth select-tenant: 缺少 --selection-token 时走完整重登路径，必须携带 --identifier 与 --password")
			}
			resp, err := authSelectTenant(cmd.Context(), &authentication.SelectTenantRequest{
				TenantCode: tenantCode, SpaceCode: spaceCode,
				SelectionToken: selectionToken, Identifier: identifier, Password: password,
			})
			if err != nil {
				return fmt.Errorf("auth select-tenant: %w", err)
			}
			return emitAuthResult(resp)
		},
	}
	cmd.Flags().StringVar(&tenantCode, "tenant-code", "", "目标租户 code（必填）")
	cmd.Flags().StringVar(&spaceCode, "space-code", "", "目标空间 code（可选）")
	cmd.Flags().StringVar(&selectionToken, "selection-token", "", "login 待定态返回的 selection_token（免密路径）")
	cmd.Flags().StringVar(&identifier, "identifier", "", "用户名/邮箱/手机号（必填：selection-token 与重登两路径服务端均校验）")
	cmd.Flags().StringVar(&password, "password", "", "重登路径密码（缺 selection-token 时必填）")
	_ = cmd.MarkFlagRequired("tenant-code")
	return cmd
}

// newMachineTokenCmd 管理树专属：client_credentials 机器令牌（P1：只用
// 自身参数换发一次，不读环境凭证、不落 TokenStorage）。
func newMachineTokenCmd() *cobra.Command {
	var clientID, clientSecret, scope string
	cmd := &cobra.Command{
		Use:   "machine-token",
		Short: "client_credentials 机器令牌（Basic 认证；令牌只打 stdout）",
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newAdminSession(cmd.Context(), "")
			if err != nil {
				return err
			}
			resp, err := c.Authentication.OIDC.ClientCredentials(cmd.Context(), &authentication.ClientCredentialsRequest{
				ClientID: clientID, ClientSecret: clientSecret, Scope: scope,
			})
			if err != nil {
				return fmt.Errorf("machine token: %w", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&clientID, "client-id", "", "应用 client_id（必填）")
	cmd.Flags().StringVar(&clientSecret, "client-secret", "", "应用密钥（必填）")
	cmd.Flags().StringVar(&scope, "scope", "", "scope（缺省 openid）")
	_ = cmd.MarkFlagRequired("client-id")
	_ = cmd.MarkFlagRequired("client-secret")
	return cmd
}

// newMeCmd 用户 CLI 专属：GET /v1/auth/me（当前登录者身份快照）。
func newMeCmd() *cobra.Command {
	var token string
	cmd := &cobra.Command{
		Use:   "me",
		Short: "我是谁（当前会话的用户身份快照）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "auth me"); err != nil {
				return err
			}
			c, err := newUserClient(cmd.Context(), token)
			if err != nil {
				return err
			}
			resp, err := c.Authentication.Me(cmd.Context())
			if err != nil {
				return fmtError("auth me", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "会话令牌（必填）")
	_ = cmd.MarkFlagRequired("token")
	return cmd
}

// newSwitchContextCmd 用户 CLI 专属：重签空间上下文令牌。
func newSwitchContextCmd() *cobra.Command {
	var token, tenantID, spaceID string
	cmd := &cobra.Command{
		Use:   "switch-context",
		Short: "切换租户/空间上下文并重签令牌（tier/space_code 进入 claims）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "switch-context"); err != nil {
				return err
			}
			c, err := newUserClient(cmd.Context(), token, "X-Space-Id", spaceID)
			if err != nil {
				return err
			}
			resp, err := c.Context.Switch(cmd.Context(), &account.SwitchContextRequest{
				TenantID: tenantID, SpaceID: spaceID,
			})
			if err != nil {
				return fmt.Errorf("switch context: %w", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "当前会话令牌（必填）")
	cmd.Flags().StringVar(&tenantID, "tenant-id", "", "目标租户 uuid（必填）")
	cmd.Flags().StringVar(&spaceID, "space-id", "", "目标空间 uuid（必填）")
	_ = cmd.MarkFlagRequired("tenant-id")
	_ = cmd.MarkFlagRequired("space-id")
	return cmd
}

// newRefreshCmd 刷新令牌（refresh_token 轮换出新 access_token）。
func newRefreshCmd() *cobra.Command {
	var refreshToken string
	cmd := &cobra.Command{
		Use:   "refresh",
		Short: "刷新令牌（refresh_token 轮换出新 access_token）",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := authRefresh(cmd.Context(), refreshToken)
			if err != nil {
				return fmtError("auth refresh", err)
			}
			return emitAuthResult(resp)
		},
	}
	cmd.Flags().StringVar(&refreshToken, "refresh-token", "", "refresh token（必填）")
	_ = cmd.MarkFlagRequired("refresh-token")
	return cmd
}

// newLogoutCmd 登出当前会话（两棵树同构，受众入口不同）。
func newLogoutCmd() *cobra.Command {
	var token string
	cmd := &cobra.Command{
		Use:   "logout",
		Short: "登出当前会话（令牌即刻失效）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "logout"); err != nil {
				return err
			}
			var err error
			if active == User {
				var c *uiam.UserClient
				c, err = newUserClient(cmd.Context(), token)
				if err == nil {
					err = c.Authentication.Logout(cmd.Context())
				}
			} else {
				var c *uiam.AdminClient
				c, err = newAdminSession(cmd.Context(), token)
				if err == nil {
					err = c.Authentication.Logout(cmd.Context())
				}
			}
			if err != nil {
				return fmtError("logout", err)
			}
			return emit(map[string]any{"logout": true})
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "会话令牌（必填）")
	_ = cmd.MarkFlagRequired("token")
	return cmd
}

// newLogoutAllCmd 全端登出（P1 收口：用户面仅本人——非空 --user 报参数错
// 并引导 uiamctl；管理面保留 --user 指定目标，服务端校验超管权限）。
func newLogoutAllCmd() *cobra.Command {
	var token, user string
	cmd := &cobra.Command{
		Use:   "logout-all",
		Short: "全端登出（jti 拉黑 + refresh 链断；uiam 仅本人，uiamctl 可 --user 指定目标）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "auth logout-all"); err != nil {
				return err
			}
			if active == User {
				if user != "" {
					return fmt.Errorf(
						"uiam auth logout-all 仅作用于本人：请去掉 --user；" +
							"指定目标用户请用 uiamctl auth logout-all --user（2026-12-11 行为收口）")
				}
				c, err := newUserClient(cmd.Context(), token)
				if err != nil {
					return err
				}
				if err := c.Authentication.LogoutAll(cmd.Context()); err != nil {
					return fmtError("auth logout-all", err)
				}
				// 兼容字段：旧成功体带 user_id（本人时为空串），保留之（独立验收
				// P2——被 scope 替换属漂移）；scope 为新增字段，按兼容契约追加。
				return emit(map[string]any{"logout_all": true, "user_id": "", "scope": "self"})
			}
			c, err := newAdminSession(cmd.Context(), token)
			if err != nil {
				return err
			}
			if err := c.Authentication.LogoutAll(cmd.Context(), user); err != nil {
				return fmtError("auth logout-all", err)
			}
			return emit(map[string]any{"logout_all": true, "user_id": user})
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "会话令牌（必填）")
	cmd.Flags().StringVar(&user, "user", "", "目标用户 id（仅 uiamctl；空 = 当前用户）")
	return cmd
}
