package cli

import (
	"fmt"

	"github.com/uiam-net/uiam-sdk-go/account"
	"github.com/uiam-net/uiam-sdk-go/authentication"

	"github.com/spf13/cobra"
)

func newAuthCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "auth", Short: "认证与令牌"}
	cmd.AddCommand(newLoginCmd(), newRefreshCmd(), newLogoutCmd(), newLogoutAllCmd())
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
			c, err := newClient(token)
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

func newLoginCmd() *cobra.Command {
	var identifier, password, tenantCode string
	cmd := &cobra.Command{
		Use:   "login",
		Short: "密码登录（/v1/login；令牌只打 stdout，由调用方保管）",
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient("")
			if err != nil {
				return err
			}
			resp, err := c.Authentication.Login(cmd.Context(), &authentication.LoginRequest{
				Identifier: identifier, Password: password, TenantCode: tenantCode,
			})
			if err != nil {
				return fmt.Errorf("login: %w", err)
			}
			return emit(map[string]any{
				"access_token":              resp.AccessToken,
				"refresh_token":             resp.RefreshToken,
				"token_type":                resp.TokenType,
				"expires_in":                resp.ExpiresIn,
				"requires_tenant_selection": resp.RequiresTenantSelection,
			})
		},
	}
	cmd.Flags().StringVar(&identifier, "identifier", "", "用户名/邮箱/手机号（必填）")
	cmd.Flags().StringVar(&password, "password", "", "密码（必填）")
	cmd.Flags().StringVar(&tenantCode, "tenant-code", "", "租户 code（可选）")
	_ = cmd.MarkFlagRequired("identifier")
	_ = cmd.MarkFlagRequired("password")
	return cmd
}

func newMachineTokenCmd() *cobra.Command {
	var clientID, clientSecret, scope string
	cmd := &cobra.Command{
		Use:   "machine-token",
		Short: "client_credentials 机器令牌（Basic 认证；令牌只打 stdout）",
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient("")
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

func newSwitchContextCmd() *cobra.Command {
	var token, tenantID, spaceID string
	cmd := &cobra.Command{
		Use:   "switch-context",
		Short: "切换租户/空间上下文并重签令牌（tier/space_code 进入 claims）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "switch-context"); err != nil {
				return err
			}
			c, err := newClient(token, "X-Space-Id", spaceID)
			if err != nil {
				return err
			}
			resp, err := c.Account.Context.Switch(cmd.Context(), &account.SwitchContextRequest{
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

func newRefreshCmd() *cobra.Command {
	var refreshToken string
	cmd := &cobra.Command{
		Use:   "refresh",
		Short: "刷新令牌（refresh_token 轮换出新 access_token）",
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient("")
			if err != nil {
				return err
			}
			resp, err := c.Authentication.Refresh(cmd.Context(), refreshToken)
			if err != nil {
				return fmtError("auth refresh", err)
			}
			return emit(map[string]any{
				"access_token": resp.AccessToken, "refresh_token": resp.RefreshToken,
				"token_type": resp.TokenType, "expires_in": resp.ExpiresIn,
			})
		},
	}
	cmd.Flags().StringVar(&refreshToken, "refresh-token", "", "refresh token（必填）")
	_ = cmd.MarkFlagRequired("refresh-token")
	return cmd
}

func newLogoutCmd() *cobra.Command {
	var token string
	cmd := &cobra.Command{
		Use:   "logout",
		Short: "登出当前会话（令牌即刻失效）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "logout"); err != nil {
				return err
			}
			c, err := newClient(token)
			if err != nil {
				return err
			}
			if err := c.Authentication.Logout(cmd.Context()); err != nil {
				return fmtError("logout", err)
			}
			return emit(map[string]any{"logout": true})
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "会话令牌（必填）")
	return cmd
}

func newLogoutAllCmd() *cobra.Command {
	var token, user string
	cmd := &cobra.Command{
		Use:   "logout-all",
		Short: "全端登出（jti 拉黑 + refresh 链断；--user 指定他人需超管）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "auth logout-all"); err != nil {
				return err
			}
			c, err := newClient(token)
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
	cmd.Flags().StringVar(&user, "user", "", "目标用户 id（空 = 当前用户）")
	return cmd
}
