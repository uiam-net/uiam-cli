package main

import (
	"fmt"

	"code.zhenbei.tech/uiam/sdk-go/iam"

	"github.com/spf13/cobra"
)

func newAuthCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "auth", Short: "认证与令牌"}
	cmd.AddCommand(newLoginCmd(), newMachineTokenCmd(), newSwitchContextCmd())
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
			resp, err := c.Auth.Login(cmd.Context(), &iam.LoginRequest{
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
			resp, err := c.OIDC.ClientCredentials(cmd.Context(), &iam.ClientCredentialsRequest{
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
			resp, err := c.Context.SwitchContext(cmd.Context(), &iam.SwitchContextRequest{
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
