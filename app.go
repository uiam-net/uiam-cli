package main

import (
	"fmt"

	"code.zhenbei.tech/uiam/sdk-go/iam"

	"github.com/spf13/cobra"
)

func newAppCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "app", Short: "应用管理面（/admv1/applications）"}
	cmd.AddCommand(newAppCreateCmd(), newAppSetRolesCmd(), newAppResetSecretCmd(), newAppSuspendCmd(), newAppActivateCmd(),
		newAppTokensCmd(), newAppRevokeTokensCmd())
	return cmd
}

func newAppCreateCmd() *cobra.Command {
	var token, code, name, description, appType, authMethod string
	var grants, scopes []string
	cmd := &cobra.Command{
		Use:   "create",
		Short: "创建应用（client_secret 仅本次响应可见，调用方立即转存）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "app create"); err != nil {
				return err
			}
			c, err := newClient(token)
			if err != nil {
				return err
			}
			resp, err := c.Admin.CreateApplication(cmd.Context(), &iam.AdminApplicationCreateRequest{
				Code: code, Name: name, Description: description, AppType: appType,
				GrantTypes: grants, Scopes: scopes, TokenEndpointAuthMethod: authMethod,
			})
			if err != nil {
				return fmt.Errorf("app create: %w", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&code, "code", "", "应用 code（必填）")
	cmd.Flags().StringVar(&name, "name", "", "应用名（必填）")
	cmd.Flags().StringVar(&description, "description", "", "描述")
	cmd.Flags().StringVar(&appType, "type", "SERVICE", "WEB|SPA|NATIVE|SERVICE")
	cmd.Flags().StringSliceVar(&grants, "grant", nil, "grant 类型（可多次）")
	cmd.Flags().StringSliceVar(&scopes, "scope", nil, "scope（可多次）")
	cmd.Flags().StringVar(&authMethod, "token-endpoint-auth-method", "", "缺省 client_secret_basic")
	_ = cmd.MarkFlagRequired("token")
	_ = cmd.MarkFlagRequired("code")
	_ = cmd.MarkFlagRequired("name")
	return cmd
}

func newAppSetRolesCmd() *cobra.Command {
	var token, app string
	var roles []string
	cmd := &cobra.Command{
		Use:   "set-roles",
		Short: "SA/MACHINE 角色全量替换（机器授权唯一管理入口，下次 M2M 请求生效）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "app set-roles"); err != nil {
				return err
			}
			c, err := newClient(token)
			if err != nil {
				return err
			}
			resp, err := c.Admin.ReplaceApplicationRoles(cmd.Context(), app, roles)
			if err != nil {
				return fmt.Errorf("app set-roles: %w", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&app, "app", "", "应用 uuid（必填）")
	cmd.Flags().StringSliceVar(&roles, "role", nil, "角色 uuid（可多次；全量替换语义）")
	_ = cmd.MarkFlagRequired("token")
	_ = cmd.MarkFlagRequired("app")
	_ = cmd.MarkFlagRequired("role")
	return cmd
}

func newAppResetSecretCmd() *cobra.Command {
	var token, app string
	cmd := &cobra.Command{
		Use:   "reset-secret",
		Short: "轮换应用密钥（旧密钥即刻失效；新 secret 仅本次可见）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "app reset-secret"); err != nil {
				return err
			}
			c, err := newClient(token)
			if err != nil {
				return err
			}
			resp, err := c.Admin.ResetApplicationSecret(cmd.Context(), app)
			if err != nil {
				return fmtError("app reset-secret", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&app, "app", "", "应用 uuid（必填）")
	_ = cmd.MarkFlagRequired("token")
	_ = cmd.MarkFlagRequired("app")
	return cmd
}

func newAppSuspendCmd() *cobra.Command {
	return newAppLifecycleCmd("suspend", "挂起应用（机器令牌断流）")
}

func newAppActivateCmd() *cobra.Command {
	return newAppLifecycleCmd("activate", "恢复应用")
}

func newAppLifecycleCmd(action, short string) *cobra.Command {
	var token, app string
	cmd := &cobra.Command{
		Use:   action,
		Short: short,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "app "+action); err != nil {
				return err
			}
			c, err := newClient(token)
			if err != nil {
				return err
			}
			var resp *iam.AdminApplicationResponse
			var err2 error
			if action == "suspend" {
				resp, err2 = c.Admin.SuspendApplication(cmd.Context(), app)
			} else {
				resp, err2 = c.Admin.ActivateApplication(cmd.Context(), app)
			}
			if err2 != nil {
				return fmtError("app "+action, err2)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&app, "app", "", "应用 uuid（必填）")
	_ = cmd.MarkFlagRequired("token")
	_ = cmd.MarkFlagRequired("app")
	return cmd
}

func newAppTokensCmd() *cobra.Command {
	var token, app string
	cmd := &cobra.Command{
		Use:   "tokens",
		Short: "应用活跃令牌清单（含 debug 节）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "app tokens"); err != nil {
				return err
			}
			c, err := newClient(token)
			if err != nil {
				return err
			}
			resp, err := c.Admin.ListApplicationTokens(cmd.Context(), app)
			if err != nil {
				return fmtError("app tokens", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&app, "app", "", "应用 uuid（必填）")
	_ = cmd.MarkFlagRequired("token")
	_ = cmd.MarkFlagRequired("app")
	return cmd
}

func newAppRevokeTokensCmd() *cobra.Command {
	var token, app string
	cmd := &cobra.Command{
		Use:   "revoke-tokens",
		Short: "吊销应用全部令牌（204；存量 access 401、refresh 失效）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "app revoke-tokens"); err != nil {
				return err
			}
			c, err := newClient(token)
			if err != nil {
				return err
			}
			if err := c.Admin.RevokeApplicationTokens(cmd.Context(), app); err != nil {
				return fmtError("app revoke-tokens", err)
			}
			return emit(map[string]any{"app": app, "revoked": true})
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&app, "app", "", "应用 uuid（必填）")
	_ = cmd.MarkFlagRequired("token")
	_ = cmd.MarkFlagRequired("app")
	return cmd
}
