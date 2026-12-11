package main

import (
	"fmt"

	"code.zhenbei.tech/uiam/sdk-go/iam"

	"github.com/spf13/cobra"
)

func newAppCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "app", Short: "应用管理面（/admv1/applications）"}
	cmd.AddCommand(newAppCreateCmd(), newAppSetRolesCmd())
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
