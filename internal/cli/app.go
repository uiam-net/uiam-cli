package cli

import (
	"context"
	"fmt"
	"strings"

	uiam "github.com/uiam-net/uiam-sdk-go"
	"github.com/uiam-net/uiam-sdk-go/management"
	rest "github.com/uiam-net/uiam-sdk-go/rest"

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
			if err := requireTokenOrMachine(token, "app create"); err != nil {
				return err
			}
			c, err := newAdminManaged(cmd.Context(), token)
			if err != nil {
				return err
			}
			resp, err := c.Tenant.Applications.Create(cmd.Context(), &management.AdminApplicationCreateRequest{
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
	_ = cmd.MarkFlagRequired("code")
	_ = cmd.MarkFlagRequired("name")
	return cmd
}

func newAppSetRolesCmd() *cobra.Command {
	var token, space string
	var roles []string
	cmd := &cobra.Command{
		Use:   "set-roles",
		Short: "SA/MACHINE 角色全量替换（机器授权唯一管理入口，下次 M2M 请求生效）",
		Long: `--role 可多次；每项收角色 uuid 或角色 code（非 uuid 形状按 code 反查，
内置角色直接写 code：system_admin / tenant_provisioner / tenant_admin）。
code 反查走 GET /admv1/roles（空间级资源）：--space 提供 X-Space-Id 上下文，
内置角色一般在对应租户的 system/staff 空间下可见。`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "app set-roles"); err != nil {
				return err
			}
			var extra []string
			if space != "" {
				extra = []string{"X-Space-Id", space}
			}
			c, err := newAdminManaged(cmd.Context(), token, extra...)
			if err != nil {
				return err
			}
			ids := make([]string, 0, len(roles))
			for _, ref := range roles {
				id, err := resolveRoleRef(cmd.Context(), c, ref)
				if err != nil {
					return err
				}
				ids = append(ids, id)
			}
			resp, err := c.Tenant.Applications.ReplaceRoles(cmd.Context(), appUUIDFlag, ids)
			if err != nil {
				return fmtError("app set-roles", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌")
	cmd.Flags().StringVar(&appUUIDFlag, "app", "", "应用 uuid（必填）")
	cmd.Flags().StringArrayVar(&roles, "role", nil, "角色 uuid 或 code（可多次，必填≥1）")
	cmd.Flags().StringVar(&space, "space", "", "空间 uuid（code 反查时的 X-Space-Id 上下文）")
	_ = cmd.MarkFlagRequired("app")
	_ = cmd.MarkFlagRequired("role")
	return cmd
}

var appUUIDFlag string

// resolveRoleRef 把 --role 的引用解析为角色 uuid：uuid 形状直返；否则按
// code 反查（内置角色的 uuid 是种子实现细节，code 才是业务契约）。
func resolveRoleRef(ctx context.Context, c *uiam.AdminClient, ref string) (string, error) {
	if uuidShape.MatchString(ref) {
		return ref, nil
	}
	if ref == "" || strings.ContainsAny(ref, " ") {
		return "", fmt.Errorf("角色引用无效: %q", ref)
	}
	page, err := c.Tenant.Roles.List(ctx, rest.PageQuery{Filter: "code==" + ref, Size: 5})
	if err != nil {
		return "", fmtError("resolve role "+ref, err)
	}
	switch len(page.Data) {
	case 1:
		return page.Data[0].ID, nil
	case 0:
		return "", fmt.Errorf("角色 code=%q 不存在（--role 收 uuid 或 code）", ref)
	default:
		return "", fmt.Errorf("角色 code=%q 命中 %d 条（跨空间同码？请改用 uuid）", ref, len(page.Data))
	}
}

func newAppResetSecretCmd() *cobra.Command {
	var token, app string
	cmd := &cobra.Command{
		Use:   "reset-secret",
		Short: "轮换应用密钥（旧密钥即刻失效；新 secret 仅本次可见）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "app reset-secret"); err != nil {
				return err
			}
			c, err := newAdminManaged(cmd.Context(), token)
			if err != nil {
				return err
			}
			resp, err := c.Tenant.Applications.ResetSecret(cmd.Context(), app)
			if err != nil {
				return fmtError("app reset-secret", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&app, "app", "", "应用 uuid（必填）")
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
			if err := requireTokenOrMachine(token, "app "+action); err != nil {
				return err
			}
			c, err := newAdminManaged(cmd.Context(), token)
			if err != nil {
				return err
			}
			var resp *management.AdminApplicationResponse
			var err2 error
			if action == "suspend" {
				resp, err2 = c.Tenant.Applications.Suspend(cmd.Context(), app)
			} else {
				resp, err2 = c.Tenant.Applications.Activate(cmd.Context(), app)
			}
			if err2 != nil {
				return fmtError("app "+action, err2)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&app, "app", "", "应用 uuid（必填）")
	_ = cmd.MarkFlagRequired("app")
	return cmd
}

func newAppTokensCmd() *cobra.Command {
	var token, app string
	cmd := &cobra.Command{
		Use:   "tokens",
		Short: "应用活跃令牌清单（含 debug 节）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "app tokens"); err != nil {
				return err
			}
			c, err := newAdminManaged(cmd.Context(), token)
			if err != nil {
				return err
			}
			resp, err := c.Tenant.Applications.ListTokens(cmd.Context(), app)
			if err != nil {
				return fmtError("app tokens", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&app, "app", "", "应用 uuid（必填）")
	_ = cmd.MarkFlagRequired("app")
	return cmd
}

func newAppRevokeTokensCmd() *cobra.Command {
	var token, app string
	cmd := &cobra.Command{
		Use:   "revoke-tokens",
		Short: "吊销应用全部令牌（204；存量 access 401、refresh 失效）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "app revoke-tokens"); err != nil {
				return err
			}
			c, err := newAdminManaged(cmd.Context(), token)
			if err != nil {
				return err
			}
			if err := c.Tenant.Applications.RevokeTokens(cmd.Context(), app); err != nil {
				return fmtError("app revoke-tokens", err)
			}
			return emit(map[string]any{"app": app, "revoked": true})
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&app, "app", "", "应用 uuid（必填）")
	_ = cmd.MarkFlagRequired("app")
	return cmd
}
