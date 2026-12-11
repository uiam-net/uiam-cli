package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newUserCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "user", Short: "用户会话与生命周期"}
	cmd.AddCommand(newUserPermissionsCmd(), newUserSuspendCmd(), newUserActivateCmd())
	return cmd
}

func newUserPermissionsCmd() *cobra.Command {
	var token, space string
	cmd := &cobra.Command{
		Use:   "permissions",
		Short: "当前身份的权限列表（GET /v1/user/permissions；scope 角色吸收 + 显式绑定并集）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "user permissions"); err != nil {
				return err
			}
			c, err := newClient(token, "X-Space-Id", space)
			if err != nil {
				return err
			}
			perms, err := c.Overview.Permissions(cmd.Context())
			if err != nil {
				return fmt.Errorf("user permissions: %w", err)
			}
			codes := make([]string, 0, len(perms))
			for _, p := range perms {
				codes = append(codes, p.Code)
			}
			return emit(map[string]any{"count": len(codes), "codes": codes})
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "被测会话令牌（必填）")
	cmd.Flags().StringVar(&space, "space", "", "空间 uuid（X-Space-Id，真实服务端必需）")
	_ = cmd.MarkFlagRequired("token")
	return cmd
}

func newUserSuspendCmd() *cobra.Command {
	return newUserLifecycleCmd("suspend", "暂停用户（存量 token 即时断流：授权记录删除 + jti 拉黑）")
}

func newUserActivateCmd() *cobra.Command {
	return newUserLifecycleCmd("activate", "恢复已暂停用户")
}

func newUserLifecycleCmd(action, short string) *cobra.Command {
	var token, user, tenant string
	cmd := &cobra.Command{
		Use:   action,
		Short: short,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "user "+action); err != nil {
				return err
			}
			c, err := newClient(token, "X-Tenant-Code", tenant)
			if err != nil {
				return err
			}
			if action == "suspend" {
				err = c.Admin.SuspendUser(cmd.Context(), user)
			} else {
				err = c.Admin.ActivateUser(cmd.Context(), user)
			}
			if err != nil {
				return fmt.Errorf("user %s: %w", action, err)
			}
			return emit(map[string]any{"user": user, "action": action, "ok": true})
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&user, "user", "", "membership uuid（必填）")
	cmd.Flags().StringVar(&tenant, "tenant", "", "租户 code（X-Tenant-Code，跨租户管理时必填）")
	_ = cmd.MarkFlagRequired("token")
	_ = cmd.MarkFlagRequired("user")
	return cmd
}
