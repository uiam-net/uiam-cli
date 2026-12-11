package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/uiam-net/uiam-sdk-go/platform"

	"github.com/spf13/cobra"
)

func newSystemCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "system", Short: "系统引导（空库 bootstrap）"}
	cmd.AddCommand(newSystemStatusCmd(), newSystemInitCmd())
	return cmd
}

func newSystemStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "查询系统初始化状态（匿名）",
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newAdminSession(cmd.Context(), "")
			if err != nil {
				return err
			}
			status, err := c.Platform.System.Status(cmd.Context())
			if err != nil {
				return fmt.Errorf("system status: %w", err)
			}
			return emit(status)
		},
	}
}

func newSystemInitCmd() *cobra.Command {
	var username, password, email, displayName string
	cmd := &cobra.Command{
		Use:   "init",
		Short: "首次初始化（幂等：已初始化返回 already_initialized 仍退出 0）",
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newAdminSession(cmd.Context(), "")
			if err != nil {
				return err
			}
			resp, err := c.Platform.System.Init(cmd.Context(), &platform.SystemInitRequest{
				AdminUsername: username,
				AdminPassword: password,
				AdminEmail:    email,
				AdminName:     displayName,
			})
			if errors.Is(err, platform.ErrSystemAlreadyInitialized) {
				return emit(map[string]any{
					"status": "already_initialized",
				})
			}
			if err != nil {
				return fmt.Errorf("system init: %w", err)
			}
			_ = context.Background
			return emit(map[string]any{"status": "initialized", "result": resp})
		},
	}
	cmd.Flags().StringVar(&username, "username", "", "超级管理员用户名（必填）")
	cmd.Flags().StringVar(&password, "password", "", "超级管理员初始密码（必填）")
	cmd.Flags().StringVar(&email, "email", "", "管理员邮箱（必填）")
	cmd.Flags().StringVar(&displayName, "display-name", "", "展示名（可选）")
	_ = cmd.MarkFlagRequired("username")
	_ = cmd.MarkFlagRequired("password")
	_ = cmd.MarkFlagRequired("email")
	return cmd
}
