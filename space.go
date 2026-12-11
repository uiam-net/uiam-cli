package main

import (
	"code.zhenbei.tech/uiam/sdk-go/rest"

	"github.com/spf13/cobra"
)

func newSpaceCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "space", Short: "空间管理面（/admv1/spaces）"}
	cmd.AddCommand(newSpaceListCmd())
	return cmd
}

func newSpaceListCmd() *cobra.Command {
	var token, tenant string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "空间列表（--tenant 提供 X-Tenant-Code 租户上下文）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "space list"); err != nil {
				return err
			}
			c, err := newClient(token, "X-Tenant-Code", tenant)
			if err != nil {
				return err
			}
			resp, err := c.Admin.Spaces(cmd.Context(), rest.PageQuery{Size: 100})
			if err != nil {
				return fmtError("space list", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&tenant, "tenant", "", "租户 code（X-Tenant-Code）")
	_ = cmd.MarkFlagRequired("token")
	return cmd
}
