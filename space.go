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
	var token, tenant, tenantUUID string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "空间列表（--tenant X-Tenant-Code / --tenant-id X-Tenant-Id 租户上下文）",
		Long: `租户上下文两个头语义不同（live 实证 2026-12-11）：
/admv1/** 的可信源是 JWT tenant_id；X-Tenant-Code 不参与该面（不重定域），
X-Tenant-Id 参与绑定校验——与 JWT 租户不符即 403 tenant_mismatch。`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "space list"); err != nil {
				return err
			}
			var extra []string
			if tenant != "" {
				extra = append(extra, "X-Tenant-Code", tenant)
			}
			if tenantUUID != "" {
				extra = append(extra, "X-Tenant-Id", tenantUUID)
			}
			c, err := newClient(token, extra...)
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
	cmd.Flags().StringVar(&tenant, "tenant", "", "租户 code（X-Tenant-Code；/admv1 上不重定域）")
	cmd.Flags().StringVar(&tenantUUID, "tenant-id", "", "租户 uuid（X-Tenant-Id；与 JWT 租户不符 → 403）")
	_ = cmd.MarkFlagRequired("token")
	return cmd
}
