package main

import (
	"github.com/spf13/cobra"

	iam "code.zhenbei.tech/uiam/sdk-go/iam"
)

func newAuthzCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "authz", Short: "授权裁决（PDP）"}
	cmd.AddCommand(newAuthzDecideCmd())
	return cmd
}

func newAuthzDecideCmd() *cobra.Command {
	var token, action, resourceType, resourceUUID string
	cmd := &cobra.Command{
		Use:   "decide",
		Short: "以当前登录者为主体做一次裁决（POST /admv1/authz/decisions）",
		Long: `返回 decision（PERMIT/DENY/NOT_APPLICABLE）+ model + reason。
这是管理面自检通道；PEP 运行面用 /v1/authz/decisions。`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "authz decide"); err != nil {
				return err
			}
			c, err := newClient(token)
			if err != nil {
				return err
			}
			resp, err := c.Admin.CheckAuthorization(cmd.Context(), &iam.AuthzDecisionCheckRequest{
				Action: action, ResourceType: resourceType, ResourceUUID: resourceUUID,
			})
			if err != nil {
				return fmtError("authz decide", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "会话令牌（必填）")
	cmd.Flags().StringVar(&action, "action", "", "动作/权限码（必填）")
	cmd.Flags().StringVar(&resourceType, "resource-type", "api", "资源类型（默认 api）")
	cmd.Flags().StringVar(&resourceUUID, "resource", "", "资源 uuid（动作级检查可省略）")
	_ = cmd.MarkFlagRequired("token")
	_ = cmd.MarkFlagRequired("action")
	return cmd
}
