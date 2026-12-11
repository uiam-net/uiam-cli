package main

import (
	"github.com/spf13/cobra"

	iam "code.zhenbei.tech/uiam/sdk-go/iam"
)

func newToolProviderCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "tool-provider", Short: "UTIS 工具提供方（/v1/agents/tool-providers）"}
	cmd.AddCommand(newTPCreateCmd(), newTPListCmd(), newTPRotateSecretCmd(), newTPDeleteCmd())
	return cmd
}

func newTPCreateCmd() *cobra.Command {
	var token, code, displayName, providerType, resourceIndicator, restBaseURL string
	var createPEP bool
	cmd := &cobra.Command{
		Use:   "create",
		Short: "登记工具提供方（provider_type: native_dual_mode/legacy_bridge/outbound_gateway）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "tool-provider create"); err != nil {
				return err
			}
			c, err := newClient(token)
			if err != nil {
				return err
			}
			pep := createPEP
			resp, err := c.Agent.CreateToolProvider(cmd.Context(), &iam.ToolProviderCreateRequest{
				Code: code, DisplayName: displayName, ProviderType: providerType,
				ResourceIndicator: resourceIndicator, RESTBaseURL: restBaseURL,
				CreatePEPApplication: &pep,
			})
			if err != nil {
				return fmtError("tool-provider create", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "租户管理会话令牌（必填）")
	cmd.Flags().StringVar(&code, "code", "", "提供方编码（必填）")
	cmd.Flags().StringVar(&displayName, "name", "", "展示名（必填）")
	cmd.Flags().StringVar(&providerType, "type", "native_dual_mode", "native_dual_mode | legacy_bridge | outbound_gateway")
	cmd.Flags().StringVar(&resourceIndicator, "resource", "", "资源指示符（必填，如 https://crm.example/api）")
	cmd.Flags().StringVar(&restBaseURL, "rest-base-url", "", "REST 基址（REST 类型）")
	cmd.Flags().BoolVar(&createPEP, "create-pep", true, "同步创建 PEP 应用凭证")
	_ = cmd.MarkFlagRequired("token")
	_ = cmd.MarkFlagRequired("code")
	_ = cmd.MarkFlagRequired("name")
	_ = cmd.MarkFlagRequired("resource")
	return cmd
}

func newTPListCmd() *cobra.Command {
	var token string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "工具提供方分页列表",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "tool-provider list"); err != nil {
				return err
			}
			c, err := newClient(token)
			if err != nil {
				return err
			}
			resp, err := c.Agent.ListToolProviders(cmd.Context(), iam.ToolProviderListQuery{Size: 100})
			if err != nil {
				return fmtError("tool-provider list", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "租户管理会话令牌（必填）")
	_ = cmd.MarkFlagRequired("token")
	return cmd
}

func newTPRotateSecretCmd() *cobra.Command {
	var token, uuid string
	cmd := &cobra.Command{
		Use:   "rotate-secret",
		Short: "轮换 PEP client_secret（新 secret 仅本次响应可见）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "tool-provider rotate-secret"); err != nil {
				return err
			}
			c, err := newClient(token)
			if err != nil {
				return err
			}
			resp, err := c.Agent.RotateToolProviderSecret(cmd.Context(), uuid)
			if err != nil {
				return fmtError("tool-provider rotate-secret", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "租户管理会话令牌（必填）")
	cmd.Flags().StringVar(&uuid, "provider", "", "提供方 uuid（必填）")
	_ = cmd.MarkFlagRequired("token")
	_ = cmd.MarkFlagRequired("provider")
	return cmd
}

func newTPDeleteCmd() *cobra.Command {
	var token, uuid string
	cmd := &cobra.Command{
		Use:   "delete",
		Short: "删除工具提供方",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "tool-provider delete"); err != nil {
				return err
			}
			c, err := newClient(token)
			if err != nil {
				return err
			}
			if err := c.Agent.DeleteToolProvider(cmd.Context(), uuid); err != nil {
				return fmtError("tool-provider delete", err)
			}
			return emit(map[string]any{"provider": uuid, "deleted": true})
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "租户管理会话令牌（必填）")
	cmd.Flags().StringVar(&uuid, "provider", "", "提供方 uuid（必填）")
	_ = cmd.MarkFlagRequired("token")
	_ = cmd.MarkFlagRequired("provider")
	return cmd
}
