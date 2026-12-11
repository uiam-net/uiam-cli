package main

import (
	"github.com/spf13/cobra"

	iam "code.zhenbei.tech/uiam/sdk-go/iam"
)

func newApiKeyCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "apikey", Short: "个人 API Key（/v1/user/apikeys）"}
	cmd.AddCommand(newApiKeyCreateCmd(), newApiKeyListCmd(), newApiKeyRevokeCmd(), newApiKeyIntrospectCmd())
	return cmd
}

func newApiKeyCreateCmd() *cobra.Command {
	var token, name, expiresAt string
	cmd := &cobra.Command{
		Use:   "create",
		Short: "铸造密钥（明文 sk- 仅本次响应出现一次）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "apikey create"); err != nil {
				return err
			}
			c, err := newClient(token)
			if err != nil {
				return err
			}
			resp, err := c.ApiKeys.Create(cmd.Context(), &iam.CreateApiKeyRequest{
				Name: name, ExpiresAt: expiresAt,
			})
			if err != nil {
				return fmtError("apikey create", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "会话令牌（必填）")
	cmd.Flags().StringVar(&name, "name", "", "密钥名（必填）")
	cmd.Flags().StringVar(&expiresAt, "expires-at", "", "ISO-8601 过期时间（空=永不过期）")
	_ = cmd.MarkFlagRequired("token")
	_ = cmd.MarkFlagRequired("name")
	return cmd
}

func newApiKeyListCmd() *cobra.Command {
	var token string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "当前用户密钥分页列表（不含明文）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "apikey list"); err != nil {
				return err
			}
			c, err := newClient(token)
			if err != nil {
				return err
			}
			resp, err := c.ApiKeys.List(cmd.Context(), iam.ApiKeyListQuery{Size: 100})
			if err != nil {
				return fmtError("apikey list", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "会话令牌（必填）")
	_ = cmd.MarkFlagRequired("token")
	return cmd
}

func newApiKeyRevokeCmd() *cobra.Command {
	var token, id string
	cmd := &cobra.Command{
		Use:   "revoke",
		Short: "吊销自己的密钥（204）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireToken(token, "apikey revoke"); err != nil {
				return err
			}
			c, err := newClient(token)
			if err != nil {
				return err
			}
			if err := c.ApiKeys.Revoke(cmd.Context(), id); err != nil {
				return fmtError("apikey revoke", err)
			}
			return emit(map[string]any{"apikey": id, "revoked": true})
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "会话令牌（必填）")
	cmd.Flags().StringVar(&id, "key", "", "密钥 uuid（必填）")
	_ = cmd.MarkFlagRequired("token")
	_ = cmd.MarkFlagRequired("key")
	return cmd
}

func newApiKeyIntrospectCmd() *cobra.Command {
	var apiKey, introspectToken string
	cmd := &cobra.Command{
		Use:   "introspect",
		Short: "校验密钥有效性（第三方/PEP 通道，匿名 + 可选 X-Introspect-Token）",
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient("")
			if err != nil {
				return err
			}
			resp, err := c.ApiKeys.Introspect(cmd.Context(), apiKey, introspectToken)
			if err != nil {
				return fmtError("apikey introspect", err)
			}
			if !resp.Active {
				return semanticFail(resp)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&apiKey, "key", "", "完整明文密钥 sk-…（必填）")
	cmd.Flags().StringVar(&introspectToken, "introspect-token", "", "X-Introspect-Token（策略要求时）")
	_ = cmd.MarkFlagRequired("key")
	return cmd
}
